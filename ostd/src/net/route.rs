//! Unified IPv4 Next-Hop Routing & Active ARP Resolution (`ostd::net::route`).

use core::sync::atomic::{AtomicU64, Ordering};

use super::arp_ipv4::build_arp_frame;
use super::config::{
    arp_cache_lookup, broadcast_in_config, config_epoch, config_snapshot, current_config,
    current_gateway_ipv4, NetConfig,
};
use super::hal::irq_epoch;
use super::rx_dispatch::{drain_nic_frames, wait_net_irq_brief};
use super::NET_STACK;

static ARP_OK_COUNT: AtomicU64 = AtomicU64::new(0);
static ARP_FAIL_COUNT: AtomicU64 = AtomicU64::new(0);

#[inline]
pub fn arp_stats() -> (u64, u64) {
    (
        ARP_OK_COUNT.load(Ordering::Relaxed),
        ARP_FAIL_COUNT.load(Ordering::Relaxed),
    )
}

/// Real subnet-mask next-hop routing decision:
/// - Same subnet `(dst_ip & netmask) == (local_ip & netmask)` -> direct `dst_ip`
/// - External IPv4 -> `gateway`.
#[inline]
pub fn resolve_next_hop(dst_ip: [u8; 4]) -> [u8; 4] {
    resolve_next_hop_for(current_config(), dst_ip)
}

#[inline]
pub(super) fn resolve_next_hop_for(cfg: NetConfig, dst_ip: [u8; 4]) -> [u8; 4] {
    super::ipv4::next_hop(cfg.ip, cfg.netmask, cfg.gateway, dst_ip)
}

pub(super) struct Route {
    pub epoch: u64,
    pub src_ip: [u8; 4],
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
}

impl Route {
    /// Serialize transmission with configuration changes after resolving ARP.
    pub fn transmit(&self, frame: &[u8]) -> bool {
        let mut net = NET_STACK.lock();
        config_epoch() == self.epoch && net.nic.transmit_frame(frame)
    }
}

/// Resolves the current next hop. No NIC or configuration lock is held during the wait.
pub(super) fn resolve_route(dst_ip: [u8; 4]) -> Option<Route> {
    let (cfg, epoch) = config_snapshot();
    resolve_route_at(dst_ip, cfg, epoch)
}

pub(super) fn resolve_route_at(
    dst_ip: [u8; 4],
    cfg: NetConfig,
    epoch: u64,
) -> Option<Route> {
    let src_mac = {
        let net = NET_STACK.lock();
        if !net.nic.is_present() || config_epoch() != epoch {
            return None;
        }
        net.nic.mac_address()
    };
    let route = |dst_mac| Route {
        epoch,
        src_ip: cfg.ip,
        src_mac,
        dst_mac,
    };
    if cfg.ip == [0; 4] || dst_ip == [0; 4] {
        return None;
    }
    if broadcast_in_config(cfg, dst_ip) {
        return Some(route([255; 6]));
    }
    let hop = resolve_next_hop_for(cfg, dst_ip);
    if hop == [0; 4] {
        return None;
    }
    if let Some(mac) = arp_cache_lookup(hop, epoch) {
        return Some(route(mac));
    }

    let arp_req = build_arp_frame(src_mac, cfg.ip, [255; 6], [0; 6], hop, 1);
    for _attempt in 0..3 {
        if config_epoch() != epoch {
            return None;
        }
        if !route([255; 6]).transmit(&arp_req) {
            continue;
        }
        let deadline = crate::time::tsc_deadline_ms(300);
        while config_epoch() == epoch && !crate::time::tsc_expired(deadline) {
            let irq = irq_epoch();
            drain_nic_frames(64);
            if let Some(mac) = arp_cache_lookup(hop, epoch) {
                ARP_OK_COUNT.fetch_add(1, Ordering::Relaxed);
                return Some(route(mac));
            }
            wait_net_irq_brief(irq, deadline);
        }
    }
    ARP_FAIL_COUNT.fetch_add(1, Ordering::Relaxed);
    None
}

/// Returns `(resolved, local_mac, next_hop_mac)` for diagnostic callers.
pub fn resolve_next_hop_mac(dst_ip: [u8; 4]) -> (bool, [u8; 6], [u8; 6]) {
    resolve_route(dst_ip).map_or_else(
        || (false, NET_STACK.lock().nic.mac_address(), [0; 6]),
        |route| (true, route.src_mac, route.dst_mac),
    )
}

pub(super) enum NonBlockingRoute {
    Ready(Route),
    NeedArp {
        epoch: u64,
        src_ip: [u8; 4],
        src_mac: [u8; 6],
        hop: [u8; 4],
    },
    Unavailable,
}

/// Non-blocking route lookup: returns an immediate `Route` if cached/broadcast, or `NeedArp`.
pub(super) fn try_route_nonblocking(dst_ip: [u8; 4]) -> NonBlockingRoute {
    let (cfg, epoch) = config_snapshot();
    let src_mac = {
        let net = NET_STACK.lock();
        if !net.nic.is_present() || config_epoch() != epoch {
            return NonBlockingRoute::Unavailable;
        }
        net.nic.mac_address()
    };
    if cfg.ip == [0; 4] || dst_ip == [0; 4] {
        return NonBlockingRoute::Unavailable;
    }
    if broadcast_in_config(cfg, dst_ip) {
        return NonBlockingRoute::Ready(Route {
            epoch,
            src_ip: cfg.ip,
            src_mac,
            dst_mac: [255; 6],
        });
    }
    let hop = resolve_next_hop_for(cfg, dst_ip);
    if hop == [0; 4] {
        return NonBlockingRoute::Unavailable;
    }
    if let Some(mac) = arp_cache_lookup(hop, epoch) {
        return NonBlockingRoute::Ready(Route {
            epoch,
            src_ip: cfg.ip,
            src_mac,
            dst_mac: mac,
        });
    }
    NonBlockingRoute::NeedArp {
        epoch,
        src_ip: cfg.ip,
        src_mac,
        hop,
    }
}

pub(super) fn send_arp_probe(epoch: u64, src_ip: [u8; 4], src_mac: [u8; 6], hop: [u8; 4]) -> bool {
    let req = build_arp_frame(src_mac, src_ip, [255; 6], [0; 6], hop, 1);
    Route {
        epoch,
        src_ip,
        src_mac,
        dst_mac: [255; 6],
    }
    .transmit(&req)
}

pub(super) fn poll_arp_cache(hop: [u8; 4], epoch: u64) -> Option<[u8; 6]> {
    let mac = arp_cache_lookup(hop, epoch)?;
    ARP_OK_COUNT.fetch_add(1, Ordering::Relaxed);
    Some(mac)
}

pub(super) fn record_arp_fail() {
    ARP_FAIL_COUNT.fetch_add(1, Ordering::Relaxed);
}

pub fn resolve_gateway_mac() -> (bool, [u8; 6], [u8; 6]) {
    resolve_next_hop_mac(current_gateway_ipv4())
}
