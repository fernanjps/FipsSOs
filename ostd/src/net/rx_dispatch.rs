//! Interrupt-Driven Ethernet Frame Dispatch & ARP Resolution (`ostd::net::rx_dispatch`).

use core::sync::atomic::{AtomicU64, Ordering};

use crate::sync::SpinLock;
use super::arp_ipv4::{
    build_arp_frame, inspect_and_answer_arp, l4_pseudo_checksum, parse_ipv4_packet, parse_tcp_segment, Ipv4Packet,
    ETHERTYPE_ARP, ETHERTYPE_IPV4, IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP,
};
use super::e1000::PKT_BUF_SIZE;
use super::hal::{irq_epoch, irq_epoch_ref};
use super::config::{self, config_epoch, config_snapshot};
use super::{current_ipv4, NET_STACK};

pub(super) static RX_DISPATCH: SpinLock<()> = SpinLock::new(());
static NET_IRQ_WAKEUPS: AtomicU64 = AtomicU64::new(0);

#[inline]
pub fn net_irq_wakeup_count() -> u64 {
    NET_IRQ_WAKEUPS.load(Ordering::Relaxed)
}

/// Sleeps briefly (<= 5 ms slice) awaiting an `e1000e` MSI interrupt (`0x41`) or expiry.
pub fn wait_net_irq_brief(prev_epoch: u64, deadline_tsc: u64) -> bool {
    let slice_dl = crate::time::tsc_deadline_ms(5);
    let wait_dl = if deadline_tsc < slice_dl { deadline_tsc } else { slice_dl };
    let (_, woke) = crate::storage::block::wait_irq_epoch(irq_epoch_ref(), prev_epoch, wait_dl, || {
        irq_epoch() != prev_epoch
    });
    if woke {
        NET_IRQ_WAKEUPS.fetch_add(1, Ordering::Relaxed);
    }
    woke
}

fn deliver_udp(frame: &[u8], ip: &Ipv4Packet<'_>) {
    let udp = ip.payload;
    if udp.len() < 8 || usize::from(u16::from_be_bytes([udp[4], udp[5]])) != udp.len()
        || (udp[6..8] != [0, 0] && l4_pseudo_checksum(ip.src_ip, ip.dst_ip, IPPROTO_UDP, udp) != u16::MAX)
    {
        super::firewall::record_rx(false);
        return;
    }
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    if src_port == 67 && dst_port == 68 {
        let dst_mac = [frame[0], frame[1], frame[2], frame[3], frame[4], frame[5]];
        if super::dhcp::enqueue_rx_payload(&udp[8..], ip.dst_ip, dst_mac) {
            super::firewall::record_rx(true);
            return;
        }
    }
    if !super::firewall::evaluate_ipv4_rx(IPPROTO_UDP, ip.src_ip, Some(dst_port)) {
        return;
    }
    let cfg = config::current_config();
    if (ip.dst_ip == cfg.ip && cfg.ip != [0; 4]) || config::broadcast_in_config(cfg, ip.dst_ip) {
        super::udp::deliver_udp_packet(ip.src_ip, src_port, ip.dst_ip, dst_port, &udp[8..]);
    }
}

/// Drains up to `max_frames` frames from `e1000e` DMA RX ring without holding `NET_STACK.lock()`
/// across upper-layer UDP/TCP delivery callbacks.
pub fn drain_nic_frames(max_frames: usize) -> usize {
    let Some(_dispatch) = RX_DISPATCH.try_lock() else {
        return 0;
    };
    super::tcp_server::reap_listeners();
    let mut processed = 0usize;
    let mut rx_buf = [0u8; PKT_BUF_SIZE];
    for _ in 0..max_frames {
        let popped = {
            let mut guard = NET_STACK.lock();
            if !guard.nic.is_present() {
                return processed;
            }
            let src_mac = guard.nic.mac_address();
            match guard.nic.receive_frame(&mut rx_buf) {
                Some(len) => {
                    guard.live_wire_rx = true;
                    Some((len, src_mac))
                }
                None => None,
            }
        };
        let Some((len, src_mac)) = popped else {
            break;
        };
        processed += 1;
        let frame = &rx_buf[..len];
        dispatch_frame(frame, src_mac);
    }
    processed
}

pub(super) fn dispatch_frame(frame: &[u8], local_mac: [u8; 6]) {
    if frame.len() < 14 {
        return;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype == ETHERTYPE_ARP {
        let mut guard = NET_STACK.lock();
        inspect_and_answer_arp(&mut guard.nic, frame, local_mac);
    } else if ethertype == ETHERTYPE_IPV4 {
        let Some(ip) = parse_ipv4_packet(frame) else {
            super::firewall::record_rx(false);
            return;
        };
        match ip.protocol {
            IPPROTO_ICMP => {
                if !super::firewall::evaluate_ipv4_rx(IPPROTO_ICMP, ip.src_ip, None) {
                    return;
                }
                let peer_mac = [frame[6], frame[7], frame[8], frame[9], frame[10], frame[11]];
                super::icmp::handle_incoming_icmp(frame, local_mac, peer_mac);
            }
            IPPROTO_UDP => deliver_udp(frame, &ip),
            IPPROTO_TCP => {
                let Some(segment) = parse_tcp_segment(frame) else {
                    super::firewall::record_rx(false);
                    return;
                };
                if !super::firewall::evaluate_ipv4_rx(IPPROTO_TCP, ip.src_ip, Some(segment.dst_port)) {
                    return;
                }
                if segment.dst_ip == [0; 4] || segment.dst_ip != current_ipv4() {
                    return;
                }
                let peer_mac = [frame[6], frame[7], frame[8], frame[9], frame[10], frame[11]];
                if super::tcp_rx::feed_client_segment(&segment) {
                    return;
                }
                if segment.dst_port == super::remote_shell::REMOTE_CONSOLE_PORT {
                    super::remote_shell::feed_remote_console(&segment, local_mac, peer_mac);
                } else {
                    super::tcp_server::feed_listener_segment(&segment, local_mac, peer_mac);
                }
            }
            _ => { super::firewall::evaluate_ipv4_rx(ip.protocol, ip.src_ip, None); }
        }
    }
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

pub(super) fn resolve_route_at(dst_ip: [u8; 4], cfg: config::NetConfig, epoch: u64) -> Option<Route> {
    let src_mac = {
        let net = NET_STACK.lock();
        if !net.nic.is_present() || config_epoch() != epoch {
            return None;
        }
        net.nic.mac_address()
    };
    let route = |dst_mac| Route { epoch, src_ip: cfg.ip, src_mac, dst_mac };
    if cfg.ip == [0; 4] || dst_ip == [0; 4] {
        return None;
    }
    if config::broadcast_in_config(cfg, dst_ip) {
        return Some(route([255; 6]));
    }
    let hop = config::next_hop_for(cfg, dst_ip);
    if !config::is_valid_host_in_subnet(hop, cfg.netmask) {
        return None;
    }
    if let Some(mac) = config::arp_cache_lookup(hop, epoch) {
        return Some(route(mac));
    }

    let arp_req = build_arp_frame(src_mac, cfg.ip, [255; 6], [0; 6], hop, 1);
    if !route([255; 6]).transmit(&arp_req) {
        return None;
    }
    let deadline = crate::time::tsc_deadline_ms(150);
    while config_epoch() == epoch && !crate::time::tsc_expired(deadline) {
        let irq = irq_epoch();
        drain_nic_frames(8);
        if let Some(mac) = config::arp_cache_lookup(hop, epoch) {
            return Some(route(mac));
        }
        wait_net_irq_brief(irq, deadline);
    }
    None
}

/// Returns `(resolved, local_mac, next_hop_mac)` for diagnostic callers.
pub fn resolve_next_hop_mac(dst_ip: [u8; 4]) -> (bool, [u8; 6], [u8; 6]) {
    resolve_route(dst_ip).map_or_else(
        || (false, NET_STACK.lock().nic.mac_address(), [0; 6]),
        |route| (true, route.src_mac, route.dst_mac),
    )
}

pub fn resolve_gateway_mac() -> (bool, [u8; 6], [u8; 6]) {
    resolve_next_hop_mac(config::current_gateway_ipv4())
}
