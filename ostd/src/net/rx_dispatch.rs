//! Interrupt-Driven Ethernet Frame Dispatch & ARP Resolution (`ostd::net::rx_dispatch`).

use core::sync::atomic::{AtomicU64, Ordering};

use crate::sync::SpinLock;
use super::arp_ipv4::{
    build_arp_frame, inspect_and_answer_arp, ipv4_transport_payload, l4_pseudo_checksum, parse_tcp_segment,
    ETHERTYPE_ARP, ETHERTYPE_IPV4, IPPROTO_TCP, IPPROTO_UDP,
};
use super::e1000::PKT_BUF_SIZE;
use super::hal::{irq_epoch, irq_epoch_ref};
use super::{current_gateway_ipv4, current_ipv4, FALLBACK_SLIRP_GW_MAC, NET_STACK};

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

/// Dispatches an IPv4/UDP Ethernet frame to matching local UDP sockets and DHCP client port 68.
/// Returns `true` if UDP.
pub fn parse_and_deliver_udp_frame(frame: &[u8]) -> bool {
    let Some((src_ip, dst_ip, udp_hdr)) = ipv4_transport_payload(frame, IPPROTO_UDP) else {
        return false;
    };
    if udp_hdr.len() < 8 {
        return false;
    }
    let src_port = u16::from_be_bytes([udp_hdr[0], udp_hdr[1]]);
    let dst_port = u16::from_be_bytes([udp_hdr[2], udp_hdr[3]]);
    let udp_len = u16::from_be_bytes([udp_hdr[4], udp_hdr[5]]) as usize;
    if !(8..=udp_hdr.len()).contains(&udp_len) {
        return false;
    }
    let datagram = &udp_hdr[..udp_len];
    if udp_hdr[6..8] != [0, 0] && l4_pseudo_checksum(src_ip, dst_ip, IPPROTO_UDP, datagram) != u16::MAX {
        return false;
    }
    let local_ip = current_ipv4();
    let is_broadcast = dst_ip == [255, 255, 255, 255] || super::config::is_broadcast_ipv4(dst_ip);
    if dst_port == 68 {
        super::dhcp::enqueue_rx_payload(src_ip, &datagram[8..]);
        super::udp::deliver_udp_packet(src_ip, src_port, dst_port, &datagram[8..]);
        return true;
    }
    if dst_ip == local_ip || is_broadcast {
        super::udp::deliver_udp_packet(src_ip, src_port, dst_port, &datagram[8..]);
    }
    true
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
        if let Some(mac) = inspect_and_answer_arp(&mut guard.nic, frame, local_mac) {
            guard.gateway_mac = Some(mac);
        }
    } else if ethertype == ETHERTYPE_IPV4 && frame.len() >= 34 {
        match frame[23] {
            IPPROTO_UDP => { let _ = parse_and_deliver_udp_frame(frame); }
            IPPROTO_TCP => {
                let Some(segment) = parse_tcp_segment(frame) else { return; };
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
            _ => {}
        }
    }
}

/// Resolves the Ethernet MAC address for `dst_ip` using real subnet-mask next-hop routing:
/// - Broadcast destination -> `FF:FF:FF:FF:FF:FF`
/// - Same subnet (`(dst_ip & netmask) == (local_ip & netmask)`) -> direct ARP for `dst_ip`
/// - External subnet -> ARP for `gateway`.
/// Does not hold `NET_STACK.lock()` across the wait loop so hardware MSI IRQs can fire cleanly.
pub fn resolve_next_hop_mac(dst_ip: [u8; 4]) -> (bool, [u8; 6], [u8; 6]) {
    let (present, src_mac) = {
        let guard = NET_STACK.lock();
        (guard.nic.is_present(), guard.nic.mac_address())
    };
    if !present {
        return (false, src_mac, FALLBACK_SLIRP_GW_MAC);
    }
    if super::config::is_broadcast_ipv4(dst_ip) {
        return (true, src_mac, [0xFF; 6]);
    }

    let hop_ip = super::config::next_hop_ipv4(dst_ip);
    if let Some(mac) = super::config::arp_cache_lookup(hop_ip) {
        return (true, src_mac, mac);
    }

    let gw_ip = current_gateway_ipv4();
    if hop_ip == gw_ip {
        if let Some(mac) = NET_STACK.lock().gateway_mac {
            super::config::arp_cache_insert(gw_ip, mac);
            return (true, src_mac, mac);
        }
    }

    let arp_req = build_arp_frame(
        src_mac,
        current_ipv4(),
        [0xFF; 6],
        [0x00; 6],
        hop_ip,
        1,
    );
    let prev_epoch = irq_epoch();
    {
        let mut guard = NET_STACK.lock();
        let _ = guard.nic.transmit_frame(&arp_req);
    }

    let arp_dl = crate::time::tsc_deadline_ms(150);
    while !crate::time::tsc_expired(arp_dl) {
        let ep = irq_epoch();
        let _ = drain_nic_frames(8);
        if let Some(mac) = super::config::arp_cache_lookup(hop_ip) {
            if hop_ip == gw_ip {
                NET_STACK.lock().gateway_mac = Some(mac);
            }
            return (true, src_mac, mac);
        }
        let _ = wait_net_irq_brief(ep.max(prev_epoch), arp_dl);
    }
    (false, src_mac, FALLBACK_SLIRP_GW_MAC)
}

/// Returns `(resolved, local_mac, gateway_mac)` for the active default gateway.
pub fn resolve_gateway_mac() -> (bool, [u8; 6], [u8; 6]) {
    resolve_next_hop_mac(current_gateway_ipv4())
}
