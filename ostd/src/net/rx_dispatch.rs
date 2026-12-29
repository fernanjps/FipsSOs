//! Interrupt-Driven Ethernet Frame Dispatch & ARP Resolution (`ostd::net::rx_dispatch`).
//!
//! Pops frames from the NIC DMA ring under a brief `RX_DISPATCH` lock and dispatches upper
//! layers + TX responses strictly outside `RX_DISPATCH` with `IF=1` (`L0-25`).

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::sync::{IoMutex, SpinLock};
use super::arp_ipv4::{
    l4_pseudo_checksum, parse_ipv4_packet, parse_tcp_segment, process_arp_frame, Ipv4Packet,
    ETHERTYPE_ARP, ETHERTYPE_IPV4, IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP,
};
use super::config;
use super::tcp_client::{TCP_FLAG_SYN, TCP_FLAG_RST, TCP_FLAG_ACK, TCP_FLAG_FIN};
use super::e1000::PKT_BUF_SIZE;
use super::hal::{irq_epoch, irq_epoch_ref};
use super::{current_ipv4, NET_STACK};

pub(super) static RX_DISPATCH: SpinLock<()> = SpinLock::new(());
static RX_DRAIN_ORDER: IoMutex<()> = IoMutex::new(());
// MSI is edge-triggered. An exhausted budget or a concurrent drain must leave
// another poll scheduled even if the device never raises a second interrupt.
static RX_RETRY: AtomicBool = AtomicBool::new(false);

pub(crate) fn poll_pending() {
    let retry = RX_RETRY.swap(false, Ordering::AcqRel);
    if super::hal::take_rx_pending() || retry {
        drain_nic_frames(64);
    }
}

static NET_IRQ_WAKEUPS: AtomicU64 = AtomicU64::new(0);

#[inline]
pub fn net_irq_wakeup_count() -> u64 {
    NET_IRQ_WAKEUPS.load(Ordering::Relaxed)
}

/// Sleeps briefly (<= 5 ms slice) awaiting a NIC MSI interrupt (`0x41`) or expiry.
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
    if udp.len() < 8
        || usize::from(u16::from_be_bytes([udp[4], udp[5]])) != udp.len()
        || (udp[6..8] != [0, 0]
            && l4_pseudo_checksum(ip.src_ip, ip.dst_ip, IPPROTO_UDP, udp) != u16::MAX)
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
    if !super::firewall::evaluate_packet(
        IPPROTO_UDP,
        ip.src_ip,
        ip.dst_ip,
        Some(src_port),
        Some(dst_port),
        ip.dst_ip == current_ipv4() && !super::udp::has_bound_port(dst_port),
    ) {
        return;
    }
    let cfg = config::current_config();
    if (ip.dst_ip == cfg.ip && cfg.ip != [0; 4]) || config::broadcast_in_config(cfg, ip.dst_ip) {
        super::udp::deliver_udp_packet(ip.src_ip, src_port, ip.dst_ip, dst_port, &udp[8..]);
    }
}

/// Drains up to `max_frames` frames from the NIC DMA RX ring under a brief `RX_DISPATCH` lock
/// and executes upper-layer parsing, TCP state updates, and TX replies outside `RX_DISPATCH` (`IF=1`).
pub fn drain_nic_frames(max_frames: usize) -> usize {
    // ARP and blocking TCP may be running on the network worker itself.
    // Submit queued USB TX and reap RX before acquiring any network locks.
    if super::hal::usb_active() { crate::bus::usb::xhci::poll_xhci_events(); }
    let Some(_order) = RX_DRAIN_ORDER.try_lock() else {
        RX_RETRY.store(true, Ordering::Release);
        return 0;
    };
    super::tcp_server::reap_listeners();
    super::tcp_client::service_tcp_timers();

    let mut processed = 0usize;
    let mut rx_buf = [0u8; PKT_BUF_SIZE];
    for _ in 0..max_frames {
        let popped = {
            let Some(_dispatch) = RX_DISPATCH.try_lock() else {
                RX_RETRY.store(true, Ordering::Release);
                break;
            };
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
        // RX_DRAIN_ORDER is try-only. Both RX_DISPATCH and NET_STACK were
        // released above, before firewall evaluation or TCP registry lookup.
        dispatch_frame(&rx_buf[..len], src_mac);
    }
    if processed == max_frames && processed != 0 {
        RX_RETRY.store(true, Ordering::Release);
    }
    processed
}

pub(super) fn dispatch_frame(frame: &[u8], local_mac: [u8; 6]) {
    if frame.len() < 14 {
        return;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype == ETHERTYPE_ARP {
        if let Some(reply) = process_arp_frame(frame, local_mac) {
            let _ = NET_STACK.lock().nic.transmit_frame(&reply);
        }
    } else if ethertype == ETHERTYPE_IPV4 {
        let Some(ip) = parse_ipv4_packet(frame) else {
            super::firewall::record_rx(false);
            return;
        };
        match ip.protocol {
            IPPROTO_ICMP => {
                let icmp_id = if ip.payload.len() >= 6 && ip.payload[0] == 0 {
                    Some(u16::from_be_bytes([ip.payload[4], ip.payload[5]]))
                } else {
                    None
                };
                if !super::firewall::evaluate_ipv4_rx_flow(
                    IPPROTO_ICMP,
                    ip.src_ip,
                    ip.dst_ip,
                    icmp_id,
                    icmp_id,
                ) {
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
                let is_syn_only = segment.header.flags & (TCP_FLAG_SYN | TCP_FLAG_RST | TCP_FLAG_ACK | TCP_FLAG_FIN) == TCP_FLAG_SYN;
                let closed = is_syn_only
                    && segment.dst_ip == current_ipv4()
                    && segment.dst_port != super::remote_shell::REMOTE_CONSOLE_PORT
                    && !super::tcp_server::is_listening_for(segment.dst_ip, segment.dst_port);
                if !super::firewall::evaluate_tcp_packet(
                    ip.src_ip,
                    ip.dst_ip,
                    segment.src_port,
                    segment.dst_port,
                    closed,
                    is_syn_only,
                ) {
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
            _ => {
                super::firewall::evaluate_ipv4_rx(ip.protocol, ip.src_ip, None);
            }
        }
    }
}

pub(super) use super::route::{resolve_route, resolve_route_at, Route};
pub use super::route::{resolve_gateway_mac, resolve_next_hop_mac};
