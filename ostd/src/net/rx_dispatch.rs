//! Interrupt-Driven Ethernet Frame Dispatch & ARP Resolution (`ostd::net::rx_dispatch`).

use core::sync::atomic::{AtomicU64, Ordering};

use super::arp_ipv4::{build_arp_frame, inspect_and_answer_arp, ETHERTYPE_ARP, ETHERTYPE_IPV4, IPPROTO_TCP, IPPROTO_UDP};
use super::e1000::{irq_epoch, irq_epoch_ref, PKT_BUF_SIZE};
use super::{current_gateway_ipv4, current_ipv4, FALLBACK_SLIRP_GW_MAC, NET_STACK};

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

/// Dispatches an IPv4/UDP Ethernet frame to matching local UDP sockets. Returns `true` if UDP.
pub fn parse_and_deliver_udp_frame(frame: &[u8]) -> bool {
    if frame.len() < 14 + 20 + 8 {
        return false;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != ETHERTYPE_IPV4 {
        return false;
    }
    let ip_hdr = &frame[14..];
    let ihl = ((ip_hdr[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ip_hdr.len() < ihl + 8 || ip_hdr[9] != IPPROTO_UDP {
        return false;
    }
    let ip_total_len = (u16::from_be_bytes([ip_hdr[2], ip_hdr[3]]) as usize).min(ip_hdr.len());
    if ip_total_len < ihl + 8 {
        return false;
    }
    let src_ip = [ip_hdr[12], ip_hdr[13], ip_hdr[14], ip_hdr[15]];
    let udp_hdr = &ip_hdr[ihl..ip_total_len];
    let src_port = u16::from_be_bytes([udp_hdr[0], udp_hdr[1]]);
    let dst_port = u16::from_be_bytes([udp_hdr[2], udp_hdr[3]]);
    let udp_len = (u16::from_be_bytes([udp_hdr[4], udp_hdr[5]]) as usize).min(udp_hdr.len());
    if udp_len < 8 {
        return false;
    }
    if dst_port != 68 {
        super::udp::deliver_udp_packet(src_ip, src_port, dst_port, &udp_hdr[8..udp_len]);
    }
    true
}

/// Drains up to `max_frames` frames from `e1000e` DMA RX ring without holding `NET_STACK.lock()`
/// across upper-layer UDP/TCP delivery callbacks.
pub fn drain_nic_frames(max_frames: usize) -> usize {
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
        if frame.len() < 14 {
            continue;
        }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        if ethertype == ETHERTYPE_ARP {
            let mut guard = NET_STACK.lock();
            if let Some(mac) = inspect_and_answer_arp(&mut guard.nic, frame, src_mac) {
                guard.gateway_mac = Some(mac);
            }
        } else if ethertype == ETHERTYPE_IPV4 && frame.len() >= 34 {
            let proto = frame[23];
            if proto == IPPROTO_UDP {
                let _ = parse_and_deliver_udp_frame(frame);
            } else if proto == IPPROTO_TCP {
                super::tcp_client::feed_client_socket(frame);
            }
        }
    }
    processed
}

/// Returns `(local_mac, gateway_mac)`, resolving via ARP without holding `NET_STACK.lock()`
/// across the wait loop so hardware MSI `0x41` interrupts can fire cleanly.
pub fn resolve_gateway_mac() -> (bool, [u8; 6], [u8; 6]) {
    let (present, src_mac, cached_gw) = {
        let guard = NET_STACK.lock();
        (guard.nic.is_present(), guard.nic.mac_address(), guard.gateway_mac)
    };
    if !present {
        return (false, src_mac, FALLBACK_SLIRP_GW_MAC);
    }
    if let Some(mac) = cached_gw {
        return (true, src_mac, mac);
    }

    let arp_req = build_arp_frame(
        src_mac,
        current_ipv4(),
        [0xFF; 6],
        [0x00; 6],
        current_gateway_ipv4(),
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
        if let Some(mac) = NET_STACK.lock().gateway_mac {
            return (true, src_mac, mac);
        }
        let _ = wait_net_irq_brief(ep.max(prev_epoch), arp_dl);
    }
    (false, src_mac, FALLBACK_SLIRP_GW_MAC)
}
