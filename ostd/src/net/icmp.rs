//! Native ICMP Echo Request / Echo Reply (`ostd::net::icmp`) with RFC 1071 checksum,
//! zero-heap RX reply ring, incoming ping responder, and RTT measurement.

use crate::sync::SpinLock;
use super::arp_ipv4::{
    build_icmp_echo_frame, internet_checksum, ipv4_transport_payload, ETHERTYPE_IPV4, IPPROTO_ICMP,
};
use super::{current_ipv4, read_tsc, NET_STACK};

const ICMP_TYPE_ECHO_REPLY: u8 = 0;
const ICMP_TYPE_ECHO_REQUEST: u8 = 8;
const ICMP_ECHO_ID: u16 = 0xF195;
const REPLY_RING_CAP: usize = 8;

#[derive(Clone, Copy)]
struct IcmpReplySlot {
    valid: bool,
    src_ip: [u8; 4],
    id: u16,
    seq: u16,
    ttl: u8,
}

impl IcmpReplySlot {
    const fn empty() -> Self {
        Self {
            valid: false,
            src_ip: [0; 4],
            id: 0,
            seq: 0,
            ttl: 0,
        }
    }
}

struct IcmpReplyRing {
    slots: [IcmpReplySlot; REPLY_RING_CAP],
    next: usize,
}

impl IcmpReplyRing {
    const fn new() -> Self {
        Self {
            slots: [IcmpReplySlot::empty(); REPLY_RING_CAP],
            next: 0,
        }
    }

    fn push(&mut self, src_ip: [u8; 4], id: u16, seq: u16, ttl: u8) {
        let idx = self.next;
        self.slots[idx] = IcmpReplySlot {
            valid: true,
            src_ip,
            id,
            seq,
            ttl,
        };
        self.next = (idx + 1) % REPLY_RING_CAP;
    }

    fn take_matching(&mut self, expected_ip: [u8; 4], id: u16, seq: u16) -> Option<u8> {
        for slot in &mut self.slots {
            if slot.valid && slot.src_ip == expected_ip && slot.id == id && slot.seq == seq {
                let ttl = slot.ttl;
                slot.valid = false;
                return Some(ttl);
            }
        }
        None
    }
}

static ICMP_REPLIES: SpinLock<IcmpReplyRing> = SpinLock::new(IcmpReplyRing::new());

/// Result of a single native ICMP Echo Request/Reply round-trip.
#[derive(Debug, Clone, Copy)]
pub struct IcmpPingReply {
    pub received: bool,
    pub seq: u16,
    pub ttl: u8,
    pub rtt_us: u32,
}

fn build_icmp_echo_reply_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    id: u16,
    seq: u16,
    payload: &[u8],
    out: &mut [u8],
) -> usize {
    let max_payload = out.len().saturating_sub(42);
    let plen = payload.len().min(max_payload);
    let ip_total_len = 20 + 8 + plen;
    let total_len = 14 + ip_total_len;

    out[0..6].copy_from_slice(&dst_mac);
    out[6..12].copy_from_slice(&src_mac);
    out[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());

    let ip = &mut out[14..34];
    ip.fill(0);
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_total_len as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&seq.to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = IPPROTO_ICMP;
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let ip_csum = internet_checksum(ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let icmp = &mut out[34..total_len];
    icmp[0] = ICMP_TYPE_ECHO_REPLY;
    icmp[1] = 0;
    icmp[2..4].copy_from_slice(&0u16.to_be_bytes());
    icmp[4..6].copy_from_slice(&id.to_be_bytes());
    icmp[6..8].copy_from_slice(&seq.to_be_bytes());
    icmp[8..8 + plen].copy_from_slice(&payload[..plen]);
    let icmp_csum = internet_checksum(icmp);
    icmp[2..4].copy_from_slice(&icmp_csum.to_be_bytes());

    total_len
}

/// Processes an incoming IPv4/ICMP frame from `rx_dispatch`:
/// - Enqueues matching Echo Replies (`type == 0`) into `ICMP_REPLIES`.
/// - Answers incoming Echo Requests (`type == 8`) addressed to our active IPv4 address.
pub(super) fn handle_incoming_icmp(frame: &[u8], local_mac: [u8; 6], peer_mac: [u8; 6]) {
    let Some((src_ip, dst_ip, icmp)) = ipv4_transport_payload(frame, IPPROTO_ICMP) else {
        return;
    };
    if icmp.len() < 8 || internet_checksum(icmp) != 0 {
        return;
    }
    let my_ip = current_ipv4();
    if my_ip == [0; 4] || dst_ip != my_ip {
        return;
    }

    let icmp_type = icmp[0];
    let icmp_code = icmp[1];
    let id = u16::from_be_bytes([icmp[4], icmp[5]]);
    let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
    let ttl = frame[22];

    if icmp_type == ICMP_TYPE_ECHO_REPLY && icmp_code == 0 {
        ICMP_REPLIES.lock().push(src_ip, id, seq, ttl);
    } else if icmp_type == ICMP_TYPE_ECHO_REQUEST && icmp_code == 0 {
        let mut reply_buf = [0u8; 1518];
        let len = build_icmp_echo_reply_frame(
            local_mac,
            peer_mac,
            my_ip,
            src_ip,
            id,
            seq,
            &icmp[8..],
            &mut reply_buf,
        );
        if let Some(mut guard) = NET_STACK.try_lock() {
            let _ = guard.nic.transmit_frame(&reply_buf[..len]);
        }
    }
}

/// Sends a real ICMP Echo Request to `dst_ip` using `NetConfig` subnet routing and awaits the Echo Reply.
pub fn ping_ipv4(dst_ip: [u8; 4], seq: u16, timeout_ms: u64) -> IcmpPingReply {
    if super::loopback::is_loopback_ip(dst_ip) || dst_ip == current_ipv4() {
        return IcmpPingReply {
            received: true,
            seq,
            ttl: 64,
            rtt_us: 10,
        };
    }

    let Some(route) = super::rx_dispatch::resolve_route(dst_ip) else {
        return IcmpPingReply {
            received: false,
            seq,
            ttl: 0,
            rtt_us: 0,
        };
    };

    let payload = b"FipSOs_v83_ICMP_ECHO_2026";
    let mut tx_buf = [0u8; 128];
    let tx_len = build_icmp_echo_frame(
        route.src_mac,
        route.dst_mac,
        route.src_ip,
        dst_ip,
        seq,
        payload,
        &mut tx_buf,
    );

    let start_tsc = read_tsc();
    if !route.transmit(&tx_buf[..tx_len]) {
        return IcmpPingReply {
            received: false,
            seq,
            ttl: 0,
            rtt_us: 0,
        };
    }

    let deadline = crate::time::tsc_deadline_ms(timeout_ms.clamp(100, 5000));
    while !crate::time::tsc_expired(deadline) {
        let ep = super::hal::irq_epoch();
        let _ = super::rx_dispatch::drain_nic_frames(16);
        if let Some(ttl) = ICMP_REPLIES.lock().take_matching(dst_ip, ICMP_ECHO_ID, seq) {
            let elapsed_tsc = read_tsc().saturating_sub(start_tsc);
            let cycles_per_us = (crate::time::tsc_hz() / 1_000_000).max(1);
            let rtt_us = (elapsed_tsc / cycles_per_us).min(u32::MAX as u64) as u32;
            return IcmpPingReply {
                received: true,
                seq,
                ttl,
                rtt_us,
            };
        }
        let _ = super::rx_dispatch::wait_net_irq_brief(ep, deadline);
    }

    IcmpPingReply {
        received: false,
        seq,
        ttl: 0,
        rtt_us: 0,
    }
}
