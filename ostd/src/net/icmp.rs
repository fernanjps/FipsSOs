//! Native ICMP Echo with bounded, transaction-specific state shared by all ping callers.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::sync::SpinLock;
use crate::time::{tsc_deadline_ms, tsc_expired, tsc_hz};

use super::arp_ipv4::{internet_checksum, ipv4_transport_payload, ETHERTYPE_IPV4, IPPROTO_ICMP};
use super::config::{broadcast_in_config, config_epoch, is_valid_host_in_subnet, is_valid_unicast_ip, same_subnet};
use super::rx_dispatch::{self, Route};
use super::{current_config, read_tsc, NET_STACK};

const ECHO_REPLY: u8 = 0;
const ECHO_REQUEST: u8 = 8;
const HEADER_BYTES: usize = 42; // Ethernet + IPv4 without options + ICMP.
const MAX_DATA: usize = 1472;
const PROBE_DATA: usize = 56;
const MAX_PROBES: usize = 8;

static NEXT_PROBE: AtomicU64 = AtomicU64::new(1);
static PENDING: SpinLock<[Option<Probe>; MAX_PROBES]> = SpinLock::new([None; MAX_PROBES]);

#[derive(Clone, Copy)]
struct Probe {
    ip: [u8; 4],
    local_ip: [u8; 4],
    id: u16,
    seq: u16,
    data: [u8; PROBE_DATA],
    received: Option<(u8, u64)>,
}

struct ProbeSlot(usize);

impl ProbeSlot {
    fn insert(probe: Probe) -> Option<Self> {
        let mut pending = PENDING.lock();
        let slot = pending.iter().position(Option::is_none)?;
        pending[slot] = Some(probe);
        Some(Self(slot))
    }
}

impl Drop for ProbeSlot {
    fn drop(&mut self) {
        PENDING.lock()[self.0] = None;
    }
}

#[derive(Debug, Clone, Copy)]
pub struct IcmpPingReply {
    pub received: bool,
    pub seq: u16,
    pub ttl: u8,
    pub rtt_us: u32,
}

impl IcmpPingReply {
    const fn timeout(seq: u16) -> Self {
        Self { received: false, seq, ttl: 0, rtt_us: 0 }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_echo(
    src_mac: [u8; 6], dst_mac: [u8; 6], src_ip: [u8; 4], dst_ip: [u8; 4],
    kind: u8, id: u16, seq: u16, data: &[u8], out: &mut [u8],
) -> usize {
    let len = HEADER_BYTES + data.len();
    out[..6].copy_from_slice(&dst_mac);
    out[6..12].copy_from_slice(&src_mac);
    out[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());

    let ip = &mut out[14..34];
    ip.fill(0);
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&((len - 14) as u16).to_be_bytes());
    ip[6] = 0x40; // Don't Fragment.
    ip[8] = 64;
    ip[9] = IPPROTO_ICMP;
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let checksum = internet_checksum(ip);
    ip[10..12].copy_from_slice(&checksum.to_be_bytes());

    let icmp = &mut out[34..len];
    icmp[..4].copy_from_slice(&[kind, 0, 0, 0]);
    icmp[4..6].copy_from_slice(&id.to_be_bytes());
    icmp[6..8].copy_from_slice(&seq.to_be_bytes());
    icmp[8..].copy_from_slice(data);
    let checksum = internet_checksum(icmp);
    icmp[2..4].copy_from_slice(&checksum.to_be_bytes());
    len
}

fn is_wire_host(cfg: super::NetConfig, addr: [u8; 4]) -> bool {
    is_valid_unicast_ip(addr) && !broadcast_in_config(cfg, addr)
        && (!same_subnet(addr, cfg.ip, cfg.netmask) || is_valid_host_in_subnet(addr, cfg.netmask))
}

pub fn is_valid_destination(addr: [u8; 4]) -> bool {
    super::loopback::is_loopback_ip(addr) || is_wire_host(current_config(), addr)
}

/// Validates an incoming Echo and matches live probes before placing anything in shared state.
pub(super) fn handle_incoming_icmp(frame: &[u8], local_mac: [u8; 6], peer_mac: [u8; 6]) {
    let Some((src, dst, icmp)) = ipv4_transport_payload(frame, IPPROTO_ICMP) else { return; };
    if !(8..=8 + MAX_DATA).contains(&icmp.len()) || icmp[1] != 0
        || !matches!(icmp[0], ECHO_REPLY | ECHO_REQUEST) || frame[22] == 0
        || frame[..6] != local_mac || peer_mac[0] & 1 != 0 || peer_mac == [0; 6]
        || internet_checksum(icmp) != 0
    {
        return;
    }

    let cfg = current_config();
    if cfg.ip == [0; 4] || dst != cfg.ip || src == dst || !is_wire_host(cfg, src) {
        return;
    }
    let id = u16::from_be_bytes([icmp[4], icmp[5]]);
    let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
    let data = &icmp[8..];

    if icmp[0] == ECHO_REPLY {
        let mut pending = PENDING.lock();
        if let Some(probe) = pending.iter_mut().flatten().find(|probe| {
            probe.ip == src && probe.local_ip == dst && probe.id == id
                && probe.seq == seq && probe.data == data && probe.received.is_none()
        }) {
            probe.received = Some((frame[22], read_tsc()));
        }
    } else if let Some(mut net) = NET_STACK.try_lock() {
        let mut frame = [0; HEADER_BYTES + MAX_DATA];
        let len = build_echo(local_mac, peer_mac, dst, src, ECHO_REPLY, id, seq, data, &mut frame);
        let _ = net.nic.transmit_frame(&frame[..len]);
    }
}

pub fn ping_ipv4(dst: [u8; 4], seq: u16, timeout_ms: u64) -> IcmpPingReply {
    let cfg = current_config();
    if super::loopback::is_loopback_ip(dst) || (dst == cfg.ip && dst != [0; 4]) {
        return IcmpPingReply { received: true, seq, ttl: 64, rtt_us: 0 };
    }
    if !is_wire_host(cfg, dst) {
        return IcmpPingReply::timeout(seq);
    }
    let Some(route) = rx_dispatch::resolve_route(dst) else { return IcmpPingReply::timeout(seq); };
    ping_on_route(&route, dst, seq, timeout_ms)
}

pub(super) fn ping_on_route(route: &Route, dst: [u8; 4], seq: u16, timeout_ms: u64) -> IcmpPingReply {
    let nonce = NEXT_PROBE.fetch_add(1, Ordering::Relaxed);
    let id = nonce as u16;
    let mut data = [0; PROBE_DATA];
    data[..8].copy_from_slice(&nonce.to_be_bytes());
    data[8..16].copy_from_slice(&read_tsc().to_be_bytes());
    let probe = Probe { ip: dst, local_ip: route.src_ip, id, seq, data, received: None };
    let Some(slot) = ProbeSlot::insert(probe) else { return IcmpPingReply::timeout(seq); };

    let mut frame = [0; HEADER_BYTES + PROBE_DATA];
    let len = build_echo(route.src_mac, route.dst_mac, route.src_ip, dst, ECHO_REQUEST, id, seq, &data, &mut frame);
    let started = read_tsc();
    if !route.transmit(&frame[..len]) {
        return IcmpPingReply::timeout(seq);
    }

    let deadline = tsc_deadline_ms(timeout_ms.clamp(100, 1000));
    while config_epoch() == route.epoch && !tsc_expired(deadline) {
        let irq = super::hal::irq_epoch();
        rx_dispatch::drain_nic_frames(16);
        let received = PENDING.lock()[slot.0].and_then(|probe| probe.received);
        if let Some((ttl, finished)) = received {
            if finished >= started && finished <= deadline && config_epoch() == route.epoch {
                let us = finished.saturating_sub(started) / (tsc_hz() / 1_000_000).max(1);
                return IcmpPingReply { received: true, seq, ttl, rtt_us: us.min(u32::MAX as u64) as u32 };
            }
            break;
        }
        rx_dispatch::wait_net_irq_brief(irq, deadline);
    }
    IcmpPingReply::timeout(seq)
}

enum PingState {
    Immediate(IcmpPingReply),
    ResolvingArp {
        dst: [u8; 4],
        seq: u16,
        timeout_ms: u64,
        epoch: u64,
        src_ip: [u8; 4],
        src_mac: [u8; 6],
        hop: [u8; 4],
        attempts_left: u8,
        deadline: u64,
    },
    WaitingReply {
        route_epoch: u64,
        seq: u16,
        started: u64,
        deadline: u64,
        slot: ProbeSlot,
    },
    Done,
}

/// Non-blocking single ICMP Echo transaction driven incrementally without stalling network polling.
pub struct PingExchange {
    state: PingState,
}

impl PingExchange {
    fn launch_echo(route: &Route, dst: [u8; 4], seq: u16, timeout_ms: u64) -> PingState {
        let nonce = NEXT_PROBE.fetch_add(1, Ordering::Relaxed);
        let id = nonce as u16;
        let mut data = [0; PROBE_DATA];
        data[..8].copy_from_slice(&nonce.to_be_bytes());
        data[8..16].copy_from_slice(&read_tsc().to_be_bytes());
        let probe = Probe {
            ip: dst,
            local_ip: route.src_ip,
            id,
            seq,
            data,
            received: None,
        };
        let Some(slot) = ProbeSlot::insert(probe) else {
            return PingState::Immediate(IcmpPingReply::timeout(seq));
        };
        let mut frame = [0; HEADER_BYTES + PROBE_DATA];
        let len = build_echo(
            route.src_mac,
            route.dst_mac,
            route.src_ip,
            dst,
            ECHO_REQUEST,
            id,
            seq,
            &data,
            &mut frame,
        );
        let started = read_tsc();
        if !route.transmit(&frame[..len]) {
            return PingState::Immediate(IcmpPingReply::timeout(seq));
        }
        PingState::WaitingReply {
            route_epoch: route.epoch,
            seq,
            started,
            deadline: tsc_deadline_ms(timeout_ms.clamp(100, 1000)),
            slot,
        }
    }

    /// Starts one non-blocking ICMP Echo probe (resolving ARP incrementally if not yet cached).
    pub fn start(dst: [u8; 4], seq: u16, timeout_ms: u64) -> Self {
        let cfg = current_config();
        if super::loopback::is_loopback_ip(dst) || (dst == cfg.ip && dst != [0; 4]) {
            return Self {
                state: PingState::Immediate(IcmpPingReply {
                    received: true,
                    seq,
                    ttl: 64,
                    rtt_us: 0,
                }),
            };
        }
        if !is_wire_host(cfg, dst) {
            return Self {
                state: PingState::Immediate(IcmpPingReply::timeout(seq)),
            };
        }
        let state = match super::route::try_route_nonblocking(dst) {
            super::route::NonBlockingRoute::Ready(route) => {
                Self::launch_echo(&route, dst, seq, timeout_ms)
            }
            super::route::NonBlockingRoute::NeedArp {
                epoch,
                src_ip,
                src_mac,
                hop,
            } => {
                let _ = super::route::send_arp_probe(epoch, src_ip, src_mac, hop);
                PingState::ResolvingArp {
                    dst,
                    seq,
                    timeout_ms,
                    epoch,
                    src_ip,
                    src_mac,
                    hop,
                    attempts_left: 2,
                    deadline: tsc_deadline_ms(300),
                }
            }
            super::route::NonBlockingRoute::Unavailable => {
                PingState::Immediate(IcmpPingReply::timeout(seq))
            }
        };
        Self { state }
    }

    /// Polls progress of this ICMP Echo without blocking or sleeping.
    pub fn poll(&mut self) -> core::task::Poll<IcmpPingReply> {
        use core::task::Poll;
        let state = core::mem::replace(&mut self.state, PingState::Done);
        match state {
            PingState::Immediate(reply) => Poll::Ready(reply),
            PingState::Done => Poll::Ready(IcmpPingReply::timeout(0)),
            PingState::ResolvingArp {
                dst,
                seq,
                timeout_ms,
                epoch,
                src_ip,
                src_mac,
                hop,
                mut attempts_left,
                mut deadline,
            } => {
                if config_epoch() != epoch {
                    return Poll::Ready(IcmpPingReply::timeout(seq));
                }
                if let Some(dst_mac) = super::route::poll_arp_cache(hop, epoch) {
                    let route = Route {
                        epoch,
                        src_ip,
                        src_mac,
                        dst_mac,
                    };
                    match Self::launch_echo(&route, dst, seq, timeout_ms) {
                        PingState::Immediate(reply) => return Poll::Ready(reply),
                        next_state => {
                            self.state = next_state;
                            return Poll::Pending;
                        }
                    }
                }
                if tsc_expired(deadline) {
                    if attempts_left > 0 {
                        attempts_left -= 1;
                        let _ = super::route::send_arp_probe(epoch, src_ip, src_mac, hop);
                        deadline = tsc_deadline_ms(300);
                    } else {
                        super::route::record_arp_fail();
                        return Poll::Ready(IcmpPingReply::timeout(seq));
                    }
                }
                self.state = PingState::ResolvingArp {
                    dst,
                    seq,
                    timeout_ms,
                    epoch,
                    src_ip,
                    src_mac,
                    hop,
                    attempts_left,
                    deadline,
                };
                Poll::Pending
            }
            PingState::WaitingReply {
                route_epoch,
                seq,
                started,
                deadline,
                slot,
            } => {
                let received = PENDING.lock()[slot.0].and_then(|probe| probe.received);
                if let Some((ttl, finished)) = received {
                    if finished >= started && finished <= deadline && config_epoch() == route_epoch
                    {
                        let us = finished.saturating_sub(started) / (tsc_hz() / 1_000_000).max(1);
                        return Poll::Ready(IcmpPingReply {
                            received: true,
                            seq,
                            ttl,
                            rtt_us: us.min(u32::MAX as u64) as u32,
                        });
                    }
                    return Poll::Ready(IcmpPingReply::timeout(seq));
                }
                if config_epoch() != route_epoch || tsc_expired(deadline) {
                    return Poll::Ready(IcmpPingReply::timeout(seq));
                }
                self.state = PingState::WaitingReply {
                    route_epoch,
                    seq,
                    started,
                    deadline,
                    slot,
                };
                Poll::Pending
            }
        }
    }
}
