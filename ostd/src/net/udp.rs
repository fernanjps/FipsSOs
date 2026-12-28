//! In-Kernel UDP (`SOCK_DGRAM`) Socket Subsystem (`ostd::net::udp`).
//!
//! Supports local `127.0.0.1` loopback datagram delivery and external IPv4 UDP TX/RX over
//! Intel `e1000e` DMA with MSI vector `0x41` wakeups.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU16, AtomicU64, Ordering};

use crate::sync::SpinLock;
use super::arp_ipv4::build_udp_payload_frame;
use super::current_ipv4;

pub const MAX_UDP_PAYLOAD: usize = 1472;
const MAX_RX_DGRAMS: usize = 64;

struct UdpSocket {
    netns: u64,
    local_ip: [u8; 4],
    bound: bool,
    local_port: u16,
    remote_ip: Option<[u8; 4]>,
    remote_port: u16,
    rx_queue: VecDeque<([u8; 4], u16, Vec<u8>)>,
    rcv_timeout_ms: u64,
    last_error: i32,
    read_shutdown: bool,
    write_shutdown: bool,
    rx_epoch: AtomicU64,
}

static UDP_SOCKETS: SpinLock<BTreeMap<u64, UdpSocket>> = SpinLock::new(BTreeMap::new());
static NEXT_UDP_EPH_PORT: AtomicU16 = AtomicU16::new(40000);
static UDP_TX_PACKETS: AtomicU64 = AtomicU64::new(0);
static UDP_RX_PACKETS: AtomicU64 = AtomicU64::new(0);
static UDP_RX_EPOCH: AtomicU64 = AtomicU64::new(0);

#[inline]
pub fn stats() -> (u64, u64) {
    (
        UDP_TX_PACKETS.load(Ordering::Relaxed),
        UDP_RX_PACKETS.load(Ordering::Relaxed),
    )
}

#[inline]
pub fn is_udp_socket(sid: u64) -> bool {
    UDP_SOCKETS.lock().contains_key(&sid)
}

fn udp_ip_conflicts(a: [u8; 4], b: [u8; 4]) -> bool {
    a == [0; 4] || b == [0; 4] || a == b
}

pub fn create_socket() -> Result<u64, i64> {
    create_in_namespace(0)
}

pub fn create_in_namespace(netns: u64) -> Result<u64, i64> {
    let sid = super::tcp_client::alloc_socket_id();
    let mut map = UDP_SOCKETS.lock();
    let mut chosen = None;
    for _ in 0..20_000u16 {
        let mut port = NEXT_UDP_EPH_PORT.fetch_add(1, Ordering::Relaxed);
        if !(40_000..60_000).contains(&port) {
            NEXT_UDP_EPH_PORT.store(40_001, Ordering::Relaxed);
            port = 40_000;
        }
        if !map.values().any(|s| s.netns == netns && s.local_port == port) {
            chosen = Some(port);
            break;
        }
    }
    let port = chosen.ok_or(-99i64)?; // -EADDRNOTAVAIL
    let sock = UdpSocket {
        netns,
        local_ip: [0; 4],
        bound: false,
        local_port: port,
        remote_ip: None,
        remote_port: 0,
        rx_queue: VecDeque::with_capacity(16),
        rcv_timeout_ms: 2_000,
        last_error: 0,
        read_shutdown: false,
        write_shutdown: false,
        rx_epoch: AtomicU64::new(0),
    };
    map.insert(sid, sock);
    Ok(sid)
}

pub fn bind(sid: u64, ip: [u8; 4], port: u16) -> Result<(), i64> {
    if ip != [0; 4] && !super::loopback::is_loopback_ip(ip) && ip != current_ipv4() {
        return Err(-99);
    }
    let mut map = UDP_SOCKETS.lock();
    let sock = map.get(&sid).ok_or(-9i64)?;
    if sock.netns != 0 && ip != [0; 4] && ip[0] != 127 { return Err(-99); }
    if sock.bound {
        return Err(-22);
    }
    if port != 0
        && map
            .iter()
            .any(|(&id, s)| id != sid && s.netns == sock.netns && s.local_port == port && udp_ip_conflicts(s.local_ip, ip))
    {
        return Err(-98); // -EADDRINUSE
    }
    let s = map.get_mut(&sid).ok_or(-88i64)?;
    s.bound = true;
    s.local_ip = ip;
    if port != 0 {
        s.local_port = port;
    }
    Ok(())
}

pub fn connect(sid: u64, remote_ip: [u8; 4], remote_port: u16) -> Result<(), i64> {
    let mut map = UDP_SOCKETS.lock();
    let s = map.get_mut(&sid).ok_or(-88i64)?;
    if s.netns != 0 && remote_ip[0] != 127 { return Err(-101); }
    s.remote_ip = Some(remote_ip);
    s.remote_port = remote_port;
    Ok(())
}

pub fn sendto(sid: u64, data: &[u8], dest: Option<([u8; 4], u16)>) -> Result<usize, i64> {
    if data.len() > MAX_UDP_PAYLOAD {
        return Err(-90); // -EMSGSIZE
    }
    let (netns, bound_ip, src_port, dst_ip, dst_port) = {
        let map = UDP_SOCKETS.lock();
        let s = map.get(&sid).ok_or(-88i64)?;
        if s.write_shutdown { return Err(-32); }
        let (ip, port) = match dest {
            Some(d) => d,
            None => (s.remote_ip.ok_or(-89i64)?, s.remote_port),
        };
        if port == 0 {
            return Err(-22);
        }
        if s.netns != 0 && !super::loopback::is_loopback_ip(ip) { return Err(-101); }
        (s.netns, s.local_ip, s.local_port, ip, port)
    };

    if super::loopback::is_loopback_ip(dst_ip)
        || (dst_ip == current_ipv4() && has_bound_port(dst_port))
    {
        let src_ip = if super::loopback::is_loopback_ip(dst_ip) {
            [127, 0, 0, 1]
        } else {
            current_ipv4()
        };
        deliver_in_namespace(netns, src_ip, src_port, dst_ip, dst_port, data);
        super::loopback::record_loopback_packet(data.len() + 28);
        UDP_TX_PACKETS.fetch_add(1, Ordering::Relaxed);
        return Ok(data.len());
    }

    let route = super::rx_dispatch::resolve_route(dst_ip).ok_or(-113i64)?;
    if bound_ip != [0; 4] && bound_ip != route.src_ip {
        return Err(-99); // EADDRNOTAVAIL after a local address change.
    }
    let is_dhcp_bcast = dst_ip == [255; 4] && src_port == 68 && dst_port == 67;
    let src_ip = if is_dhcp_bcast && bound_ip == [0; 4] { [0; 4] } else { route.src_ip };
    let mut frame = [0u8; 1536];
    let frame_len = build_udp_payload_frame(
        route.src_mac,
        route.dst_mac,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        data,
        &mut frame,
    );
    if frame_len == 0 {
        return Err(-90); // EMSGSIZE
    }
    let mut sent_ok = route.transmit(&frame[..frame_len]);
    if !sent_ok {
        for _ in 0..4 {
            let _ = super::rx_dispatch::drain_nic_frames(16);
            crate::scheduler::on_sys_sched_yield(0, 0);
            if route.transmit(&frame[..frame_len]) {
                sent_ok = true;
                break;
            }
        }
    }
    if !sent_ok {
        return Err(-5); // -EIO
    }
    UDP_TX_PACKETS.fetch_add(1, Ordering::Relaxed);
    Ok(data.len())
}

pub(super) fn has_bound_port(port: u16) -> bool {
    UDP_SOCKETS.lock().values().any(|s| s.netns == 0 && s.local_port == port)
}

/// Enqueues a received UDP datagram into the matching destination port socket (safe outside `NET_STACK`).
pub(super) fn deliver_udp_packet(
    src_ip: [u8; 4], src_port: u16, dst_ip: [u8; 4], dst_port: u16, payload: &[u8],
) {
    deliver_in_namespace(0, src_ip, src_port, dst_ip, dst_port, payload);
}

fn deliver_in_namespace(
    netns: u64, src_ip: [u8; 4], src_port: u16, dst_ip: [u8; 4], dst_port: u16, payload: &[u8],
) {
    if payload.len() > MAX_UDP_PAYLOAD {
        return;
    }
    let mut map = UDP_SOCKETS.lock();
    for s in map.values_mut() {
        if s.netns == netns && s.local_port == dst_port && !s.read_shutdown
            && (s.local_ip == [0; 4] || s.local_ip == dst_ip)
            && s.remote_ip.is_none_or(|peer| peer == src_ip && s.remote_port == src_port)
        {
            let mut data = Vec::new();
            if data.try_reserve_exact(payload.len()).is_err() {
                return;
            }
            data.extend_from_slice(payload);
            if s.rx_queue.len() >= MAX_RX_DGRAMS {
                let _ = s.rx_queue.pop_front();
            } else if s.rx_queue.try_reserve(1).is_err() {
                return;
            }
            s.rx_queue.push_back((src_ip, src_port, data));
            s.rx_epoch.fetch_add(1, Ordering::Release);
            UDP_RX_PACKETS.fetch_add(1, Ordering::Relaxed);
            UDP_RX_EPOCH.fetch_add(1, Ordering::Release);
            drop(map);
            crate::scheduler::wake_io_waiters();
            return;
        }
    }
}

pub fn recvfrom(sid: u64, out: &mut [u8], nonblock: bool) -> Result<(usize, [u8; 4], u16), i64> {
    recvfrom_inner(sid, out, nonblock, false)
}

pub fn peek_from(sid: u64, out: &mut [u8], nonblock: bool) -> Result<(usize, [u8; 4], u16), i64> {
    recvfrom_inner(sid, out, nonblock, true)
}

fn copy_datagram(s: &mut UdpSocket, out: &mut [u8], peek: bool) -> Option<(usize, [u8; 4], u16)> {
    if s.read_shutdown {
        return Some((0, [0; 4], 0));
    }
    let (sip, sport, dgram) = s.rx_queue.front()?;
    let count = out.len().min(dgram.len());
    out[..count].copy_from_slice(&dgram[..count]);
    let result = (count, *sip, *sport);
    if !peek {
        s.rx_queue.pop_front();
    }
    Some(result)
}

fn recvfrom_inner(sid: u64, out: &mut [u8], nonblock: bool, peek: bool) -> Result<(usize, [u8; 4], u16), i64> {
    let timeout_ms = {
        let mut map = UDP_SOCKETS.lock();
        let s = map.get_mut(&sid).ok_or(-88i64)?;
        if let Some(result) = copy_datagram(s, out, peek) {
            return Ok(result);
        }
        s.rcv_timeout_ms
    };

    if nonblock {
        let _ = super::rx_dispatch::drain_nic_frames(8);
        let mut map = UDP_SOCKETS.lock();
        let s = map.get_mut(&sid).ok_or(-88i64)?;
        return copy_datagram(s, out, peek).ok_or(-11); // -EAGAIN
    }

    let deadline = if timeout_ms == 0 {
        u64::MAX
    } else {
        crate::time::tsc_deadline_ms(timeout_ms)
    };
    while deadline == u64::MAX || !crate::time::tsc_expired(deadline) {
        if crate::scheduler::has_pending_caught_signal()
            || crate::scheduler::has_pending_fatal_signal()
        {
            return Err(-4); // -EINTR
        }
        let nic_ep = super::hal::irq_epoch();
        let rx_ep = UDP_RX_EPOCH.load(Ordering::Acquire);
        let _ = super::rx_dispatch::drain_nic_frames(8);
        {
            let mut map = UDP_SOCKETS.lock();
            let s = map.get_mut(&sid).ok_or(-88i64)?;
            if let Some(result) = copy_datagram(s, out, peek) {
                return Ok(result);
            }
        }
        crate::scheduler::on_sys_sched_yield(0, 0);
        if UDP_RX_EPOCH.load(Ordering::Acquire) == rx_ep {
            let _ = super::rx_dispatch::wait_net_irq_brief(nic_ep, deadline);
        }
    }
    Err(-11) // -EAGAIN / timeout
}

pub(super) fn shutdown(sid: u64, read: bool, write: bool) -> Result<(), i64> {
    let mut map = UDP_SOCKETS.lock();
    let socket = map.get_mut(&sid).ok_or(-88i64)?;
    if socket.remote_ip.is_none() {
        return Err(-107);
    }
    if read {
        socket.read_shutdown = true;
        socket.rx_queue.clear();
        socket.rx_epoch.fetch_add(1, Ordering::Release);
        UDP_RX_EPOCH.fetch_add(1, Ordering::Release);
    }
    socket.write_shutdown |= write;
    drop(map);
    crate::scheduler::wake_io_waiters();
    Ok(())
}

pub fn close(sid: u64) -> Result<(), i64> {
    UDP_SOCKETS.lock().remove(&sid);
    Ok(())
}

pub fn local_addr(sid: u64) -> Option<([u8; 4], u16)> {
    UDP_SOCKETS.lock().get(&sid).map(|s| (s.local_ip, s.local_port))
}

pub fn peer_addr(sid: u64) -> Option<([u8; 4], u16)> {
    UDP_SOCKETS
        .lock()
        .get(&sid)
        .and_then(|s| s.remote_ip.map(|ip| (ip, s.remote_port)))
}

pub fn poll_readiness_cached(sid: u64) -> (u32, [u64; 2]) {
    const POLLIN: u32 = 0x0001;
    const POLLOUT: u32 = 0x0004;
    let map = UDP_SOCKETS.lock();
    let Some(s) = map.get(&sid) else {
        return (0x0018, [0, 0]); // POLLERR | POLLHUP
    };
    let mut ev = if s.write_shutdown { 0 } else { POLLOUT };
    if !s.rx_queue.is_empty() || s.read_shutdown {
        ev |= POLLIN;
    }
    (ev, [s.rx_epoch.load(Ordering::Acquire), 0])
}

pub fn poll_readiness(sid: u64) -> (u32, [u64; 2]) {
    let _ = super::rx_dispatch::drain_nic_frames(4);
    poll_readiness_cached(sid)
}

pub fn has_readable(sid: u64) -> bool {
    (poll_readiness(sid).0 & 0x0001) != 0
}

pub fn set_rcv_timeout_ms(sid: u64, ms: u64) {
    if let Some(s) = UDP_SOCKETS.lock().get_mut(&sid) {
        s.rcv_timeout_ms = if ms == 0 { 0 } else { ms.clamp(10, 300_000) };
    }
}

pub fn take_error(sid: u64) -> i32 {
    UDP_SOCKETS
        .lock()
        .get_mut(&sid)
        .map(|s| core::mem::take(&mut s.last_error))
        .unwrap_or(0)
}
