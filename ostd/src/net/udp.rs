//! In-Kernel UDP (`SOCK_DGRAM`) Socket Subsystem (`ostd::net::udp`).
//!
//! Supports local `127.0.0.1` loopback datagram delivery and external IPv4 UDP TX/RX over
//! Intel `e1000e` DMA with MSI vector `0x41` wakeups.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU16, AtomicU64, Ordering};

use crate::sync::SpinLock;
use super::arp_ipv4::build_udp_payload_frame;
use super::{current_ipv4, NET_STACK};

const MAX_UDP_PAYLOAD: usize = 1472;
const MAX_RX_DGRAMS: usize = 64;

struct UdpSocket {
    local_ip: [u8; 4],
    local_port: u16,
    remote_ip: Option<[u8; 4]>,
    remote_port: u16,
    rx_queue: VecDeque<([u8; 4], u16, Vec<u8>)>,
    rcv_timeout_ms: u64,
    read_shutdown: bool,
    write_shutdown: bool,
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

pub fn create_socket() -> Result<u64, i64> {
    let sid = super::tcp_client::alloc_socket_id();
    let mut port = NEXT_UDP_EPH_PORT.fetch_add(1, Ordering::Relaxed);
    if port >= 60000 {
        NEXT_UDP_EPH_PORT.store(40000, Ordering::Relaxed);
        port = 40000;
    }
    let sock = UdpSocket {
        local_ip: current_ipv4(),
        local_port: port,
        remote_ip: None,
        remote_port: 0,
        rx_queue: VecDeque::with_capacity(16),
        rcv_timeout_ms: 2_000,
        read_shutdown: false,
        write_shutdown: false,
    };
    UDP_SOCKETS.lock().insert(sid, sock);
    Ok(sid)
}

pub fn bind(sid: u64, ip: [u8; 4], port: u16) -> Result<(), i64> {
    let mut map = UDP_SOCKETS.lock();
    if port != 0 && map.iter().any(|(&id, s)| id != sid && s.local_port == port) {
        return Err(-98); // -EADDRINUSE
    }
    let s = map.get_mut(&sid).ok_or(-88i64)?;
    s.local_ip = ip;
    if port != 0 {
        s.local_port = port;
    }
    Ok(())
}

pub fn connect(sid: u64, remote_ip: [u8; 4], remote_port: u16) -> Result<(), i64> {
    let mut map = UDP_SOCKETS.lock();
    let s = map.get_mut(&sid).ok_or(-88i64)?;
    s.remote_ip = Some(remote_ip);
    s.remote_port = remote_port;
    Ok(())
}

pub fn sendto(sid: u64, data: &[u8], dest: Option<([u8; 4], u16)>) -> Result<usize, i64> {
    if data.len() > MAX_UDP_PAYLOAD {
        return Err(-90); // -EMSGSIZE
    }
    let (bound_ip, src_port, dst_ip, dst_port) = {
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
        (s.local_ip, s.local_port, ip, port)
    };

    if super::loopback::is_loopback_ip(dst_ip)
        || (dst_ip == current_ipv4() && has_bound_port(dst_port))
    {
        let src_ip = if super::loopback::is_loopback_ip(dst_ip) {
            [127, 0, 0, 1]
        } else {
            current_ipv4()
        };
        deliver_udp_packet(src_ip, src_port, dst_port, data);
        super::loopback::record_loopback_packet(data.len() + 28);
        UDP_TX_PACKETS.fetch_add(1, Ordering::Relaxed);
        return Ok(data.len());
    }

    let is_dhcp_bcast = dst_ip == [255, 255, 255, 255] && src_port == 68 && dst_port == 67;
    let (_, src_mac, dst_mac) = if dst_ip == [255, 255, 255, 255] {
        let mac = NET_STACK.lock().nic.mac_address();
        (true, mac, [0xFF; 6])
    } else {
        super::rx_dispatch::resolve_next_hop_mac(dst_ip)
    };
    let src_ip = if is_dhcp_bcast && bound_ip == [0, 0, 0, 0] {
        [0, 0, 0, 0]
    } else {
        current_ipv4()
    };
    let mut frame = [0u8; 1536];
    let frame_len = build_udp_payload_frame(
        src_mac,
        dst_mac,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        data,
        &mut frame,
    );
    let sent = {
        let mut guard = NET_STACK.lock();
        guard.nic.transmit_frame(&frame[..frame_len])
    };
    if !sent {
        return Err(-5); // -EIO
    }
    UDP_TX_PACKETS.fetch_add(1, Ordering::Relaxed);
    Ok(data.len())
}

fn has_bound_port(port: u16) -> bool {
    UDP_SOCKETS.lock().values().any(|s| s.local_port == port)
}

/// Enqueues a received UDP datagram into the matching destination port socket (safe outside `NET_STACK`).
pub fn deliver_udp_packet(src_ip: [u8; 4], src_port: u16, dst_port: u16, payload: &[u8]) {
    if payload.len() > MAX_UDP_PAYLOAD {
        return;
    }
    let mut map = UDP_SOCKETS.lock();
    for s in map.values_mut() {
        if s.local_port == dst_port && !s.read_shutdown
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
            UDP_RX_PACKETS.fetch_add(1, Ordering::Relaxed);
            UDP_RX_EPOCH.fetch_add(1, Ordering::Release);
            break;
        }
    }
}

pub fn recvfrom(sid: u64, out: &mut [u8], nonblock: bool) -> Result<(usize, [u8; 4], u16), i64> {
    let timeout_ms = {
        let mut map = UDP_SOCKETS.lock();
        let s = map.get_mut(&sid).ok_or(-88i64)?;
        if s.read_shutdown { return Ok((0, [0; 4], 0)); }
        if let Some((sip, sport, dgram)) = s.rx_queue.pop_front() {
            let copy_len = out.len().min(dgram.len());
            out[..copy_len].copy_from_slice(&dgram[..copy_len]);
            return Ok((copy_len, sip, sport));
        }
        s.rcv_timeout_ms
    };

    if nonblock {
        let _ = super::rx_dispatch::drain_nic_frames(8);
        let mut map = UDP_SOCKETS.lock();
        let s = map.get_mut(&sid).ok_or(-88i64)?;
        if s.read_shutdown { return Ok((0, [0; 4], 0)); }
        if let Some((sip, sport, dgram)) = s.rx_queue.pop_front() {
            let copy_len = out.len().min(dgram.len());
            out[..copy_len].copy_from_slice(&dgram[..copy_len]);
            return Ok((copy_len, sip, sport));
        }
        return Err(-11); // -EAGAIN
    }

    let deadline = crate::time::tsc_deadline_ms(timeout_ms);
    while !crate::time::tsc_expired(deadline) {
        let nic_ep = super::hal::irq_epoch();
        let rx_ep = UDP_RX_EPOCH.load(Ordering::Acquire);
        let _ = super::rx_dispatch::drain_nic_frames(8);
        {
            let mut map = UDP_SOCKETS.lock();
            let s = map.get_mut(&sid).ok_or(-88i64)?;
            if s.read_shutdown { return Ok((0, [0; 4], 0)); }
            if let Some((sip, sport, dgram)) = s.rx_queue.pop_front() {
                let copy_len = out.len().min(dgram.len());
                out[..copy_len].copy_from_slice(&dgram[..copy_len]);
                return Ok((copy_len, sip, sport));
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
        UDP_RX_EPOCH.fetch_add(1, Ordering::Release);
    }
    socket.write_shutdown |= write;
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

pub fn has_readable(sid: u64) -> bool {
    let _ = super::rx_dispatch::drain_nic_frames(4);
    UDP_SOCKETS
        .lock()
        .get(&sid)
        .map(|s| !s.rx_queue.is_empty() || s.read_shutdown)
        .unwrap_or(false)
}

pub fn set_rcv_timeout_ms(sid: u64, ms: u64) {
    if let Some(s) = UDP_SOCKETS.lock().get_mut(&sid) {
        s.rcv_timeout_ms = ms.clamp(100, 60_000);
    }
}
