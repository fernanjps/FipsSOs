//! In-Kernel Loopback Network Device (`127.0.0.1` / `lo`) for Stream & Datagram Sockets (`ostd::net::loopback`).

use alloc::collections::{BTreeMap, VecDeque};
use core::sync::atomic::{AtomicU64, Ordering};

use crate::sync::SpinLock;

static LOOPBACK_TX_PACKETS: AtomicU64 = AtomicU64::new(0);
static LOOPBACK_RX_PACKETS: AtomicU64 = AtomicU64::new(0);
static LOOPBACK_BYTES: AtomicU64 = AtomicU64::new(0);
static LOOPBACK_EPOCH: AtomicU64 = AtomicU64::new(0);

#[inline]
pub fn is_loopback_ip(ip: [u8; 4]) -> bool {
    ip[0] == 127
}

#[inline]
pub fn record_loopback_packet(bytes: usize) {
    LOOPBACK_TX_PACKETS.fetch_add(1, Ordering::Relaxed);
    LOOPBACK_RX_PACKETS.fetch_add(1, Ordering::Relaxed);
    LOOPBACK_BYTES.fetch_add(bytes as u64, Ordering::Relaxed);
    LOOPBACK_EPOCH.fetch_add(1, Ordering::Release);
}

#[inline]
pub fn stats() -> (u64, u64, u64) {
    (
        LOOPBACK_TX_PACKETS.load(Ordering::Relaxed),
        LOOPBACK_RX_PACKETS.load(Ordering::Relaxed),
        LOOPBACK_BYTES.load(Ordering::Relaxed),
    )
}

struct LoopbackTcpEnd {
    peer_sid: u64,
    local_ip: [u8; 4],
    remote_ip: [u8; 4],
    local_port: u16,
    remote_port: u16,
    rx_buf: VecDeque<u8>,
    tx_consumed: u32,
    peer_closed: bool,
    read_shutdown: bool,
    write_shutdown: bool,
    rcv_timeout_ms: u64,
    last_error: i32,
    rx_epoch: AtomicU64,
    tx_epoch: AtomicU64,
}

static LOOPBACK_PENDING: SpinLock<BTreeMap<u64, VecDeque<u64>>> = SpinLock::new(BTreeMap::new());
static LOOPBACK_STREAMS: SpinLock<BTreeMap<u64, LoopbackTcpEnd>> = SpinLock::new(BTreeMap::new());

/// Returns `true` if `sid` is an active loopback TCP socket endpoint.
pub fn is_loopback_socket(sid: u64) -> bool {
    LOOPBACK_STREAMS.lock().contains_key(&sid)
}

/// Connects `client_sid` to a listening loopback TCP port (`127.0.0.1:dst_port`).
pub(super) fn tcp_connect(
    client_sid: u64, listener: u64, (local_ip, local_port): ([u8; 4], u16),
    (dst_ip, dst_port): ([u8; 4], u16), backlog: usize, timeout: u64,
) -> Result<(), i64> {
    let mut pending = LOOPBACK_PENDING.lock();
    let queue = pending.entry(listener).or_default();
    if queue.len() >= backlog {
        return Err(-111);
    }
    let server_sid = super::tcp_client::alloc_socket_id();
    {
        let mut streams = LOOPBACK_STREAMS.lock();
        streams.insert(
            client_sid,
            LoopbackTcpEnd {
                peer_sid: server_sid,
                local_ip,
                remote_ip: dst_ip,
                local_port,
                remote_port: dst_port,
                rx_buf: VecDeque::with_capacity(4096),
                tx_consumed: 0,
                peer_closed: false,
                read_shutdown: false,
                write_shutdown: false,
                rcv_timeout_ms: timeout,
                last_error: 0,
                rx_epoch: AtomicU64::new(0),
                tx_epoch: AtomicU64::new(0),
            },
        );
        streams.insert(
            server_sid,
            LoopbackTcpEnd {
                peer_sid: client_sid,
                local_ip: dst_ip,
                remote_ip: local_ip,
                local_port: dst_port,
                remote_port: local_port,
                rx_buf: VecDeque::with_capacity(4096),
                tx_consumed: 0,
                peer_closed: false,
                read_shutdown: false,
                write_shutdown: false,
                rcv_timeout_ms: 3_000,
                last_error: 0,
                rx_epoch: AtomicU64::new(0),
                tx_epoch: AtomicU64::new(0),
            },
        );
    }
    queue.push_back(server_sid);
    record_loopback_packet(40);
    Ok(())
}

/// Pops a pending loopback server socket waiting to be `accept`ed on `port`.
pub fn tcp_try_accept(listener: u64) -> Option<u64> {
    let mut pend = LOOPBACK_PENDING.lock();
    let queue = pend.get_mut(&listener)?;
    let sid = queue.pop_front();
    if queue.is_empty() {
        pend.remove(&listener);
    }
    sid
}

/// Drops server endpoints that were still waiting for this listener.
pub(super) fn tcp_close_pending(listener: u64) {
    let queue = LOOPBACK_PENDING.lock().remove(&listener);
    for sid in queue.into_iter().flatten() {
        tcp_close(sid);
    }
}

/// Transfers payload bytes directly into the connected loopback peer's receive queue.
pub fn tcp_send(sid: u64, data: &[u8]) -> Result<usize, i64> {
    let mut streams = LOOPBACK_STREAMS.lock();
    let (peer_sid, write_shutdown) = match streams.get(&sid) {
        Some(end) => (end.peer_sid, end.write_shutdown),
        None => return Err(-107), // -ENOTCONN
    };
    if write_shutdown {
        return Err(-32); // -EPIPE
    }
    let peer = streams.get_mut(&peer_sid).ok_or(-32i64)?;
    let mut sent = data.len();
    if !peer.read_shutdown {
        let room = super::tcp_proto::TCP_RX_BUF_CAP_SCALED.saturating_sub(peer.rx_buf.len());
        sent = sent.min(room);
        if sent == 0 { return Ok(0); }
        peer.rx_buf.try_reserve(sent).map_err(|_| -12i64)?;
        peer.rx_buf.extend(data[..sent].iter().copied());
        peer.rx_epoch.fetch_add(1, Ordering::Release);
    }
    drop(streams);
    record_loopback_packet(sent);
    crate::scheduler::wake_io_waiters();
    Ok(sent)
}

/// Reads or peeks bytes from a loopback TCP endpoint without advancing peer consumption on `peek`.
fn tcp_recv_inner(sid: u64, out: &mut [u8], nonblock: bool, peek: bool) -> Result<usize, i64> {
    if out.is_empty() {
        return Ok(0);
    }
    let timeout_ms = LOOPBACK_STREAMS
        .lock()
        .get(&sid)
        .map(|e| e.rcv_timeout_ms)
        .ok_or(-107i64)?;
    let dl = if timeout_ms == 0 {
        u64::MAX
    } else {
        crate::time::tsc_deadline_ms(timeout_ms)
    };
    while dl == u64::MAX || !crate::time::tsc_expired(dl) {
        let ep = LOOPBACK_EPOCH.load(Ordering::Acquire);
        {
            let mut streams = LOOPBACK_STREAMS.lock();
            let end = streams.get_mut(&sid).ok_or(-107i64)?;
            if !end.rx_buf.is_empty() {
                let take = out.len().min(end.rx_buf.len());
                if peek {
                    for (slot, b) in out.iter_mut().zip(end.rx_buf.iter().copied()).take(take) {
                        *slot = b;
                    }
                } else {
                    for slot in out.iter_mut().take(take) {
                        *slot = end.rx_buf.pop_front().unwrap();
                    }
                    let peer_sid = end.peer_sid;
                    if let Some(peer) = streams.get_mut(&peer_sid) {
                        peer.tx_consumed = peer.tx_consumed.wrapping_add(take as u32);
                        peer.tx_epoch.fetch_add(1, Ordering::Release);
                    }
                }
                drop(streams);
                if !peek {
                    crate::scheduler::wake_io_waiters();
                }
                return Ok(take);
            }
            if end.peer_closed || end.read_shutdown {
                return Ok(0);
            }
        }
        if nonblock { return Err(-11); }
        if crate::scheduler::has_pending_caught_signal()
            || crate::scheduler::has_pending_fatal_signal()
        {
            return Err(-4); // -EINTR
        }
        crate::scheduler::on_sys_sched_yield(0, 0);
        let slice_dl = crate::time::tsc_deadline_ms(2);
        let wait_dl = if dl < slice_dl { dl } else { slice_dl };
        let _ = crate::storage::block::wait_irq_epoch(&LOOPBACK_EPOCH, ep, wait_dl, || {
            LOOPBACK_EPOCH.load(Ordering::Acquire) != ep
        });
    }
    Err(-11) // -EAGAIN on receive timeout
}

pub(super) fn tcp_recv(sid: u64, out: &mut [u8], nonblock: bool) -> Result<usize, i64> {
    tcp_recv_inner(sid, out, nonblock, false)
}

pub(super) fn tcp_peek(sid: u64, out: &mut [u8], nonblock: bool) -> Result<usize, i64> {
    tcp_recv_inner(sid, out, nonblock, true)
}

/// Returns the number of bytes read by the peer, modulo 2^32.
pub fn tcp_consumed_by_peer(sid: u64) -> Option<u32> {
    Some(LOOPBACK_STREAMS.lock().get(&sid)?.tx_consumed)
}

pub(super) fn tcp_shutdown(sid: u64, read: bool, write: bool) -> Result<(), i64> {
    let mut streams = LOOPBACK_STREAMS.lock();
    let end = streams.get_mut(&sid).ok_or(-107i64)?;
    if read {
        end.read_shutdown = true;
        end.rx_buf.clear();
        end.rx_epoch.fetch_add(1, Ordering::Release);
    }
    if write {
        end.write_shutdown = true;
        let peer_sid = end.peer_sid;
        if let Some(peer) = streams.get_mut(&peer_sid) {
            peer.peer_closed = true;
            peer.rx_epoch.fetch_add(1, Ordering::Release);
            peer.tx_epoch.fetch_add(1, Ordering::Release);
        }
    }
    drop(streams);
    LOOPBACK_EPOCH.fetch_add(1, Ordering::Release);
    crate::scheduler::wake_io_waiters();
    Ok(())
}

/// Closes one end of a loopback TCP stream and notifies its peer (`peer_closed = true`).
pub fn tcp_close(sid: u64) {
    let mut streams = LOOPBACK_STREAMS.lock();
    if let Some(removed) = streams.remove(&sid) {
        if let Some(peer) = streams.get_mut(&removed.peer_sid) {
            peer.peer_closed = true;
            peer.rx_epoch.fetch_add(1, Ordering::Release);
            peer.tx_epoch.fetch_add(1, Ordering::Release);
        }
        drop(streams);
        LOOPBACK_EPOCH.fetch_add(1, Ordering::Release);
        crate::scheduler::wake_io_waiters();
    }
}

/// Returns `(local_addr, peer_addr)` for `getsockname` / `getpeername`.
pub fn tcp_addrs(sid: u64) -> Option<(([u8; 4], u16), ([u8; 4], u16))> {
    let streams = LOOPBACK_STREAMS.lock();
    let end = streams.get(&sid)?;
    Some(((end.local_ip, end.local_port), (end.remote_ip, end.remote_port)))
}

/// Returns `true` if `sid` has buffered data or EOF ready to read.
pub fn tcp_has_readable(sid: u64) -> bool {
    let streams = LOOPBACK_STREAMS.lock();
    streams
        .get(&sid)
        .map(|e| !e.rx_buf.is_empty() || e.peer_closed)
        .unwrap_or(false)
}

/// Returns `true` if at least one loopback client connection is queued for `accept` on `port`.
pub fn tcp_has_pending_accept(listener: u64) -> bool {
    LOOPBACK_PENDING
        .lock()
        .get(&listener)
        .map(|q| !q.is_empty())
        .unwrap_or(false)
}

/// Returns readiness mask + `[rx_epoch, tx_epoch]` for loopback endpoint `sid`.
pub fn tcp_poll_readiness(sid: u64) -> (u32, [u64; 2]) {
    let streams = LOOPBACK_STREAMS.lock();
    let Some(end) = streams.get(&sid) else {
        return (0x0018, [0, 0]); // POLLERR | POLLHUP
    };
    let mut ev = 0u32;
    if !end.rx_buf.is_empty() || end.peer_closed || end.read_shutdown {
        ev |= 0x0001; // POLLIN
    }
    if !end.peer_closed && !end.write_shutdown && streams.get(&end.peer_sid)
        .is_some_and(|p| p.read_shutdown || p.rx_buf.len() < super::tcp_proto::TCP_RX_BUF_CAP_SCALED) {
        ev |= 0x0004; // POLLOUT
    } else if end.peer_closed {
        ev |= 0x0010; // POLLHUP
    }
    if end.last_error != 0 {
        ev |= 0x0008; // POLLERR
    }
    (
        ev,
        [
            end.rx_epoch.load(Ordering::Acquire),
            end.tx_epoch.load(Ordering::Acquire),
        ],
    )
}

/// Returns readiness mask (`POLLIN=0x1`, `POLLOUT=0x4`, `POLLHUP=0x10`) for loopback endpoint `sid`.
pub fn tcp_poll_events(sid: u64) -> u32 {
    tcp_poll_readiness(sid).0
}

pub fn tcp_set_rcv_timeout_ms(sid: u64, ms: u64) {
    if let Some(end) = LOOPBACK_STREAMS.lock().get_mut(&sid) {
        end.rcv_timeout_ms = if ms == 0 { 0 } else { ms.clamp(10, 300_000) };
    }
}

pub fn tcp_take_error(sid: u64) -> i32 {
    LOOPBACK_STREAMS
        .lock()
        .get_mut(&sid)
        .map(|e| core::mem::take(&mut e.last_error))
        .unwrap_or(0)
}
