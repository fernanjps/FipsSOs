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

#[derive(Clone)]
struct LoopbackTcpEnd {
    peer_sid: u64,
    local_port: u16,
    remote_port: u16,
    rx_buf: VecDeque<u8>,
    tx_consumed: u32,
    peer_closed: bool,
    read_shutdown: bool,
    write_shutdown: bool,
}

static LOOPBACK_PENDING: SpinLock<BTreeMap<u16, VecDeque<u64>>> = SpinLock::new(BTreeMap::new());
static LOOPBACK_STREAMS: SpinLock<BTreeMap<u64, LoopbackTcpEnd>> = SpinLock::new(BTreeMap::new());

/// Returns `true` if `sid` is an active loopback TCP socket endpoint.
pub fn is_loopback_socket(sid: u64) -> bool {
    LOOPBACK_STREAMS.lock().contains_key(&sid)
}

/// Connects `client_sid` to a listening loopback TCP port (`127.0.0.1:dst_port`).
pub(super) fn tcp_connect(client_sid: u64, local_port: u16, dst_port: u16, backlog: usize) -> Result<(), i64> {
    let mut pending = LOOPBACK_PENDING.lock();
    let queue = pending.entry(dst_port).or_default();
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
                local_port,
                remote_port: dst_port,
                rx_buf: VecDeque::with_capacity(4096),
                tx_consumed: 0,
                peer_closed: false,
                read_shutdown: false,
                write_shutdown: false,
            },
        );
        streams.insert(
            server_sid,
            LoopbackTcpEnd {
                peer_sid: client_sid,
                local_port: dst_port,
                remote_port: local_port,
                rx_buf: VecDeque::with_capacity(4096),
                tx_consumed: 0,
                peer_closed: false,
                read_shutdown: false,
                write_shutdown: false,
            },
        );
    }
    queue.push_back(server_sid);
    record_loopback_packet(40);
    Ok(())
}

/// Pops a pending loopback server socket waiting to be `accept`ed on `port`.
pub fn tcp_try_accept(port: u16) -> Option<u64> {
    let mut pend = LOOPBACK_PENDING.lock();
    let queue = pend.get_mut(&port)?;
    let sid = queue.pop_front();
    if queue.is_empty() {
        pend.remove(&port);
    }
    sid
}

/// Drops server endpoints that were still waiting for this listener.
pub(super) fn tcp_close_pending(port: u16) {
    let queue = LOOPBACK_PENDING.lock().remove(&port);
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
    if !peer.read_shutdown { peer.rx_buf.extend(data.iter().copied()); }
    drop(streams);
    record_loopback_packet(data.len());
    Ok(data.len())
}

/// Reads or peeks bytes from a loopback TCP endpoint without advancing peer consumption on `peek`.
fn tcp_recv_inner(sid: u64, out: &mut [u8], nonblock: bool, peek: bool) -> Result<usize, i64> {
    if out.is_empty() {
        return Ok(0);
    }
    let dl = crate::time::tsc_deadline_ms(3_000);
    while !crate::time::tsc_expired(dl) {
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
                    }
                }
                return Ok(take);
            }
            if end.peer_closed || end.read_shutdown {
                return Ok(0);
            }
        }
        if nonblock { return Err(-11); }
        crate::scheduler::on_sys_sched_yield(0, 0);
        let slice_dl = crate::time::tsc_deadline_ms(2);
        let wait_dl = if dl < slice_dl { dl } else { slice_dl };
        let _ = crate::storage::block::wait_irq_epoch(&LOOPBACK_EPOCH, ep, wait_dl, || {
            LOOPBACK_EPOCH.load(Ordering::Acquire) != ep
        });
    }
    Ok(0)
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
    }
    if write {
        end.write_shutdown = true;
        let peer_sid = end.peer_sid;
        if let Some(peer) = streams.get_mut(&peer_sid) {
            peer.peer_closed = true;
        }
    }
    LOOPBACK_EPOCH.fetch_add(1, Ordering::Release);
    Ok(())
}

/// Closes one end of a loopback TCP stream and notifies its peer (`peer_closed = true`).
pub fn tcp_close(sid: u64) {
    let mut streams = LOOPBACK_STREAMS.lock();
    if let Some(removed) = streams.remove(&sid) {
        if let Some(peer) = streams.get_mut(&removed.peer_sid) {
            peer.peer_closed = true;
        }
        drop(streams);
        LOOPBACK_EPOCH.fetch_add(1, Ordering::Release);
    }
}

/// Returns `(local_addr, peer_addr)` for `getsockname` / `getpeername`.
pub fn tcp_addrs(sid: u64) -> Option<(([u8; 4], u16), ([u8; 4], u16))> {
    let streams = LOOPBACK_STREAMS.lock();
    let end = streams.get(&sid)?;
    Some((([127, 0, 0, 1], end.local_port), ([127, 0, 0, 1], end.remote_port)))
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
pub fn tcp_has_pending_accept(port: u16) -> bool {
    LOOPBACK_PENDING
        .lock()
        .get(&port)
        .map(|q| !q.is_empty())
        .unwrap_or(false)
}

/// Returns readiness mask (`POLLIN=0x1`, `POLLOUT=0x4`, `POLLHUP=0x10`) for loopback endpoint `sid`.
pub fn tcp_poll_events(sid: u64) -> u32 {
    let streams = LOOPBACK_STREAMS.lock();
    let Some(end) = streams.get(&sid) else {
        return 0;
    };
    let mut ev = 0u32;
    if !end.rx_buf.is_empty() || end.peer_closed || end.read_shutdown {
        ev |= 0x0001; // POLLIN
    }
    if !end.peer_closed {
        ev |= 0x0004; // POLLOUT
    } else {
        ev |= 0x0010; // POLLHUP
    }
    ev
}
