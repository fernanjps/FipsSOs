#![forbid(unsafe_code)]

//! Real `AF_UNIX` stream/datagram socketpair IPC with `shutdown`, `poll`, and EOF/`EPIPE` semantics.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use ostd::sync::SpinLock;

pub const AF_UNIX: u64 = 1;
pub const SOCK_STREAM: u64 = 1;
pub const SOCK_DGRAM: u64 = 2;
pub const SOCK_NONBLOCK: u64 = 0x800;

pub const SHUT_RD: u64 = 0;
pub const SHUT_WR: u64 = 1;
pub const SHUT_RDWR: u64 = 2;

const UNIX_STREAM_BUF_CAP: usize = 16 * 1024;
const UNIX_MAX_DGRAM_BYTES: usize = 64 * 1024;
const UNIX_MAX_DGRAM_QUEUE: usize = 64;

const POLLIN: u32 = 0x0001;
const POLLOUT: u32 = 0x0004;
const POLLHUP: u32 = 0x0010;

struct SideState {
    rx_buf: VecDeque<u8>,
    rx_dgrams: VecDeque<Vec<u8>>,
    rd_shut: bool,
    wr_shut: bool,
    closed: bool,
}

impl SideState {
    fn new() -> Self {
        Self {
            rx_buf: VecDeque::new(),
            rx_dgrams: VecDeque::new(),
            rd_shut: false,
            wr_shut: false,
            closed: false,
        }
    }
}

struct UnixPair {
    is_dgram: bool,
    side_a: SideState,
    side_b: SideState,
}

impl UnixPair {
    fn split_mut(&mut self, is_side_b: bool) -> (&mut SideState, &mut SideState) {
        if is_side_b {
            (&mut self.side_b, &mut self.side_a)
        } else {
            (&mut self.side_a, &mut self.side_b)
        }
    }

    fn split(&self, is_side_b: bool) -> (&SideState, &SideState) {
        if is_side_b {
            (&self.side_b, &self.side_a)
        } else {
            (&self.side_a, &self.side_b)
        }
    }
}

#[derive(Clone)]
struct UnixEndpoint {
    pair: Arc<SpinLock<UnixPair>>,
    is_side_b: bool,
    nonblock: bool,
}

static UNIX_SOCKETS: SpinLock<BTreeMap<u64, UnixEndpoint>> = SpinLock::new(BTreeMap::new());
static NEXT_UNIX_ID: AtomicU64 = AtomicU64::new(1);

/// Creates a connected pair of `AF_UNIX` stream or datagram sockets, returning `(id0, id1)`.
pub fn create_pair(sock_type: u64) -> Result<(u64, u64), i64> {
    let base_type = sock_type & 0xF;
    let is_dgram = match base_type {
        SOCK_STREAM => false,
        SOCK_DGRAM => true,
        _ => return Err(-94), // -ESOCKTNOSUPPORT
    };
    let nonblock = (sock_type & SOCK_NONBLOCK) != 0;
    let pair = Arc::new(SpinLock::new(UnixPair {
        is_dgram,
        side_a: SideState::new(),
        side_b: SideState::new(),
    }));
    let id0 = NEXT_UNIX_ID.fetch_add(1, Ordering::Relaxed);
    let id1 = NEXT_UNIX_ID.fetch_add(1, Ordering::Relaxed);
    let mut tbl = UNIX_SOCKETS.lock();
    tbl.insert(
        id0,
        UnixEndpoint {
            pair: Arc::clone(&pair),
            is_side_b: false,
            nonblock,
        },
    );
    tbl.insert(
        id1,
        UnixEndpoint {
            pair,
            is_side_b: true,
            nonblock,
        },
    );
    Ok((id0, id1))
}

/// Writes bytes or one datagram into the peer's receive queue.
pub fn write(id: u64, data: &[u8], nonblock_override: bool) -> Result<usize, i64> {
    let ep = UNIX_SOCKETS.lock().get(&id).cloned().ok_or(-9i64)?;
    if data.is_empty() {
        let guard = ep.pair.lock();
        let (me, peer) = guard.split(ep.is_side_b);
        if me.wr_shut || me.closed || peer.closed || peer.rd_shut {
            return Err(-32); // -EPIPE
        }
        return Ok(0);
    }
    let is_nb = ep.nonblock || nonblock_override;
    loop {
        {
            let mut guard = ep.pair.lock();
            let is_dgram = guard.is_dgram;
            let (me, peer) = guard.split_mut(ep.is_side_b);
            if me.wr_shut || me.closed || peer.closed || peer.rd_shut {
                return Err(-32); // -EPIPE
            }
            if is_dgram {
                if data.len() > UNIX_MAX_DGRAM_BYTES {
                    return Err(-90); // -EMSGSIZE
                }
                if peer.rx_dgrams.len() < UNIX_MAX_DGRAM_QUEUE {
                    peer.rx_dgrams.push_back(data.to_vec());
                    return Ok(data.len());
                }
            } else {
                let avail = UNIX_STREAM_BUF_CAP.saturating_sub(peer.rx_buf.len());
                if avail > 0 {
                    let n = data.len().min(avail);
                    peer.rx_buf.extend(data[..n].iter().copied());
                    return Ok(n);
                }
            }
        }
        if is_nb {
            return Err(-11); // -EAGAIN
        }
        ostd::scheduler::on_sys_sched_yield(0, 0);
    }
}

/// Reads bytes or one datagram from this endpoint's receive queue.
pub fn read(id: u64, dst: &mut [u8], nonblock_override: bool) -> Result<usize, i64> {
    read_inner(id, dst, nonblock_override, false)
}

pub fn peek(id: u64, dst: &mut [u8], nonblock_override: bool) -> Result<usize, i64> {
    read_inner(id, dst, nonblock_override, true)
}

fn read_inner(id: u64, dst: &mut [u8], nonblock_override: bool, peek: bool) -> Result<usize, i64> {
    let ep = UNIX_SOCKETS.lock().get(&id).cloned().ok_or(-9i64)?;
    if dst.is_empty() {
        return Ok(0);
    }
    let is_nb = ep.nonblock || nonblock_override;
    loop {
        {
            let mut guard = ep.pair.lock();
            let is_dgram = guard.is_dgram;
            let (me, peer) = guard.split_mut(ep.is_side_b);
            if is_dgram {
                if let Some(pkt) = me.rx_dgrams.front() {
                    let n = pkt.len().min(dst.len());
                    dst[..n].copy_from_slice(&pkt[..n]);
                    if !peek {
                        me.rx_dgrams.pop_front();
                    }
                    return Ok(n);
                }
            } else if !me.rx_buf.is_empty() {
                let n = dst.len().min(me.rx_buf.len());
                for (byte, queued) in dst[..n].iter_mut().zip(&me.rx_buf) {
                    *byte = *queued;
                }
                if !peek {
                    me.rx_buf.drain(..n);
                }
                return Ok(n);
            }
            if me.rd_shut || me.closed || peer.wr_shut || peer.closed {
                return Ok(0); // EOF
            }
        }
        if is_nb {
            return Err(-11); // -EAGAIN
        }
        ostd::scheduler::on_sys_sched_yield(0, 0);
    }
}

/// Updates read/write shutdown flags (`SHUT_RD`, `SHUT_WR`, `SHUT_RDWR`).
pub fn shutdown(id: u64, how: u64) -> Result<(), i64> {
    if how > SHUT_RDWR {
        return Err(-22); // -EINVAL
    }
    let ep = UNIX_SOCKETS.lock().get(&id).cloned().ok_or(-9i64)?;
    let mut guard = ep.pair.lock();
    let (me, _) = guard.split_mut(ep.is_side_b);
    if how == SHUT_RD || how == SHUT_RDWR {
        me.rd_shut = true;
    }
    if how == SHUT_WR || how == SHUT_RDWR {
        me.wr_shut = true;
    }
    Ok(())
}

/// Closes this `AF_UNIX` endpoint and notifies its peer via EOF / `EPIPE`.
pub fn close(id: u64) {
    let maybe_ep = UNIX_SOCKETS.lock().remove(&id);
    if let Some(ep) = maybe_ep {
        let mut guard = ep.pair.lock();
        let (me, _) = guard.split_mut(ep.is_side_b);
        me.rd_shut = true;
        me.wr_shut = true;
        me.closed = true;
    }
}

/// Returns `POLLIN | POLLOUT | POLLHUP` readiness bitmask for `poll`/`epoll`/`select`.
pub fn poll_mask(id: u64) -> u32 {
    let Some(ep) = UNIX_SOCKETS.lock().get(&id).cloned() else {
        return POLLHUP | POLLIN;
    };
    let guard = ep.pair.lock();
    let (me, peer) = guard.split(ep.is_side_b);
    let mut ev = 0u32;
    let has_data = if guard.is_dgram {
        !me.rx_dgrams.is_empty()
    } else {
        !me.rx_buf.is_empty()
    };
    if has_data || me.rd_shut || peer.wr_shut || peer.closed {
        ev |= POLLIN;
    }
    let can_write = if guard.is_dgram {
        peer.rx_dgrams.len() < UNIX_MAX_DGRAM_QUEUE
    } else {
        peer.rx_buf.len() < UNIX_STREAM_BUF_CAP
    };
    if can_write && !me.wr_shut && !peer.closed && !peer.rd_shut {
        ev |= POLLOUT;
    }
    if peer.closed || (me.rd_shut && me.wr_shut) {
        ev |= POLLHUP;
    }
    ev
}

/// Updates non-blocking mode for `fcntl(F_SETFL, O_NONBLOCK)` if needed.
pub fn set_nonblock(id: u64, nonblock: bool) {
    if let Some(ep) = UNIX_SOCKETS.lock().get_mut(&id) {
        ep.nonblock = nonblock;
    }
}
