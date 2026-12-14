#![forbid(unsafe_code)]

//! Cooperative `AF_UNIX` I/O (`read`, `write`, `peek`, `shutdown`, `close`, `poll_readiness`).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::unix_sock::{
    UnixRole, POLLERR, POLLHUP, POLLIN, POLLOUT, SHUT_RD, SHUT_RDWR, SHUT_WR, UNIX_BOUND,
    UNIX_MAX_DGRAM_BYTES, UNIX_MAX_DGRAM_QUEUE, UNIX_RETRY_ERR, UNIX_SOCKETS, UNIX_STREAM_BUF_CAP,
};

fn connected_endpoint(
    id: u64,
) -> Result<(Arc<ostd::sync::SpinLock<super::unix_sock::UnixPair>>, bool, bool), i64> {
    let tbl = UNIX_SOCKETS.lock();
    let entry = tbl.get(&id).ok_or(-9i64)?;
    match &entry.role {
        UnixRole::Connected { pair, is_side_b } => Ok((Arc::clone(pair), *is_side_b, entry.nonblock)),
        _ => Err(-107), // -ENOTCONN
    }
}

/// Writes bytes or one datagram into the peer's receive queue without busy-waiting.
pub fn write(id: u64, data: &[u8], nonblock_override: bool) -> Result<usize, i64> {
    let (pair, is_side_b, ep_nb) = connected_endpoint(id)?;
    let is_nb = ep_nb || nonblock_override;
    let res = {
        let mut guard = pair.lock();
        let is_dgram = guard.is_dgram;
        let (me, peer) = guard.split_mut(is_side_b);
        if me.wr_shut || me.closed || peer.closed || peer.rd_shut {
            Err(-32) // -EPIPE
        } else if data.is_empty() {
            Ok(0)
        } else if is_dgram {
            if data.len() > UNIX_MAX_DGRAM_BYTES {
                Err(-90) // -EMSGSIZE
            } else if peer.rx_dgrams.len() < UNIX_MAX_DGRAM_QUEUE {
                let mut pkt = Vec::new();
                if pkt.try_reserve_exact(data.len()).is_err() {
                    return Err(-12); // -ENOMEM
                }
                pkt.extend_from_slice(data);
                peer.rx_dgrams.try_reserve(1).map_err(|_| -12i64)?;
                peer.rx_dgrams.push_back(pkt);
                peer.rx_epoch.fetch_add(1, Ordering::Release);
                Ok(data.len())
            } else {
                Err(if is_nb { -11 } else { UNIX_RETRY_ERR })
            }
        } else {
            let avail = UNIX_STREAM_BUF_CAP.saturating_sub(peer.rx_buf.len());
            if avail > 0 {
                let n = data.len().min(avail);
                peer.rx_buf.try_reserve(n).map_err(|_| -12i64)?;
                peer.rx_buf.extend(data[..n].iter().copied());
                peer.rx_epoch.fetch_add(1, Ordering::Release);
                Ok(n)
            } else {
                Err(if is_nb { -11 } else { UNIX_RETRY_ERR })
            }
        }
    };
    if matches!(res, Ok(n) if n > 0) {
        ostd::scheduler::wake_io_waiters();
    }
    res
}

pub fn read(id: u64, dst: &mut [u8], nonblock_override: bool) -> Result<usize, i64> {
    read_inner(id, dst, nonblock_override, false, false)
}

pub fn peek(id: u64, dst: &mut [u8], nonblock_override: bool) -> Result<usize, i64> {
    read_inner(id, dst, nonblock_override, true, false)
}

pub fn read_waitall(id: u64, dst: &mut [u8], nonblock_override: bool) -> Result<usize, i64> {
    read_inner(id, dst, nonblock_override, false, true)
}

fn read_inner(
    id: u64,
    dst: &mut [u8],
    nonblock_override: bool,
    peek: bool,
    waitall: bool,
) -> Result<usize, i64> {
    let (pair, is_side_b, ep_nb) = connected_endpoint(id)?;
    if dst.is_empty() {
        return Ok(0);
    }
    let is_nb = ep_nb || nonblock_override;
    let res = {
        let mut guard = pair.lock();
        let is_dgram = guard.is_dgram;
        let (me, peer) = guard.split_mut(is_side_b);
        let eof = me.rd_shut || me.closed || peer.wr_shut || peer.closed;
        if is_dgram {
            if let Some(pkt) = me.rx_dgrams.front() {
                let n = pkt.len().min(dst.len());
                dst[..n].copy_from_slice(&pkt[..n]);
                if !peek {
                    me.rx_dgrams.pop_front();
                    peer.tx_epoch.fetch_add(1, Ordering::Release);
                }
                Ok(n)
            } else if eof {
                Ok(0)
            } else {
                Err(if is_nb { -11 } else { UNIX_RETRY_ERR })
            }
        } else {
            let need = dst.len().min(UNIX_STREAM_BUF_CAP);
            if waitall && !peek && !is_nb && !eof && me.rx_buf.len() < need {
                Err(UNIX_RETRY_ERR)
            } else if !me.rx_buf.is_empty() {
                let n = dst.len().min(me.rx_buf.len());
                for (byte, queued) in dst[..n].iter_mut().zip(&me.rx_buf) {
                    *byte = *queued;
                }
                if !peek {
                    me.rx_buf.drain(..n);
                    peer.tx_epoch.fetch_add(1, Ordering::Release);
                }
                Ok(n)
            } else if eof {
                Ok(0)
            } else {
                Err(if is_nb { -11 } else { UNIX_RETRY_ERR })
            }
        }
    };
    if !peek && matches!(res, Ok(n) if n > 0) {
        ostd::scheduler::wake_io_waiters();
    }
    res
}

pub fn shutdown(id: u64, how: u64) -> Result<(), i64> {
    if how > SHUT_RDWR {
        return Err(-22);
    }
    let (pair, is_side_b, _) = connected_endpoint(id)?;
    {
        let mut guard = pair.lock();
        let (me, peer) = guard.split_mut(is_side_b);
        if how == SHUT_RD || how == SHUT_RDWR {
            me.rd_shut = true;
            me.rx_epoch.fetch_add(1, Ordering::Release);
            peer.tx_epoch.fetch_add(1, Ordering::Release);
        }
        if how == SHUT_WR || how == SHUT_RDWR {
            me.wr_shut = true;
            peer.rx_epoch.fetch_add(1, Ordering::Release);
        }
    }
    ostd::scheduler::wake_io_waiters();
    Ok(())
}

/// Closes this `AF_UNIX` endpoint, removes its bound table entry, and wakes peers/waiters.
pub fn close(id: u64) {
    let removed = {
        let mut tbl = UNIX_SOCKETS.lock();
        let entry = tbl.remove(&id);
        if let Some(ref e) = entry {
            if let Some(ref addr) = e.bound_addr {
                let mut bound = UNIX_BOUND.lock();
                if bound.get(addr).copied() == Some(id) {
                    bound.remove(addr);
                }
            }
        }
        entry
    };
    let Some(entry) = removed else {
        return;
    };
    match entry.role {
        UnixRole::Connected { pair, is_side_b } => {
            let mut guard = pair.lock();
            let (me, peer) = guard.split_mut(is_side_b);
            me.rd_shut = true;
            me.wr_shut = true;
            me.closed = true;
            peer.rx_epoch.fetch_add(1, Ordering::Release);
            peer.tx_epoch.fetch_add(1, Ordering::Release);
        }
        UnixRole::Listening { pending, .. } => {
            for (child_id, _) in pending {
                close(child_id);
            }
        }
        UnixRole::Unbound => {}
    }
    ostd::scheduler::wake_io_waiters();
}

/// Returns `(POLL_MASK, [rx_epoch, tx_epoch])` for `poll`/`epoll`/`EPOLLET`/`select`.
pub fn poll_readiness(id: u64) -> (u32, [u64; 2]) {
    let tbl = UNIX_SOCKETS.lock();
    let Some(entry) = tbl.get(&id) else {
        return (POLLHUP | POLLERR, [0, 0]);
    };
    match &entry.role {
        UnixRole::Unbound => (POLLHUP, [0, 0]),
        UnixRole::Listening {
            pending,
            accept_epoch,
            ..
        } => {
            let ev = if !pending.is_empty() { POLLIN } else { 0 };
            (ev, [accept_epoch.load(Ordering::Acquire), 0])
        }
        UnixRole::Connected { pair, is_side_b } => {
            let pair = Arc::clone(pair);
            let side_b = *is_side_b;
            drop(tbl);
            let guard = pair.lock();
            let (me, peer) = guard.split(side_b);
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
            (
                ev,
                [
                    me.rx_epoch.load(Ordering::Acquire),
                    me.tx_epoch.load(Ordering::Acquire),
                ],
            )
        }
    }
}

pub fn poll_mask(id: u64) -> u32 {
    poll_readiness(id).0
}
