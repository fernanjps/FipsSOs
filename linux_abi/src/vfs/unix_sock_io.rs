#![forbid(unsafe_code)]

//! Cooperative `AF_UNIX` I/O (`send_msg`, `recv_msg`, `receive reservations`, `read`, `write`,
//! `peek`, `read_waitall`) supporting `SOCK_STREAM`, `SOCK_DGRAM`, and `SOCK_SEQPACKET`.

use alloc::borrow::Cow;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use ostd::sync::SpinLock;

use super::unix_sock::{
    SideState, UnixAddrKey, UnixPacket, UnixPair, UnixRole, UnixSockType, UNIX_BOUND,
    UNIX_MAX_DGRAM_BYTES, UNIX_MAX_DGRAM_QUEUE, UNIX_RETRY_ERR, UNIX_SOCKETS, UNIX_STREAM_BUF_CAP,
};
use super::unix_sock_rights::{clone_inflight_ids, discard_inflight_ids};

/// Result of an `AF_UNIX` receive operation (`read`, `recvfrom`, or `recvmsg`).
pub struct RecvUnixResult {
    pub bytes: usize,
    pub packet_len: usize,
    pub reservation: Option<Reservation>,
    pub rights_ids: Vec<u64>,
    pub sender_addr: Option<UnixAddrKey>,
}

enum SendTarget {
    Connected {
        pair: Arc<SpinLock<UnixPair>>,
        is_side_b: bool,
        nonblock: bool,
        sender_addr: Option<UnixAddrKey>,
    },
    DgramTarget {
        target_inbox: Arc<SpinLock<SideState>>,
        nonblock: bool,
        sender_addr: Option<UnixAddrKey>,
    },
}

fn resolve_send_target(id: u64, dest: Option<&UnixAddrKey>, ids: &[u64]) -> Result<SendTarget, i64> {
    let tbl = UNIX_SOCKETS.lock();
    let entry = tbl.get(&id).ok_or(-9i64)?;
    let nonblock = entry.nonblock;
    let sender_addr = entry.bound_addr.clone();
    match &entry.role {
        UnixRole::Connected { pair, is_side_b } => {
            if dest.is_some() {
                return Err(-106); // -EISCONN
            }
            if !ids.is_empty() {
                let receiver = pair.lock().ids[usize::from(!*is_side_b)];
                super::unix_sock_rights::bind_rights(&tbl, receiver, ids)?;
            }
            Ok(SendTarget::Connected {
                pair: Arc::clone(pair),
                is_side_b: *is_side_b,
                nonblock,
                sender_addr,
            })
        }
        UnixRole::Dgram { peer_id, .. } => {
            let target_id = if let Some(addr) = dest {
                let bound = UNIX_BOUND.lock();
                match bound.get(addr).copied() {
                    Some(tid) => tid,
                    None => {
                        return Err(match addr {
                            UnixAddrKey::Path(_) => -2,
                            UnixAddrKey::Abstract(_) => -111,
                        });
                    }
                }
            } else if let Some(pid) = *peer_id {
                pid
            } else {
                return Err(-89); // -EDESTADDRREQ
            };
            let target = tbl.get(&target_id).ok_or(-111i64)?;
            if target.sock_type != UnixSockType::Dgram {
                return Err(-91); // -EPROTOTYPE
            }
            super::unix_sock_rights::bind_rights(&tbl, target_id, ids)?;
            match &target.role {
                UnixRole::Dgram { inbox, .. } => Ok(SendTarget::DgramTarget {
                    target_inbox: Arc::clone(inbox),
                    nonblock,
                    sender_addr,
                }),
                _ => Err(-111), // -ECONNREFUSED
            }
        }
        UnixRole::Unbound | UnixRole::Listening { .. } => Err(-107), // -ENOTCONN
    }
}

fn push_packet_into(
    target: &mut SideState,
    data: Cow<'_, [u8]>,
    rights_ids: Vec<u64>,
    sender_addr: Option<UnixAddrKey>,
    is_nb: bool,
) -> Result<usize, (i64, Vec<u64>)> {
    if data.len() > UNIX_MAX_DGRAM_BYTES {
        return Err((-90, rights_ids)); // -EMSGSIZE
    }
    if target.rx_dgrams.len() >= UNIX_MAX_DGRAM_QUEUE {
        return Err((if is_nb { -11 } else { UNIX_RETRY_ERR }, rights_ids));
    }
    let len = data.len();
    // sendmsg/sendto have already copied the datagram. Move that allocation
    // into the queue instead of copying up to 256 KiB under the pair lock.
    let pkt = match data {
        Cow::Owned(pkt) => pkt,
        Cow::Borrowed(bytes) => {
            let mut pkt = Vec::new();
            if pkt.try_reserve_exact(len).is_err() {
                return Err((-12, rights_ids));
            }
            pkt.extend_from_slice(bytes);
            pkt
        }
    };
    if target.rx_dgrams.try_reserve(1).is_err() {
        return Err((-12, rights_ids));
    }
    target.rx_dgrams.push_back(UnixPacket {
        data: pkt,
        rights_ids,
        sender_addr,
    });
    target.rx_epoch.fetch_add(1, Ordering::Release);
    Ok(len)
}

/// Sends payload bytes + optional in-flight `SCM_RIGHTS` over `AF_UNIX` (`Stream`/`Dgram`/`SeqPacket`).
/// Releases `rights_ids` cleanly on any error so callers never leak descriptors.
pub fn send_msg<'a>(
    id: u64,
    data: impl Into<Cow<'a, [u8]>>,
    dest: Option<&UnixAddrKey>,
    rights_ids: Vec<u64>,
    nonblock_override: bool,
) -> Result<usize, i64> {
    let data = data.into();
    let target = match resolve_send_target(id, dest, &rights_ids) {
        Ok(t) => t,
        Err(e) => {
            discard_inflight_ids(&rights_ids);
            return Err(e);
        }
    };
    let res: Result<usize, (i64, Vec<u64>)> = match target {
        SendTarget::Connected {
            pair,
            is_side_b,
            nonblock,
            sender_addr,
        } => {
            let is_nb = nonblock || nonblock_override;
            let mut guard = pair.lock();
            let sock_type = guard.sock_type;
            let (me, peer) = guard.split_mut(is_side_b);
            if me.wr_shut || me.closed || peer.closed || peer.rd_shut {
                Err((-32, rights_ids)) // -EPIPE
            } else if sock_type.is_packet() {
                push_packet_into(peer, data, rights_ids, sender_addr, is_nb)
            } else if data.is_empty() {
                drop(guard);
                discard_inflight_ids(&rights_ids);
                return Ok(0);
            } else {
                let avail = UNIX_STREAM_BUF_CAP.saturating_sub(peer.rx_buf.len());
                if avail == 0 {
                    Err((if is_nb { -11 } else { UNIX_RETRY_ERR }, rights_ids))
                } else {
                    let n = data.len().min(avail);
                    if peer.rx_buf.try_reserve(n).is_err() {
                        Err((-12, rights_ids))
                    } else {
                        if !rights_ids.is_empty() {
                            if peer.rx_stream_rights.try_reserve(1).is_err() {
                                drop(guard);
                                discard_inflight_ids(&rights_ids);
                                return Err(-12);
                            }
                            let seq = peer.rx_write_seq;
                            peer.rx_stream_rights.push_back((seq, rights_ids));
                        }
                        peer.rx_buf.extend(data[..n].iter().copied());
                        peer.rx_write_seq = peer.rx_write_seq.wrapping_add(n as u64);
                        peer.rx_epoch.fetch_add(1, Ordering::Release);
                        Ok(n)
                    }
                }
            }
        }
        SendTarget::DgramTarget {
            target_inbox,
            nonblock,
            sender_addr,
        } => {
            let is_nb = nonblock || nonblock_override;
            let mut inbox = target_inbox.lock();
            if inbox.closed || inbox.rd_shut {
                Err((-111, rights_ids)) // -ECONNREFUSED
            } else {
                push_packet_into(&mut inbox, data, rights_ids, sender_addr, is_nb)
            }
        }
    };
    match res {
        Ok(n) => {
            ostd::scheduler::wake_io_waiters();
            Ok(n)
        }
        Err((errno, unsold_rights)) => {
            discard_inflight_ids(&unsold_rights);
            Err(errno)
        }
    }
}

#[derive(Clone)]
enum Endpoint {
    Pair(Arc<SpinLock<UnixPair>>, bool),
    Inbox(Arc<SpinLock<SideState>>),
}

/// Keep the original bytes and rights in the queue until all recvmsg copyouts succeed.
/// Other readers retry while reserved. Writers can append, and close can still drain.
pub struct Reservation {
    endpoint: Endpoint,
    bytes: usize,
    consume: bool,
}

impl Reservation {
    pub fn commit(mut self) { self.consume = true; }

    fn finish(&self, me: &mut SideState, packet: bool) -> Vec<u64> {
        me.receiving = false;
        if !self.consume || me.closed { return Vec::new(); }
        if packet {
            return me.rx_dgrams.pop_front().map(|p| p.rights_ids).unwrap_or_default();
        }
        let ids = if me.rx_stream_rights.front().is_some_and(|p| p.0 == me.rx_read_seq) {
            me.rx_stream_rights.pop_front().unwrap().1
        } else { Vec::new() };
        me.rx_buf.drain(..self.bytes);
        me.rx_read_seq = me.rx_read_seq.wrapping_add(self.bytes as u64);
        ids
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let ids = match &self.endpoint {
            Endpoint::Inbox(inbox) => self.finish(&mut inbox.lock(), true),
            Endpoint::Pair(pair, side) => {
                let mut pair = pair.lock();
                let packet = pair.sock_type.is_packet();
                let (me, peer) = pair.split_mut(*side);
                if self.consume { peer.tx_epoch.fetch_add(1, Ordering::Release); }
                self.finish(me, packet)
            }
        };
        discard_inflight_ids(&ids);
        ostd::scheduler::wake_io_waiters();
    }
}

pub fn recv_msg(
    id: u64,
    dst: &mut [u8],
    nonblock_override: bool,
    peek: bool,
    waitall: bool,
    keep_rights: bool,
) -> Result<RecvUnixResult, i64> {
    let (endpoint, nonblock, packet) = {
        let tbl = UNIX_SOCKETS.lock();
        let entry = tbl.get(&id).ok_or(-9i64)?;
        let endpoint = match &entry.role {
            UnixRole::Connected { pair, is_side_b } => Endpoint::Pair(pair.clone(), *is_side_b),
            UnixRole::Dgram { inbox, .. } => Endpoint::Inbox(inbox.clone()),
            _ => return Err(-107),
        };
        (endpoint, nonblock_override || entry.nonblock, entry.sock_type.is_packet())
    };
    let retry = if nonblock { -11 } else { UNIX_RETRY_ERR };
    let mut out = RecvUnixResult {
        bytes: 0, packet_len: 0, sender_addr: None, rights_ids: Vec::new(), reservation: None,
    };
    {
        let mut pair_guard;
        let mut inbox_guard;
        let (me, peer_closed) = match &endpoint {
            Endpoint::Pair(pair, side) => {
                pair_guard = pair.lock();
                let (me, peer) = pair_guard.split_mut(*side);
                (me, peer.closed || peer.wr_shut)
            }
            Endpoint::Inbox(inbox) => {
                inbox_guard = inbox.lock();
                (&mut *inbox_guard, false)
            }
        };
        if me.receiving { return Err(retry); }
        let eof = me.closed || me.rd_shut || peer_closed;
        if packet {
            let Some(pkt) = me.rx_dgrams.front() else {
                return if eof { Ok(out) } else { Err(retry) };
            };
            out.packet_len = pkt.data.len();
            out.bytes = dst.len().min(out.packet_len);
            dst[..out.bytes].copy_from_slice(&pkt.data[..out.bytes]);
            out.sender_addr = pkt.sender_addr.clone();
            if keep_rights { out.rights_ids = clone_inflight_ids(&pkt.rights_ids)?; }
        } else {
            if dst.is_empty() { return Ok(out); }
            let rights = &me.rx_stream_rights;
            let at_head = rights.front().is_some_and(|p| p.0 == me.rx_read_seq);
            let boundary = rights.get(usize::from(at_head));
            let avail = boundary.map_or(me.rx_buf.len(), |p| p.0.wrapping_sub(me.rx_read_seq) as usize);
            if avail == 0 { return if eof { Ok(out) } else { Err(retry) }; }
            if waitall && !peek && !nonblock && !eof && !at_head && boundary.is_none()
                && avail < dst.len().min(UNIX_STREAM_BUF_CAP) {
                return Err(UNIX_RETRY_ERR);
            }
            out.bytes = avail.min(dst.len());
            out.packet_len = out.bytes;
            for (byte, queued) in dst[..out.bytes].iter_mut().zip(&me.rx_buf) {
                *byte = *queued;
            }
            if keep_rights && at_head {
                out.rights_ids = clone_inflight_ids(&rights.front().unwrap().1)?;
            }
        }
        me.receiving = !peek;
    }
    if !peek {
        let reservation = Reservation { endpoint, bytes: out.bytes, consume: false };
        if keep_rights { out.reservation = Some(reservation); } else { reservation.commit(); }
    }
    Ok(out)
}

pub fn write(id: u64, data: &[u8], nonblock_override: bool) -> Result<usize, i64> {
    send_msg(id, data, None, Vec::new(), nonblock_override)
}

pub fn read(id: u64, dst: &mut [u8], nonblock_override: bool) -> Result<usize, i64> {
    recv_msg(id, dst, nonblock_override, false, false, false).map(|r| r.bytes)
}

pub fn peek(id: u64, dst: &mut [u8], nonblock_override: bool) -> Result<usize, i64> {
    recv_msg(id, dst, nonblock_override, true, false, false).map(|r| r.bytes)
}

pub fn read_waitall(id: u64, dst: &mut [u8], nonblock_override: bool) -> Result<usize, i64> {
    recv_msg(id, dst, nonblock_override, false, true, false).map(|r| r.bytes)
}
