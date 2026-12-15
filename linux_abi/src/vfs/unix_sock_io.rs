#![forbid(unsafe_code)]

//! Cooperative `AF_UNIX` I/O (`send_msg`, `recv_msg`, `requeue_packet_front`, `read`, `write`,
//! `peek`, `read_waitall`) supporting `SOCK_STREAM`, `SOCK_DGRAM`, and `SOCK_SEQPACKET`.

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
    pub truncated: bool,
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

fn resolve_send_target(id: u64, dest: Option<&UnixAddrKey>) -> Result<SendTarget, i64> {
    let tbl = UNIX_SOCKETS.lock();
    let entry = tbl.get(&id).ok_or(-9i64)?;
    let nonblock = entry.nonblock;
    let sender_addr = entry.bound_addr.clone();
    match &entry.role {
        UnixRole::Connected { pair, is_side_b } => {
            if dest.is_some() {
                return Err(-106); // -EISCONN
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
    data: &[u8],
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
    let mut pkt = Vec::new();
    if pkt.try_reserve_exact(data.len()).is_err() {
        return Err((-12, rights_ids)); // -ENOMEM
    }
    pkt.extend_from_slice(data);
    if target.rx_dgrams.try_reserve(1).is_err() {
        return Err((-12, rights_ids));
    }
    target.rx_dgrams.push_back(UnixPacket {
        data: pkt,
        rights_ids,
        sender_addr,
    });
    target.rx_epoch.fetch_add(1, Ordering::Release);
    Ok(data.len())
}

/// Sends payload bytes + optional in-flight `SCM_RIGHTS` over `AF_UNIX` (`Stream`/`Dgram`/`SeqPacket`).
/// Releases `rights_ids` cleanly on any error so callers never leak descriptors.
pub fn send_msg(
    id: u64,
    data: &[u8],
    dest: Option<&UnixAddrKey>,
    rights_ids: Vec<u64>,
    nonblock_override: bool,
) -> Result<usize, i64> {
    let target = match resolve_send_target(id, dest) {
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

/// Receives payload + optional `SCM_RIGHTS` + sender address from an `AF_UNIX` endpoint.
pub fn recv_msg(
    id: u64,
    dst: &mut [u8],
    nonblock_override: bool,
    peek: bool,
    waitall: bool,
    keep_rights: bool,
) -> Result<RecvUnixResult, i64> {
    enum RecvEndpoint {
        Connected {
            pair: Arc<SpinLock<UnixPair>>,
            is_side_b: bool,
            nonblock: bool,
        },
        DgramInbox {
            inbox: Arc<SpinLock<SideState>>,
            nonblock: bool,
        },
    }
    let ep = {
        let tbl = UNIX_SOCKETS.lock();
        let entry = tbl.get(&id).ok_or(-9i64)?;
        match &entry.role {
            UnixRole::Connected { pair, is_side_b } => RecvEndpoint::Connected {
                pair: Arc::clone(pair),
                is_side_b: *is_side_b,
                nonblock: entry.nonblock,
            },
            UnixRole::Dgram { inbox, .. } => RecvEndpoint::DgramInbox {
                inbox: Arc::clone(inbox),
                nonblock: entry.nonblock,
            },
            UnixRole::Unbound | UnixRole::Listening { .. } => return Err(-107), // -ENOTCONN
        }
    };

    let mut discard_after: Vec<u64> = Vec::new();
    let mut peek_rights_src: Vec<u64> = Vec::new();
    let mut woke_peer = false;

    let res: Result<RecvUnixResult, i64> = match ep {
        RecvEndpoint::DgramInbox { inbox, nonblock } => {
            let is_nb = nonblock || nonblock_override;
            let mut guard = inbox.lock();
            if let Some(pkt) = guard.rx_dgrams.front() {
                let truncated = pkt.data.len() > dst.len();
                let n = pkt.data.len().min(dst.len());
                dst[..n].copy_from_slice(&pkt.data[..n]);
                let sender_addr = pkt.sender_addr.clone();
                let rights_ids = if peek {
                    if keep_rights {
                        peek_rights_src = pkt.rights_ids.clone();
                    }
                    Vec::new()
                } else {
                    let popped = guard.rx_dgrams.pop_front().unwrap();
                    woke_peer = true;
                    if keep_rights {
                        popped.rights_ids
                    } else {
                        discard_after = popped.rights_ids;
                        Vec::new()
                    }
                };
                Ok(RecvUnixResult { bytes: n, truncated, rights_ids, sender_addr })
            } else if guard.rd_shut || guard.closed {
                Ok(RecvUnixResult { bytes: 0, truncated: false, rights_ids: Vec::new(), sender_addr: None })
            } else {
                Err(if is_nb { -11 } else { UNIX_RETRY_ERR })
            }
        }
        RecvEndpoint::Connected { pair, is_side_b, nonblock } => {
            let is_nb = nonblock || nonblock_override;
            let mut guard = pair.lock();
            let sock_type = guard.sock_type;
            let (me, peer) = guard.split_mut(is_side_b);
            let eof = me.rd_shut || me.closed || peer.wr_shut || peer.closed;
            if sock_type.is_packet() {
                if let Some(pkt) = me.rx_dgrams.front() {
                    let truncated = pkt.data.len() > dst.len();
                    let n = pkt.data.len().min(dst.len());
                    dst[..n].copy_from_slice(&pkt.data[..n]);
                    let sender_addr = pkt.sender_addr.clone();
                    let rights_ids = if peek {
                        if keep_rights {
                            peek_rights_src = pkt.rights_ids.clone();
                        }
                        Vec::new()
                    } else {
                        let popped = me.rx_dgrams.pop_front().unwrap();
                        peer.tx_epoch.fetch_add(1, Ordering::Release);
                        woke_peer = true;
                        if keep_rights {
                            popped.rights_ids
                        } else {
                            discard_after = popped.rights_ids;
                            Vec::new()
                        }
                    };
                    Ok(RecvUnixResult { bytes: n, truncated, rights_ids, sender_addr })
                } else if eof {
                    Ok(RecvUnixResult { bytes: 0, truncated: false, rights_ids: Vec::new(), sender_addr: None })
                } else {
                    Err(if is_nb { -11 } else { UNIX_RETRY_ERR })
                }
            } else if dst.is_empty() {
                Ok(RecvUnixResult { bytes: 0, truncated: false, rights_ids: Vec::new(), sender_addr: None })
            } else {
                let cur_seq = me.rx_read_seq;
                let has_head_rights = me.rx_stream_rights.front().is_some_and(|(seq, _)| *seq == cur_seq);
                let next_idx = usize::from(has_head_rights);
                let boundary_cap = me
                    .rx_stream_rights
                    .get(next_idx)
                    .map(|(seq, _)| seq.wrapping_sub(cur_seq) as usize)
                    .unwrap_or(me.rx_buf.len());
                let avail = me.rx_buf.len().min(boundary_cap);
                let need = dst.len().min(UNIX_STREAM_BUF_CAP);
                if waitall && !peek && !is_nb && !eof && !has_head_rights && avail < need && boundary_cap == me.rx_buf.len() {
                    Err(UNIX_RETRY_ERR)
                } else if avail > 0 {
                    let n = dst.len().min(avail);
                    for (byte, queued) in dst[..n].iter_mut().zip(&me.rx_buf) {
                        *byte = *queued;
                    }
                    let rights_ids = if has_head_rights {
                        if peek {
                            if keep_rights {
                                peek_rights_src = me.rx_stream_rights.front().unwrap().1.clone();
                            }
                            Vec::new()
                        } else {
                            let (_, ids) = me.rx_stream_rights.pop_front().unwrap();
                            if keep_rights { ids } else { discard_after = ids; Vec::new() }
                        }
                    } else {
                        Vec::new()
                    };
                    if !peek {
                        me.rx_buf.drain(..n);
                        me.rx_read_seq = me.rx_read_seq.wrapping_add(n as u64);
                        peer.tx_epoch.fetch_add(1, Ordering::Release);
                        woke_peer = true;
                    }
                    Ok(RecvUnixResult { bytes: n, truncated: false, rights_ids, sender_addr: None })
                } else if eof {
                    Ok(RecvUnixResult { bytes: 0, truncated: false, rights_ids: Vec::new(), sender_addr: None })
                } else {
                    Err(if is_nb { -11 } else { UNIX_RETRY_ERR })
                }
            }
        }
    };

    if !discard_after.is_empty() {
        discard_inflight_ids(&discard_after);
    }
    if woke_peer {
        ostd::scheduler::wake_io_waiters();
    }
    let mut out = res?;
    if !peek_rights_src.is_empty() {
        out.rights_ids = clone_inflight_ids(&peek_rights_src)?;
    }
    Ok(out)
}

/// Restores a popped packet at the front of the receive queue on `recvmsg` rollback (`-EMFILE`/`-EFAULT`).
pub fn requeue_packet_front(
    id: u64,
    data: Vec<u8>,
    rights_ids: Vec<u64>,
    sender_addr: Option<UnixAddrKey>,
) -> bool {
    let tbl = UNIX_SOCKETS.lock();
    let Some(entry) = tbl.get(&id) else {
        return false;
    };
    if !entry.sock_type.is_packet() {
        return false;
    }
    match &entry.role {
        UnixRole::Connected { pair, is_side_b } => {
            let pair = Arc::clone(pair);
            let side_b = *is_side_b;
            drop(tbl);
            let mut guard = pair.lock();
            let (me, _) = guard.split_mut(side_b);
            if me.closed {
                return false;
            }
            me.rx_dgrams.push_front(UnixPacket { data, rights_ids, sender_addr });
            true
        }
        UnixRole::Dgram { inbox, .. } => {
            let inbox = Arc::clone(inbox);
            drop(tbl);
            let mut guard = inbox.lock();
            if guard.closed {
                return false;
            }
            guard.rx_dgrams.push_front(UnixPacket { data, rights_ids, sender_addr });
            true
        }
        _ => false,
    }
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
