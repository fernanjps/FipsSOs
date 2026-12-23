#![forbid(unsafe_code)]

//! In-flight `SCM_RIGHTS` descriptor registry, `shutdown`, `close`, and `poll_readiness`
//! for `AF_UNIX` endpoints (`linux_abi::vfs::unix_sock_rights`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use ostd::sync::SpinLock;

use super::fd_table::{close_pipe_end_pub, retain_node_refs, VfsDeviceNode};
use super::unix_sock::{
    UnixRole, POLLERR, POLLHUP, POLLIN, POLLOUT, SHUT_RD, SHUT_RDWR, SHUT_WR, UNIX_BOUND,
    UNIX_MAX_DGRAM_QUEUE, UNIX_SOCKETS, UNIX_STREAM_BUF_CAP,
};

static NEXT_INFLIGHT_ID: AtomicU64 = AtomicU64::new(1);
static INFLIGHT_FD_COUNT: AtomicUsize = AtomicUsize::new(0);
static INFLIGHT_FDS: SpinLock<BTreeMap<u64, (Option<u64>, VfsDeviceNode)>> = SpinLock::new(BTreeMap::new());

/// Fast-path O(1) check for whether any in-flight `SCM_RIGHTS` descriptor satisfies `pred`.
pub fn any_inflight_fd<F: Fn(&VfsDeviceNode) -> bool>(pred: F) -> bool {
    if INFLIGHT_FD_COUNT.load(Ordering::Acquire) == 0 {
        return false;
    }
    INFLIGHT_FDS.lock().values().any(|(_, n)| pred(n))
}

/// Registers cloned `VfsDeviceNode`s as in-flight `SCM_RIGHTS` transfers, retaining manual refs only after reserve succeeds.
pub fn register_inflight_fds(nodes: Vec<VfsDeviceNode>) -> Result<Vec<u64>, i64> {
    if nodes.is_empty() {
        return Ok(Vec::new());
    }
    let mut ids = Vec::new();
    ids.try_reserve_exact(nodes.len()).map_err(|_| -12i64)?;
    for node in &nodes {
        retain_node_refs(node);
    }
    let mut tbl = INFLIGHT_FDS.lock();
    for node in nodes {
        let id = NEXT_INFLIGHT_ID.fetch_add(1, Ordering::Relaxed);
        tbl.insert(id, (None, node));
        ids.push(id);
    }
    INFLIGHT_FD_COUNT.store(tbl.len(), Ordering::Release);
    Ok(ids)
}

/// Reserve all ownership edges atomically before publishing a message. Detach/discard
/// removes the edges with their IDs. Lock order is socket table, then registry.
pub(super) fn bind_rights(
    sockets: &BTreeMap<u64, super::unix_sock::UnixSocketEntry>,
    receiver: u64,
    ids: &[u64],
) -> Result<(), i64> {
    if ids.is_empty() { return Ok(()); }
    let mut tbl = INFLIGHT_FDS.lock();
    let passed: Vec<_> = ids.iter().filter_map(|id| tbl.get(id)?.1.unix_sock_id).collect();
    if passed.is_empty() { return Ok(()); }
    let queued = tbl.values().filter_map(|(owner, node)| Some(((*owner)?, node.unix_sock_id?)));
    let pending = sockets.iter().filter_map(|(&id, entry)| match &entry.role {
        UnixRole::Listening { pending, .. } => Some(pending.iter().map(move |p| (id, p.0))),
        _ => None,
    }).flatten();
    super::unix_graph::check_transfer(receiver, passed, queued.chain(pending))?;
    for id in ids {
        tbl.get_mut(id).ok_or(-9i64)?.0 = Some(receiver);
    }
    Ok(())
}

/// Snapshots in-flight descriptor nodes without removing them (keeping references alive across install).
pub fn snapshot_inflight_nodes(ids: &[u64]) -> Vec<VfsDeviceNode> {
    if ids.is_empty() {
        return Vec::new();
    }
    let tbl = INFLIGHT_FDS.lock();
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some((_, node)) = tbl.get(id) {
            out.push(node.clone());
        }
    }
    out
}

/// Removes in-flight IDs whose ownership has transferred into a receiver's `ProcessFdTable`.
pub fn detach_inflight_ids(ids: &[u64]) {
    if ids.is_empty() {
        return;
    }
    let mut tbl = INFLIGHT_FDS.lock();
    for id in ids {
        tbl.remove(id);
    }
    INFLIGHT_FD_COUNT.store(tbl.len(), Ordering::Release);
}

/// Removes and cleanly closes discarded in-flight descriptors (unread on close, `MSG_CTRUNC`, or error).
pub fn discard_inflight_ids(ids: &[u64]) {
    if ids.is_empty() {
        return;
    }
    // Keep later aliases visible to last-close checks (notably a repeated
    // dirty file handle). Release outside the registry lock: close can recurse.
    let mut wake = false;
    for id in ids {
        let node = {
            let mut tbl = INFLIGHT_FDS.lock();
            let Some((_, node)) = tbl.remove(id) else { continue; };
            INFLIGHT_FD_COUNT.store(tbl.len(), Ordering::Release);
            node
        };
        if close_pipe_end_pub(&node)
            || node.eventfd.is_some()
            || node.timerfd.is_some()
            || node.signalfd.is_some()
            || node.inotify.is_some()
        {
            wake = true;
        }
        let _ = crate::syscall::release_closed_fd_node(node);
    }
    if wake {
        ostd::scheduler::wake_io_waiters();
    }
}

pub(super) fn clone_inflight_ids(ids: &[u64]) -> Result<Vec<u64>, i64> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let nodes = snapshot_inflight_nodes(ids);
    if nodes.len() != ids.len() { return Err(-9); }
    register_inflight_fds(nodes)
}

pub fn shutdown(id: u64, how: u64) -> Result<(), i64> {
    if how > SHUT_RDWR {
        return Err(-22);
    }
    let tbl = UNIX_SOCKETS.lock();
    let entry = tbl.get(&id).ok_or(-9i64)?;
    match &entry.role {
        UnixRole::Connected { pair, is_side_b } => {
            let pair = Arc::clone(pair);
            let side_b = *is_side_b;
            drop(tbl);
            let mut guard = pair.lock();
            let (me, peer) = guard.split_mut(side_b);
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
        UnixRole::Dgram { inbox, .. } => {
            let inbox = Arc::clone(inbox);
            drop(tbl);
            let mut guard = inbox.lock();
            if how == SHUT_RD || how == SHUT_RDWR {
                guard.rd_shut = true;
                guard.rx_epoch.fetch_add(1, Ordering::Release);
            }
            if how == SHUT_WR || how == SHUT_RDWR {
                guard.wr_shut = true;
            }
        }
        _ => return Err(-107), // -ENOTCONN
    }
    ostd::scheduler::wake_io_waiters();
    Ok(())
}

/// Closes this `AF_UNIX` endpoint, discards any unread in-flight `SCM_RIGHTS` FDs, and wakes waiters.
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
    let mut dropped_rights = Vec::new();
    match entry.role {
        UnixRole::Connected { pair, is_side_b } => {
            let mut guard = pair.lock();
            let (me, peer) = guard.split_mut(is_side_b);
            me.rd_shut = true;
            me.wr_shut = true;
            me.closed = true;
            dropped_rights = me.drain_all_rights();
            peer.rx_epoch.fetch_add(1, Ordering::Release);
            peer.tx_epoch.fetch_add(1, Ordering::Release);
        }
        UnixRole::Dgram { inbox, .. } => {
            let mut guard = inbox.lock();
            guard.rd_shut = true;
            guard.wr_shut = true;
            guard.closed = true;
            dropped_rights = guard.drain_all_rights();
        }
        UnixRole::Listening { pending, .. } => {
            for (child_id, _) in pending {
                close(child_id);
            }
        }
        UnixRole::Unbound => {}
    }
    if !dropped_rights.is_empty() {
        discard_inflight_ids(&dropped_rights);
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
        UnixRole::Dgram { inbox, .. } => {
            let inbox = Arc::clone(inbox);
            drop(tbl);
            let guard = inbox.lock();
            let mut ev = 0u32;
            if !guard.rx_dgrams.is_empty() || guard.rd_shut || guard.closed {
                ev |= POLLIN;
            }
            if !guard.wr_shut && !guard.closed {
                ev |= POLLOUT;
            }
            if guard.closed {
                ev |= POLLHUP;
            }
            (
                ev,
                [
                    guard.rx_epoch.load(Ordering::Acquire),
                    guard.tx_epoch.load(Ordering::Acquire),
                ],
            )
        }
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
            let has_data = if guard.sock_type.is_packet() {
                !me.rx_dgrams.is_empty()
            } else {
                !me.rx_buf.is_empty()
            };
            if has_data || me.rd_shut || peer.wr_shut || peer.closed {
                ev |= POLLIN;
            }
            let can_write = if guard.sock_type.is_packet() {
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

pub fn is_bound_path(path: &str) -> bool {
    let key = super::unix_sock::UnixAddrKey::Path(String::from(path));
    UNIX_BOUND.lock().contains_key(&key)
}

/// Returns the `S_IFSOCK` mode for a bound filesystem `AF_UNIX` path (lock order: `UNIX_SOCKETS` -> `UNIX_BOUND`).
pub fn bound_path_mode(path: &str) -> Option<(u32, u64)> {
    let key = super::unix_sock::UnixAddrKey::Path(String::from(path));
    let tbl = UNIX_SOCKETS.lock();
    let id = UNIX_BOUND.lock().get(&key).copied()?;
    Some((tbl.get(&id)?.mode, 0x5000_0000_0000_0000 | id))
}

/// Updates the permission bits of a bound filesystem `AF_UNIX` socket (`chmod`).
pub fn set_bound_path_mode(path: &str, perm: u16) -> bool {
    let key = super::unix_sock::UnixAddrKey::Path(String::from(path));
    let mut tbl = UNIX_SOCKETS.lock();
    let Some(id) = UNIX_BOUND.lock().get(&key).copied() else {
        return false;
    };
    if let Some(entry) = tbl.get_mut(&id) {
        entry.mode = 0o140000 | u32::from(perm & 0o7777);
        true
    } else {
        false
    }
}

pub fn socket_mode(id: u64) -> u32 {
    UNIX_SOCKETS.lock().get(&id).map_or(0o140777, |e| e.mode)
}

/// Lists direct child basenames of bound filesystem `AF_UNIX` sockets inside `dir_path`.
pub fn list_bound_in_dir(dir_path: &str) -> Vec<(String, u64)> {
    let norm = super::dir::normalize_path(dir_path);
    let bound = UNIX_BOUND.lock();
    let mut out = Vec::new();
    for (key, &id) in bound.iter() {
        if let super::unix_sock::UnixAddrKey::Path(p) = key {
            if super::dir::path_parent(p) == norm.as_str() {
                let leaf = super::dir::path_basename(p);
                if !leaf.is_empty() {
                    out.push((String::from(leaf), 0x5000_0000_0000_0000 | id));
                }
            }
        }
    }
    out
}
