#![forbid(unsafe_code)]

//! Real `AF_UNIX` stream, datagram, and seqpacket IPC (`SOCK_STREAM`, `SOCK_DGRAM`, `SOCK_SEQPACKET`)
//! with named VFS/abstract sockets, `SO_PEERCRED`, `SCM_RIGHTS` in-flight FDs, and cooperative blocking.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use ostd::sync::SpinLock;

use crate::syscall::fs::PIPE_RETRY_SENTINEL;

pub const AF_UNIX: u64 = 1;
pub const SOCK_STREAM: u64 = 1;
pub const SOCK_DGRAM: u64 = 2;
pub const SOCK_SEQPACKET: u64 = 5;
pub const SOCK_NONBLOCK: u64 = 0x800;
pub use crate::syscall::unix_cmsg::MAX_SCM_RIGHTS_FDS;

pub const SHUT_RD: u64 = 0;
pub const SHUT_WR: u64 = 1;
pub const SHUT_RDWR: u64 = 2;

pub(super) const UNIX_STREAM_BUF_CAP: usize = 64 * 1024;
pub const UNIX_MAX_DGRAM_BYTES: usize = 256 * 1024;
pub(super) const UNIX_MAX_DGRAM_QUEUE: usize = 64;
pub(super) const UNIX_RETRY_ERR: i64 = PIPE_RETRY_SENTINEL as i64;

pub(super) const POLLIN: u32 = 0x0001;
pub(super) const POLLOUT: u32 = 0x0004;
pub(super) const POLLERR: u32 = 0x0008;
pub(super) const POLLHUP: u32 = 0x0010;

/// Supported `AF_UNIX` socket types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnixSockType {
    Stream,
    Dgram,
    SeqPacket,
}

impl UnixSockType {
    #[inline]
    pub const fn as_raw(self) -> i32 {
        match self {
            Self::Stream => SOCK_STREAM as i32,
            Self::Dgram => SOCK_DGRAM as i32,
            Self::SeqPacket => SOCK_SEQPACKET as i32,
        }
    }

    #[inline]
    pub const fn is_packet(self) -> bool {
        matches!(self, Self::Dgram | Self::SeqPacket)
    }
}

/// Linux `struct ucred` credentials captured for `SO_PEERCRED (17)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnixCred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

impl UnixCred {
    pub fn current() -> Self {
        Self {
            pid: ostd::scheduler::active_pid() as i32,
            uid: 0,
            gid: 0,
        }
    }

    pub const fn unconnected() -> Self {
        Self {
            pid: 0,
            uid: u32::MAX,
            gid: u32::MAX,
        }
    }
}

/// Canonical `AF_UNIX` bound address (filesystem path or Linux abstract namespace `\0name`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnixAddrKey {
    Path(String),
    Abstract(Vec<u8>),
}

/// One discrete message queued on a `SOCK_DGRAM` or `SOCK_SEQPACKET` endpoint.
pub(super) struct UnixPacket {
    pub data: Vec<u8>,
    pub rights_ids: Vec<u64>,
    pub sender_addr: Option<UnixAddrKey>,
}

pub(super) struct SideState {
    pub receiving: bool,
    pub rx_buf: VecDeque<u8>,
    pub rx_read_seq: u64,
    pub rx_write_seq: u64,
    pub rx_stream_rights: VecDeque<(u64, Vec<u64>)>,
    pub rx_dgrams: VecDeque<UnixPacket>,
    pub rd_shut: bool,
    pub wr_shut: bool,
    pub closed: bool,
    pub rx_epoch: AtomicU64,
    pub tx_epoch: AtomicU64,
}

impl SideState {
    pub(super) fn new() -> Self {
        Self {
            receiving: false,
            rx_buf: VecDeque::new(),
            rx_read_seq: 0,
            rx_write_seq: 0,
            rx_stream_rights: VecDeque::new(),
            rx_dgrams: VecDeque::new(),
            rd_shut: false,
            wr_shut: false,
            closed: false,
            rx_epoch: AtomicU64::new(0),
            tx_epoch: AtomicU64::new(0),
        }
    }

    pub(super) fn drain_all_rights(&mut self) -> Vec<u64> {
        let mut out = Vec::new();
        while let Some(pkt) = self.rx_dgrams.pop_front() {
            out.extend(pkt.rights_ids);
        }
        while let Some((_, ids)) = self.rx_stream_rights.pop_front() {
            out.extend(ids);
        }
        self.rx_buf.clear();
        out
    }
}

pub(super) struct UnixPair {
    pub ids: [u64; 2],
    pub sock_type: UnixSockType,
    pub side_a: SideState,
    pub side_b: SideState,
    pub cred_a: UnixCred,
    pub cred_b: UnixCred,
}

impl UnixPair {
    pub(super) fn split_mut(&mut self, is_side_b: bool) -> (&mut SideState, &mut SideState) {
        if is_side_b {
            (&mut self.side_b, &mut self.side_a)
        } else {
            (&mut self.side_a, &mut self.side_b)
        }
    }

    pub(super) fn split(&self, is_side_b: bool) -> (&SideState, &SideState) {
        if is_side_b {
            (&self.side_b, &self.side_a)
        } else {
            (&self.side_a, &self.side_b)
        }
    }

    pub(super) fn peer_cred(&self, is_side_b: bool) -> UnixCred {
        if is_side_b {
            self.cred_a
        } else {
            self.cred_b
        }
    }
}

pub(super) enum UnixRole {
    Unbound,
    Dgram {
        inbox: Arc<SpinLock<SideState>>,
        peer_id: Option<u64>,
        peer_cred: Option<UnixCred>,
    },
    Listening {
        backlog: usize,
        pending: VecDeque<(u64, Option<UnixAddrKey>)>,
        accept_epoch: AtomicU64,
    },
    Connected {
        pair: Arc<SpinLock<UnixPair>>,
        is_side_b: bool,
    },
}

pub(super) struct UnixSocketEntry {
    pub sock_type: UnixSockType,
    pub nonblock: bool,
    pub mode: u32,
    pub bound_addr: Option<UnixAddrKey>,
    pub peer_addr: Option<UnixAddrKey>,
    pub cred: UnixCred,
    pub last_error: i32,
    pub role: UnixRole,
}

pub(super) static UNIX_SOCKETS: SpinLock<BTreeMap<u64, UnixSocketEntry>> =
    SpinLock::new(BTreeMap::new());
pub(super) static UNIX_BOUND: SpinLock<BTreeMap<UnixAddrKey, u64>> = SpinLock::new(BTreeMap::new());
static NEXT_UNIX_ID: AtomicU64 = AtomicU64::new(1);

fn parse_sock_type(sock_type: u64) -> Result<(UnixSockType, bool), i64> {
    if sock_type & !(0xf | SOCK_NONBLOCK | 0x80000) != 0 {
        return Err(-22);
    }
    let kind = match sock_type & 0xF {
        SOCK_STREAM => UnixSockType::Stream,
        SOCK_DGRAM => UnixSockType::Dgram,
        SOCK_SEQPACKET => UnixSockType::SeqPacket,
        _ => return Err(-94), // -ESOCKTNOSUPPORT
    };
    Ok((kind, (sock_type & SOCK_NONBLOCK) != 0))
}

/// Creates a standalone `AF_UNIX` socket (`SOCK_STREAM`, `SOCK_DGRAM`, or `SOCK_SEQPACKET`).
pub fn create_socket(sock_type: u64) -> Result<u64, i64> {
    let (kind, nonblock) = parse_sock_type(sock_type)?;
    let id = NEXT_UNIX_ID.fetch_add(1, Ordering::Relaxed);
    let role = if kind == UnixSockType::Dgram {
        UnixRole::Dgram {
            inbox: Arc::new(SpinLock::new(SideState::new())),
            peer_id: None,
            peer_cred: None,
        }
    } else {
        UnixRole::Unbound
    };
    UNIX_SOCKETS.lock().insert(
        id,
        UnixSocketEntry {
            sock_type: kind,
            nonblock,
            mode: 0o140777,
            bound_addr: None,
            peer_addr: None,
            cred: UnixCred::current(),
            last_error: 0,
            role,
        },
    );
    Ok(id)
}

/// Creates a connected pair of `AF_UNIX` stream, datagram, or seqpacket sockets, returning `(id0, id1)`.
pub fn create_pair(sock_type: u64) -> Result<(u64, u64), i64> {
    let (kind, nonblock) = parse_sock_type(sock_type)?;
    let cred = UnixCred::current();
    let id0 = NEXT_UNIX_ID.fetch_add(1, Ordering::Relaxed);
    let id1 = NEXT_UNIX_ID.fetch_add(1, Ordering::Relaxed);
    let pair = Arc::new(SpinLock::new(UnixPair {
        sock_type: kind,
        ids: [id0, id1],
        side_a: SideState::new(),
        side_b: SideState::new(),
        cred_a: cred,
        cred_b: cred,
    }));
    let mut tbl = UNIX_SOCKETS.lock();
    tbl.insert(
        id0,
        UnixSocketEntry {
            sock_type: kind,
            nonblock,
            mode: 0o140777,
            bound_addr: None,
            peer_addr: None,
            cred,
            last_error: 0,
            role: UnixRole::Connected {
                pair: Arc::clone(&pair),
                is_side_b: false,
            },
        },
    );
    tbl.insert(
        id1,
        UnixSocketEntry {
            sock_type: kind,
            nonblock,
            mode: 0o140777,
            bound_addr: None,
            peer_addr: None,
            cred,
            last_error: 0,
            role: UnixRole::Connected {
                pair,
                is_side_b: true,
            },
        },
    );
    Ok((id0, id1))
}

/// Binds an `AF_UNIX` socket to a VFS path or abstract namespace key.
pub fn bind(id: u64, addr: UnixAddrKey) -> Result<(), i64> {
    let mut tbl = UNIX_SOCKETS.lock();
    let mut bound = UNIX_BOUND.lock();
    if bound.contains_key(&addr) {
        return Err(-98); // -EADDRINUSE
    }
    let entry = tbl.get_mut(&id).ok_or(-9i64)?;
    if entry.bound_addr.is_some() {
        return Err(-22); // -EINVAL
    }
    let mode = 0o140000u32 | (0o777u32 & !u32::from(crate::syscall::musl_compat::current_umask()));
    bound.insert(addr.clone(), id);
    entry.mode = mode;
    entry.bound_addr = Some(addr);
    Ok(())
}

/// Removes a filesystem-path `AF_UNIX` binding on `unlink`/`unlinkat`.
pub fn unlink_path(path: &str) -> bool {
    let key = UnixAddrKey::Path(String::from(path));
    UNIX_BOUND.lock().remove(&key).is_some()
}

/// Marks a bound `AF_UNIX` `SOCK_STREAM` or `SOCK_SEQPACKET` socket as passive listener.
pub fn listen(id: u64, backlog: usize) -> Result<(), i64> {
    let mut tbl = UNIX_SOCKETS.lock();
    let entry = tbl.get_mut(&id).ok_or(-9i64)?;
    if entry.sock_type == UnixSockType::Dgram {
        return Err(-95); // -EOPNOTSUPP
    }
    if entry.bound_addr.is_none() {
        return Err(-22); // -EINVAL
    }
    let cap = backlog.clamp(1, 64);
    entry.cred = UnixCred::current();
    match &mut entry.role {
        UnixRole::Unbound => {
            entry.role = UnixRole::Listening {
                backlog: cap,
                pending: VecDeque::new(),
                accept_epoch: AtomicU64::new(0),
            };
            Ok(())
        }
        UnixRole::Listening { backlog: b, .. } => {
            *b = cap;
            Ok(())
        }
        UnixRole::Connected { .. } | UnixRole::Dgram { .. } => Err(-22),
    }
}

/// Connects an `AF_UNIX` stream, seqpacket, or datagram socket to `target`.
pub fn connect(id: u64, target: UnixAddrKey) -> Result<(), i64> {
    let mut tbl = UNIX_SOCKETS.lock();
    let target_id = {
        let bound = UNIX_BOUND.lock();
        match bound.get(&target).copied() {
            Some(lid) => lid,
            None => {
                return Err(match target {
                    UnixAddrKey::Path(_) => -2,       // -ENOENT
                    UnixAddrKey::Abstract(_) => -111, // -ECONNREFUSED
                });
            }
        }
    };
    if target_id == id {
        return Err(-22);
    }

    let (client_type, client_bound, nonblock) = {
        let client = tbl.get(&id).ok_or(-9i64)?;
        if matches!(client.role, UnixRole::Connected { .. }) {
            return Err(-106); // -EISCONN
        }
        if matches!(client.role, UnixRole::Listening { .. }) {
            return Err(-22); // -EINVAL
        }
        (client.sock_type, client.bound_addr.clone(), client.nonblock)
    };
    let client_cred = UnixCred::current();

    if client_type == UnixSockType::Dgram {
        let target_cred = {
            let target_entry = tbl.get(&target_id).ok_or(-111i64)?;
            if target_entry.sock_type != UnixSockType::Dgram {
                return Err(-91); // -EPROTOTYPE
            }
            target_entry.cred
        };
        if let Some(client) = tbl.get_mut(&id) {
            client.peer_addr = Some(target);
            client.cred = client_cred;
            if let UnixRole::Dgram { peer_id, peer_cred, .. } = &mut client.role {
                *peer_id = Some(target_id);
                *peer_cred = Some(target_cred);
            }
        }
        return Ok(());
    }

    let listener_cred = {
        let listener = tbl.get(&target_id).ok_or(-111i64)?;
        if listener.sock_type != client_type {
            return Err(-91); // -EPROTOTYPE
        }
        match &listener.role {
            UnixRole::Listening { backlog, pending, .. } => {
                if pending.len() >= *backlog {
                    return Err(if nonblock { -11 } else { UNIX_RETRY_ERR });
                }
            }
            _ => return Err(-111), // -ECONNREFUSED
        }
        listener.cred
    };

    let server_child_id = NEXT_UNIX_ID.fetch_add(1, Ordering::Relaxed);
    let pair = Arc::new(SpinLock::new(UnixPair {
        sock_type: client_type,
        ids: [id, server_child_id],
        side_a: SideState::new(),
        side_b: SideState::new(),
        cred_a: client_cred,
        cred_b: listener_cred,
    }));
    tbl.insert(
        server_child_id,
        UnixSocketEntry {
            sock_type: client_type,
            nonblock: false,
            mode: 0o140777,
            bound_addr: Some(target.clone()),
            peer_addr: client_bound.clone(),
            cred: listener_cred,
            last_error: 0,
            role: UnixRole::Connected {
                pair: Arc::clone(&pair),
                is_side_b: true,
            },
        },
    );
    if let Some(client) = tbl.get_mut(&id) {
        client.peer_addr = Some(target);
        client.cred = client_cred;
        client.role = UnixRole::Connected {
            pair,
            is_side_b: false,
        };
    }
    if let Some(listener) = tbl.get_mut(&target_id) {
        if let UnixRole::Listening {
            pending,
            accept_epoch,
            ..
        } = &mut listener.role
        {
            pending.push_back((server_child_id, client_bound));
            accept_epoch.fetch_add(1, Ordering::Release);
        }
    }
    drop(tbl);
    ostd::scheduler::wake_io_waiters();
    Ok(())
}

/// Accepts a queued `AF_UNIX` stream/seqpacket connection or parks cooperatively.
pub fn accept(id: u64, nonblock_override: bool) -> Result<(u64, Option<UnixAddrKey>), i64> {
    let mut tbl = UNIX_SOCKETS.lock();
    let entry = tbl.get_mut(&id).ok_or(-9i64)?;
    let is_nb = entry.nonblock || nonblock_override;
    let UnixRole::Listening { pending, .. } = &mut entry.role else {
        return Err(-22); // -EINVAL
    };
    if let Some(item) = pending.pop_front() {
        drop(tbl);
        ostd::scheduler::wake_io_waiters();
        return Ok(item);
    }
    Err(if is_nb { -11 } else { UNIX_RETRY_ERR })
}

pub fn set_nonblock(id: u64, nonblock: bool) {
    if let Some(entry) = UNIX_SOCKETS.lock().get_mut(&id) {
        entry.nonblock = nonblock;
    }
}

pub fn socket_type(id: u64) -> i32 {
    UNIX_SOCKETS
        .lock()
        .get(&id)
        .map(|e| e.sock_type.as_raw())
        .unwrap_or(SOCK_STREAM as i32)
}

pub fn is_packet_socket(id: u64) -> bool {
    UNIX_SOCKETS
        .lock()
        .get(&id)
        .is_some_and(|e| e.sock_type.is_packet())
}

pub fn peer_cred(id: u64) -> UnixCred {
    let tbl = UNIX_SOCKETS.lock();
    let Some(entry) = tbl.get(&id) else {
        return UnixCred::unconnected();
    };
    match &entry.role {
        UnixRole::Connected { pair, is_side_b } => {
            let pair = Arc::clone(pair);
            let side_b = *is_side_b;
            drop(tbl);
            let cred = pair.lock().peer_cred(side_b);
            cred
        }
        UnixRole::Dgram { peer_cred: Some(c), .. } => *c,
        _ => UnixCred::unconnected(),
    }
}

pub fn take_last_error(id: u64) -> i32 {
    UNIX_SOCKETS
        .lock()
        .get_mut(&id)
        .map(|e| core::mem::take(&mut e.last_error))
        .unwrap_or(0)
}

pub fn local_addr(id: u64) -> Option<UnixAddrKey> {
    UNIX_SOCKETS.lock().get(&id).and_then(|e| e.bound_addr.clone())
}

pub fn peer_addr(id: u64) -> Option<UnixAddrKey> {
    UNIX_SOCKETS.lock().get(&id).and_then(|e| e.peer_addr.clone())
}

pub fn connected_peer_addr(id: u64) -> Result<Option<UnixAddrKey>, i64> {
    let tbl = UNIX_SOCKETS.lock();
    let Some(entry) = tbl.get(&id) else {
        return Err(-9); // -EBADF
    };
    match &entry.role {
        UnixRole::Connected { .. } | UnixRole::Dgram { peer_id: Some(_), .. } => {
            Ok(entry.peer_addr.clone())
        }
        _ => Err(-107), // -ENOTCONN
    }
}

pub use super::unix_sock_io::{
    peek, read, read_waitall, recv_msg, send_msg, write, RecvUnixResult,
};
pub use super::unix_sock_rights::{
    any_inflight_fd, bound_path_mode, close, detach_inflight_ids, discard_inflight_ids,
    is_bound_path, list_bound_in_dir, poll_mask, poll_readiness, register_inflight_fds,
    set_bound_path_mode, shutdown, snapshot_inflight_nodes, socket_mode,
};
