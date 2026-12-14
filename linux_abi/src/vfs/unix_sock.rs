#![forbid(unsafe_code)]

//! Real `AF_UNIX` stream/datagram IPC with named VFS/abstract sockets and cooperative blocking.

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
pub const SOCK_NONBLOCK: u64 = 0x800;

pub const SHUT_RD: u64 = 0;
pub const SHUT_WR: u64 = 1;
pub const SHUT_RDWR: u64 = 2;

pub(super) const UNIX_STREAM_BUF_CAP: usize = 16 * 1024;
pub(super) const UNIX_MAX_DGRAM_BYTES: usize = 64 * 1024;
pub(super) const UNIX_MAX_DGRAM_QUEUE: usize = 64;
pub(super) const UNIX_RETRY_ERR: i64 = PIPE_RETRY_SENTINEL as i64;

pub(super) const POLLIN: u32 = 0x0001;
pub(super) const POLLOUT: u32 = 0x0004;
pub(super) const POLLERR: u32 = 0x0008;
pub(super) const POLLHUP: u32 = 0x0010;

/// Canonical `AF_UNIX` bound address (filesystem path or Linux abstract namespace `\0name`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnixAddrKey {
    Path(String),
    Abstract(Vec<u8>),
}

pub(super) struct SideState {
    pub rx_buf: VecDeque<u8>,
    pub rx_dgrams: VecDeque<Vec<u8>>,
    pub rd_shut: bool,
    pub wr_shut: bool,
    pub closed: bool,
    pub rx_epoch: AtomicU64,
    pub tx_epoch: AtomicU64,
}

impl SideState {
    fn new() -> Self {
        Self {
            rx_buf: VecDeque::new(),
            rx_dgrams: VecDeque::new(),
            rd_shut: false,
            wr_shut: false,
            closed: false,
            rx_epoch: AtomicU64::new(0),
            tx_epoch: AtomicU64::new(0),
        }
    }
}

pub(super) struct UnixPair {
    pub is_dgram: bool,
    pub side_a: SideState,
    pub side_b: SideState,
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
}

pub(super) enum UnixRole {
    Unbound,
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
    pub is_dgram: bool,
    pub nonblock: bool,
    pub bound_addr: Option<UnixAddrKey>,
    pub peer_addr: Option<UnixAddrKey>,
    pub last_error: i32,
    pub role: UnixRole,
}

pub(super) static UNIX_SOCKETS: SpinLock<BTreeMap<u64, UnixSocketEntry>> =
    SpinLock::new(BTreeMap::new());
pub(super) static UNIX_BOUND: SpinLock<BTreeMap<UnixAddrKey, u64>> = SpinLock::new(BTreeMap::new());
static NEXT_UNIX_ID: AtomicU64 = AtomicU64::new(1);

fn parse_sock_type(sock_type: u64) -> Result<(bool, bool), i64> {
    if sock_type & !(0xf | SOCK_NONBLOCK | 0x80000) != 0 { return Err(-22); }
    let base_type = sock_type & 0xF;
    let is_dgram = match base_type {
        SOCK_STREAM => false,
        SOCK_DGRAM => true,
        _ => return Err(-94), // -ESOCKTNOSUPPORT
    };
    Ok((is_dgram, (sock_type & SOCK_NONBLOCK) != 0))
}

/// Creates a standalone `AF_UNIX` socket for `bind`/`listen`/`connect`/`accept`.
pub fn create_socket(sock_type: u64) -> Result<u64, i64> {
    let (is_dgram, nonblock) = parse_sock_type(sock_type)?;
    let id = NEXT_UNIX_ID.fetch_add(1, Ordering::Relaxed);
    UNIX_SOCKETS.lock().insert(
        id,
        UnixSocketEntry {
            is_dgram,
            nonblock,
            bound_addr: None,
            peer_addr: None,
            last_error: 0,
            role: UnixRole::Unbound,
        },
    );
    Ok(id)
}

/// Creates a connected pair of `AF_UNIX` stream or datagram sockets, returning `(id0, id1)`.
pub fn create_pair(sock_type: u64) -> Result<(u64, u64), i64> {
    let (is_dgram, nonblock) = parse_sock_type(sock_type)?;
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
        UnixSocketEntry {
            is_dgram,
            nonblock,
            bound_addr: None,
            peer_addr: None,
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
            is_dgram,
            nonblock,
            bound_addr: None,
            peer_addr: None,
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
    bound.insert(addr.clone(), id);
    entry.bound_addr = Some(addr);
    Ok(())
}

/// Removes a filesystem-path `AF_UNIX` binding on `unlink`/`unlinkat`.
pub fn unlink_path(path: &str) -> bool {
    let key = UnixAddrKey::Path(String::from(path));
    UNIX_BOUND.lock().remove(&key).is_some()
}

/// Marks a bound `AF_UNIX` stream socket as passive listener.
pub fn listen(id: u64, backlog: usize) -> Result<(), i64> {
    let mut tbl = UNIX_SOCKETS.lock();
    let entry = tbl.get_mut(&id).ok_or(-9i64)?;
    if entry.is_dgram {
        return Err(-95); // -EOPNOTSUPP
    }
    if entry.bound_addr.is_none() {
        return Err(-22); // -EINVAL
    }
    let cap = backlog.clamp(1, 64);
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
        UnixRole::Connected { .. } => Err(-22),
    }
}

/// Connects an `AF_UNIX` stream socket to a listening peer bound at `target`.
pub fn connect(id: u64, target: UnixAddrKey) -> Result<(), i64> {
    let mut tbl = UNIX_SOCKETS.lock();
    let listener_id = {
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
    if listener_id == id {
        return Err(-22);
    }

    let (client_is_dgram, client_bound, nonblock) = {
        let client = tbl.get(&id).ok_or(-9i64)?;
        if matches!(client.role, UnixRole::Connected { .. }) {
            return Err(-106); // -EISCONN
        }
        if matches!(client.role, UnixRole::Listening { .. }) {
            return Err(-22); // -EINVAL
        }
        (client.is_dgram, client.bound_addr.clone(), client.nonblock)
    };
    if client_is_dgram {
        if let Some(client) = tbl.get_mut(&id) {
            client.peer_addr = Some(target);
        }
        return Ok(());
    }

    {
        let listener = tbl.get(&listener_id).ok_or(-111i64)?;
        if listener.is_dgram {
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
    }

    let pair = Arc::new(SpinLock::new(UnixPair {
        is_dgram: false,
        side_a: SideState::new(),
        side_b: SideState::new(),
    }));
    let server_child_id = NEXT_UNIX_ID.fetch_add(1, Ordering::Relaxed);
    tbl.insert(
        server_child_id,
        UnixSocketEntry {
            is_dgram: false,
            nonblock: false,
            bound_addr: Some(target.clone()),
            peer_addr: client_bound.clone(),
            last_error: 0,
            role: UnixRole::Connected {
                pair: Arc::clone(&pair),
                is_side_b: true,
            },
        },
    );
    if let Some(client) = tbl.get_mut(&id) {
        client.peer_addr = Some(target);
        client.role = UnixRole::Connected {
            pair,
            is_side_b: false,
        };
    }
    if let Some(listener) = tbl.get_mut(&listener_id) {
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

/// Accepts a queued `AF_UNIX` stream connection or parks cooperatively via `PIPE_RETRY_SENTINEL`.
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
        .map(|e| if e.is_dgram { 2 } else { 1 })
        .unwrap_or(1)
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

pub use super::unix_sock_io::{
    close, peek, poll_mask, poll_readiness, read, read_waitall, shutdown, write,
};
