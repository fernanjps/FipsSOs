#![forbid(unsafe_code)]

//! Multiplexación de E/S orientada a eventos (`poll`, `ppoll`, `select`, `pselect6` y `epoll`).
//!
//! Soporta descriptores de pipes, sockets (`UDP`, `TCP` cableado y `loopback`), consolas,
//! archivos regulares y descriptores `eventpoll` con disparadores Nivel-Triggered,
//! Edge-Triggered (`EPOLLET`) y `EPOLLONESHOT` bajo estricto `#![forbid(unsafe_code)]`.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicU64, Ordering};
use ostd::arch::syscall::{read_user_bytes, write_user_bytes, SyscallAction, TrapFrame};
use ostd::mm::validate_user_buffer;
use ostd::sync::SpinLock;

use crate::vfs::eventfd::EventFd;
use crate::vfs::input_dev::InputFile;
use crate::vfs::{get_process_node, insert_process_fd, FD_STDERR, FD_STDIN, FD_STDOUT};
use super::GLOBAL_VFS;

pub const POLLIN: u32 = 0x0001;
pub const POLLPRI: u32 = 0x0002;
pub const POLLOUT: u32 = 0x0004;
pub const POLLERR: u32 = 0x0008;
pub const POLLHUP: u32 = 0x0010;
pub const POLLNVAL: u32 = 0x0020;

pub const EPOLLET: u32 = 1u32 << 31;
pub const EPOLLONESHOT: u32 = 1u32 << 30;
pub const EPOLL_CLOEXEC: u64 = 0x80000;

pub const EPOLL_CTL_ADD: u64 = 1;
pub const EPOLL_CTL_DEL: u64 = 2;
pub const EPOLL_CTL_MOD: u64 = 3;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum WatchSource {
    Descriptor,
    Socket(u64),
    EventFd(usize),
    Input(usize),
}

#[derive(Clone)]
enum WatchFile {
    EventFd(Weak<EventFd>),
    Input(Weak<InputFile>),
}

impl WatchFile {
    fn is_open(&self) -> bool {
        match self {
            Self::EventFd(file) => file.strong_count() != 0,
            Self::Input(file) => file.strong_count() != 0,
        }
    }

    fn readiness(&self) -> Option<(u32, [u64; 2])> {
        match self {
            Self::EventFd(file) => Some(file.upgrade()?.readiness()),
            Self::Input(file) => Some(file.upgrade()?.readiness()),
        }
    }
}

type WatchKey = (i32, WatchSource);

struct EpollEntry {
    revision: u64,
    events: u32,
    data: u64,
    armed: bool,
    last_ready: u32,
    event_epochs: [u64; 2],
    file: Option<WatchFile>,
}

struct EpollInstance {
    entries: BTreeMap<WatchKey, EpollEntry>,
}

static NEXT_REVISION: AtomicU64 = AtomicU64::new(1);
static NEXT_EPOLL_ID: AtomicU64 = AtomicU64::new(1);
static EPOLL_INSTANCES: SpinLock<BTreeMap<u64, EpollInstance>> = SpinLock::new(BTreeMap::new());

/// Destroys a kernel `epoll` instance when its last referencing descriptor closes.
pub fn destroy_epoll_instance(epoll_id: u64) {
    EPOLL_INSTANCES.lock().remove(&epoll_id);
}

pub(super) fn remove_socket_watches(sid: u64) {
    for inst in EPOLL_INSTANCES.lock().values_mut() {
        inst.entries.retain(|(_, socket), _| *socket != WatchSource::Socket(sid));
    }
}

pub(super) fn close_epoll_node(fd: u64, eid: u64) {
    {
        let mut vfs = GLOBAL_VFS.lock();
        if fd >= crate::vfs::FIRST_DYNAMIC_FD
            && vfs.get_node(fd).and_then(|g| g.epoll_id) == Some(eid)
            && !crate::vfs::any_process_holds_fd(fd)
        {
            vfs.remove_device_node(fd);
        }
    }
    if !crate::vfs::any_process_holds_epoll(eid) {
        destroy_epoll_instance(eid);
    }
}

fn active_epoll_id(slot: u64, epfd: u64) -> Option<u64> {
    get_process_node(slot, epfd)
        .and_then(|n| n.epoll_id)
        .or_else(|| GLOBAL_VFS.lock().get_node(epfd).and_then(|n| n.epoll_id))
}

fn fd_exists(slot: u64, fd: i32) -> bool {
    if fd < 0 {
        return false;
    }
    let fd_u = fd as u64;
    if fd_u <= FD_STDERR {
        return true;
    }
    get_process_node(slot, fd_u).is_some() || GLOBAL_VFS.lock().get_node(fd_u).is_some()
}

fn poll_fd_inner(slot: u64, fd: i32, depth: u8) -> u32 {
    if fd < 0 {
        return 0;
    }
    let fd_u = fd as u64;
    let process_node = get_process_node(slot, fd_u);
    let owned = process_node.is_some();
    let node_opt = process_node.or_else(|| GLOBAL_VFS.lock().get_node(fd_u).cloned());
    let Some(node) = node_opt else {
        return if fd_u <= FD_STDERR {
            if fd_u == FD_STDIN {
                if ostd::arch::x86_64::keyboard::has_pending_key() { POLLIN } else { 0 }
            } else {
                POLLOUT
            }
        } else {
            POLLNVAL
        };
    };

    if let Some(sid) = node.socket_id {
        return ostd::net::socket_poll_events(sid);
    }
    if let Some(ep) = node.pty {
        return crate::vfs::pty::poll_mask(ep);
    }
    if let Some(event) = &node.eventfd {
        return event.readiness().0;
    }
    if let Some(input) = &node.input_file {
        if !owned {
            return POLLNVAL;
        }
        ostd::arch::x86_64::input_events::poll_hardware();
        return input.readiness().0;
    }
    if let Some(ref pipe) = node.pipe {
        let p = pipe.lock();
        let mut ev = 0u32;
        if node.is_pipe_write {
            if p.readers_count == 0 {
                ev |= POLLERR;
            } else if p.count < 4096 {
                ev |= POLLOUT;
            }
        } else {
            if p.count > 0 {
                ev |= POLLIN;
            }
            if p.writers_count == 0 {
                ev |= POLLHUP;
            }
        }
        return ev;
    }
    if let Some(uid) = node.unix_sock_id {
        return crate::vfs::unix_sock::poll_mask(uid);
    }
    if let Some(eid) = node.epoll_id {
        if depth >= 1 {
            return 0;
        }
        let watched: Vec<_> = EPOLL_INSTANCES
            .lock()
            .get(&eid)
            .map(|inst| {
                inst.entries.iter().filter(|(_, entry)| entry.armed).map(|(&key, entry)| {
                    (key, (entry.events & 0x0FFF_FFFF) | POLLERR | POLLHUP, entry.file.clone())
                }).collect()
            })
            .unwrap_or_default();
        for ((wfd, source), mask, file) in watched {
            if matches!(source, WatchSource::Input(_)) {
                ostd::arch::x86_64::input_events::poll_hardware();
            }
            let ready = match source {
                WatchSource::Descriptor => poll_fd_inner(slot, wfd, depth + 1),
                WatchSource::Socket(sid) => ostd::net::socket_poll_events(sid),
                WatchSource::EventFd(_) | WatchSource::Input(_) => file
                    .and_then(|file| file.readiness()).map_or(0, |(mask, _)| mask),
            };
            if ready & mask != 0 {
                return POLLIN;
            }
        }
        return 0;
    }
    if fd_u == FD_STDIN && node.is_device {
        return if ostd::arch::x86_64::keyboard::has_pending_key() { POLLIN } else { 0 };
    }
    if fd_u == FD_STDOUT || fd_u == FD_STDERR {
        return POLLOUT;
    }
    POLLIN | POLLOUT
}

mod select;
pub use select::{sys_select, sys_pselect6};

/// Linux `sys_epoll_create1` (syscall 291): creates an eventpoll descriptor.
pub fn sys_epoll_create1(flags: u64) -> i64 {
    if flags != 0 && flags != EPOLL_CLOEXEC {
        return -22; // -EINVAL
    }
    let eid = NEXT_EPOLL_ID.fetch_add(1, Ordering::Relaxed);
    EPOLL_INSTANCES.lock().insert(
        eid,
        EpollInstance {
            entries: BTreeMap::new(),
        },
    );
    let slot = ostd::scheduler::active_slot();
    let res = {
        let mut vfs = GLOBAL_VFS.lock();
        match vfs.register_epoll_id(eid) {
            Ok(fd) => Ok((fd, vfs.get_node(fd).cloned())),
            Err(e) => Err(e),
        }
    };
    match res {
        Ok((fd, maybe_node)) => {
            if let Some(mut node) = maybe_node {
                if (flags & EPOLL_CLOEXEC) != 0 {
                    node.flags |= 0x80000;
                }
                insert_process_fd(slot, fd, node);
            }
            fd as i64
        }
        Err(e) => {
            destroy_epoll_instance(eid);
            e
        }
    }
}

/// Linux `sys_epoll_create` (syscall 213).
pub fn sys_epoll_create(size: i64) -> i64 {
    if size <= 0 {
        return -22; // -EINVAL
    }
    sys_epoll_create1(0)
}

/// Linux `sys_epoll_ctl` (syscall 233): manages watched file descriptors inside an `epoll` instance.
pub fn sys_epoll_ctl(epfd: u64, op: u64, fd: i32, event_ptr: u64) -> i64 {
    let slot = ostd::scheduler::active_slot();
    if !fd_exists(slot, epfd as i32) {
        return -9; // -EBADF
    }
    let Some(eid) = active_epoll_id(slot, epfd) else {
        return -22; // -EINVAL (not an epoll fd)
    };
    if fd < 0 || !fd_exists(slot, fd) {
        return -9; // -EBADF
    }
    if fd as u64 == epfd {
        return -22; // -EINVAL (cannot watch self)
    }

    let (ev_bits, data_val) = if op != EPOLL_CTL_DEL {
        if event_ptr == 0 || validate_user_buffer(event_ptr, 12, false).is_err() {
            return -14; // -EFAULT
        }
        let mut raw = [0u8; 12];
        if read_user_bytes(event_ptr, &mut raw).is_err() {
            return -14;
        }
        (
            u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            u64::from_le_bytes([raw[4], raw[5], raw[6], raw[7], raw[8], raw[9], raw[10], raw[11]]),
        )
    } else {
        (0, 0)
    };

    let process_node = get_process_node(slot, fd as u64);
    let owned = process_node.is_some();
    let node = process_node.or_else(|| GLOBAL_VFS.lock().get_node(fd as u64).cloned());
    if node.is_none() && fd as u64 > FD_STDERR {
        return -9;
    }
    let socket = node.as_ref().and_then(|node| node.socket_id);
    if socket.is_some_and(|sid| !crate::vfs::any_process_holds_socket(sid)) {
        return -9;
    }
    let eventfd = node.as_ref().and_then(|node| node.eventfd.as_ref());
    let input_file = node.as_ref().and_then(|node| node.input_file.as_ref());
    let (source, watch) = if let Some(event) = eventfd {
        (WatchSource::EventFd(Arc::as_ptr(event) as usize), Some(WatchFile::EventFd(Arc::downgrade(event))))
    } else if let Some(input) = input_file {
        if !owned {
            return -9;
        }
        (WatchSource::Input(Arc::as_ptr(input) as usize), Some(WatchFile::Input(Arc::downgrade(input))))
    } else {
        (socket.map_or(WatchSource::Descriptor, WatchSource::Socket), None)
    };
    let key = (fd, source);
    let mut instances = EPOLL_INSTANCES.lock();
    let Some(inst) = instances.get_mut(&eid) else {
        return -9;
    };
    inst.entries.retain(|_, entry| entry.file.as_ref().is_none_or(WatchFile::is_open));
    match op {
        EPOLL_CTL_ADD => {
            if inst.entries.contains_key(&key) {
                return -17; // -EEXIST
            }
            inst.entries.insert(
                key,
                EpollEntry {
                    revision: NEXT_REVISION.fetch_add(1, Ordering::Relaxed),
                    events: ev_bits,
                    data: data_val,
                    armed: true,
                    last_ready: 0,
                    event_epochs: [0; 2],
                    file: watch,
                },
            );
            0
        }
        EPOLL_CTL_MOD => {
            let Some(entry) = inst.entries.get_mut(&key) else {
                return -2; // -ENOENT
            };
            entry.revision = NEXT_REVISION.fetch_add(1, Ordering::Relaxed);
            entry.events = ev_bits;
            entry.data = data_val;
            entry.armed = true;
            entry.last_ready = 0;
            entry.event_epochs = [0; 2];
            0
        }
        EPOLL_CTL_DEL => {
            if inst.entries.remove(&key).is_none() {
                return -2; // -ENOENT
            }
            0
        }
        _ => -22, // -EINVAL
    }
}

/// Linux `sys_epoll_wait` / `sys_epoll_pwait` (syscalls 232 / 281): waits for events on packed 12B `epoll_event`.
pub fn sys_epoll_wait(frame: &TrapFrame) -> SyscallAction {
    let timeout = frame.r10 as i32 as i64;
    let deadline = poll_deadline(frame, timeout);
    let epoch = ostd::scheduler::io_wake_epoch();
    let rc = scan_epoll(frame.rdi, frame.rsi, frame.rdx as i32);
    finish_poll(rc as u64, timeout, deadline, epoch)
}

fn scan_epoll(epfd: u64, events_ptr: u64, maxevents: i32) -> i64 {
    if maxevents <= 0 || maxevents > 1024 {
        return -22; // -EINVAL
    }
    let slot = ostd::scheduler::active_slot();
    if !fd_exists(slot, epfd as i32) {
        return -9; // -EBADF
    }
    let Some(eid) = active_epoll_id(slot, epfd) else {
        return -22; // -EINVAL
    };
    let out_bytes = (maxevents as usize) * 12;
    if events_ptr == 0 || validate_user_buffer(events_ptr, out_bytes, true).is_err() {
        return -14; // -EFAULT
    }

    let snapshot: Vec<_> = {
        let mut instances = EPOLL_INSTANCES.lock();
        let Some(inst) = instances.get_mut(&eid) else {
            return -9;
        };
        inst.entries.retain(|_, entry| entry.file.as_ref().is_none_or(WatchFile::is_open));
        inst.entries.iter().filter(|(_, entry)| entry.armed)
            .map(|(&key, entry)| (key, entry.revision)).collect()
    };

    let mut ready: Vec<(i32, u32, u64)> = Vec::new();
    for (key @ (fd, source), revision) in snapshot {
        let raw = match source {
            WatchSource::Descriptor => poll_fd_inner(slot, fd, 0),
            WatchSource::Socket(sid) => ostd::net::socket_poll_events(sid),
            WatchSource::EventFd(_) => 0,
            WatchSource::Input(_) => {
                ostd::arch::x86_64::input_events::poll_hardware();
                0
            }
        };
        let mut instances = EPOLL_INSTANCES.lock();
        let Some(entry) = instances.get_mut(&eid).and_then(|inst| inst.entries.get_mut(&key)) else { continue; };
        if !entry.armed || entry.revision != revision { continue; }
        let (raw, epochs) = if let Some(file) = &entry.file {
            let Some(readiness) = file.readiness() else { continue; };
            readiness
        } else {
            (raw, [0; 2])
        };
        let matched = if raw & POLLNVAL != 0 { POLLERR } else {
            raw & ((entry.events & 0x0FFF_FFFF) | POLLERR | POLLHUP)
        };
        let edge = entry.events & EPOLLET != 0;
        let changed = if epochs[0] != entry.event_epochs[0] { POLLIN } else { 0 }
            | if epochs[1] != entry.event_epochs[1] { POLLOUT } else { 0 };
        let report = if edge { matched & (!entry.last_ready | changed) } else { matched };
        if report != 0 && ready.len() < maxevents as usize {
            ready.push((fd, matched, entry.data));
            entry.armed = entry.events & EPOLLONESHOT == 0;
            entry.last_ready = matched;
            entry.event_epochs = epochs;
        } else if edge {
            entry.last_ready &= matched;
        }
    }

    if !ready.is_empty() {
        for (idx, (_, ev, data)) in ready.iter().enumerate() {
            let mut raw = [0u8; 12];
            raw[0..4].copy_from_slice(&ev.to_le_bytes());
            raw[4..12].copy_from_slice(&data.to_le_bytes());
            if write_user_bytes(events_ptr + (idx as u64) * 12, &raw).is_err() {
                return if idx > 0 { idx as i64 } else { -14 };
            }
        }
        return ready.len() as i64;
    }

    0
}

/// Linux poll(2). Scan once and park the syscall if no descriptor is ready.
pub fn sys_poll(frame: &TrapFrame, timeout_ms: i64) -> SyscallAction {
    let fds_ptr = frame.rdi;
    let nfds = frame.rsi;
    let error = |errno: i64| SyscallAction::Continue(errno as u64);
    if nfds > 1024 {
        return error(-22);
    }
    if nfds != 0 && validate_user_buffer(fds_ptr, nfds as usize * 8, true).is_err() {
        return error(-14);
    }

    let deadline = poll_deadline(frame, timeout_ms);
    let epoch = ostd::scheduler::io_wake_epoch();
    let slot = ostd::scheduler::active_slot();
    let mut ready = 0;
    for i in 0..nfds {
        let addr = fds_ptr + i * 8;
        let mut pollfd = [0; 8];
        if read_user_bytes(addr, &mut pollfd).is_err() {
            return error(-14);
        }
        let fd = i32::from_le_bytes([pollfd[0], pollfd[1], pollfd[2], pollfd[3]]);
        let events = u16::from_le_bytes([pollfd[4], pollfd[5]]) as u32;
        let available = poll_fd_inner(slot, fd, 0);
        let revents = available & (events | POLLERR | POLLHUP | POLLNVAL);
        if write_user_bytes(addr + 6, &(revents as u16).to_le_bytes()).is_err() {
            return error(-14);
        }
        if revents != 0 {
            ready += 1;
        }
    }
    finish_poll(ready, timeout_ms, deadline, epoch)
}

fn poll_deadline(frame: &TrapFrame, timeout_ms: i64) -> u64 {
    ostd::scheduler::take_poll_deadline(frame).unwrap_or_else(|| {
        if timeout_ms < 0 {
            u64::MAX
        } else {
            // Use the same monotonic clock as CLOCK_MONOTONIC. Round outward to
            // cover the partial PIT tick already elapsed when the syscall starts.
            ostd::arch::idt::timer_ticks().saturating_add((timeout_ms as u64).div_ceil(10) + 1)
        }
    })
}

fn finish_poll(ready: u64, timeout_ms: i64, deadline: u64, epoch: u64) -> SyscallAction {
    if ready > 0 || timeout_ms == 0 || ostd::arch::idt::timer_ticks() >= deadline {
        return SyscallAction::Continue(ready);
    }
    let error = |errno: i64| SyscallAction::Continue(errno as u64);
    if ostd::scheduler::has_pending_caught_signal() {
        return error(-4);
    }

    // I/O wakes can interrupt this sleep. A short periodic rescan covers devices without wake hooks.
    let next_probe = ostd::arch::idt::timer_ticks().saturating_add(1);
    SyscallAction::Sleep(ostd::scheduler::Sleep::retry_poll(next_probe, epoch, deadline))
}

/// Linux ppoll(2). Convert the userspace timeout once to the poll retry deadline.
pub fn sys_ppoll(frame: &TrapFrame) -> SyscallAction {
    let timeout_ms = if frame.rdx == 0 {
        -1
    } else {
        let mut ts = [0u8; 16];
        if read_user_bytes(frame.rdx, &mut ts).is_err() {
            return SyscallAction::Continue((-14i64) as u64);
        }
        let sec = i64::from_le_bytes([ts[0], ts[1], ts[2], ts[3], ts[4], ts[5], ts[6], ts[7]]);
        let nsec = i64::from_le_bytes([ts[8], ts[9], ts[10], ts[11], ts[12], ts[13], ts[14], ts[15]]);
        if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
            return SyscallAction::Continue((-22i64) as u64);
        }
        sec.saturating_mul(1000).saturating_add((nsec + 999_999) / 1_000_000)
    };
    sys_poll(frame, timeout_ms)
}
