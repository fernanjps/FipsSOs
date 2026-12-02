#![forbid(unsafe_code)]

//! Multiplexación de E/S orientada a eventos (`poll`, `ppoll`, `select`, `pselect6` y `epoll`).
//!
//! Soporta descriptores de pipes, sockets (`UDP`, `TCP` cableado y `loopback`), consolas,
//! archivos regulares y descriptores `eventpoll` con disparadores Nivel-Triggered,
//! Edge-Triggered (`EPOLLET`) y `EPOLLONESHOT` bajo estricto `#![forbid(unsafe_code)]`.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use ostd::arch::syscall::{read_user_bytes, write_user_bytes, SyscallAction, TrapFrame};
use ostd::mm::validate_user_buffer;
use ostd::sync::SpinLock;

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

#[derive(Clone, Copy)]
struct EpollEntry {
    events: u32,
    data: u64,
    armed: bool,
    last_ready: u32,
}

struct EpollInstance {
    entries: BTreeMap<i32, EpollEntry>,
}

static NEXT_EPOLL_ID: AtomicU64 = AtomicU64::new(1);
static EPOLL_INSTANCES: SpinLock<BTreeMap<u64, EpollInstance>> = SpinLock::new(BTreeMap::new());

/// Destroys a kernel `epoll` instance when its last referencing descriptor closes.
pub fn destroy_epoll_instance(epoll_id: u64) {
    EPOLL_INSTANCES.lock().remove(&epoll_id);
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
    let node_opt = get_process_node(slot, fd_u).or_else(|| GLOBAL_VFS.lock().get_node(fd_u).cloned());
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
        let watched: Vec<(i32, u32)> = EPOLL_INSTANCES
            .lock()
            .get(&eid)
            .map(|inst| {
                inst.entries
                    .iter()
                    .filter(|(_, e)| e.armed)
                    .map(|(&wfd, e)| (wfd, (e.events & 0x0FFF_FFFF) | POLLERR | POLLHUP))
                    .collect()
            })
            .unwrap_or_default();
        for (wfd, mask) in watched {
            if (poll_fd_inner(slot, wfd, depth + 1) & mask) != 0 {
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

fn wait_loop_step() {
    let _ = ostd::net::rx_dispatch::drain_nic_frames(4);
    let step_dl = ostd::time::tsc_deadline_ms(2);
    ostd::storage::wait_brief_event(step_dl);
}

#[inline]
fn deadline_from_ms(timeout_ms: i64) -> Option<u64> {
    if timeout_ms < 0 {
        None
    } else if timeout_ms == 0 {
        Some(ostd::time::tsc_deadline_ms(0))
    } else {
        Some(ostd::time::tsc_deadline_ms(timeout_ms as u64))
    }
}

#[inline]
fn deadline_expired(dl: Option<u64>) -> bool {
    dl.map_or(false, ostd::time::tsc_expired)
}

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

    let mut instances = EPOLL_INSTANCES.lock();
    let Some(inst) = instances.get_mut(&eid) else {
        return -9;
    };
    match op {
        EPOLL_CTL_ADD => {
            if inst.entries.contains_key(&fd) {
                return -17; // -EEXIST
            }
            inst.entries.insert(
                fd,
                EpollEntry {
                    events: ev_bits,
                    data: data_val,
                    armed: true,
                    last_ready: 0,
                },
            );
            0
        }
        EPOLL_CTL_MOD => {
            let Some(entry) = inst.entries.get_mut(&fd) else {
                return -2; // -ENOENT
            };
            entry.events = ev_bits;
            entry.data = data_val;
            entry.armed = true;
            entry.last_ready = 0;
            0
        }
        EPOLL_CTL_DEL => {
            if inst.entries.remove(&fd).is_none() {
                return -2; // -ENOENT
            }
            0
        }
        _ => -22, // -EINVAL
    }
}

/// Linux `sys_epoll_wait` / `sys_epoll_pwait` (syscalls 232 / 281): waits for events on packed 12B `epoll_event`.
pub fn sys_epoll_wait(epfd: u64, events_ptr: u64, maxevents: i32, timeout_ms: i32) -> i64 {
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

    let dl = deadline_from_ms(timeout_ms as i64);
    loop {
        let snapshot: Vec<(i32, EpollEntry)> = {
            let instances = EPOLL_INSTANCES.lock();
            let Some(inst) = instances.get(&eid) else {
                return -9;
            };
            inst.entries.iter().map(|(&fd, &e)| (fd, e)).collect()
        };

        let mut ready: Vec<(i32, u32, u64)> = Vec::new();
        let mut updates: Vec<(i32, u32, bool)> = Vec::new();
        for (fd, ent) in snapshot {
            if !ent.armed {
                continue;
            }
            let raw = poll_fd_inner(slot, fd, 0);
            let matched = if (raw & POLLNVAL) != 0 {
                POLLERR
            } else {
                raw & ((ent.events & 0x0FFF_FFFF) | POLLERR | POLLHUP)
            };

            if (ent.events & EPOLLET) != 0 {
                if matched == 0 {
                    if ent.last_ready != 0 {
                        updates.push((fd, 0, false));
                    }
                    continue;
                }
                let edge_mask = matched & !ent.last_ready;
                if edge_mask != 0 && ready.len() < maxevents as usize {
                    ready.push((fd, matched, ent.data));
                    updates.push((fd, matched, (ent.events & EPOLLONESHOT) != 0));
                }
            } else if matched != 0 && ready.len() < maxevents as usize {
                ready.push((fd, matched, ent.data));
                if (ent.events & EPOLLONESHOT) != 0 {
                    updates.push((fd, matched, true));
                }
            }
        }

        if !updates.is_empty() {
            let mut instances = EPOLL_INSTANCES.lock();
            if let Some(inst) = instances.get_mut(&eid) {
                for (fd, last_r, disarm) in updates {
                    if let Some(e) = inst.entries.get_mut(&fd) {
                        e.last_ready = last_r;
                        if disarm {
                            e.armed = false;
                        }
                    }
                }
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

        if timeout_ms == 0 || deadline_expired(dl) {
            return 0;
        }
        wait_loop_step();
    }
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

    let deadline = ostd::scheduler::take_poll_deadline(frame).unwrap_or_else(|| {
        if timeout_ms < 0 {
            u64::MAX
        } else {
            // Use the same monotonic clock as CLOCK_MONOTONIC. Round outward to
            // cover the partial PIT tick already elapsed when the syscall starts.
            ostd::arch::idt::timer_ticks().saturating_add((timeout_ms as u64).div_ceil(10) + 1)
        }
    });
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
    if ready > 0 || timeout_ms == 0 || ostd::arch::idt::timer_ticks() >= deadline {
        return SyscallAction::Continue(ready);
    }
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

fn read_fdset(ptr: u64, nbytes: usize) -> Result<[u8; 128], i64> {
    let mut set = [0u8; 128];
    if ptr != 0 && nbytes > 0 {
        if validate_user_buffer(ptr, nbytes, true).is_err() {
            return Err(-14);
        }
        if read_user_bytes(ptr, &mut set[..nbytes]).is_err() {
            return Err(-14);
        }
    }
    Ok(set)
}

fn do_select(nfds: u64, readfds: u64, writefds: u64, exceptfds: u64, timeout_ms: i64) -> i64 {
    if nfds > 1024 {
        return -22; // -EINVAL
    }
    let nbytes = ((nfds as usize).div_ceil(64) * 8).min(128);
    let orig_r = match read_fdset(readfds, nbytes) { Ok(s) => s, Err(e) => return e };
    let orig_w = match read_fdset(writefds, nbytes) { Ok(s) => s, Err(e) => return e };
    let orig_e = match read_fdset(exceptfds, nbytes) { Ok(s) => s, Err(e) => return e };

    let slot = ostd::scheduler::active_slot();
    let dl = deadline_from_ms(timeout_ms);
    loop {
        let mut out_r = [0u8; 128];
        let mut out_w = [0u8; 128];
        let mut out_e = [0u8; 128];
        let mut total_ready = 0i64;

        for fd in 0..(nfds as usize) {
            let want_r = readfds != 0 && ((orig_r[fd / 8] >> (fd % 8)) & 1) != 0;
            let want_w = writefds != 0 && ((orig_w[fd / 8] >> (fd % 8)) & 1) != 0;
            let want_e = exceptfds != 0 && ((orig_e[fd / 8] >> (fd % 8)) & 1) != 0;
            if !want_r && !want_w && !want_e {
                continue;
            }
            let ev = poll_fd_inner(slot, fd as i32, 0);
            if (ev & POLLNVAL) != 0 {
                return -9; // -EBADF
            }
            if want_r && (ev & (POLLIN | POLLHUP | POLLERR)) != 0 {
                out_r[fd / 8] |= 1u8 << (fd % 8);
                total_ready += 1;
            }
            if want_w && (ev & (POLLOUT | POLLERR)) != 0 {
                out_w[fd / 8] |= 1u8 << (fd % 8);
                total_ready += 1;
            }
            if want_e && (ev & (POLLPRI | POLLERR | POLLHUP)) != 0 {
                out_e[fd / 8] |= 1u8 << (fd % 8);
                total_ready += 1;
            }
        }

        if total_ready > 0 || timeout_ms == 0 || deadline_expired(dl) {
            if readfds != 0 && nbytes > 0 && write_user_bytes(readfds, &out_r[..nbytes]).is_err() {
                return -14;
            }
            if writefds != 0 && nbytes > 0 && write_user_bytes(writefds, &out_w[..nbytes]).is_err() {
                return -14;
            }
            if exceptfds != 0 && nbytes > 0 && write_user_bytes(exceptfds, &out_e[..nbytes]).is_err() {
                return -14;
            }
            return total_ready;
        }
        wait_loop_step();
    }
}

/// Linux `sys_select` (syscall 23): synchronous I/O multiplexing with `struct timeval`.
pub fn sys_select(nfds: u64, readfds: u64, writefds: u64, exceptfds: u64, timeout_ptr: u64) -> i64 {
    let timeout_ms = if timeout_ptr == 0 {
        -1i64
    } else {
        let mut tv = [0u8; 16];
        if read_user_bytes(timeout_ptr, &mut tv).is_err() {
            return -14;
        }
        let sec = i64::from_le_bytes([tv[0], tv[1], tv[2], tv[3], tv[4], tv[5], tv[6], tv[7]]);
        let usec = i64::from_le_bytes([tv[8], tv[9], tv[10], tv[11], tv[12], tv[13], tv[14], tv[15]]);
        if sec < 0 || usec < 0 {
            return -22;
        }
        sec.saturating_mul(1000).saturating_add((usec + 999) / 1000)
    };
    do_select(nfds, readfds, writefds, exceptfds, timeout_ms)
}

/// Linux `sys_pselect6` (syscall 270): decodes `struct timespec` timeout and runs `do_select`.
pub fn sys_pselect6(nfds: u64, readfds: u64, writefds: u64, exceptfds: u64, timeout_ptr: u64) -> i64 {
    let timeout_ms = if timeout_ptr == 0 {
        -1i64
    } else {
        let mut ts = [0u8; 16];
        if read_user_bytes(timeout_ptr, &mut ts).is_err() {
            return -14;
        }
        let sec = i64::from_le_bytes([ts[0], ts[1], ts[2], ts[3], ts[4], ts[5], ts[6], ts[7]]);
        let nsec = i64::from_le_bytes([ts[8], ts[9], ts[10], ts[11], ts[12], ts[13], ts[14], ts[15]]);
        if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
            return -22;
        }
        sec.saturating_mul(1000).saturating_add((nsec + 999_999) / 1_000_000)
    };
    do_select(nfds, readfds, writefds, exceptfds, timeout_ms)
}
