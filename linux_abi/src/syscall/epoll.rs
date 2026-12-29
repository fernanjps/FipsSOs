#![forbid(unsafe_code)]

//! Multiplexación de E/S orientada a eventos (`epoll`, `poll`, `ppoll`, `select`, `pselect6`).
//!
//! Soporta disparadores Nivel-Triggered, Edge-Triggered (`EPOLLET` basado en `event_epoch`),
//! `EPOLLONESHOT`, rotación round-robin en `scan_epoll`, drenado NIC equivalente y máscara de
//! señales temporal en `epoll_pwait`/`ppoll`/`pselect6` (`L12-28`).

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use ostd::arch::syscall::{read_user_bytes, write_user_bytes, SyscallAction, TrapFrame};
use ostd::mm::validate_user_buffer;
use ostd::sync::SpinLock;

use crate::vfs::{get_process_node, install_lowest_process_fd, VfsDeviceNode};

mod readiness;
mod probe;
mod select;

use readiness::{
    active_epoll_id, fd_exists, poll_fd_checked, poll_fd_inner, WatchFile, WatchKey, WatchSource,
};
pub use select::{sys_poll, sys_ppoll, sys_pselect6, sys_select};

pub const POLLIN: u32 = 0x0001;
pub const POLLPRI: u32 = 0x0002;
pub const POLLOUT: u32 = 0x0004;
pub const POLLERR: u32 = 0x0008;
pub const POLLHUP: u32 = 0x0010;
pub const POLLNVAL: u32 = 0x0020;
pub const POLLRDHUP: u32 = 0x2000;

pub const EPOLLET: u32 = 1u32 << 31;
pub const EPOLLONESHOT: u32 = 1u32 << 30;
pub const EPOLL_CLOEXEC: u64 = 0x80000;

pub const EPOLL_CTL_ADD: u64 = 1;
pub const EPOLL_CTL_DEL: u64 = 2;
pub const EPOLL_CTL_MOD: u64 = 3;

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
    rr_cursor: usize,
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
        inst.entries
            .retain(|(_, _, source), _| *source != WatchSource::Socket(sid));
    }
}

/// Removes any remaining watches for `desc_id` across all `epoll` instances once no process holds it.
pub(crate) fn on_desc_possibly_closed(desc_id: u64) {
    if crate::vfs::any_process_holds_desc_id(desc_id) {
        return;
    }
    let mut instances = EPOLL_INSTANCES.lock();
    for inst in instances.values_mut() {
        inst.entries.retain(|&(_, wdesc, _), _| wdesc != desc_id);
    }
}

pub(super) fn close_epoll_node(eid: u64) {
    if !crate::vfs::any_process_holds_epoll(eid) {
        destroy_epoll_instance(eid);
    }
}

/// Linux `sys_epoll_create1` (syscall 291): creates an eventpoll descriptor at the lowest free FD.
pub fn sys_epoll_create1(flags: u64) -> i64 {
    if flags != 0 && flags != EPOLL_CLOEXEC {
        return -22; // -EINVAL
    }
    let eid = NEXT_EPOLL_ID.fetch_add(1, Ordering::Relaxed);
    EPOLL_INSTANCES.lock().insert(
        eid,
        EpollInstance {
            entries: BTreeMap::new(),
            rr_cursor: 0,
        },
    );
    let slot = ostd::scheduler::active_slot();
    let mut node = VfsDeviceNode::new_epoll(0, eid);
    if (flags & EPOLL_CLOEXEC) != 0 {
        node.flags |= 0x80000;
    }
    match install_lowest_process_fd(slot, node) {
        Ok(fd) => fd as i64,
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
    let owner_slot = ostd::scheduler::slot_fd_owner(slot);
    if !fd_exists(slot, epfd as i32) {
        return -9; // -EBADF
    }
    let Some(eid) = active_epoll_id(slot, epfd) else {
        return -22; // -EINVAL
    };
    if fd < 0 || !fd_exists(slot, fd) {
        return -9; // -EBADF
    }
    if fd as u64 == epfd {
        return -22; // -EINVAL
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
            u64::from_le_bytes([
                raw[4], raw[5], raw[6], raw[7], raw[8], raw[9], raw[10], raw[11],
            ]),
        )
    } else {
        (0, 0)
    };

    let Some(node) = get_process_node(slot, fd as u64) else {
        return -9;
    };
    if node.epoll_id == Some(eid) {
        return -22;
    }
    let desc_id = node.open_desc_id();
    let socket = node.socket_id;
    if socket.is_some_and(|sid| !crate::vfs::any_process_holds_socket(sid)) {
        return -9;
    }
    let (source, watch) = if let Some(event) = node.eventfd.as_ref() {
        (
            WatchSource::EventFd(Arc::as_ptr(event) as usize),
            Some(WatchFile::EventFd(Arc::downgrade(event))),
        )
    } else if let Some(timer) = node.timerfd.as_ref() {
        (
            WatchSource::TimerFd(Arc::as_ptr(timer) as usize),
            Some(WatchFile::TimerFd(Arc::downgrade(timer))),
        )
    } else if let Some(sigfd) = node.signalfd.as_ref() {
        (
            WatchSource::SignalFd(Arc::as_ptr(sigfd) as usize),
            Some(WatchFile::SignalFd(Arc::downgrade(sigfd))),
        )
    } else if let Some(inotify) = node.inotify.as_ref() {
        (
            WatchSource::Inotify(Arc::as_ptr(inotify) as usize),
            Some(WatchFile::Inotify(Arc::downgrade(inotify))),
        )
    } else if let Some(input) = node.input_file.as_ref() {
        (
            WatchSource::Input(Arc::as_ptr(input) as usize),
            Some(WatchFile::Input(Arc::downgrade(input))),
        )
    } else {
        (socket.map_or(WatchSource::Descriptor, WatchSource::Socket), None)
    };

    // Serialize registration with close/dup2. Never take the FD map under epoll.
    let tables = crate::vfs::PROCESS_FD_MAP.lock();
    let Some(table) = tables.get(&owner_slot) else {
        return -9;
    };
    if table.get(fd as u64).is_none_or(|n| n.open_desc_id() != desc_id)
        || table.get(epfd).and_then(|n| n.epoll_id) != Some(eid)
    {
        return -9;
    }
    let key = (fd, desc_id, source);
    let mut instances = EPOLL_INSTANCES.lock();
    let Some(inst) = instances.get_mut(&eid) else {
        return -9;
    };
    inst.entries
        .retain(|_, entry| entry.file.as_ref().is_none_or(WatchFile::is_open));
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
        _ => -22,
    }
}

/// Linux `sys_epoll_wait` (syscall 232).
pub fn sys_epoll_wait(frame: &TrapFrame) -> SyscallAction {
    run_epoll_wait(frame, false)
}

/// Linux `sys_epoll_pwait` (syscall 281): applies/restores temporary `sigmask` (`r8`/`r9`).
pub fn sys_epoll_pwait(frame: &TrapFrame) -> SyscallAction {
    run_epoll_wait(frame, true)
}

fn run_epoll_wait(frame: &TrapFrame, has_sigmask: bool) -> SyscallAction {
    finish_masked_wait(frame, || epoll_once(frame, has_sigmask))
}

// A replay can fail before even reading the mask. Always finalize on return.
// EINTR must first select the signal under the temporary mask. Its signal frame
// then owns the original mask until rt_sigreturn.
fn finish_masked_wait(frame: &TrapFrame, run: impl FnOnce() -> SyscallAction) -> SyscallAction {
    let action = run();
    if let SyscallAction::Continue(rc) = &action {
        let _ = ostd::scheduler::take_poll_deadline(frame);
        if *rc as i64 != -4 {
            ostd::scheduler::restore_temp_sigmask();
        }
    }
    action
}

fn epoll_once(frame: &TrapFrame, has_sigmask: bool) -> SyscallAction {
    if has_sigmask && frame.r8 != 0 {
        match select::read_user_sigmask(frame.r8, frame.r9) {
            Ok(mask) => {
                ostd::scheduler::enter_temp_sigmask(mask);
            }
            Err(errno) => return SyscallAction::Continue(errno as u64),
        }
    }
    let timeout = frame.r10 as i32 as i64;
    let deadline = poll_deadline(frame, timeout);
    let epoch = ostd::scheduler::io_wake_epoch();
    let (rc, earliest_timer_ns) = scan_epoll(frame.rdi, frame.rsi, frame.rdx as i32);
    if rc < 0 {
        SyscallAction::Continue(rc as u64)
    } else if rc == 0
        && earliest_timer_ns.is_some_and(|ns| ns <= ostd::time::monotonic_ns())
    {
        // A watched timerfd expired right during scan; re-scan immediately without sleeping.
        let (rc2, next) = scan_epoll(frame.rdi, frame.rsi, frame.rdx as i32);
        if rc2 < 0 {
            SyscallAction::Continue(rc2 as u64)
        } else {
            finish_poll_with_timer(rc2 as u64, timeout, deadline, epoch, next)
        }
    } else {
        finish_poll_with_timer(rc as u64, timeout, deadline, epoch, earliest_timer_ns)
    }
}

fn scan_epoll(epfd: u64, events_ptr: u64, maxevents: i32) -> (i64, Option<u64>) {
    if maxevents <= 0 || maxevents > 1024 {
        return (-22, None); // -EINVAL
    }
    let slot = ostd::scheduler::active_slot();
    if !fd_exists(slot, epfd as i32) {
        return (-9, None); // -EBADF
    }
    let Some(eid) = active_epoll_id(slot, epfd) else {
        return (-22, None); // -EINVAL
    };
    let out_bytes = (maxevents as usize) * 12;
    if events_ptr == 0 || validate_user_buffer(events_ptr, out_bytes, true).is_err() {
        return (-14, None); // -EFAULT
    }

    ostd::arch::x86_64::input_events::poll_hardware();
    ostd::net::poll_io_batch();

    let (mut snapshot, start_cursor) = {
        let mut instances = EPOLL_INSTANCES.lock();
        let Some(inst) = instances.get_mut(&eid) else {
            return (-9, None);
        };
        inst.entries
            .retain(|_, entry| entry.file.as_ref().is_none_or(WatchFile::is_open));
        let snap: Vec<_> = inst
            .entries
            .iter()
            .filter(|(_, entry)| entry.armed)
            .map(|(&key, entry)| (key, entry.revision, entry.events, entry.file.clone()))
            .collect();
        let cur = if snap.is_empty() {
            0
        } else {
            inst.rr_cursor % snap.len()
        };
        (snap, cur)
    };
    let snap_len = snapshot.len();
    if snap_len > 1 && start_cursor > 0 {
        snapshot.rotate_left(start_cursor);
    }

    let mut ready: Vec<(i32, u32, u64)> = Vec::new();
    let mut next_cursor = start_cursor;
    let mut earliest_timer_ns: Option<u64> = None;
    let mut needs_polling = false;
    for (index, (key @ (fd, desc_id, source), revision, snap_events, file_opt)) in
        snapshot.into_iter().enumerate()
    {
        needs_polling |= matches!(
            source,
            WatchSource::Descriptor | WatchSource::Socket(_) | WatchSource::Input(_)
        );
        // Probe all backends (including SignalFd -> SCHEDULER_LOCK) strictly OUTSIDE
        // EPOLL_INSTANCES so concurrent process exit cannot AB-BA deadlock on SMP.
        let probed_opt = if let Some(ref file) = file_opt {
            match file.readiness(slot) {
                Some(r) => {
                    if r.0 == 0 && (snap_events & POLLIN) != 0 {
                        if let Some(t_ns) = file.next_timer_deadline_ns() {
                            earliest_timer_ns =
                                Some(earliest_timer_ns.map_or(t_ns, |cur| cur.min(t_ns)));
                        }
                    }
                    Some(r)
                }
                None => None,
            }
        } else {
            match source {
                WatchSource::Descriptor => poll_fd_checked(slot, fd, Some(desc_id), 0),
                WatchSource::Socket(sid) => Some(ostd::net::socket_poll_readiness_cached(sid)),
                WatchSource::EventFd(_)
                | WatchSource::TimerFd(_)
                | WatchSource::SignalFd(_)
                | WatchSource::Inotify(_)
                | WatchSource::Input(_) => None,
            }
        };
        let mut instances = EPOLL_INSTANCES.lock();
        let Some(inst) = instances.get_mut(&eid) else { continue };
        let Some(entry) = inst.entries.get_mut(&key) else { continue };
        match probe::validate(revision, entry.revision, entry.armed, probed_opt.is_some()) {
            probe::Action::Ignore => continue,
            probe::Action::Remove => {
                inst.entries.remove(&key);
                continue;
            }
            probe::Action::Apply => {}
        }
        let Some((raw, epochs)) = probed_opt else { continue };
        let matched = if raw & POLLNVAL != 0 {
            POLLERR
        } else {
            raw & ((entry.events & 0x0FFF_FFFF) | POLLERR | POLLHUP)
        };
        let edge = entry.events & EPOLLET != 0;
        let changed = if epochs[0] != entry.event_epochs[0] {
            POLLIN | POLLRDHUP
        } else {
            0
        } | if epochs[1] != entry.event_epochs[1] {
            POLLOUT
        } else {
            0
        };
        let report = if edge {
            matched & (!entry.last_ready | changed)
        } else {
            matched
        };
        if report != 0 && ready.len() < maxevents as usize {
            next_cursor = (start_cursor + index + 1) % snap_len;
            ready.push((fd, matched, entry.data));
            entry.armed = entry.events & EPOLLONESHOT == 0;
            entry.last_ready = matched;
            entry.event_epochs = epochs;
            if edge {
                entry.revision = NEXT_REVISION.fetch_add(1, Ordering::Relaxed);
            }
        } else if edge && report == 0 && entry.last_ready & !matched != 0 {
            entry.last_ready &= matched;
            entry.revision = NEXT_REVISION.fetch_add(1, Ordering::Relaxed);
        }
    }

    if !ready.is_empty() && snap_len > 1 {
        if let Some(inst) = EPOLL_INSTANCES.lock().get_mut(&eid) {
            inst.rr_cursor = next_cursor;
        }
    }

    if !ready.is_empty() {
        for (idx, (_, ev, data)) in ready.iter().enumerate() {
            let mut raw = [0u8; 12];
            raw[0..4].copy_from_slice(&ev.to_le_bytes());
            raw[4..12].copy_from_slice(&data.to_le_bytes());
            if write_user_bytes(events_ptr + (idx as u64) * 12, &raw).is_err() {
                return (if idx > 0 { idx as i64 } else { -14 }, None);
            }
        }
        return (ready.len() as i64, None);
    }

    if needs_polling {
        let tick = ostd::time::monotonic_ns().saturating_add(10_000_000);
        earliest_timer_ns = Some(earliest_timer_ns.map_or(tick, |ns| ns.min(tick)));
    }
    (0, earliest_timer_ns)
}

pub(super) fn poll_deadline(frame: &TrapFrame, timeout_ms: i64) -> u64 {
    ostd::scheduler::take_poll_deadline(frame).unwrap_or_else(|| {
        if timeout_ms < 0 {
            u64::MAX
        } else {
            ostd::arch::idt::timer_ticks().saturating_add((timeout_ms as u64).div_ceil(10) + 1)
        }
    })
}

pub(super) fn finish_poll(ready: u64, timeout_ms: i64, deadline: u64, epoch: u64) -> SyscallAction {
    finish_poll_with_timer(ready, timeout_ms, deadline, epoch, None)
}

fn finish_poll_with_timer(
    ready: u64,
    timeout_ms: i64,
    deadline: u64,
    epoch: u64,
    earliest_timer_ns: Option<u64>,
) -> SyscallAction {
    if ready > 0 || timeout_ms == 0 || ostd::arch::idt::timer_ticks() >= deadline {
        return SyscallAction::Continue(ready);
    }
    if ostd::scheduler::has_pending_caught_signal() {
        return SyscallAction::Continue((-4i64) as u64);
    }
    let now_tick = ostd::arch::idt::timer_ticks();
    let mut next_probe = now_tick.saturating_add(1);
    if let Some(t_ns) = earliest_timer_ns {
        let rem_ns = t_ns.saturating_sub(ostd::time::monotonic_ns());
        let timer_tick = now_tick.saturating_add(rem_ns.div_ceil(10_000_000).max(1));
        next_probe = deadline.min(timer_tick);
    }
    SyscallAction::Sleep(ostd::scheduler::Sleep::retry_poll(next_probe, epoch, deadline))
}
