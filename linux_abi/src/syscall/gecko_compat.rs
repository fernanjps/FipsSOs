#![forbid(unsafe_code)]

//! GLib, GTK3, Fontconfig, SpiderMonkey, and Gecko/Firefox Linux syscall compatibility:
//! scheduling/priority queries, `fadvise64`, `mlock`/`munlock`, extended `prctl`, `inotify`,
//! and clean silent `-ENOSYS` fallbacks (`clone3`, `io_uring_setup`, `seccomp`, `landlock_*`, `statmount`).

use alloc::sync::Arc;
use core::sync::atomic::{AtomicI8, AtomicU32, AtomicU64, AtomicU8, Ordering};
use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::mm::{validate_user_buffer, USER_SPACE_LOW_BASE};

use crate::vfs::fd_table::{get_process_node, install_lowest_process_fd};
use crate::vfs::inotify::{InotifyFd, IN_CLOEXEC, IN_NONBLOCK};
use crate::vfs::VfsDeviceNode;

pub const SYS_GETPRIORITY: u64 = 140;
pub const SYS_SETPRIORITY: u64 = 141;
pub const SYS_SCHED_SETPARAM: u64 = 142;
pub const SYS_SCHED_GETPARAM: u64 = 143;
pub const SYS_SCHED_SETSCHEDULER: u64 = 144;
pub const SYS_SCHED_GETSCHEDULER: u64 = 145;
pub const SYS_SCHED_GET_PRIORITY_MAX: u64 = 146;
pub const SYS_SCHED_GET_PRIORITY_MIN: u64 = 147;
pub const SYS_MLOCK: u64 = 149;
pub const SYS_MUNLOCK: u64 = 150;
pub const SYS_MLOCKALL: u64 = 151;
pub const SYS_MUNLOCKALL: u64 = 152;
pub const SYS_SCHED_SETAFFINITY: u64 = 203;
pub const SYS_FADVISE64: u64 = 221;
pub const SYS_GET_MEMPOLICY: u64 = 239;
pub const SYS_WAITID: u64 = 247;
pub const SYS_IOPRIO_SET: u64 = 251;
pub const SYS_IOPRIO_GET: u64 = 252;
pub const SYS_INOTIFY_INIT: u64 = 253;
pub const SYS_INOTIFY_ADD_WATCH: u64 = 254;
pub const SYS_INOTIFY_RM_WATCH: u64 = 255;
pub const SYS_INOTIFY_INIT1: u64 = 294;
pub const SYS_PREADV: u64 = 295;
pub const SYS_PWRITEV: u64 = 296;
pub const SYS_SECCOMP: u64 = 317;
pub const SYS_MEMBARRIER: u64 = 324;
pub const SYS_MLOCK2: u64 = 325;
pub const SYS_PREADV2: u64 = 327;
pub const SYS_PWRITEV2: u64 = 328;
pub const SYS_IO_URING_SETUP: u64 = 425;
pub const SYS_CLONE3: u64 = 435;
pub const SYS_LANDLOCK_CREATE_RULESET: u64 = 444;
pub const SYS_LANDLOCK_ADD_RULE: u64 = 445;
pub const SYS_LANDLOCK_RESTRICT_SELF: u64 = 446;
pub const SYS_STATMOUNT: u64 = 457;
pub const SYS_LISTMOUNT: u64 = 458;

const USER_END: u64 = 0x0000_7FFF_FFFF_F000;
const DEFAULT_TIMERSLACK_NS: u64 = 50_000;
const MAX_SLOTS: usize = ostd::scheduler::MAX_PROCESS_SLOTS;

static SLOT_NICE: [AtomicI8; MAX_SLOTS] = [const { AtomicI8::new(0) }; MAX_SLOTS];
static SLOT_DUMPABLE: [AtomicU8; MAX_SLOTS] = [const { AtomicU8::new(1) }; MAX_SLOTS];
static SLOT_TIMERSLACK: [AtomicU64; MAX_SLOTS] =
    [const { AtomicU64::new(DEFAULT_TIMERSLACK_NS) }; MAX_SLOTS];
static SLOT_MEMBARRIER_REG: [AtomicU32; MAX_SLOTS] = [const { AtomicU32::new(0) }; MAX_SLOTS];

pub fn on_fork_slot_prctl(parent_slot: u64, child_slot: u64) {
    let pi = (parent_slot as usize).min(MAX_SLOTS - 1);
    let ci = (child_slot as usize).min(MAX_SLOTS - 1);
    SLOT_NICE[ci].store(SLOT_NICE[pi].load(Ordering::Acquire), Ordering::Release);
    SLOT_DUMPABLE[ci].store(SLOT_DUMPABLE[pi].load(Ordering::Acquire), Ordering::Release);
    SLOT_TIMERSLACK[ci].store(SLOT_TIMERSLACK[pi].load(Ordering::Acquire), Ordering::Release);
    SLOT_MEMBARRIER_REG[ci].store(SLOT_MEMBARRIER_REG[pi].load(Ordering::Acquire), Ordering::Release);
}

pub fn on_exit_slot_prctl(slot: u64) {
    let idx = (slot as usize).min(MAX_SLOTS - 1);
    SLOT_NICE[idx].store(0, Ordering::Release);
    SLOT_DUMPABLE[idx].store(1, Ordering::Release);
    SLOT_TIMERSLACK[idx].store(DEFAULT_TIMERSLACK_NS, Ordering::Release);
    SLOT_MEMBARRIER_REG[idx].store(0, Ordering::Release);
}

#[inline]
fn active_slot_idx() -> usize {
    (ostd::scheduler::active_slot() as usize).min(MAX_SLOTS - 1)
}

/// Linux `sys_fadvise64` (syscall 221): validates descriptor and advice, returning `0` on regular files.
pub fn sys_fadvise64(fd: u64, _offset: i64, len: i64, advice: u64) -> i64 {
    const POSIX_FADV_NOREUSE: u64 = 5;
    if advice > POSIX_FADV_NOREUSE || len < 0 {
        return -22; // -EINVAL
    }
    let Some(node) = get_process_node(ostd::scheduler::active_slot(), fd) else {
        return -9; // -EBADF
    };
    if node.pipe.is_some()
        || node.socket_id.is_some()
        || node.unix_sock_id.is_some()
        || node.eventfd.is_some()
        || node.timerfd.is_some()
        || node.signalfd.is_some()
        || node.inotify.is_some()
        || node.epoll_id.is_some()
    {
        return -29; // -ESPIPE
    }
    0
}

/// Linux `sys_mlock` (149), `sys_munlock` (150), and `sys_mlock2` (325).
pub fn sys_mlock_range(addr: u64, len: usize, flags: u64) -> i64 {
    const MLOCK_ONFAULT: u64 = 1;
    if (flags & !MLOCK_ONFAULT) != 0 {
        return -22; // -EINVAL
    }
    if len == 0 {
        return 0;
    }
    if addr < USER_SPACE_LOW_BASE
        || addr.checked_add(len as u64).is_none_or(|end| end > USER_END)
    {
        return -12; // -ENOMEM
    }
    0
}

/// Linux `sys_mlockall` (151) / `sys_munlockall` (152).
pub fn sys_mlockall(flags: u64) -> i64 {
    const MCL_CURRENT: u64 = 1;
    const MCL_FUTURE: u64 = 2;
    const MCL_ONFAULT: u64 = 4;
    if flags == 0 || (flags & !(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT)) != 0 {
        return -22; // -EINVAL
    }
    0
}

/// Linux `sys_getpriority` (140): returns `20 - nice` (`1..=40`, default `20` for nice 0).
pub fn sys_getpriority(which: u64, who: i64) -> i64 {
    if which > 2 || who < 0 {
        return -22; // -EINVAL
    }
    let nice = i64::from(SLOT_NICE[active_slot_idx()].load(Ordering::Acquire));
    20 - nice
}

/// Linux `sys_setpriority` (141): updates process nice value clamped to `-20..=19`.
pub fn sys_setpriority(which: u64, who: i64, prio: i64) -> i64 {
    if which > 2 || who < 0 {
        return -22; // -EINVAL
    }
    let clamped = prio.clamp(-20, 19) as i8;
    SLOT_NICE[active_slot_idx()].store(clamped, Ordering::Release);
    0
}

/// Linux `sys_sched_getparam` (143): writes `{ sched_priority: 0 }` for `SCHED_OTHER`.
pub fn sys_sched_getparam(pid: i64, param_ptr: u64) -> i64 {
    if pid < 0 || param_ptr == 0 {
        return -22; // -EINVAL
    }
    if validate_user_buffer(param_ptr, 4, true).is_err() {
        return -14; // -EFAULT
    }
    if write_user_bytes(param_ptr, &0i32.to_le_bytes()).is_err() {
        return -14;
    }
    0
}

/// Linux `sys_sched_setparam` (142): validates `sched_param` pointer and accepts `SCHED_OTHER`.
pub fn sys_sched_setparam(pid: i64, param_ptr: u64) -> i64 {
    if pid < 0 || param_ptr == 0 {
        return -22; // -EINVAL
    }
    let mut raw = [0u8; 4];
    if read_user_bytes(param_ptr, &mut raw).is_err() {
        return -14; // -EFAULT
    }
    0
}

/// Linux `sys_sched_getscheduler` (145): returns `SCHED_OTHER (0)`.
pub fn sys_sched_getscheduler(pid: i64) -> i64 {
    if pid < 0 {
        return -22; // -EINVAL
    }
    0
}

/// Linux `sys_sched_setscheduler` (144): validates policy + `sched_param` and returns `0`.
pub fn sys_sched_setscheduler(pid: i64, policy: i64, param_ptr: u64) -> i64 {
    const SCHED_RESET_ON_FORK: i64 = 0x4000_0000;
    if pid < 0 || param_ptr == 0 {
        return -22;
    }
    let base = policy & !SCHED_RESET_ON_FORK;
    if !matches!(base, 0 | 1 | 2 | 3 | 5) {
        return -22; // -EINVAL
    }
    let mut raw = [0u8; 4];
    if read_user_bytes(param_ptr, &mut raw).is_err() {
        return -14; // -EFAULT
    }
    0
}

/// Linux `sys_sched_get_priority_max` (146).
pub fn sys_sched_get_priority_max(policy: i64) -> i64 {
    match policy {
        1 | 2 => 99,     // SCHED_FIFO | SCHED_RR
        0 | 3 | 5 => 0,  // SCHED_OTHER | SCHED_BATCH | SCHED_IDLE
        _ => -22,        // -EINVAL
    }
}

/// Linux `sys_sched_get_priority_min` (147).
pub fn sys_sched_get_priority_min(policy: i64) -> i64 {
    match policy {
        1 | 2 => 1,      // SCHED_FIFO | SCHED_RR
        0 | 3 | 5 => 0,  // SCHED_OTHER | SCHED_BATCH | SCHED_IDLE
        _ => -22,        // -EINVAL
    }
}

/// Linux `sys_sched_setaffinity` (203): validates user CPU set mask and returns `0`.
pub fn sys_sched_setaffinity(pid: i64, cpusetsize: usize, mask_ptr: u64) -> i64 {
    if pid < 0 || cpusetsize == 0 {
        return -22;
    }
    if mask_ptr == 0 || validate_user_buffer(mask_ptr, cpusetsize.min(128), false).is_err() {
        return -14;
    }
    0
}

/// Extended Linux `sys_prctl` (157) for GLib/GTK3/SpiderMonkey/Gecko.
pub fn sys_prctl_ext(option: u64, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> i64 {
    const PR_SET_PDEATHSIG: u64 = 1;
    const PR_GET_PDEATHSIG: u64 = 2;
    const PR_GET_DUMPABLE: u64 = 3;
    const PR_SET_DUMPABLE: u64 = 4;
    const PR_GET_KEEPCAPS: u64 = 7;
    const PR_SET_KEEPCAPS: u64 = 8;
    const PR_SET_NAME: u64 = 15;
    const PR_GET_NAME: u64 = 16;
    const PR_GET_SECCOMP: u64 = 21;
    const PR_SET_SECCOMP: u64 = 22;
    const PR_CAPBSET_READ: u64 = 23;
    const PR_SET_TIMERSLACK: u64 = 29;
    const PR_GET_TIMERSLACK: u64 = 30;
    const PR_SET_NO_NEW_PRIVS: u64 = 38;
    const PR_GET_NO_NEW_PRIVS: u64 = 39;
    const PR_CAP_AMBIENT: u64 = 47;
    const PR_GET_SPECULATION_CTRL: u64 = 52;
    const PR_SET_SPECULATION_CTRL: u64 = 53;
    const PR_SET_VMA: u64 = 0x5356_4D41;
    const CAP_LAST_CAP: u64 = 40;

    let slot = ostd::scheduler::active_slot();
    let idx = active_slot_idx();
    match option {
        PR_SET_PDEATHSIG => {
            if arg2 > 64 { -22 } else { 0 }
        }
        PR_GET_PDEATHSIG => {
            if arg2 == 0 {
                return -14;
            }
            if write_user_bytes(arg2, &0i32.to_le_bytes()).is_err() {
                -14
            } else {
                0
            }
        }
        PR_GET_DUMPABLE => i64::from(SLOT_DUMPABLE[idx].load(Ordering::Acquire)),
        PR_SET_DUMPABLE => {
            if arg2 <= 1 {
                SLOT_DUMPABLE[idx].store(arg2 as u8, Ordering::Release);
                0
            } else {
                -22
            }
        }
        PR_GET_KEEPCAPS => crate::seccomp::ns::prctl_get_keepcaps(slot),
        PR_SET_KEEPCAPS => crate::seccomp::ns::prctl_set_keepcaps(slot, arg2),
        PR_GET_SECCOMP => crate::seccomp::prctl_get_seccomp(),
        PR_SET_SECCOMP => crate::seccomp::prctl_set_seccomp(arg2, arg3),
        PR_SET_NO_NEW_PRIVS => {
            if arg2 != 1 || arg3 != 0 || arg4 != 0 || arg5 != 0 {
                return -22; // -EINVAL
            }
            crate::seccomp::prctl_set_no_new_privs()
        }
        PR_GET_NO_NEW_PRIVS if arg2 | arg3 | arg4 | arg5 != 0 => -22,
        PR_GET_NO_NEW_PRIVS => crate::seccomp::prctl_get_no_new_privs(),
        PR_CAP_AMBIENT => match arg2 {
            1 | 3 | 4 => 0, // IS_SET / LOWER / CLEAR_ALL
            _ => -22,
        },
        PR_GET_SPECULATION_CTRL | PR_SET_SPECULATION_CTRL => 0,
        PR_CAPBSET_READ => {
            if arg2 > CAP_LAST_CAP {
                -22
            } else {
                1
            }
        }
        PR_SET_TIMERSLACK => {
            let ns = if arg2 == 0 { DEFAULT_TIMERSLACK_NS } else { arg2 };
            SLOT_TIMERSLACK[idx].store(ns, Ordering::Release);
            0
        }
        PR_GET_TIMERSLACK => SLOT_TIMERSLACK[idx].load(Ordering::Acquire) as i64,
        PR_SET_NAME => {
            if arg2 == 0 {
                return -14;
            }
            let mut raw = [0u8; 16];
            let mut len = 0usize;
            while len < 15 {
                let mut b = [0u8; 1];
                if read_user_bytes(arg2 + (len as u64), &mut b).is_err() {
                    return -14;
                }
                if b[0] == 0 {
                    break;
                }
                raw[len] = b[0];
                len += 1;
            }
            if let Ok(name) = core::str::from_utf8(&raw[..len]) {
                ostd::scheduler::set_slot_name(ostd::scheduler::active_slot(), name);
                0
            } else {
                -22
            }
        }
        PR_GET_NAME => {
            if arg2 == 0 {
                return -14;
            }
            let (slot_name, slot_len) =
                ostd::scheduler::slot_name_bytes(ostd::scheduler::active_slot());
            let mut buf = [0u8; 16];
            if slot_len > 0 {
                let n = slot_len.min(15);
                buf[..n].copy_from_slice(&slot_name[..n]);
            } else {
                let prog = super::get_active_program_name();
                let leaf = prog.rsplit('/').next().unwrap_or("fipsos");
                let bytes = leaf.as_bytes();
                let n = bytes.len().min(15);
                buf[..n].copy_from_slice(&bytes[..n]);
            }
            if write_user_bytes(arg2, &buf).is_err() {
                -14
            } else {
                0
            }
        }
        PR_SET_VMA => -22,
        _ => -22,
    }
}

/// Linux `sys_inotify_init` (253) / `sys_inotify_init1` (294).
pub fn sys_inotify_init1(flags: u64) -> i64 {
    if (flags & !(IN_NONBLOCK | IN_CLOEXEC)) != 0 {
        return -22; // -EINVAL
    }
    let slot = ostd::scheduler::active_slot();
    let mut node = VfsDeviceNode::new_console(0, "anon_inode:inotify");
    node.is_device = false;
    node.flags = 2 | (flags & (IN_NONBLOCK | IN_CLOEXEC));
    node.inotify = Some(Arc::new(InotifyFd::new()));
    install_lowest_process_fd(slot, node).map_or_else(|e| e, |fd| fd as i64)
}

/// Linux `sys_inotify_add_watch` (254).
pub fn sys_inotify_add_watch(fd: u64, pathname_ptr: u64, mask: u64) -> i64 {
    let Some(node) = get_process_node(ostd::scheduler::active_slot(), fd) else {
        return -9; // -EBADF
    };
    let Some(ref inotify) = node.inotify else {
        return -22; // -EINVAL
    };
    // IN_ALL_EVENTS, ONLYDIR, DONT_FOLLOW, EXCL_UNLINK, MASK_CREATE, MASK_ADD, ONESHOT.
    if mask & 0xfff == 0 || mask & !0xb700_0fff != 0 || mask & 0x3000_0000 == 0x3000_0000 {
        return -22;
    }
    if pathname_ptr == 0 { return -14; }
    let path = match super::fs_dir::read_user_cstr_path(pathname_ptr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let resolved = match super::try_resolve_path(&path) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if let Err(e) = super::stat_sys::query_stat_fields(-100, pathname_ptr, 0) {
        return e;
    }
    inotify
        .add_watch(resolved, mask as u32)
        .map_or_else(|e| e, i64::from)
}

/// Linux `sys_inotify_rm_watch` (255).
pub fn sys_inotify_rm_watch(fd: u64, wd: i32) -> i64 {
    let Some(node) = get_process_node(ostd::scheduler::active_slot(), fd) else {
        return -9; // -EBADF
    };
    let Some(ref inotify) = node.inotify else {
        return -22; // -EINVAL
    };
    inotify.rm_watch(wd).map_or_else(|e| e, |()| 0)
}

/// Linux `sys_ioprio_set` (syscall 251): validates scheduling scope and accepts standard I/O priority.
pub fn sys_ioprio_set(which: i32, who: i32, ioprio: i32) -> i64 {
    let valid = match ioprio >> 13 {
        0 => ioprio == 0,
        1 | 2 => (ioprio & 0x1fff) < 8,
        3 => true,
        _ => false,
    };
    if !(1..=3).contains(&which) || who < 0 || !valid {
        return -22; // -EINVAL
    }
    0
}

/// Linux `sys_ioprio_get` (syscall 252): returns default best-effort I/O priority (`IOPRIO_CLASS_BE`, level 4).
pub fn sys_ioprio_get(which: i32, who: i32) -> i64 {
    if !(1..=3).contains(&which) || who < 0 {
        return -22; // -EINVAL
    }
    (2 << 13) | 4
}

/// Linux `sys_membarrier` (syscall 324): process-wide and global SMP memory/core-serializing barriers.
pub fn sys_membarrier(cmd: i32, flags: u32, _cpu_id: i32) -> i64 {
    const CMD_QUERY: i32 = 0;
    const CMD_GLOBAL: i32 = 1 << 0;
    const CMD_GLOBAL_EXPEDITED: i32 = 1 << 1;
    const CMD_REG_GLOBAL_EXPEDITED: i32 = 1 << 2;
    const CMD_PRIV_EXPEDITED: i32 = 1 << 3;
    const CMD_REG_PRIV_EXPEDITED: i32 = 1 << 4;
    const CMD_PRIV_EXPEDITED_SYNC_CORE: i32 = 1 << 5;
    const CMD_REG_PRIV_EXPEDITED_SYNC_CORE: i32 = 1 << 6;
    const CMD_GET_REGISTRATIONS: i32 = 1 << 9;
    const SUPPORTED: i32 = CMD_GLOBAL
        | CMD_GLOBAL_EXPEDITED
        | CMD_REG_GLOBAL_EXPEDITED
        | CMD_PRIV_EXPEDITED
        | CMD_REG_PRIV_EXPEDITED
        | CMD_PRIV_EXPEDITED_SYNC_CORE
        | CMD_REG_PRIV_EXPEDITED_SYNC_CORE
        | CMD_GET_REGISTRATIONS;

    if flags != 0 {
        return -22; // -EINVAL
    }
    let idx = active_slot_idx();
    match cmd {
        CMD_QUERY => i64::from(SUPPORTED),
        CMD_GET_REGISTRATIONS => i64::from(SLOT_MEMBARRIER_REG[idx].load(Ordering::Acquire)),
        CMD_REG_GLOBAL_EXPEDITED | CMD_REG_PRIV_EXPEDITED | CMD_REG_PRIV_EXPEDITED_SYNC_CORE => {
            let bit = cmd as u32;
            let slots = ostd::scheduler::process_thread_slots(ostd::scheduler::active_pid());
            if slots.is_empty() {
                SLOT_MEMBARRIER_REG[idx].fetch_or(bit, Ordering::AcqRel);
            } else {
                for (s, _) in slots {
                    let si = (s as usize).min(MAX_SLOTS - 1);
                    SLOT_MEMBARRIER_REG[si].fetch_or(bit, Ordering::AcqRel);
                }
            }
            0
        }
        CMD_GLOBAL | CMD_GLOBAL_EXPEDITED => {
            ostd::mm::smp_membarrier(false);
            0
        }
        CMD_PRIV_EXPEDITED => {
            if (SLOT_MEMBARRIER_REG[idx].load(Ordering::Acquire) & (CMD_REG_PRIV_EXPEDITED as u32)) == 0 {
                return -1; // -EPERM
            }
            ostd::mm::smp_membarrier(true);
            0
        }
        CMD_PRIV_EXPEDITED_SYNC_CORE => {
            if (SLOT_MEMBARRIER_REG[idx].load(Ordering::Acquire)
                & (CMD_REG_PRIV_EXPEDITED_SYNC_CORE as u32))
                == 0
            {
                return -1; // -EPERM
            }
            ostd::mm::smp_membarrier(true);
            0
        }
        _ => -22, // -EINVAL
    }
}
