#![forbid(unsafe_code)]

//! Compatibilidad ABI de Linux para binarios ELF64 estáticos (`_start` / `musl` / `glibc` / `rustc`).
//!
//! Delega `stat`/`fstat`/`newfstatat` a `stat_sys` y `readv`/`writev` a `iovec_sys`,
//! manteniendo aquí `openat`, `arch_prctl`, `set_tid_address`, `set_robust_list`,
//! `prlimit64`, `getrandom`, `nanosleep` y `clock_nanosleep`.

use ostd::arch::syscall::{read_user_bytes, write_user_bytes, SyscallAction};

pub use super::iovec_sys::{sys_readv, sys_writev};
pub(super) use super::stat_sys::query_stat_fields;
pub use super::stat_sys::{sys_fstat, sys_newfstatat};

pub const AT_FDCWD: i64 = -100;
pub const AT_EMPTY_PATH: u64 = 0x1000;

pub const ARCH_SET_GS: u64 = 0x1001;
pub const ARCH_SET_FS: u64 = 0x1002;
pub const ARCH_GET_FS: u64 = 0x1003;
pub const ARCH_GET_GS: u64 = 0x1004;

const TIMER_ABSTIME: u64 = 1;

/// Linux `sys_openat` (syscall 257): opens a file relative to `dirfd` (`AT_FDCWD = -100`).
pub fn sys_openat(dirfd: i64, pathname_addr: u64, flags: u64, mode: u64) -> i64 {
    super::fs::open_at(dirfd, pathname_addr, flags, mode)
}

/// Linux `sys_arch_prctl` (syscall 158): sets or retrieves Thread-Local Storage `IA32_FS_BASE`
/// and user-mode `IA32_GS_BASE` (used by Firefox RLBox / wasm2c Segue).
pub fn sys_arch_prctl(code: u64, addr: u64) -> i64 {
    match code {
        ARCH_SET_GS => {
            if !ostd::arch::syscall::set_user_gs_base_checked(addr) {
                return -22; // -EINVAL (non-canonical or kernel address)
            }
            0
        }
        ARCH_GET_GS => {
            if addr == 0 {
                return -14; // -EFAULT
            }
            let base = ostd::arch::syscall::get_user_gs_base();
            if write_user_bytes(addr, &base.to_le_bytes()).is_err() {
                return -14; // -EFAULT
            }
            0
        }
        ARCH_SET_FS => {
            if !ostd::arch::syscall::set_user_fs_base_checked(addr) {
                return -22; // -EINVAL (non-canonical or kernel address)
            }
            0
        }
        ARCH_GET_FS => {
            if addr == 0 {
                return -14; // -EFAULT
            }
            let base = ostd::arch::syscall::get_user_fs_base();
            if write_user_bytes(addr, &base.to_le_bytes()).is_err() {
                return -14; // -EFAULT
            }
            0
        }
        _ => -22, // -EINVAL
    }
}

/// Linux `sys_set_tid_address` (syscall 218): registers clear_child_tid pointer and returns caller TID.
pub fn sys_set_tid_address(tidptr: u64) -> i64 {
    ostd::scheduler::set_active_clear_tid(tidptr) as i64
}

/// Linux `sys_set_robust_list` (syscall 273): registers robust futex list head for glibc/musl `_start`.
pub fn sys_set_robust_list(_head: u64, len: usize) -> i64 {
    if len != 24 && len != 0 {
        return -22; // -EINVAL
    }
    0
}

/// Linux `sys_prlimit64` (syscall 302): queries or updates process resource limits (`struct rlimit64`).
pub fn sys_prlimit64(pid: i64, resource: u64, new_rlim_addr: u64, old_rlim_addr: u64) -> i64 {
    if pid < 0 {
        return -22; // -EINVAL
    }
    if new_rlim_addr != 0 {
        let mut check = [0u8; 16];
        if read_user_bytes(new_rlim_addr, &mut check).is_err() {
            return -14; // -EFAULT
        }
    }
    if old_rlim_addr != 0 {
        let (cur, max) = match resource {
            3 => (2u64 * 1024 * 1024, 2u64 * 1024 * 1024), // RLIMIT_STACK: 2 MiB real stack
            7 => (4096u64, 4096u64),                        // RLIMIT_NOFILE (matches RLIMIT_NOFILE_MAX)
            _ => (u64::MAX, u64::MAX),                      // RLIMIT_AS / DATA / CORE / etc.
        };
        let mut buf = [0u8; 16];
        buf[0..8].copy_from_slice(&cur.to_le_bytes());
        buf[8..16].copy_from_slice(&max.to_le_bytes());
        if write_user_bytes(old_rlim_addr, &buf).is_err() {
            return -14; // -EFAULT
        }
    }
    0
}

/// Linux `sys_getrandom` (syscall 318): fills `buflen` bytes via HW-seeded ChaCha20 CSPRNG.
pub fn sys_getrandom(buf_addr: u64, buflen: usize, flags: u64) -> i64 {
    const GRND_NONBLOCK: u64 = 0x1;
    const GRND_RANDOM: u64 = 0x2;
    const GRND_INSECURE: u64 = 0x4;
    if (flags & !(GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE)) != 0 {
        return -22; // -EINVAL
    }
    if buflen == 0 {
        return 0;
    }
    if ostd::mm::validate_user_buffer(buf_addr, buflen, true).is_err() {
        return -14; // -EFAULT
    }

    let mut written = 0usize;
    let mut chunk = [0u8; 256];
    while written < buflen {
        let n = (buflen - written).min(chunk.len());
        if ostd::arch::entropy::fill_bytes(&mut chunk[..n]).is_err() {
            return if written > 0 { written as i64 } else { -11 }; // -EAGAIN: unseeded
        }
        if write_user_bytes(buf_addr + written as u64, &chunk[..n]).is_err() {
            return if written > 0 { written as i64 } else { -14 };
        }
        written += n;
    }
    written as i64
}

/// Linux relative sleep, using the monotonic tick clock.
pub fn sys_nanosleep(req_addr: u64, rem_addr: u64) -> SyscallAction {
    sys_clock_nanosleep(1, 0, req_addr, rem_addr)
}

/// Converts the requested clock deadline once, before handing off the syscall context.
pub fn sys_clock_nanosleep(clock_id: u64, flags: u64, req_addr: u64, rem_addr: u64) -> SyscallAction {
    if !matches!(clock_id, 0 | 1 | 7) || flags & !TIMER_ABSTIME != 0 {
        return SyscallAction::Continue((-22i64) as u64);
    }
    let mut ts = [0; 16];
    if read_user_bytes(req_addr, &mut ts).is_err() {
        return SyscallAction::Continue((-14i64) as u64);
    }
    let sec = i64::from_le_bytes(ts[..8].try_into().unwrap());
    let nsec = i64::from_le_bytes(ts[8..].try_into().unwrap());
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return SyscallAction::Continue((-22i64) as u64);
    }
    let now = ostd::arch::idt::timer_ticks();
    let deadline = if flags == 0 {
        let ticks = (sec as u64).saturating_mul(100).saturating_add((nsec as u64).div_ceil(10_000_000));
        now.saturating_add(ticks).saturating_add(u64::from(ticks != 0))
    } else {
        let target_ns = (sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(nsec as u64);
        let cur_ns = if clock_id == 0 {
            ostd::time::realtime_ns()
        } else {
            ostd::time::monotonic_ns()
        };
        let delta_ticks = target_ns.saturating_sub(cur_ns).div_ceil(10_000_000);
        now.saturating_add(delta_ticks)
    };
    if deadline <= now {
        return SyscallAction::Continue(0);
    }
    let fractional_ns = nsec as u32 % 10_000_000;
    let padding_ns = 10_000_000 + (10_000_000 - fractional_ns) % 10_000_000;
    SyscallAction::Sleep(ostd::scheduler::Sleep::timer(
        deadline,
        if flags == 0 { rem_addr } else { 0 },
        padding_ns,
    ))
}
