#![forbid(unsafe_code)]

//! Compatibilidad extendida musl libc / Alpine BusyBox (`statx`, `fchdir`, `umask`, PGID/SID,
//! `faccessat`, `mkdirat`, `prctl`, `utimensat`, y trazador `-ENOSYS` acotado por tasa).

use core::sync::atomic::{AtomicU64, Ordering};
use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::mm::validate_user_buffer;
use ostd::sync::SpinLock;

use crate::vfs::fd_table::get_process_node;
use super::{set_cwd, GLOBAL_VFS, TCGETS, TIOCGWINSZ};

pub const SYS_FLOCK: u64 = 73;
pub const SYS_FCHDIR: u64 = 81;
pub const SYS_CHOWN: u64 = 92;
pub const SYS_FCHOWN: u64 = 93;
pub const SYS_LCHOWN: u64 = 94;
pub const SYS_UMASK: u64 = 95;
pub const SYS_GETTIMEOFDAY: u64 = 96;
pub const SYS_GETRLIMIT: u64 = 97;
pub const SYS_SETUID: u64 = 105;
pub const SYS_SETGID: u64 = 106;
pub const SYS_SETPGID: u64 = 109;
pub const SYS_SETSID: u64 = 112;
pub const SYS_GETGROUPS: u64 = 115;
pub const SYS_GETRESUID: u64 = 118;
pub const SYS_GETRESGID: u64 = 120;
pub const SYS_GETPGID: u64 = 121;
pub const SYS_GETSID: u64 = 124;
pub const SYS_PRCTL: u64 = 157;
pub const SYS_FSETXATTR: u64 = 190;
pub const SYS_FGETXATTR: u64 = 193;
pub const SYS_FLISTXATTR: u64 = 196;
pub const SYS_MADVISE: u64 = 28;
pub const SYS_FCHOWNAT: u64 = 260;
pub const SYS_UTIMENSAT: u64 = 280;
pub const SYS_RENAMEAT2: u64 = 316;
pub const SYS_STATX: u64 = 332;
pub const SYS_FACCESSAT2: u64 = 439;

const MAX_ENOSYS_LOGS: u64 = 64;
static ENOSYS_LOG_COUNT: AtomicU64 = AtomicU64::new(0);
static SEEN_ENOSYS: SpinLock<[u64; 32]> = SpinLock::new([u64::MAX; 32]);
static SLOT_UMASKS: SpinLock<[u16; 32]> = SpinLock::new([0o022u16; 32]);
// Linux x86_64 kernel termios has 19 control characters (36 bytes total).
const fn raw_termios() -> [u8; 36] {
    let mut term = [0; 36];
    term[8] = 0x30; // CS8
    term[23] = 1; // VMIN
    term
}

static TTY_TERMIOS: SpinLock<[u8; 36]> = SpinLock::new(raw_termios());

pub(super) fn read_tty(addr: u64, len: usize) -> isize {
    let settings = *TTY_TERMIOS.lock();
    let mut bytes = [0u8; 128];
    let limit = len.min(bytes.len());
    if limit == 0 { return 0; }
    let mut n = 0;
    if settings[23] != 0 {
        bytes[0] = ostd::arch::keyboard::wait_for_input_event();
        n = 1;
    }
    while n < limit {
        let Some(ch) = ostd::arch::keyboard::try_pop_key_nonblocking() else { break; };
        bytes[n] = ch;
        n += 1;
    }
    if write_user_bytes(addr, &bytes[..n]).is_err() { return -14; }
    if settings[12] & 8 != 0 {
        ostd::arch::serial::write_bytes_atomic(&bytes[..n]);
        for &ch in &bytes[..n] {
            ostd::fb_print!("{}", ch as char);
        }
    }
    n as isize
}

static TTY_PGRP: AtomicU64 = AtomicU64::new(0);
static SLOT_PGIDS: SpinLock<[u64; 32]> = SpinLock::new([0u64; 32]);

/// Rate-limited, deduplicated serial tracer for unimplemented Linux syscalls returning `-ENOSYS`.
pub fn trace_enosys(syscall_num: u64, user_rip: u64) {
    let mut seen = SEEN_ENOSYS.lock();
    let already = seen.iter().any(|&x| x == syscall_num);
    if !already {
        if let Some(slot) = seen.iter_mut().find(|x| **x == u64::MAX) {
            *slot = syscall_num;
        }
    }
    drop(seen);

    if already {
        return;
    }
    let idx = ENOSYS_LOG_COUNT.fetch_add(1, Ordering::Relaxed);
    if idx < MAX_ENOSYS_LOGS {
        let pid = ostd::scheduler::active_pid();
        let proc_name = super::get_active_program_name();
        ostd::early_println!(
            "[ENOSYS] pid={} proc=\"{}\" nr={} rip={:#x}",
            pid,
            if proc_name.is_empty() { "?" } else { proc_name.as_str() },
            syscall_num,
            user_rip
        );
    }
}

pub fn active_pgid() -> u64 {
    let slot = ostd::scheduler::slot_fd_owner(ostd::scheduler::active_slot()) as usize;
    let recorded = if slot < 32 { SLOT_PGIDS.lock()[slot] } else { 0 };
    if recorded != 0 {
        recorded
    } else {
        ostd::scheduler::active_pid().max(1)
    }
}

pub fn sys_umask(mask: u64) -> i64 {
    let slot = ostd::scheduler::slot_fd_owner(ostd::scheduler::active_slot()) as usize;
    if slot >= 32 {
        return 0o022;
    }
    let mut tbl = SLOT_UMASKS.lock();
    let old = tbl[slot];
    tbl[slot] = (mask as u16) & 0o777;
    old as i64
}

pub fn sys_setpgid(pid: i64, pgid: i64) -> i64 {
    if pid < 0 || pgid < 0 {
        return -22; // -EINVAL
    }
    let cur_pid = ostd::scheduler::active_pid();
    let target_pgid = if pgid == 0 { cur_pid } else { pgid as u64 };
    let slot = ostd::scheduler::slot_fd_owner(ostd::scheduler::active_slot()) as usize;
    if (pid == 0 || pid as u64 == cur_pid) && slot < 32 {
        SLOT_PGIDS.lock()[slot] = target_pgid;
    }
    0
}

pub fn sys_getpgid(pid: i64) -> i64 {
    if pid < 0 {
        return -22;
    }
    if pid == 0 || pid as u64 == ostd::scheduler::active_pid() {
        return active_pgid() as i64;
    }
    pid
}

pub fn sys_setsid() -> i64 {
    let cur_pid = ostd::scheduler::active_pid().max(1);
    let slot = ostd::scheduler::slot_fd_owner(ostd::scheduler::active_slot()) as usize;
    if slot < 32 {
        SLOT_PGIDS.lock()[slot] = cur_pid;
    }
    cur_pid as i64
}

pub fn sys_fchdir(fd: u64) -> i64 {
    let slot = ostd::scheduler::active_slot();
    let Some(node) = get_process_node(slot, fd) else { return -9; };
    if !node.is_dir { return -20; }
    if let Err(e) = super::sandbox::check_read_fd_sandbox(&node) { return e; }
    let root = crate::vfs::get_process_root(slot);
    if !crate::container::inside_root(&root, &node.path) { return -13; }
    set_cwd(node.path);
    0
}

pub fn sys_getresuid(ruid_ptr: u64, euid_ptr: u64, suid_ptr: u64) -> i64 {
    for ptr in [ruid_ptr, euid_ptr, suid_ptr] {
        if ptr == 0 || write_user_bytes(ptr, &0u32.to_le_bytes()).is_err() {
            return -14; // -EFAULT
        }
    }
    0
}

pub fn sys_faccessat(dirfd: i64, path_addr: u64, _mode: u64, flags: u64) -> i64 {
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    let follow = (flags & AT_SYMLINK_NOFOLLOW) == 0;
    let resolved = match super::link_sys::resolve_at_dirfd_user(dirfd, path_addr, follow) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if let Err(e) = super::sandbox::check_read_path_sandbox(&resolved) { return e; }
    if crate::vfs::ext2_io::is_any_virtual_char_dev(&resolved) {
        return 0;
    }
    let exists = GLOBAL_VFS.lock().path_exists(&resolved);
    if exists { 0 } else { -2 }
}

pub fn sys_mkdirat(dirfd: i64, path_addr: u64, mode: u64) -> i64 {
    let resolved = match super::link_sys::resolve_at_dirfd_user(dirfd, path_addr, false) {
        Ok(p) => p,
        Err(e) => return e,
    };
    super::fs_dir::create_dir_resolved(&resolved, mode)
}

pub fn sys_statx(dirfd: i64, path_addr: u64, flags: u64, mask: u64, statx_ptr: u64) -> i64 {
    if flags & !0x7900 != 0 || flags & 0x6000 == 0x6000 || mask & 0x80000000 != 0 { return -22; }
    if statx_ptr == 0 || validate_user_buffer(statx_ptr, 256, true).is_err() {
        return -14; // -EFAULT
    }
    let meta = match super::compat::query_stat_fields(dirfd, path_addr, flags) {
        Ok(v) => v,
        Err(e) => return e,
    };

    let mut out = [0u8; 256];
    let blocks = (meta.size.max(0) as u64).div_ceil(512);
    out[0..4].copy_from_slice(&0x07FFu32.to_le_bytes()); // type, mode, links, uid/gid, times, inode, size, blocks
    out[4..8].copy_from_slice(&4096u32.to_le_bytes()); // stx_blksize
    out[16..20].copy_from_slice(&(meta.nlink.max(1) as u32).to_le_bytes()); // stx_nlink
    out[20..24].copy_from_slice(&meta.uid.to_le_bytes()); // stx_uid
    out[24..28].copy_from_slice(&meta.gid.to_le_bytes()); // stx_gid
    out[28..30].copy_from_slice(&(meta.mode as u16).to_le_bytes()); // stx_mode
    out[32..40].copy_from_slice(&meta.ino.max(1).to_le_bytes()); // stx_ino
    out[40..48].copy_from_slice(&(meta.size.max(0) as u64).to_le_bytes()); // stx_size
    out[48..56].copy_from_slice(&blocks.to_le_bytes()); // stx_blocks
    out[64..72].copy_from_slice(&(meta.atime as i64).to_le_bytes()); // stx_atime.tv_sec
    out[96..104].copy_from_slice(&(meta.ctime as i64).to_le_bytes()); // stx_ctime.tv_sec
    out[112..120].copy_from_slice(&(meta.mtime as i64).to_le_bytes()); // stx_mtime.tv_sec
    out[128..132].copy_from_slice(&((meta.rdev >> 8) as u32).to_le_bytes()); // stx_rdev_major
    out[132..136].copy_from_slice(&((meta.rdev & 0xff) as u32).to_le_bytes()); // stx_rdev_minor
    out[136..140].copy_from_slice(&0u32.to_le_bytes()); // stx_dev_major
    out[140..144].copy_from_slice(&1u32.to_le_bytes()); // stx_dev_minor

    if write_user_bytes(statx_ptr, &out).is_err() {
        -14
    } else {
        0
    }
}

pub fn sys_madvise(addr: u64, _len: usize, _advice: i32) -> i64 {
    if (addr & 0xFFF) != 0 || addr >= 0x0000_7FFF_FFFF_F000 {
        return -22;
    }
    0
}

pub fn sys_prctl(option: u64, arg2: u64) -> i64 {
    const PR_GET_DUMPABLE: u64 = 3;
    const PR_SET_NAME: u64 = 15;
    const PR_GET_NAME: u64 = 16;
    const PR_SET_NO_NEW_PRIVS: u64 = 38;
    match option {
        PR_GET_DUMPABLE => 1,
        PR_SET_NO_NEW_PRIVS => -95,
        PR_SET_NAME => {
            if let Ok(name) = super::fs_dir::read_user_cstr_path(arg2) {
                ostd::scheduler::set_slot_name(ostd::scheduler::active_slot(), &name);
                0
            } else {
                -14
            }
        }
        PR_GET_NAME => {
            if arg2 == 0 {
                return -14;
            }
            let pname = super::get_active_program_name();
            let leaf = pname.rsplit('/').next().unwrap_or("fipsos");
            let mut buf = [0u8; 16];
            let n = leaf.len().min(15);
            buf[..n].copy_from_slice(&leaf.as_bytes()[..n]);
            if write_user_bytes(arg2, &buf).is_err() { -14 } else { 0 }
        }
        _ => -22,
    }
}

fn parse_utimens_pair(times_ptr: u64) -> Result<(Option<u32>, Option<u32>), i64> {
    const UTIME_NOW: i64 = 0x3FFF_FFFF;
    const UTIME_OMIT: i64 = 0x3FFF_FFFE;
    let now = crate::ext2::superblock::ext2_now_secs();
    if times_ptr == 0 {
        return Ok((Some(now), Some(now)));
    }
    let mut ts = [0u8; 32];
    if read_user_bytes(times_ptr, &mut ts).is_err() {
        return Err(-14); // -EFAULT
    }
    let decode = |off: usize| -> Result<Option<u32>, i64> {
        let sec = i64::from_le_bytes(ts[off..off + 8].try_into().unwrap());
        let nsec = i64::from_le_bytes(ts[off + 8..off + 16].try_into().unwrap());
        if nsec == UTIME_OMIT {
            Ok(None)
        } else if nsec == UTIME_NOW {
            Ok(Some(now))
        } else if (0..1_000_000_000).contains(&nsec) {
            Ok(Some(sec.clamp(0, u32::MAX as i64) as u32))
        } else {
            Err(-22) // -EINVAL
        }
    };
    Ok((decode(0)?, decode(16)?))
}

const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_EMPTY_PATH: u64 = 0x1000;

fn metadata_fd_path(fd: u64) -> Result<alloc::string::String, i64> {
    get_process_node(ostd::scheduler::active_slot(), fd).map(|node| node.path).ok_or(-9)
}

fn metadata_at_path(dirfd: i64, path_addr: u64, flags: u64) -> Result<alloc::string::String, i64> {
    let raw = super::fs_dir::read_user_cstr_path(path_addr)?;
    if raw.is_empty() && flags & AT_EMPTY_PATH != 0 {
        if dirfd as i32 != -100 {
            return metadata_fd_path(dirfd as u64);
        }
        return Ok(super::get_cwd());
    }
    super::link_sys::resolve_at_path(dirfd, &raw, flags & AT_SYMLINK_NOFOLLOW == 0)
}

pub fn sys_utimensat(dirfd: i64, path_addr: u64, times_ptr: u64, flags: u64) -> i64 {
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 || (path_addr == 0 && flags != 0) {
        return -22;
    }
    let (atime, mtime) = match parse_utimens_pair(times_ptr) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let resolved = match if path_addr == 0 {
        metadata_fd_path(dirfd as u64)
    } else {
        metadata_at_path(dirfd, path_addr, flags)
    } {
        Ok(p) => p,
        Err(e) => return e,
    };
    if let Err(e) = super::sandbox::check_write_path_sandbox(&resolved) { return e; }
    if crate::ext2::split_ext2_path(&resolved).is_some() {
        return crate::ext2::utimens(&resolved, atime, mtime).map_or_else(|e| e, |()| 0);
    }
    if GLOBAL_VFS.lock().path_exists(&resolved) || crate::vfs::ext2_io::is_any_virtual_char_dev(&resolved) {
        0
    } else {
        -2
    }
}

pub fn sys_chown_at(dirfd: i64, path_addr: u64, uid: u32, gid: u32, flags: u64) -> i64 {
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 { return -22; }
    let resolved = match metadata_at_path(dirfd, path_addr, flags) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if let Err(e) = super::sandbox::check_write_path_sandbox(&resolved) { return e; }
    if crate::ext2::split_ext2_path(&resolved).is_some() {
        return crate::ext2::chown(&resolved, uid, gid).map_or_else(|e| e, |()| 0);
    }
    if GLOBAL_VFS.lock().path_exists(&resolved) { 0 } else { -2 }
}

pub fn sys_fchown(fd: u64, uid: u32, gid: u32) -> i64 {
    let path = match metadata_fd_path(fd) { Ok(path) => path, Err(e) => return e };
    if let Err(e) = super::sandbox::check_write_path_sandbox(&path) { return e; }
    if crate::ext2::split_ext2_path(&path).is_some() {
        return crate::ext2::chown(&path, uid, gid).map_or_else(|e| e, |()| 0);
    }
    0
}

/// Reads up to `len` bytes from a virtual byte character device (`/dev/null`, `/dev/zero`, `/dev/urandom`).
pub fn read_virtual_byte_dev_user(path: &str, user_buf_vaddr: u64, len: usize) -> isize {
    if validate_user_buffer(user_buf_vaddr, len, true).is_err() {
        return -14; // -EFAULT
    }
    if crate::vfs::ext2_io::is_virtual_null(path) {
        return 0;
    }
    let mut chunk = [0u8; 4096];
    let mut done = 0usize;
    while done < len {
        let step = (len - done).min(chunk.len());
        match crate::vfs::ext2_io::try_read_virtual_char_dev(path, &mut chunk[..step]) {
            Some(Ok(n)) => {
                if n > 0 && write_user_bytes(user_buf_vaddr + (done as u64), &chunk[..n]).is_err() {
                    return if done > 0 { done as isize } else { -14 };
                }
                done += n;
                if n < step {
                    break;
                }
            }
            Some(Err(e)) => return if done > 0 { done as isize } else { e as isize },
            None => return -9,
        }
    }
    done as isize
}

/// Handles POSIX TTY ioctl requests (`TCGETS`, `TIOCGWINSZ`, `TIOCGPGRP`, `TIOCSPGRP`, `TCSETS*`).
pub fn try_tty_ioctl(fd: u64, request: u64, arg: u64) -> Option<i64> {
    const TIOCGPGRP: u64 = 0x540F;
    const TIOCSPGRP: u64 = 0x5410;
    let is_tty_req = request == TCGETS
        || request == TIOCGWINSZ
        || request == TIOCGPGRP
        || request == TIOCSPGRP
        || (0x5402..=0x5404).contains(&request);
    if !is_tty_req {
        return None;
    }
    let slot = ostd::scheduler::active_slot();
    let check_tty = |n: &crate::vfs::VfsDeviceNode| {
        n.is_device
            && n.pipe.is_none()
            && !crate::vfs::ext2_io::is_virtual_byte_dev(&n.path)
            && (fd <= 2 || crate::vfs::ext2_io::is_virtual_tty(&n.path))
    };
    let is_tty = get_process_node(slot, fd)
        .map(|n| check_tty(&n))
        .unwrap_or_else(|| GLOBAL_VFS.lock().get_node(fd).map_or(false, check_tty));
    if !is_tty {
        return Some(-25); // -ENOTTY
    }
    match request {
        TCGETS => {
            if arg == 0 {
                return Some(-14); // -EFAULT
            }
            let termios = *TTY_TERMIOS.lock();
            Some(if write_user_bytes(arg, &termios).is_err() { -14 } else { 0 })
        }
        TIOCGWINSZ => {
            if arg == 0 {
                return Some(-14); // -EFAULT
            }
            let (cols, rows, width, height) = ostd::fb_console::terminal_size();
            let mut winsz = [0u8; 8];
            winsz[0..2].copy_from_slice(&rows.to_le_bytes());
            winsz[2..4].copy_from_slice(&cols.to_le_bytes());
            winsz[4..6].copy_from_slice(&width.to_le_bytes());
            winsz[6..8].copy_from_slice(&height.to_le_bytes());
            Some(if write_user_bytes(arg, &winsz).is_err() { -14 } else { 0 })
        }
        TIOCGPGRP => {
            if arg == 0 {
                return Some(-14); // -EFAULT
            }
            let pgid = (TTY_PGRP.load(Ordering::Acquire) as i32).to_le_bytes();
            Some(if write_user_bytes(arg, &pgid).is_err() { -14 } else { 0 })
        }
        TIOCSPGRP => {
            let mut buf = [0u8; 4];
            if arg == 0 || read_user_bytes(arg, &mut buf).is_err() {
                return Some(-14);
            }
            let pgid = i32::from_le_bytes(buf);
            if pgid <= 0 { return Some(-22); }
            TTY_PGRP.store(pgid as u64, Ordering::Release);
            Some(0)
        }
        _ => {
            let mut requested = [0u8; 36];
            if read_user_bytes(arg, &mut requested).is_err() { return Some(-14); }
            let mut supported = raw_termios();
            supported[12] = requested[12] & 8; // ECHO
            supported[23] = requested[23].min(1); // VMIN 0 or 1
            if requested != supported { return Some(-95); }
            if request == 0x5404 {
                while ostd::arch::keyboard::try_pop_key_nonblocking().is_some() {}
            }
            *TTY_TERMIOS.lock() = requested;
            Some(0)
        }
    }
}

/// Linux `sys_flock` (syscall 73): advisory file lock validation (`LOCK_SH/EX/UN/NB`) for `apk`.
pub fn sys_flock(fd: u64, operation: u64) -> i64 {
    let slot = ostd::scheduler::active_slot();
    if get_process_node(slot, fd).is_none() && GLOBAL_VFS.lock().get_node(fd).is_none() {
        return -9; // -EBADF
    }
    let op = operation & !4; // strip LOCK_NB (4)
    if !matches!(op, 1 | 2 | 8) {
        return -22; // -EINVAL
    }
    0
}

/// Linux `sys_gettimeofday` (syscall 96): fills `struct timeval { tv_sec, tv_usec }` from CMOS RTC.
pub fn sys_gettimeofday(tv_ptr: u64, tz_ptr: u64) -> i64 {
    if tv_ptr != 0 {
        let rtc = ostd::arch::x86_64::rtc_power::read_rtc();
        let secs = ostd::arch::x86_64::rtc_power::rtc_to_unix_timestamp(&rtc);
        let ticks = ostd::arch::idt::timer_ticks();
        let usec = (ticks % 100) * 10_000;
        let mut buf = [0u8; 16];
        buf[0..8].copy_from_slice(&secs.to_le_bytes());
        buf[8..16].copy_from_slice(&usec.to_le_bytes());
        if write_user_bytes(tv_ptr, &buf).is_err() {
            return -14; // -EFAULT
        }
    }
    if tz_ptr != 0 && write_user_bytes(tz_ptr, &[0u8; 8]).is_err() {
        return -14;
    }
    0
}
