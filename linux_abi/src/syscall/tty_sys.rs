#![forbid(unsafe_code)]

//! PTY/TTY I/O, `termios`/`winsize` ioctls, and POSIX Session / Process Group syscalls.

use core::sync::atomic::{AtomicU64, Ordering};
use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::mm::validate_user_buffer;
use ostd::sync::SpinLock;

use crate::vfs::fd_table::{get_process_node, VfsDeviceNode};
use crate::vfs::pty;
use crate::vfs::pty_ldisc::{Termios, Winsize};
use super::fs::{reclaim_dead_process_fds, PIPE_RETRY_SENTINEL};
use super::GLOBAL_VFS;

pub const TCGETS: u64 = 0x5401;
pub const TCSETS: u64 = 0x5402;
pub const TCSETSW: u64 = 0x5403;
pub const TCSETSF: u64 = 0x5404;
pub const TIOCSCTTY: u64 = 0x540E;
pub const TIOCGPGRP: u64 = 0x540F;
pub const TIOCSPGRP: u64 = 0x5410;
pub const TIOCGWINSZ: u64 = 0x5413;
pub const TIOCSWINSZ: u64 = 0x5414;
pub const FIONREAD: u64 = 0x541B;
pub const TIOCGPTN: u64 = 0x8004_5430;
pub const TIOCSPTLCK: u64 = 0x4004_5431;

const SIGWINCH: usize = 28;
const O_NONBLOCK: u64 = 0x800;

/// Per-slot deadline for raw-mode `VTIME` reads (`0` = no active timer).
static VTIME_DEADLINES: [AtomicU64; 32] = [const { AtomicU64::new(0) }; 32];

/// Console TTY fallback state (when stdin/stdout/stderr are not redirected to a PTY).
const fn console_default_termios() -> [u8; 36] {
    let mut term = [0u8; 36];
    term[8] = 0x30; // CS8
    term[23] = 1;   // VMIN
    term
}

static CONSOLE_TERMIOS: SpinLock<[u8; 36]> = SpinLock::new(console_default_termios());
static CONSOLE_PGRP: AtomicU64 = AtomicU64::new(0);

pub fn console_termios_snapshot() -> [u8; 36] {
    *CONSOLE_TERMIOS.lock()
}

/// Handles `sys_read` when `proc_node` is a PTY master or slave descriptor.
pub fn try_pty_read(proc_node: &Option<VfsDeviceNode>, user_buf_vaddr: u64, len: usize) -> Option<isize> {
    let node = proc_node.as_ref()?;
    let ep = node.pty?;
    let max_len = len.min(4096);
    if validate_user_buffer(user_buf_vaddr, max_len, true).is_err() {
        return Some(-14); // -EFAULT
    }
    let slot = (ostd::scheduler::active_slot() as usize).min(31);
    let mut kbuf = [0u8; 4096];
    for pass in 0..2 {
        match pty::read_endpoint(ep, &mut kbuf[..max_len]) {
            Ok(n) => {
                VTIME_DEADLINES[slot].store(0, Ordering::Release);
                if n > 0 {
                    ostd::scheduler::wake_io_waiters();
                    if write_user_bytes(user_buf_vaddr, &kbuf[..n]).is_err() {
                        return Some(-14);
                    }
                }
                return Some(n as isize);
            }
            Err(-11) => {
                if (node.status_flags() & O_NONBLOCK) != 0 {
                    VTIME_DEADLINES[slot].store(0, Ordering::Release);
                    return Some(-11); // -EAGAIN
                }
                if pass == 0 {
                    reclaim_dead_process_fds();
                    continue;
                }
                if !ep.is_master {
                    let vtime_ticks = pty::raw_vtime_ticks(ep.id);
                    if vtime_ticks > 0 {
                        let now = ostd::arch::idt::timer_ticks();
                        let dl = VTIME_DEADLINES[slot].load(Ordering::Acquire);
                        if dl == 0 {
                            VTIME_DEADLINES[slot].store(now.saturating_add(vtime_ticks), Ordering::Release);
                        } else if now >= dl {
                            VTIME_DEADLINES[slot].store(0, Ordering::Release);
                            return Some(0);
                        }
                    }
                }
                return Some(PIPE_RETRY_SENTINEL);
            }
            Err(e) => {
                VTIME_DEADLINES[slot].store(0, Ordering::Release);
                return Some(e as isize);
            }
        }
    }
    Some(PIPE_RETRY_SENTINEL)
}

/// Handles `sys_write` when `proc_node` is a PTY master or slave descriptor.
pub fn try_pty_write(proc_node: &Option<VfsDeviceNode>, user_buf_vaddr: u64, len: usize) -> Option<isize> {
    let node = proc_node.as_ref()?;
    let ep = node.pty?;
    let mut written = 0usize;
    let mut kbuf = [0u8; 512];
    while written < len {
        let chunk = (len - written).min(kbuf.len());
        if read_user_bytes(user_buf_vaddr + (written as u64), &mut kbuf[..chunk]).is_err() {
            return Some(if written > 0 { written as isize } else { -14 });
        }
        match pty::write_endpoint(ep, &kbuf[..chunk]) {
            Ok((n, sig, fg_pgrp)) => {
                written += n;
                if let Some(signum) = sig {
                    if fg_pgrp > 0 {
                        let _ = ostd::scheduler::send_signal_pgrp(fg_pgrp, signum as usize);
                    }
                }
                if n < chunk {
                    break;
                }
            }
            Err(-11) => {
                if written > 0 {
                    break;
                }
                if (node.status_flags() & O_NONBLOCK) != 0 {
                    return Some(-11);
                }
                return Some(PIPE_RETRY_SENTINEL);
            }
            Err(e) => {
                if written > 0 {
                    break;
                }
                return Some(e as isize);
            }
        }
    }
    if written > 0 {
        ostd::scheduler::wake_io_waiters();
    }
    Some(written as isize)
}

/// Dispatches Linux x86_64 TTY/PTY ioctls for both PTY descriptors and the host console TTY.
pub fn try_tty_ioctl(fd: u64, request: u64, arg: u64) -> Option<i64> {
    let is_tty_req = matches!(
        request,
        TCGETS
            | TCSETS
            | TCSETSW
            | TCSETSF
            | TIOCSCTTY
            | TIOCGPGRP
            | TIOCSPGRP
            | TIOCGWINSZ
            | TIOCSWINSZ
            | FIONREAD
            | TIOCGPTN
            | TIOCSPTLCK
    );
    if !is_tty_req {
        return None;
    }

    let slot = ostd::scheduler::active_slot();
    let node_opt = get_process_node(slot, fd).or_else(|| GLOBAL_VFS.lock().get_node(fd).cloned());
    let Some(node) = node_opt else {
        return Some(-9); // -EBADF
    };

    if let Some(ep) = node.pty {
        return Some(dispatch_pty_ioctl(ep, request, arg));
    }

    let is_console_tty = node.is_device
        && node.pipe.is_none()
        && !crate::vfs::ext2_io::is_virtual_byte_dev(&node.path)
        && (fd <= 2 || crate::vfs::ext2_io::is_virtual_tty(&node.path));
    if !is_console_tty {
        return Some(-25); // -ENOTTY
    }
    Some(dispatch_console_ioctl(request, arg))
}

fn dispatch_pty_ioctl(ep: pty::PtyEndpoint, request: u64, arg: u64) -> i64 {
    match request {
        TCGETS => {
            if arg == 0 { return -14; }
            match pty::get_termios(ep.id) {
                Ok(t) => if write_user_bytes(arg, &t.to_bytes()).is_err() { -14 } else { 0 },
                Err(e) => e,
            }
        }
        TCSETS | TCSETSW | TCSETSF => {
            if arg == 0 { return -14; }
            let mut raw = [0u8; 36];
            if read_user_bytes(arg, &mut raw).is_err() { return -14; }
            let next = Termios::from_bytes(&raw);
            let res = pty::set_termios(ep.id, next, request == TCSETSF);
            if res.is_ok() {
                ostd::scheduler::wake_io_waiters();
            }
            res.map_or_else(|e| e, |()| 0)
        }
        TIOCGWINSZ => {
            if arg == 0 { return -14; }
            match pty::get_winsize(ep.id) {
                Ok(ws) => if write_user_bytes(arg, &ws.to_bytes()).is_err() { -14 } else { 0 },
                Err(e) => e,
            }
        }
        TIOCSWINSZ => {
            if arg == 0 { return -14; }
            let mut raw = [0u8; 8];
            if read_user_bytes(arg, &mut raw).is_err() { return -14; }
            let next = Winsize::from_bytes(&raw);
            match pty::set_winsize(ep.id, next) {
                Ok(Some(fg_pgrp)) => {
                    let _ = ostd::scheduler::send_signal_pgrp(fg_pgrp, SIGWINCH);
                    0
                }
                Ok(None) => 0,
                Err(e) => e,
            }
        }
        TIOCGPTN => {
            if !ep.is_master { return -25; }
            if arg == 0 { return -14; }
            let idx = ep.id as u32;
            if write_user_bytes(arg, &idx.to_le_bytes()).is_err() { -14 } else { 0 }
        }
        TIOCSPTLCK => {
            if !ep.is_master { return -25; }
            if arg == 0 { return -14; }
            let mut raw = [0u8; 4];
            if read_user_bytes(arg, &mut raw).is_err() { return -14; }
            let lock_val = i32::from_le_bytes(raw);
            pty::set_lock(ep.id, lock_val != 0).map_or_else(|e| e, |()| 0)
        }
        TIOCGPGRP => {
            if arg == 0 { return -14; }
            match pty::get_pgrp(ep.id) {
                Ok(pgid) => if write_user_bytes(arg, &(pgid as i32).to_le_bytes()).is_err() { -14 } else { 0 },
                Err(e) => e,
            }
        }
        TIOCSPGRP => {
            if arg == 0 { return -14; }
            let mut raw = [0u8; 4];
            if read_user_bytes(arg, &mut raw).is_err() { return -14; }
            let pgid = i32::from_le_bytes(raw);
            if pgid <= 0 { return -22; }
            pty::set_pgrp(ep.id, pgid as u64).map_or_else(|e| e, |()| 0)
        }
        TIOCSCTTY => {
            let sid = ostd::scheduler::get_active_sid();
            let pgid = ostd::scheduler::get_active_pgid();
            if let Err(e) = pty::set_ctty(ep.id, sid, pgid) {
                return e;
            }
            ostd::scheduler::set_active_ctty(ep.id as i16);
            0
        }
        FIONREAD => {
            if arg == 0 { return -14; }
            match pty::fionread(ep) {
                Ok(avail) => if write_user_bytes(arg, &(avail as i32).to_le_bytes()).is_err() { -14 } else { 0 },
                Err(e) => e,
            }
        }
        _ => -25,
    }
}

fn dispatch_console_ioctl(request: u64, arg: u64) -> i64 {
    match request {
        TCGETS => {
            if arg == 0 { return -14; }
            let termios = *CONSOLE_TERMIOS.lock();
            if write_user_bytes(arg, &termios).is_err() { -14 } else { 0 }
        }
        TCSETS | TCSETSW | TCSETSF => {
            if arg == 0 { return -14; }
            let mut requested = [0u8; 36];
            if read_user_bytes(arg, &mut requested).is_err() { return -14; }
            if request == TCSETSF {
                while ostd::arch::keyboard::try_pop_key_nonblocking().is_some() {}
            }
            *CONSOLE_TERMIOS.lock() = requested;
            0
        }
        TIOCGWINSZ => {
            if arg == 0 { return -14; }
            let (cols, rows, width, height) = ostd::fb_console::terminal_size();
            let ws = Winsize { ws_row: rows, ws_col: cols, ws_xpixel: width, ws_ypixel: height };
            if write_user_bytes(arg, &ws.to_bytes()).is_err() { -14 } else { 0 }
        }
        TIOCSWINSZ => {
            if arg == 0 { return -14; }
            let mut raw = [0u8; 8];
            if read_user_bytes(arg, &mut raw).is_err() { return -14; }
            0
        }
        TIOCGPGRP => {
            if arg == 0 { return -14; }
            let stored = CONSOLE_PGRP.load(Ordering::Acquire);
            let pgid = if stored != 0 { stored } else { ostd::scheduler::get_active_pgid() };
            if write_user_bytes(arg, &(pgid as i32).to_le_bytes()).is_err() { -14 } else { 0 }
        }
        TIOCSPGRP => {
            if arg == 0 { return -14; }
            let mut raw = [0u8; 4];
            if read_user_bytes(arg, &mut raw).is_err() { return -14; }
            let pgid = i32::from_le_bytes(raw);
            if pgid <= 0 { return -22; }
            CONSOLE_PGRP.store(pgid as u64, Ordering::Release);
            0
        }
        TIOCSCTTY => 0,
        FIONREAD => {
            if arg == 0 { return -14; }
            let avail: i32 = if ostd::arch::x86_64::keyboard::has_pending_key() { 1 } else { 0 };
            if write_user_bytes(arg, &avail.to_le_bytes()).is_err() { -14 } else { 0 }
        }
        _ => -25,
    }
}

/// Linux `sys_setsid` (syscall 112).
pub fn sys_setsid() -> i64 {
    match ostd::scheduler::create_new_session() {
        Ok(sid) => sid as i64,
        Err(e) => e,
    }
}

/// Linux `sys_setpgid` (syscall 109).
pub fn sys_setpgid(pid: i64, pgid: i64) -> i64 {
    if pid < 0 || pgid < 0 {
        return -22; // -EINVAL
    }
    match ostd::scheduler::set_process_pgid(pid as u64, pgid as u64) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// Linux `sys_getpgid` (syscall 121).
pub fn sys_getpgid(pid: i64) -> i64 {
    if pid < 0 {
        return -22;
    }
    match ostd::scheduler::get_process_pgid(pid as u64) {
        Ok(pgid) => pgid as i64,
        Err(e) => e,
    }
}

/// Linux `sys_getpgrp` (syscall 111).
pub fn sys_getpgrp() -> i64 {
    ostd::scheduler::get_active_pgid() as i64
}

/// Linux `sys_getsid` (syscall 124).
pub fn sys_getsid(pid: i64) -> i64 {
    if pid < 0 {
        return -22;
    }
    match ostd::scheduler::get_process_sid(pid as u64) {
        Ok(sid) => sid as i64,
        Err(e) => e,
    }
}
