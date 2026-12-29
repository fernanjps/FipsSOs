#![forbid(unsafe_code)]

//! PTY/TTY I/O, `termios`/`winsize` ioctls, and POSIX Session / Process Group syscalls.

use core::sync::atomic::{AtomicU64, Ordering};
use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::mm::validate_user_buffer;
use ostd::sync::SpinLock;

use crate::vfs::fd_table::{get_process_node, VfsDeviceNode};
use crate::vfs::pty;
use crate::vfs::pty_ldisc::{Termios, Winsize};
use super::fs::PIPE_RETRY_SENTINEL;

pub const TCGETS: u64 = 0x5401;
pub const TCSETS: u64 = 0x5402;
pub const TCSETSW: u64 = 0x5403;
pub const TCSETSF: u64 = 0x5404;
pub const TCGETS2: u64 = 0x802C_542A;
pub const TCSETS2: u64 = 0x402C_542B;
pub const TCSETSW2: u64 = 0x402C_542C;
pub const TCSETSF2: u64 = 0x402C_542D;
pub const TIOCSCTTY: u64 = 0x540E;
pub const TIOCGPGRP: u64 = 0x540F;
pub const TIOCSPGRP: u64 = 0x5410;
pub const TIOCGWINSZ: u64 = 0x5413;
pub const TIOCSWINSZ: u64 = 0x5414;
pub const FIONREAD: u64 = 0x541B;
pub const TIOCGPTN: u64 = 0x8004_5430;
pub const TIOCSPTLCK: u64 = 0x4004_5431;
pub const KDSETMODE: u64 = 0x4B3A;
pub const KDGETMODE: u64 = 0x4B3B;
pub const KDGKBMODE: u64 = 0x4B44;
pub const KDSKBMODE: u64 = 0x4B45;
pub const VT_GETSTATE: u64 = 0x5603;

const SIGWINCH: usize = 28;
const O_NONBLOCK: u64 = 0x800;

/// Original monotonic tick of a read, preserved across scheduler retries.
static READ_START: [AtomicU64; ostd::scheduler::MAX_PROCESS_SLOTS] =
    [const { AtomicU64::new(0) }; ostd::scheduler::MAX_PROCESS_SLOTS];

pub fn begin_read(start: u64) {
    let idx = ostd::scheduler::active_slot() as usize;
    if idx < READ_START.len() {
        READ_START[idx].store(start, Ordering::Release);
    }
}

/// Console TTY fallback state (when stdin/stdout/stderr are not redirected to a PTY).
static CONSOLE_TERMIOS: SpinLock<Termios> = SpinLock::new(Termios::default_console());
static CONSOLE_PGRP: AtomicU64 = AtomicU64::new(0);
static CONSOLE_KB_MODE: AtomicU64 = AtomicU64::new(3); // K_UNICODE

pub fn console_termios_snapshot() -> [u8; 36] {
    CONSOLE_TERMIOS.lock().to_bytes()
}

/// Handles `sys_read` when `proc_node` is a PTY master or slave descriptor.
pub fn try_pty_read(proc_node: &Option<VfsDeviceNode>, user_buf_vaddr: u64, len: usize) -> Option<isize> {
    let node = proc_node.as_ref()?;
    let ep = node.pty?;
    if len > 0 && ostd::mm::validate_user_range_bounds(user_buf_vaddr, len).is_err() {
        return Some(-14); // -EFAULT
    }
    let max_len = len.min(4096);
    if validate_user_buffer(user_buf_vaddr, max_len, true).is_err() {
        return Some(-14); // -EFAULT
    }
    let idx = ostd::scheduler::active_slot() as usize;
    let start = if idx < READ_START.len() {
        READ_START[idx].load(Ordering::Acquire)
    } else {
        0
    };
    let nonblock = node.status_flags() & O_NONBLOCK != 0;
    let mut kbuf = [0u8; 4096];
    Some(match pty::read_endpoint(ep, &mut kbuf[..max_len], nonblock, start) {
        Ok(n) => {
            if n > 0 {
                ostd::scheduler::wake_io_waiters();
                if write_user_bytes(user_buf_vaddr, &kbuf[..n]).is_err() { return Some(-14); }
            }
            n as isize
        }
        Err(-11) if !nonblock => PIPE_RETRY_SENTINEL,
        Err(e) => e as isize,
    })
}

/// Handles `sys_write` when `proc_node` is a PTY master or slave descriptor.
pub fn try_pty_write(proc_node: &Option<VfsDeviceNode>, user_buf_vaddr: u64, len: usize) -> Option<isize> {
    let node = proc_node.as_ref()?;
    let ep = node.pty?;
    if len > 0 && ostd::mm::validate_user_range_bounds(user_buf_vaddr, len).is_err() {
        return Some(-14); // -EFAULT
    }
    let mut written = 0usize;
    let mut kbuf = [0u8; 512];
    while written < len {
        let chunk = (len - written).min(kbuf.len());
        if read_user_bytes(user_buf_vaddr + (written as u64), &mut kbuf[..chunk]).is_err() {
            return Some(if written > 0 { written as isize } else { -14 });
        }
        match pty::write_endpoint(ep, &kbuf[..chunk]) {
            Ok((n, sig, (sid, fg_pgrp))) => {
                written += n;
                if let Some(signum) = sig {
                    if fg_pgrp > 0 {
                        let _ = ostd::scheduler::send_signal_pgrp(sid, fg_pgrp, signum as usize);
                    }
                }
                if n < chunk && sig.is_none() {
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
    let req = request & 0xFFFF_FFFF;
    let is_vt_req = matches!(req, KDSETMODE | KDGETMODE | KDGKBMODE | KDSKBMODE | VT_GETSTATE);
    let is_tty_req = is_vt_req
        || matches!(
            req,
            TCGETS
                | TCSETS
                | TCSETSW
                | TCSETSF
                | TCGETS2
                | TCSETS2
                | TCSETSW2
                | TCSETSF2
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
    let Some(node) = get_process_node(slot, fd) else {
        return Some(-9); // -EBADF
    };

    if let Some(ep) = node.pty {
        return Some(if is_vt_req { -25 } else { dispatch_pty_ioctl(ep, req, arg) });
    }
    if is_vt_req {
        let is_console = node.is_device && node.pipe.is_none()
            && (super::sandbox::is_console_fd(&node) || crate::vfs::ext2_io::is_virtual_tty(&node.path));
        return Some(if is_console { dispatch_vt_ioctl(req, arg) } else { -25 });
    }

    let is_console_tty = node.is_device
        && node.pipe.is_none()
        && !crate::vfs::ext2_io::is_virtual_byte_dev(&node.path)
        && (super::sandbox::is_console_fd(&node) || crate::vfs::ext2_io::is_virtual_tty(&node.path));
    if !is_console_tty {
        return Some(-25); // -ENOTTY
    }
    Some(dispatch_console_ioctl(req, arg))
}

fn dispatch_pty_ioctl(ep: pty::PtyEndpoint, request: u64, arg: u64) -> i64 {
    match request {
        TCGETS => {
            if arg == 0 { return -14; }
            match pty::get_termios(ep) {
                Ok(t) => if write_user_bytes(arg, &t.to_bytes()).is_err() { -14 } else { 0 },
                Err(e) => e,
            }
        }
        TCGETS2 => {
            if arg == 0 { return -14; }
            match pty::get_termios(ep) {
                Ok(t) => if write_user_bytes(arg, &t.to_bytes2()).is_err() { -14 } else { 0 },
                Err(e) => e,
            }
        }
        TCSETS | TCSETSW | TCSETSF => {
            if arg == 0 { return -14; }
            let mut raw = [0u8; 36];
            if read_user_bytes(arg, &mut raw).is_err() { return -14; }
            let mut next = Termios::from_bytes(&raw);
            if let Ok(cur) = pty::get_termios(ep) {
                next.c_ispeed = cur.c_ispeed;
                next.c_ospeed = cur.c_ospeed;
            }
            let res = pty::set_termios(ep, next, request == TCSETSF);
            if res.is_ok() {
                ostd::scheduler::wake_io_waiters();
            }
            res.map_or_else(|e| e, |()| 0)
        }
        TCSETS2 | TCSETSW2 | TCSETSF2 => {
            if arg == 0 { return -14; }
            let mut raw = [0u8; 44];
            if read_user_bytes(arg, &mut raw).is_err() { return -14; }
            let next = Termios::from_bytes2(&raw);
            let res = pty::set_termios(ep, next, request == TCSETSF2);
            if res.is_ok() {
                ostd::scheduler::wake_io_waiters();
            }
            res.map_or_else(|e| e, |()| 0)
        }
        TIOCGWINSZ => {
            if arg == 0 { return -14; }
            match pty::get_winsize(ep) {
                Ok(ws) => if write_user_bytes(arg, &ws.to_bytes()).is_err() { -14 } else { 0 },
                Err(e) => e,
            }
        }
        TIOCSWINSZ => {
            if arg == 0 { return -14; }
            let mut raw = [0u8; 8];
            if read_user_bytes(arg, &mut raw).is_err() { return -14; }
            let next = Winsize::from_bytes(&raw);
            if next.ws_row < 4 || next.ws_col < 16 { return -22; }
            match pty::set_winsize(ep, next) {
                Ok(Some((sid, fg_pgrp))) => {
                    let _ = ostd::scheduler::send_signal_pgrp(sid, fg_pgrp, SIGWINCH);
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
            pty::set_lock(ep, lock_val != 0).map_or_else(|e| e, |()| 0)
        }
        TIOCGPGRP => {
            if arg == 0 { return -14; }
            match pty::get_pgrp(ep) {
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
            let sid = ostd::scheduler::get_active_sid();
            if ostd::scheduler::send_signal_pgrp(sid, pgid as u64, 0).is_err() { return -1; }
            pty::set_pgrp(ep, sid, pgid as u64).map_or_else(|e| e, |()| 0)
        }
        TIOCSCTTY => {
            let sid = ostd::scheduler::get_active_sid();
            let pgid = ostd::scheduler::get_active_pgid();
            if sid != ostd::scheduler::active_pid() || ep.is_master { return -1; }
            if let Err(e) = pty::set_ctty(ep, sid, pgid) {
                return e;
            }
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
            let termios = CONSOLE_TERMIOS.lock().to_bytes();
            if write_user_bytes(arg, &termios).is_err() { -14 } else { 0 }
        }
        TCGETS2 => {
            if arg == 0 { return -14; }
            let termios = CONSOLE_TERMIOS.lock().to_bytes2();
            if write_user_bytes(arg, &termios).is_err() { -14 } else { 0 }
        }
        TCSETS | TCSETSW | TCSETSF => {
            if arg == 0 { return -14; }
            let mut requested = [0u8; 36];
            if read_user_bytes(arg, &mut requested).is_err() { return -14; }
            if request == TCSETSF {
                while ostd::arch::keyboard::try_pop_key_nonblocking().is_some() {}
            }
            let mut guard = CONSOLE_TERMIOS.lock();
            let mut next = Termios::from_bytes(&requested);
            next.c_ispeed = guard.c_ispeed;
            next.c_ospeed = guard.c_ospeed;
            *guard = next;
            0
        }
        TCSETS2 | TCSETSW2 | TCSETSF2 => {
            if arg == 0 { return -14; }
            let mut requested = [0u8; 44];
            if read_user_bytes(arg, &mut requested).is_err() { return -14; }
            if request == TCSETSF2 {
                while ostd::arch::keyboard::try_pop_key_nonblocking().is_some() {}
            }
            *CONSOLE_TERMIOS.lock() = Termios::from_bytes2(&requested);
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

fn dispatch_vt_ioctl(req: u64, arg: u64) -> i64 {
    match req {
        KDSETMODE => {
            if !matches!(arg, 0 | 1) {
                return -22; // -EINVAL
            }
            if let Err(e) = super::sandbox::check_raw_fb_sandbox() {
                return e;
            }
            if ostd::fb_console::set_vt_graphics_mode(arg == 1, ostd::scheduler::active_slot()) {
                0
            } else {
                -16 // -EBUSY
            }
        }
        KDGETMODE => {
            if arg == 0 { return -14; }
            let mode: i32 = if ostd::fb_console::is_vt_graphics_mode() { 1 } else { 0 };
            if write_user_bytes(arg, &mode.to_le_bytes()).is_err() { -14 } else { 0 }
        }
        KDGKBMODE => {
            if arg == 0 { return -14; }
            let kb = CONSOLE_KB_MODE.load(Ordering::Acquire) as i32;
            if write_user_bytes(arg, &kb.to_le_bytes()).is_err() { -14 } else { 0 }
        }
        KDSKBMODE => {
            if arg > 4 {
                return -22;
            }
            if let Err(e) = super::sandbox::check_raw_fb_sandbox() {
                return e;
            }
            CONSOLE_KB_MODE.store(arg, Ordering::Release);
            0
        }
        VT_GETSTATE => {
            if arg == 0 { return -14; }
            let mut st = [0u8; 6];
            st[0..2].copy_from_slice(&1u16.to_le_bytes()); // v_active = tty1
            st[4..6].copy_from_slice(&2u16.to_le_bytes()); // v_state = bit 1 active
            if write_user_bytes(arg, &st).is_err() { -14 } else { 0 }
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
