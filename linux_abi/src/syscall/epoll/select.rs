#![forbid(unsafe_code)]

use super::{poll_fd_inner, POLLNVAL, POLLIN, POLLPRI, POLLOUT, POLLHUP, POLLERR};
use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::mm::validate_user_buffer;

fn wait_loop_step() {
    ostd::arch::x86_64::input_events::poll_hardware();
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
        if ostd::scheduler::has_pending_caught_signal() {
            return -4; // -EINTR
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
        let norm_sec = sec.saturating_add(usec / 1_000_000);
        let norm_usec = usec % 1_000_000;
        norm_sec.saturating_mul(1000).saturating_add((norm_usec + 999) / 1000)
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
