#![forbid(unsafe_code)]

//! Linux `poll`, `ppoll`, `select`, and `pselect6` with NIC/input polling and temporary `sigmask`.

use super::{
    finish_poll, poll_deadline, poll_fd_inner, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT,
    POLLPRI,
};
use ostd::arch::syscall::{read_user_bytes, write_user_bytes, SyscallAction, TrapFrame};
use ostd::mm::validate_user_buffer;

pub(super) fn read_user_sigmask(sigmask_ptr: u64, sigsetsize: u64) -> Result<u64, i64> {
    if sigsetsize != 8 {
        return Err(-22); // -EINVAL
    }
    let mut raw = [0u8; 8];
    read_user_bytes(sigmask_ptr, &mut raw).map_err(|_| -14i64)?;
    Ok(u64::from_le_bytes(raw))
}

/// Linux `poll(2)`: drains NIC/input events, scans once, and parks cooperatively if none ready.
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
    ostd::arch::x86_64::input_events::poll_hardware();
    let _ = ostd::net::rx_dispatch::drain_nic_frames(8);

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

/// Linux `ppoll(2)`: converts timespec timeout and applies/restores temporary `sigmask` (`r10`/`r8`).
pub fn sys_ppoll(frame: &TrapFrame) -> SyscallAction {
    let timeout_ms = if frame.rdx == 0 {
        -1
    } else {
        let mut ts = [0u8; 16];
        if read_user_bytes(frame.rdx, &mut ts).is_err() {
            return SyscallAction::Continue((-14i64) as u64);
        }
        let sec = i64::from_le_bytes(ts[0..8].try_into().unwrap());
        let nsec = i64::from_le_bytes(ts[8..16].try_into().unwrap());
        if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
            return SyscallAction::Continue((-22i64) as u64);
        }
        sec.saturating_mul(1000)
            .saturating_add((nsec + 999_999) / 1_000_000)
    };

    let mut applied_mask = false;
    if frame.r10 != 0 {
        match read_user_sigmask(frame.r10, frame.r8) {
            Ok(mask) => {
                ostd::scheduler::enter_temp_sigmask(mask);
                applied_mask = true;
            }
            Err(errno) => return SyscallAction::Continue(errno as u64),
        }
    }

    let action = sys_poll(frame, timeout_ms);
    if applied_mask && matches!(action, SyscallAction::Continue(_)) {
        ostd::scheduler::restore_temp_sigmask();
    }
    action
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

fn scan_select(frame: &TrapFrame, deadline: u64) -> Result<Option<u64>, i64> {
    let (nfds, readfds, writefds, exceptfds) = (frame.rdi, frame.rsi, frame.rdx, frame.r10);
    if nfds > 1024 {
        return Err(-22); // -EINVAL
    }
    let nbytes = ((nfds as usize).div_ceil(64) * 8).min(128);
    let orig_r = read_fdset(readfds, nbytes)?;
    let orig_w = read_fdset(writefds, nbytes)?;
    let orig_e = read_fdset(exceptfds, nbytes)?;

    let slot = ostd::scheduler::active_slot();
    let mut out_r = [0u8; 128];
    let mut out_w = [0u8; 128];
    let mut out_e = [0u8; 128];
    let mut total_ready = 0u64;

    for fd in 0..(nfds as usize) {
        let want_r = readfds != 0 && ((orig_r[fd / 8] >> (fd % 8)) & 1) != 0;
        let want_w = writefds != 0 && ((orig_w[fd / 8] >> (fd % 8)) & 1) != 0;
        let want_e = exceptfds != 0 && ((orig_e[fd / 8] >> (fd % 8)) & 1) != 0;
        if !want_r && !want_w && !want_e {
            continue;
        }
        let ev = poll_fd_inner(slot, fd as i32, 0);
        if (ev & POLLNVAL) != 0 {
            return Err(-9); // -EBADF
        }
        if want_r && (ev & (POLLIN | POLLHUP | POLLERR)) != 0 {
            out_r[fd / 8] |= 1u8 << (fd % 8);
            total_ready += 1;
        }
        if want_w && (ev & (POLLOUT | POLLERR)) != 0 {
            out_w[fd / 8] |= 1u8 << (fd % 8);
            total_ready += 1;
        }
        if want_e && (ev & POLLPRI) != 0 {
            out_e[fd / 8] |= 1u8 << (fd % 8);
            total_ready += 1;
        }
    }

    if total_ready == 0 {
        if ostd::scheduler::has_pending_caught_signal()
            || ostd::scheduler::has_pending_fatal_signal()
        {
            return Err(-4); // -EINTR
        }
        if !ostd::time::tsc_expired(deadline) {
            return Ok(None);
        }
    }
    for (addr, output) in [(readfds, out_r), (writefds, out_w), (exceptfds, out_e)] {
        if addr != 0 && nbytes > 0 && write_user_bytes(addr, &output[..nbytes]).is_err() {
            return Err(-14);
        }
    }
    Ok(Some(total_ready))
}

fn select_deadline(frame: &TrapFrame, timespec: bool) -> Result<u64, i64> {
    if let Some(deadline) = ostd::scheduler::take_poll_deadline(frame) {
        return Ok(deadline);
    }
    if frame.r8 == 0 {
        return Ok(u64::MAX);
    }
    let mut raw = [0u8; 16];
    read_user_bytes(frame.r8, &mut raw).map_err(|_| -14i64)?;
    let sec = i64::from_le_bytes(raw[..8].try_into().unwrap());
    let fraction = i64::from_le_bytes(raw[8..].try_into().unwrap());
    if sec < 0 || fraction < 0 || (timespec && fraction >= 1_000_000_000) {
        return Err(-22);
    }
    let scale = if timespec { 1_000_000_000 } else { 1_000_000 };
    let duration = sec as u128 * scale + fraction as u128;
    let ticks = duration
        .saturating_mul(u128::from(ostd::time::tsc_hz()))
        .div_ceil(scale);
    let ticks = u64::try_from(ticks).unwrap_or(u64::MAX);
    Ok(ostd::time::read_tsc().saturating_add(ticks))
}

fn run_select(frame: &TrapFrame, timespec: bool) -> SyscallAction {
    let mut applied_mask = false;
    if timespec && frame.r9 != 0 {
        let mut sig_arg = [0u8; 16];
        if read_user_bytes(frame.r9, &mut sig_arg).is_err() {
            return SyscallAction::Continue((-14i64) as u64);
        }
        let ss_ptr = u64::from_le_bytes(sig_arg[0..8].try_into().unwrap());
        let ss_len = u64::from_le_bytes(sig_arg[8..16].try_into().unwrap());
        if ss_ptr != 0 {
            match read_user_sigmask(ss_ptr, ss_len) {
                Ok(mask) => {
                    ostd::scheduler::enter_temp_sigmask(mask);
                    applied_mask = true;
                }
                Err(errno) => return SyscallAction::Continue(errno as u64),
            }
        }
    }

    let deadline = match select_deadline(frame, timespec) {
        Ok(deadline) => deadline,
        Err(errno) => {
            if applied_mask {
                ostd::scheduler::restore_temp_sigmask();
            }
            return SyscallAction::Continue(errno as u64);
        }
    };
    let epoch = ostd::scheduler::io_wake_epoch();
    let timeval = if timespec { 0 } else { frame.r8 };
    ostd::arch::x86_64::input_events::poll_hardware();
    let _ = ostd::net::rx_dispatch::drain_nic_frames(8);

    let action = match scan_select(frame, deadline) {
        Ok(None) => {
            let next_probe = ostd::arch::idt::timer_ticks().saturating_add(1);
            SyscallAction::Sleep(ostd::scheduler::Sleep::retry_select(
                next_probe, epoch, deadline, timeval,
            ))
        }
        Ok(Some(count)) => {
            ostd::scheduler::write_select_timeval(timeval, deadline);
            SyscallAction::Continue(count)
        }
        Err(errno) => {
            if errno == -4 {
                ostd::scheduler::write_select_timeval(timeval, deadline);
            }
            SyscallAction::Continue(errno as u64)
        }
    };
    if applied_mask && matches!(action, SyscallAction::Continue(_)) {
        ostd::scheduler::restore_temp_sigmask();
    }
    action
}

/// Linux `select(2)` waits for descriptors and updates the caller's timeval.
pub fn sys_select(frame: &TrapFrame) -> SyscallAction {
    run_select(frame, false)
}

/// Linux `pselect6(2)` waits for descriptors with a timespec timeout and optional `sigmask`.
pub fn sys_pselect6(frame: &TrapFrame) -> SyscallAction {
    run_select(frame, true)
}
