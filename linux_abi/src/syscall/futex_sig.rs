#![forbid(unsafe_code)]

//! Linux `x86_64` Futex (`SYS_FUTEX`), Real Signal Delivery (`rt_sigaction`/`rt_sigreturn`/
//! `rt_sigprocmask`/`rt_sigpending`/`rt_sigsuspend`/`sigaltstack`), Thread Identity
//! (`gettid`/`tkill`/`tgkill`), and CPU Topology (`getcpu`) Syscalls.

use ostd::arch::fpu::FpuState;
use ostd::arch::syscall::{
    get_user_fs_base, read_user_bytes, write_user_bytes, SyscallAction, TrapFrame, UserCpuContext,
};
use ostd::scheduler::{
    futex_prepare_wait, futex_requeue, futex_wake, get_pending_signals_for_slot,
    get_sigaction_spec, get_sigprocmask_for_slot, send_signal_tid, set_sigaction_spec,
    set_sigprocmask_for_slot, sigaltstack_for_slot, SigActionSpec, SignalAltStack,
    FUTEX_BITSET_MATCH_ANY, FUTEX_CMP_REQUEUE, FUTEX_REQUEUE, FUTEX_WAIT, FUTEX_WAIT_BITSET,
    FUTEX_WAKE, FUTEX_WAKE_BITSET, FutexWord, MAX_SIGNALS,
};

const LINUX_SIGSET_BYTES: u64 = 8;

/// Converts a user `struct timespec` into an absolute monotonic nanosecond deadline (`ostd::time::monotonic_ns()`).
fn parse_futex_timeout_ns(timeout_ptr: u64, absolute: bool, realtime: bool) -> Result<Option<u64>, i64> {
    if timeout_ptr == 0 {
        return Ok(None);
    }
    let mut ts = [0u8; 16];
    if read_user_bytes(timeout_ptr, &mut ts).is_err() {
        return Err(-14); // -EFAULT
    }
    let sec = i64::from_le_bytes(ts[0..8].try_into().unwrap());
    let nsec = i64::from_le_bytes(ts[8..16].try_into().unwrap());
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return Err(-22); // -EINVAL
    }
    let ts_ns = (sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(nsec as u64);
    let now_mono = ostd::time::monotonic_ns();
    if realtime {
        let now_wall = ostd::time::realtime_ns();
        let deadline = if absolute {
            now_mono.saturating_add(ts_ns.saturating_sub(now_wall))
        } else {
            now_mono.saturating_add(ts_ns)
        };
        return Ok(Some(deadline));
    }
    Ok(Some(if absolute { ts_ns } else { now_mono.saturating_add(ts_ns) }))
}

/// Linux `sys_futex` (syscall 202): supports `WAIT`, `WAKE`, `REQUEUE`, `CMP_REQUEUE`, `WAIT_BITSET`, `WAKE_BITSET`.
pub fn sys_futex(
    uaddr: u64,
    op: u64,
    val: u32,
    timeout_or_val2: u64,
    uaddr2: u64,
    val3: u32,
    frame: &TrapFrame,
) -> SyscallAction {
    const PRIVATE: u64 = 128;
    const CLOCK_REALTIME: u64 = 256;
    let cmd = op & 0x7F;
    let private = op & PRIVATE != 0;
    let realtime = op & CLOCK_REALTIME != 0;
    if op & !(0x7f | PRIVATE | CLOCK_REALTIME) != 0 || (realtime && cmd != FUTEX_WAIT_BITSET) {
        return SyscallAction::Continue((-38i64) as u64);
    }

    match cmd {
        FUTEX_WAIT | FUTEX_WAIT_BITSET => {
            let bitset = if cmd == FUTEX_WAIT_BITSET { val3 } else { FUTEX_BITSET_MATCH_ANY };
            let deadline_ns =
                match parse_futex_timeout_ns(timeout_or_val2, cmd == FUTEX_WAIT_BITSET, realtime) {
                    Ok(d) => d,
                    Err(e) => return SyscallAction::Continue(e as u64),
                };
            let mut fpu = FpuState::new();
            fpu.save();
            let ctx = UserCpuContext::from_syscall_trap(frame, &fpu, get_user_fs_base());
            match futex_prepare_wait(
                uaddr,
                private,
                val,
                bitset,
                deadline_ns,
                ostd::scheduler::active_slot(),
                &ctx,
            ) {
                Ok(()) => SyscallAction::YieldOrBlock { mark_blocked: true },
                Err(e) => SyscallAction::Continue(e as u64),
            }
        }
        FUTEX_WAKE | FUTEX_WAKE_BITSET => {
            let bitset = if cmd == FUTEX_WAKE_BITSET { val3 } else { FUTEX_BITSET_MATCH_ANY };
            if bitset == 0 {
                return SyscallAction::Continue((-22i64) as u64);
            }
            match FutexWord::lookup(uaddr, private) {
                Ok(word) => SyscallAction::Continue(futex_wake(&word, val, bitset).map_or_else(|e| e as u64, |n| n as u64)),
                Err(err) => SyscallAction::Continue(err as u64),
            }
        }
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
            let cmp = if cmd == FUTEX_CMP_REQUEUE { Some(val3) } else { None };
            match futex_requeue(uaddr, val, uaddr2, timeout_or_val2 as u32, cmp, private) {
                Ok(n) => SyscallAction::Continue(n as u64),
                Err(e) => SyscallAction::Continue(e as u64),
            }
        }
        _ => SyscallAction::Continue((-38i64) as u64), // -ENOSYS
    }
}

/// Linux `sys_rt_sigaction` (syscall 13): stores/inspects full 32-byte `kernel_sigaction` for signals `1..=64`.
pub fn sys_rt_sigaction(signum: u64, act_ptr: u64, oldact_ptr: u64, sigsetsize: u64) -> i64 {
    if sigsetsize != LINUX_SIGSET_BYTES {
        return -22; // -EINVAL
    }
    if signum == 0 || signum > MAX_SIGNALS as u64 || signum == 9 || signum == 19 {
        return -22; // -EINVAL
    }
    let (active_pid, _) = ostd::scheduler::active_pid_and_tid();
    if oldact_ptr != 0 {
        let old = get_sigaction_spec(active_pid, signum as usize);
        let mut oldact = [0u8; 32];
        oldact[0..8].copy_from_slice(&old.handler.to_le_bytes());
        oldact[8..16].copy_from_slice(&old.flags.to_le_bytes());
        oldact[16..24].copy_from_slice(&old.restorer.to_le_bytes());
        oldact[24..32].copy_from_slice(&old.mask.to_le_bytes());
        if write_user_bytes(oldact_ptr, &oldact).is_err() {
            return -14; // -EFAULT
        }
    }
    if act_ptr != 0 {
        let mut act32 = [0u8; 32];
        if read_user_bytes(act_ptr, &mut act32).is_err() {
            return -14; // -EFAULT: strictly require full 32-byte kernel_sigaction
        }
        let spec = SigActionSpec {
            handler: u64::from_le_bytes(act32[0..8].try_into().unwrap()),
            flags: u64::from_le_bytes(act32[8..16].try_into().unwrap()),
            restorer: u64::from_le_bytes(act32[16..24].try_into().unwrap()),
            mask: u64::from_le_bytes(act32[24..32].try_into().unwrap()),
        };
        if let Err(e) = set_sigaction_spec(active_pid, signum as usize, spec) {
            return e as i64;
        }
    }
    0
}

/// Linux `sys_rt_sigprocmask` (syscall 14): inspects or updates the calling thread's per-slot signal mask.
pub fn sys_rt_sigprocmask(how: i32, set_ptr: u64, oldset_ptr: u64, sigsetsize: u64) -> i64 {
    if sigsetsize != LINUX_SIGSET_BYTES {
        return -22; // -EINVAL
    }
    let slot = ostd::scheduler::active_slot();
    if oldset_ptr != 0 {
        let old_mask = get_sigprocmask_for_slot(slot);
        if write_user_bytes(oldset_ptr, &old_mask.to_le_bytes()).is_err() {
            return -14;
        }
    }
    if set_ptr != 0 {
        let mut mask_bytes = [0u8; 8];
        if read_user_bytes(set_ptr, &mut mask_bytes).is_err() {
            return -14;
        }
        let set = u64::from_le_bytes(mask_bytes);
        if let Err(e) = set_sigprocmask_for_slot(slot, how, set) {
            return e as i64;
        }
    }
    0
}

/// Linux `sys_rt_sigpending` (syscall 127): writes the calling thread's pending signal bitmask (`1..=64`).
pub fn sys_rt_sigpending(set_ptr: u64, sigsetsize: u64) -> i64 {
    if sigsetsize != LINUX_SIGSET_BYTES {
        return -22; // -EINVAL
    }
    if set_ptr == 0 {
        return -14; // -EFAULT
    }
    let pending = get_pending_signals_for_slot(ostd::scheduler::active_slot());
    if write_user_bytes(set_ptr, &pending.to_le_bytes()).is_err() {
        -14
    } else {
        0
    }
}

/// Linux `sys_rt_sigsuspend` (syscall 130): atomically replaces caller's thread mask and sleeps until a signal arrives.
pub fn sys_rt_sigsuspend(mask_ptr: u64, sigsetsize: u64) -> SyscallAction {
    if sigsetsize != LINUX_SIGSET_BYTES {
        return SyscallAction::Continue((-22i64) as u64); // -EINVAL
    }
    let mut mask_bytes = [0u8; 8];
    if mask_ptr == 0 || read_user_bytes(mask_ptr, &mut mask_bytes).is_err() {
        return SyscallAction::Continue((-14i64) as u64); // -EFAULT
    }
    let mask = u64::from_le_bytes(mask_bytes);
    ostd::scheduler::enter_temp_sigmask(mask);
    if ostd::scheduler::has_pending_fatal_signal() || ostd::scheduler::has_pending_caught_signal() {
        return SyscallAction::Continue((-4i64) as u64); // -EINTR
    }
    SyscallAction::Sleep(ostd::scheduler::Sleep::sigsuspend())
}

/// Linux `sys_sigaltstack` (syscall 131): gets/sets the calling thread's alternate signal stack (`stack_t`, 24 B).
pub fn sys_sigaltstack(ss_ptr: u64, old_ss_ptr: u64, user_rsp: u64) -> i64 {
    let new_ss = if ss_ptr != 0 {
        let mut raw = [0u8; 24];
        if read_user_bytes(ss_ptr, &mut raw).is_err() {
            return -14; // -EFAULT
        }
        Some(SignalAltStack {
            sp: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
            flags: i32::from_le_bytes(raw[8..12].try_into().unwrap()),
            size: u64::from_le_bytes(raw[16..24].try_into().unwrap()),
        })
    } else {
        None
    };

    let old = match sigaltstack_for_slot(ostd::scheduler::active_slot(), new_ss, user_rsp) {
        Ok(v) => v,
        Err(e) => return e as i64,
    };

    if old_ss_ptr != 0 {
        let mut raw = [0u8; 24];
        raw[0..8].copy_from_slice(&old.sp.to_le_bytes());
        raw[8..12].copy_from_slice(&old.flags.to_le_bytes());
        raw[16..24].copy_from_slice(&old.size.to_le_bytes());
        if write_user_bytes(old_ss_ptr, &raw).is_err() {
            return -14; // -EFAULT
        }
    }
    0
}

/// Linux `sys_rt_sigreturn` (syscall 15): restores saved Linux x86_64 `ucontext_t` + `fpstate` and signal mask.
pub fn sys_rt_sigreturn(frame: &TrapFrame) -> SyscallAction {
    match ostd::arch::sigframe::restore_rt_sigframe(frame.user_rsp) {
        Ok(ctx) => SyscallAction::RestoreContext(ctx),
        Err(errno) => {
            crate::security_audit::record(crate::security_audit::Category::SigreturnAbi, "REJECT", errno);
            // The restorer has no valid continuation on a malformed signal frame.
            let slot = ostd::scheduler::active_slot();
            ostd::audit::emit_slot_crash_once(
                slot,
                ostd::scheduler::try_active_pid().unwrap_or(0),
                11,
                errno,
                "SIGRETURN_REJECT",
            );
            ostd::scheduler::terminate_thread_group_peers(ostd::scheduler::active_pid(), slot, 11);
            ostd::scheduler::force_fatal_signal(slot, 11);
            SyscallAction::Continue(0)
        }
    }
}

/// Linux `sys_gettid` (syscall 186): returns the caller's thread ID (`TID`).
pub fn sys_gettid() -> i64 {
    ostd::scheduler::active_pid_and_tid().1 as i64
}

/// Linux `sys_tkill` (syscall 200): sends signal `sig` (`0..=64`) to thread `tid`.
pub fn sys_tkill(tid: i64, sig: u64) -> i64 {
    if tid <= 0 || sig > MAX_SIGNALS as u64 {
        return -22;
    }
    match send_signal_tid(None, tid as u64, sig as usize) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// Linux `sys_tgkill` (syscall 234): sends signal `sig` (`0..=64`) to thread `tid` inside group `tgid`.
pub fn sys_tgkill(tgid: i64, tid: i64, sig: u64) -> i64 {
    if tgid <= 0 || tid <= 0 || sig > MAX_SIGNALS as u64 {
        return -22;
    }
    match send_signal_tid(Some(tgid as u64), tid as u64, sig as usize) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// Linux `sys_getcpu` (syscall 309): reports the current logical SMP CPU index and NUMA node (`0`).
pub fn sys_getcpu(cpu_ptr: u64, node_ptr: u64) -> i64 {
    let cpu = ostd::arch::current_cpu_index() as u32;
    if cpu_ptr != 0 && write_user_bytes(cpu_ptr, &cpu.to_le_bytes()).is_err() {
        return -14; // -EFAULT
    }
    if node_ptr != 0 && write_user_bytes(node_ptr, &0u32.to_le_bytes()).is_err() {
        return -14; // -EFAULT
    }
    0
}
