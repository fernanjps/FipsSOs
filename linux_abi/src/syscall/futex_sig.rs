#![forbid(unsafe_code)]

//! Linux `x86_64` Futex (`SYS_FUTEX`), Real Signal Delivery (`rt_sigaction`/`rt_sigreturn`),
//! Thread Identity (`gettid`/`tkill`/`tgkill`), and CPU Topology (`getcpu`) Syscalls.

use ostd::arch::fpu::FpuState;
use ostd::arch::syscall::{
    get_user_fs_base, read_user_bytes, write_user_bytes, SyscallAction, TrapFrame, UserCpuContext,
};
use ostd::scheduler::{
    futex_prepare_wait, futex_requeue, futex_wake, get_sigaction_spec, get_sigprocmask,
    send_signal_tid, set_sigaction_spec, set_sigprocmask, SigActionSpec, FUTEX_BITSET_MATCH_ANY,
    FUTEX_CMP_REQUEUE, FUTEX_REQUEUE, FUTEX_WAIT, FUTEX_WAIT_BITSET, FUTEX_WAKE,
    FUTEX_WAKE_BITSET,
};

fn parse_futex_timeout_ticks(timeout_ptr: u64, is_absolute: bool) -> Result<Option<u64>, i64> {
    if timeout_ptr == 0 {
        return Ok(None);
    }
    let mut ts = [0u8; 16];
    if read_user_bytes(timeout_ptr, &mut ts).is_err() {
        return Err(-14); // -EFAULT
    }
    let sec = i64::from_le_bytes([ts[0], ts[1], ts[2], ts[3], ts[4], ts[5], ts[6], ts[7]]);
    let nsec = i64::from_le_bytes([ts[8], ts[9], ts[10], ts[11], ts[12], ts[13], ts[14], ts[15]]);
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return Err(-22); // -EINVAL
    }
    let ticks = (sec as u64)
        .saturating_mul(100)
        .saturating_add((nsec as u64).div_ceil(10_000_000));
    if is_absolute {
        return Ok(Some(ticks));
    }
    let rel = if sec == 0 && nsec == 0 { 0 } else { ticks.max(1) };
    Ok(Some(ostd::arch::idt::timer_ticks().saturating_add(rel)))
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
    if uaddr == 0 || (uaddr & 3) != 0 {
        return SyscallAction::Continue((-22i64) as u64); // -EINVAL
    }
    let cmd = op & 0x7F;
    let Some(phys1) = ostd::mm::resolve_user_phys_addr(uaddr, false) else {
        return SyscallAction::Continue((-14i64) as u64); // -EFAULT
    };

    match cmd {
        FUTEX_WAIT | FUTEX_WAIT_BITSET => {
            let bitset = if cmd == FUTEX_WAIT_BITSET { val3 } else { FUTEX_BITSET_MATCH_ANY };
            let deadline = match parse_futex_timeout_ticks(timeout_or_val2, cmd == FUTEX_WAIT_BITSET) {
                Ok(d) => d,
                Err(e) => return SyscallAction::Continue(e as u64),
            };
            if let Some(dl) = deadline {
                if ostd::arch::idt::timer_ticks() >= dl {
                    let mut cur_bytes = [0u8; 4];
                    if read_user_bytes(uaddr, &mut cur_bytes).is_err() {
                        return SyscallAction::Continue((-14i64) as u64);
                    }
                    let cur = u32::from_le_bytes(cur_bytes);
                    return SyscallAction::Continue(if cur != val { (-11i64) as u64 } else { (-110i64) as u64 });
                }
            }
            let mut fpu = FpuState::new();
            fpu.save();
            let ctx = UserCpuContext::from_syscall_trap(frame, &fpu, get_user_fs_base());
            match futex_prepare_wait(phys1, val, bitset, deadline, ostd::scheduler::active_slot(), &ctx) {
                Ok(()) => SyscallAction::YieldOrBlock { mark_blocked: true },
                Err(e) => SyscallAction::Continue(e as u64),
            }
        }
        FUTEX_WAKE | FUTEX_WAKE_BITSET => {
            let bitset = if cmd == FUTEX_WAKE_BITSET { val3 } else { FUTEX_BITSET_MATCH_ANY };
            SyscallAction::Continue(futex_wake(phys1, val, bitset) as u64)
        }
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
            if uaddr2 == 0 || (uaddr2 & 3) != 0 {
                return SyscallAction::Continue((-22i64) as u64);
            }
            let Some(phys2) = ostd::mm::resolve_user_phys_addr(uaddr2, false) else {
                return SyscallAction::Continue((-14i64) as u64);
            };
            let cmp = if cmd == FUTEX_CMP_REQUEUE { Some(val3) } else { None };
            match futex_requeue(phys1, val, phys2, timeout_or_val2 as u32, cmp) {
                Ok(n) => SyscallAction::Continue(n as u64),
                Err(e) => SyscallAction::Continue(e as u64),
            }
        }
        _ => SyscallAction::Continue((-38i64) as u64), // -ENOSYS
    }
}

/// Linux `sys_rt_sigaction` (syscall 13): configures or inspects full 32-byte `kernel_sigaction`.
pub fn sys_rt_sigaction(signum: u64, act_ptr: u64, oldact_ptr: u64, _sigsetsize: u64) -> i64 {
    if signum == 0 || signum > 64 || signum == 9 || signum == 19 {
        return -22; // -EINVAL
    }
    if signum >= 32 {
        if oldact_ptr != 0 {
            let zero = [0u8; 32];
            if write_user_bytes(oldact_ptr, &zero).is_err() {
                return -14;
            }
        }
        return 0;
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
        let spec = if read_user_bytes(act_ptr, &mut act32).is_ok() {
            SigActionSpec {
                handler: u64::from_le_bytes([
                    act32[0], act32[1], act32[2], act32[3], act32[4], act32[5], act32[6], act32[7],
                ]),
                flags: u64::from_le_bytes([
                    act32[8], act32[9], act32[10], act32[11], act32[12], act32[13], act32[14], act32[15],
                ]),
                restorer: u64::from_le_bytes([
                    act32[16], act32[17], act32[18], act32[19], act32[20], act32[21], act32[22], act32[23],
                ]),
                mask: u64::from_le_bytes([
                    act32[24], act32[25], act32[26], act32[27], act32[28], act32[29], act32[30], act32[31],
                ]),
            }
        } else {
            let mut act8 = [0u8; 8];
            if read_user_bytes(act_ptr, &mut act8).is_err() {
                return -14; // -EFAULT
            }
            SigActionSpec { handler: u64::from_le_bytes(act8), ..Default::default() }
        };
        let _ = set_sigaction_spec(active_pid, signum as usize, spec);
    }
    0
}

/// Linux `sys_rt_sigprocmask` (syscall 14): inspects or updates caller signal mask.
pub fn sys_rt_sigprocmask(how: i32, set_ptr: u64, oldset_ptr: u64, _sigsetsize: u64) -> i64 {
    let (active_pid, _) = ostd::scheduler::active_pid_and_tid();
    if oldset_ptr != 0 {
        let old_mask = get_sigprocmask(active_pid);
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
        if let Err(e) = set_sigprocmask(active_pid, how, set) {
            return e as i64;
        }
    }
    0
}

/// Linux `sys_rt_sigreturn` (syscall 15): restores saved `FipsosRtSigFrame` and signal mask.
pub fn sys_rt_sigreturn(frame: &TrapFrame) -> SyscallAction {
    match ostd::arch::sigframe::restore_rt_sigframe(frame.user_rsp) {
        Ok(ctx) => SyscallAction::RestoreContext(ctx),
        Err(errno) => SyscallAction::Continue(errno as u64),
    }
}

/// Linux `sys_gettid` (syscall 186): returns the caller's thread ID (`TID`).
pub fn sys_gettid() -> i64 {
    ostd::scheduler::active_pid_and_tid().1 as i64
}

/// Linux `sys_tkill` (syscall 200): sends signal `sig` to thread `tid`.
pub fn sys_tkill(tid: i64, sig: u64) -> i64 {
    if tid <= 0 || sig >= 32 {
        return -22;
    }
    match send_signal_tid(None, tid as u64, sig as usize) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// Linux `sys_tgkill` (syscall 234): sends signal `sig` to thread `tid` inside group `tgid`.
pub fn sys_tgkill(tgid: i64, tid: i64, sig: u64) -> i64 {
    if tgid <= 0 || tid <= 0 || sig >= 32 {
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
