//! POSIX Signal Dispatch, Thread-Group Propagation & Mask Management (`ostd::scheduler::signals`).

use core::sync::atomic::{AtomicU8, Ordering};
use crate::arch::idt::RESCHED_IPI_VECTOR;
use crate::arch::sigframe::SA_NODEFER;
use crate::arch::smp::send_ipi_all_excluding_self;
use super::slots::{
    SigActionSpec, TaskSlotState, SCHEDULER_LOCK,
    SLOT_BG_DOWNLOADER, SLOT_DAEMON, SLOT_SHELL,
};
use super::smp_idle::{CPU_CONTROLS, MAX_CPUS};
use super::{
    BG_DOWNLOADER_ACTIVE, BG_DOWNLOADER_PID, BG_HTTPD_ACTIVE, BG_HTTPD_PID, DAEMON_ACTIVE,
    DAEMON_PID, SHELL_PID,
};

/// Updates `sig_actions[signum]` across all slots belonging to process/thread-group `pid`.
pub fn set_sigaction_spec(pid: u64, signum: usize, spec: SigActionSpec) -> Result<SigActionSpec, i32> {
    if signum == 0 || signum >= 32 {
        return Err(-22); // -EINVAL
    }
    let mut table = SCHEDULER_LOCK.lock();
    let old = table
        .iter()
        .find(|e| (e.pid == pid || (pid < 32 && e.slot == pid)) && e.state != TaskSlotState::Free)
        .map(|e| e.sig_actions[signum])
        .ok_or(-3i32)?;

    let mut updated = false;
    for entry in table.iter_mut() {
        if (entry.pid == pid || (pid < 32 && entry.slot == pid)) && entry.state != TaskSlotState::Free {
            entry.sig_actions[signum] = spec;
            updated = true;
        }
    }
    if updated { Ok(old) } else { Err(-3) }
}

/// Returns the current `SigActionSpec` registered for `signum` in `pid`.
pub fn get_sigaction_spec(pid: u64, signum: usize) -> SigActionSpec {
    if signum >= 32 {
        return SigActionSpec::default();
    }
    let table = SCHEDULER_LOCK.lock();
    table
        .iter()
        .find(|e| (e.pid == pid || (pid < 32 && e.slot == pid)) && e.state != TaskSlotState::Free)
        .map(|e| e.sig_actions[signum])
        .unwrap_or_default()
}

pub fn set_sigaction(pid: u64, signum: usize, handler: u64) -> Result<u64, i32> {
    let old = set_sigaction_spec(pid, signum, SigActionSpec { handler, ..Default::default() })?;
    Ok(old.handler)
}

pub fn get_sigaction(pid: u64, signum: usize) -> u64 {
    get_sigaction_spec(pid, signum).handler
}

/// Updates the blocked signal mask for the active thread slot (or PID match).
/// `how`: 0 = SIG_BLOCK, 1 = SIG_UNBLOCK, 2 = SIG_SETMASK.
pub fn set_sigprocmask_for_slot(slot: u64, pid: u64, how: i32, set: u64) -> Result<u64, i32> {
    let mut table = SCHEDULER_LOCK.lock();
    let entry = table
        .iter_mut()
        .find(|e| (e.slot == slot || (e.pid == pid && !e.is_thread)) && e.state != TaskSlotState::Free)
        .ok_or(-3i32)?;
    let old = entry.blocked_signals;
    let mut new_mask = match how {
        0 => old | set,
        1 => old & !set,
        2 => set,
        _ => return Err(-22),
    };
    new_mask &= !((1 << 9) | (1 << 19));
    entry.blocked_signals = new_mask;
    Ok(old)
}

pub fn get_sigprocmask_for_slot(slot: u64, pid: u64) -> u64 {
    let table = SCHEDULER_LOCK.lock();
    table
        .iter()
        .find(|e| (e.slot == slot || (e.pid == pid && !e.is_thread)) && e.state != TaskSlotState::Free)
        .map(|e| e.blocked_signals)
        .unwrap_or(0)
}

pub fn set_sigprocmask(pid: u64, how: i32, set: u64) -> Result<u64, i32> {
    set_sigprocmask_for_slot(super::active_slot(), pid, how, set)
}

pub fn get_sigprocmask(pid: u64) -> u64 {
    get_sigprocmask_for_slot(super::active_slot(), pid)
}

/// Restores `blocked_signals` for `slot` when returning from a signal handler (`SYS_RT_SIGRETURN`).
pub fn restore_sigprocmask_for_slot(slot: u64, mask: u64) {
    let mut table = SCHEDULER_LOCK.lock();
    if let Some(entry) = table.iter_mut().find(|e| e.slot == slot && e.state != TaskSlotState::Free) {
        entry.blocked_signals = mask & !((1 << 9) | (1 << 19));
    }
}

// A fatal request belongs to the task until its CPU exits Ring 3. The sender never
// recycles its slot or address space while a syscall on another CPU is still using them.
static FATAL_SIGNALS: [AtomicU8; super::MAX_PROCESSES] =
    [const { AtomicU8::new(0) }; super::MAX_PROCESSES];

pub(super) fn set_fatal_signal(slot: u64, sig: u8) {
    FATAL_SIGNALS[slot as usize].store(sig, Ordering::Release);
}

pub(crate) fn fatal_signal(slot: u64) -> u8 {
    FATAL_SIGNALS[slot as usize].load(Ordering::Acquire)
}

pub(crate) fn exit_if_fatal(rip: u64) {
    let sig = fatal_signal(super::active_slot());
    if sig != 0 {
        crate::arch::syscall::terminate_current_user(rip, 128 + sig as i32);
    }
}

fn deliver_to_table_index(
    mut table: crate::sync::SpinLockGuard<'_, [super::slots::ProcessSlotDescriptor; 32]>,
    i: usize,
    sig: usize,
) -> Result<(), i64> {
    if sig == 0 {
        return Ok(());
    }
    let handler = table[i].sig_actions[sig].handler;
    let target_slot = table[i].slot;
    let tid = table[i].tid;
    let blocked = table[i].blocked_signals;
    let state = table[i].state;
    if state == TaskSlotState::Starting { return Err(-3); }
    let assigned_cpu = table[i].assigned_cpu as usize;
    let fatal = sig == 9 || (handler == 0 && matches!(sig, 2 | 3 | 15));
    if fatal {
        set_fatal_signal(target_slot, sig as u8);
        table[i].pending_signals |= 1 << sig;
        drop(table);
        super::futex::cancel_waiters_for_signal(target_slot, tid);
        let _ = send_ipi_all_excluding_self(RESCHED_IPI_VECTOR as u8);
        return Ok(());
    }

    if handler == 0 && sig == 17 /* SIGCHLD */ {
        return Ok(());
    }

    table[i].pending_signals |= 1 << sig;
    let unblocked = (blocked & (1 << sig)) == 0;
    let need_ipi = unblocked && state == TaskSlotState::Running && assigned_cpu != crate::arch::current_cpu_index();
    drop(table);

    if unblocked && state == TaskSlotState::Blocked {
        super::futex::cancel_waiters_for_signal(target_slot, tid);
    } else if need_ipi {
        let _ = send_ipi_all_excluding_self(RESCHED_IPI_VECTOR as u8);
    }
    Ok(())
}

/// Sends signal `sig` to process `pid` (matching leader first).
pub fn send_signal(pid: u64, sig: usize) -> Result<(), i64> {
    if sig >= 32 {
        return Err(-22);
    }
    let table = SCHEDULER_LOCK.lock();
    let idx = table
        .iter()
        .position(|e| (e.pid == pid && !e.is_thread || (pid < 32 && e.slot == pid)) && !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited))
        .or_else(|| table.iter().position(|e| e.pid == pid && !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited)));

    let Some(i) = idx else {
        let daemon_pid = DAEMON_PID.load(Ordering::Relaxed);
        let bg_pid = BG_DOWNLOADER_PID.load(Ordering::Relaxed);
        if pid == daemon_pid || pid == bg_pid {
            return Ok(());
        }
        return Err(-3);
    };
    deliver_to_table_index(table, i, sig)
}

/// Sends signal `sig` specifically to thread `tid` (optionally verifying `tgid`), used by `tgkill`/`tkill`.
pub fn send_signal_tid(tgid: Option<u64>, tid: u64, sig: usize) -> Result<(), i64> {
    if sig >= 32 {
        return Err(-22);
    }
    let table = SCHEDULER_LOCK.lock();
    let idx = table.iter().position(|e| {
        e.tid == tid
            && tgid.is_none_or(|p| e.pid == p)
            && !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie)
    });
    let Some(i) = idx else {
        return Err(-3); // -ESRCH
    };
    deliver_to_table_index(table, i, sig)
}

pub(super) fn caught_signal(entry: &super::ProcessSlotDescriptor) -> Option<usize> {
    let pending = entry.pending_signals & !entry.blocked_signals;
    if pending == 0 { return None; }
    (1..32).find(|&sig| pending & (1 << sig) != 0 && entry.sig_actions[sig].handler > 1)
}

pub(super) fn caught_signal_present(entry: &super::ProcessSlotDescriptor) -> bool {
    caught_signal(entry).is_some()
}

fn pop_sig_from_entry(entry: &mut super::slots::ProcessSlotDescriptor) -> Option<(usize, SigActionSpec, u64)> {
    let sig = caught_signal(entry)?;
    let spec = entry.sig_actions[sig];
    entry.pending_signals &= !(1 << sig);
    let old_mask = entry.blocked_signals;
    let nodefer = (spec.flags & SA_NODEFER) != 0;
    let extra = if nodefer { spec.mask } else { spec.mask | (1 << sig) };
    entry.blocked_signals = (old_mask | extra) & !((1 << 9) | (1 << 19));
    Some((sig, spec, old_mask))
}

/// Pops lowest pending unblocked signal for `slot` (non-blocking `try_lock` safe for timer ISRs).
pub fn try_pop_pending_sigaction_for_slot(slot: u64) -> Option<(usize, SigActionSpec, u64)> {
    let mut table = SCHEDULER_LOCK.try_lock()?;
    let entry = table.iter_mut().find(|e| e.slot == slot && e.state != TaskSlotState::Free)?;
    pop_sig_from_entry(entry)
}

/// Pops lowest pending unblocked signal for `slot` (safe for syscall exit path).
pub fn pop_pending_sigaction_for_slot(slot: u64) -> Option<(usize, SigActionSpec, u64)> {
    let mut table = SCHEDULER_LOCK.lock();
    let entry = table.iter_mut().find(|e| e.slot == slot && e.state != TaskSlotState::Free)?;
    pop_sig_from_entry(entry)
}

/// Dispatches signal via `kill` syscall on a PID or kernel daemon.
pub fn kill_task(target: u64, sig: u64) -> Result<u64, i64> {
    let daemon_pid = DAEMON_PID.load(Ordering::Relaxed);
    let bg_pid = BG_DOWNLOADER_PID.load(Ordering::Relaxed);
    let httpd_pid = BG_HTTPD_PID.load(Ordering::Acquire);
    let shell_pid = SHELL_PID.load(Ordering::Relaxed);

    if target == shell_pid || target == SLOT_SHELL {
        return Err(-1);
    }
    if httpd_pid != 0 && target == httpd_pid && BG_HTTPD_ACTIVE.load(Ordering::Acquire) {
        if sig != 0 {
            BG_HTTPD_ACTIVE.store(false, Ordering::Release);
        }
        return Ok(httpd_pid);
    }
    if target == daemon_pid || target == SLOT_DAEMON {
        DAEMON_ACTIVE.store(false, Ordering::Release);
        let mut table = SCHEDULER_LOCK.lock();
        table[SLOT_DAEMON as usize].is_running = false;
        table[SLOT_DAEMON as usize].state = TaskSlotState::Exited;
        table[SLOT_DAEMON as usize].exit_code = 9;
        return Ok(daemon_pid);
    } else if target == bg_pid || target == SLOT_BG_DOWNLOADER {
        BG_DOWNLOADER_ACTIVE.store(false, Ordering::Release);
        let mut table = SCHEDULER_LOCK.lock();
        table[SLOT_BG_DOWNLOADER as usize].is_running = false;
        table[SLOT_BG_DOWNLOADER as usize].state = TaskSlotState::Exited;
        table[SLOT_BG_DOWNLOADER as usize].exit_code = 9;
        drop(table);
        if MAX_CPUS > 1 {
            let _ = CPU_CONTROLS[1].active_proc_slot.compare_exchange(
                SLOT_BG_DOWNLOADER, SLOT_DAEMON, Ordering::AcqRel, Ordering::Acquire,
            );
        }
        return Ok(bg_pid);
    }

    send_signal(target, sig as usize)?;
    Ok(target)
}
