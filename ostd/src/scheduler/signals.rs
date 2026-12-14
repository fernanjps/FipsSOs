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

/// Whether the active task must return to the syscall dispatcher for fatal-signal teardown.
pub fn has_pending_fatal_signal() -> bool {
    fatal_signal(super::active_slot()) != 0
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
    let assigned_cpu = table[i].assigned_cpu as usize;
    let fatal = sig == 9 || (handler == 0 && matches!(sig, 1 | 2 | 3 | 15));
    if state == TaskSlotState::Starting {
        if fatal {
            set_fatal_signal(target_slot, sig as u8);
        }
        table[i].pending_signals |= 1 << sig;
        return Ok(());
    }
    if fatal {
        set_fatal_signal(target_slot, sig as u8);
        table[i].pending_signals |= 1 << sig;
        if let Some(ref mut sl) = table[i].sleep {
            sl.deadline = 0;
        }
        drop(table);
        super::futex::cancel_waiters_for_signal(target_slot, tid);
        let _ = send_ipi_all_excluding_self(RESCHED_IPI_VECTOR as u8);
        return Ok(());
    }

    if handler == 0 && matches!(sig, 17 | 28) /* SIGCHLD | SIGWINCH */ {
        return Ok(());
    }

    table[i].pending_signals |= 1 << sig;
    let unblocked = (blocked & (1 << sig)) == 0;
    let was_sleeping = table[i].sleep.is_some();
    if unblocked {
        if let Some(ref mut sl) = table[i].sleep {
            sl.deadline = 0;
        }
    }
    let need_ipi = unblocked
        && (was_sleeping || (state == TaskSlotState::Running && assigned_cpu != crate::arch::current_cpu_index()));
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

fn pop_sig_from_entry(
    entry: &mut super::slots::ProcessSlotDescriptor,
    restore_mask: Option<u64>,
) -> Option<(usize, SigActionSpec, u64)> {
    let sig = caught_signal(entry)?;
    let spec = entry.sig_actions[sig];
    entry.pending_signals &= !(1 << sig);
    let old_mask = restore_mask.unwrap_or(entry.blocked_signals);
    let nodefer = (spec.flags & SA_NODEFER) != 0;
    let extra = if nodefer { spec.mask } else { spec.mask | (1 << sig) };
    entry.blocked_signals = (old_mask | extra) & !((1 << 9) | (1 << 19));
    Some((sig, spec, old_mask))
}

/// Pops lowest pending unblocked signal for `slot` (non-blocking `try_lock` safe for timer ISRs).
pub fn try_pop_pending_sigaction_for_slot(slot: u64) -> Option<(usize, SigActionSpec, u64)> {
    let mut table = SCHEDULER_LOCK.try_lock()?;
    let entry = table.iter_mut().find(|e| e.slot == slot && e.state != TaskSlotState::Free)?;
    pop_sig_from_entry(entry, None)
}

/// Pops lowest pending unblocked signal for `slot` (safe for syscall exit path).
pub fn pop_pending_sigaction_for_slot(slot: u64) -> Option<(usize, SigActionSpec, u64)> {
    let saved = super::sleep::peek_saved_sigmask(slot);
    let popped = {
        let mut table = SCHEDULER_LOCK.lock();
        let entry = table.iter_mut().find(|e| e.slot == slot && e.state != TaskSlotState::Free)?;
        pop_sig_from_entry(entry, saved)
    };
    if popped.is_some() && saved.is_some() {
        super::sleep::clear_saved_sigmask(slot);
    }
    popped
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

/// Sends signal `sig` to every active process in process group `pgid`.
pub fn send_signal_pgrp(sid: u64, pgid: u64, sig: usize) -> Result<(), i64> {
    if sid == 0 || pgid == 0 || sig >= 32 {
        return Err(-22); // -EINVAL
    }
    let mut targets = [(0usize, 0u64); 32];
    let mut count = 0usize;
    {
        let table = SCHEDULER_LOCK.lock();
        for (i, e) in table.iter().enumerate() {
            if !e.is_thread
                && !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie | TaskSlotState::Starting)
            {
                let eff_pgid = if e.pgid != 0 { e.pgid } else { e.pid };
                if eff_pgid == pgid && e.sid == sid
                    && !matches!(e.slot, SLOT_SHELL | SLOT_DAEMON | SLOT_BG_DOWNLOADER)
                    && !(BG_HTTPD_ACTIVE.load(Ordering::Acquire) && e.pid == BG_HTTPD_PID.load(Ordering::Acquire)) {
                    targets[count] = (i, e.pid);
                    count += 1;
                }
            }
        }
    }
    if count == 0 {
        return Err(-3); // -ESRCH
    }
    let mut delivered = 0usize;
    for &(idx, pid) in &targets[..count] {
        let table = SCHEDULER_LOCK.lock();
        let e = &table[idx];
        let eff_pgid = if e.pgid != 0 { e.pgid } else { e.pid };
        if !e.is_thread
            && e.pid == pid && e.sid == sid && eff_pgid == pgid
            && !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie | TaskSlotState::Starting)
        {
            if deliver_to_table_index(table, idx, sig).is_ok() {
                delivered += 1;
            }
        }
    }
    if delivered > 0 { Ok(()) } else { Err(-3) }
}

pub fn get_active_pgid() -> u64 {
    let slot = super::active_slot();
    let table = SCHEDULER_LOCK.lock();
    table
        .iter()
        .find(|e| e.slot == slot && e.state != TaskSlotState::Free)
        .map(|e| if e.pgid != 0 { e.pgid } else { e.pid.max(1) })
        .unwrap_or(0)
}

pub fn get_active_sid() -> u64 {
    let slot = super::active_slot();
    let table = SCHEDULER_LOCK.lock();
    table
        .iter()
        .find(|e| e.slot == slot && e.state != TaskSlotState::Free)
        .map(|e| if e.sid != 0 { e.sid } else { e.pid.max(1) })
        .unwrap_or(0)
}

/// POSIX `setsid()`: creates a new session and process group led by the caller.
pub fn create_new_session() -> Result<u64, i64> {
    let slot = super::active_slot();
    let cur_pid = super::active_pid().max(1);
    let mut table = SCHEDULER_LOCK.lock();
    // POSIX: EPERM if any process already has pgid == cur_pid.
    let is_pgrp_leader = table.iter().any(|e| {
        !e.is_thread
            && !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie)
            && (if e.pgid == 0 { e.pid } else { e.pgid }) == cur_pid
    });
    if is_pgrp_leader {
        return Err(-1); // -EPERM
    }
    for e in table.iter_mut() {
        if (e.slot == slot || e.pid == cur_pid) && e.state != TaskSlotState::Free {
            e.sid = cur_pid;
            e.pgid = cur_pid;
        }
    }
    Ok(cur_pid)
}

/// POSIX `setpgid(pid, pgid)`.
pub fn set_process_pgid(pid: u64, pgid: u64) -> Result<(), i64> {
    let cur_pid = super::active_pid().max(1);
    let target_pid = if pid == 0 { cur_pid } else { pid };
    let target_pgid = if pgid == 0 { target_pid } else { pgid };
    let mut table = SCHEDULER_LOCK.lock();
    let live = |e: &&super::ProcessSlotDescriptor| !e.is_thread &&
        !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie);
    let caller = table.iter().filter(live).find(|e| e.pid == cur_pid).ok_or(-3i64)?;
    let target = table.iter().filter(live).find(|e| e.pid == target_pid).ok_or(-3i64)?;
    if target.pid != cur_pid && target.ppid != cur_pid { return Err(-3); }
    if target.pid != cur_pid && target.execed { return Err(-13); }
    if target.sid != caller.sid || target.sid == target.pid { return Err(-1); }
    if target_pgid != target_pid && !table.iter().filter(live).any(|e| e.sid == target.sid && e.pgid == target_pgid) {
        return Err(-1);
    }
    let mut found = false;
    for e in table.iter_mut() {
        if e.pid == target_pid && !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie) {
            e.pgid = target_pgid;
            found = true;
        }
    }
    if found { Ok(()) } else { Err(-3) }
}

/// POSIX `getpgid(pid)`.
pub fn get_process_pgid(pid: u64) -> Result<u64, i64> {
    if pid == 0 {
        return Ok(get_active_pgid());
    }
    let table = SCHEDULER_LOCK.lock();
    table
        .iter()
        .find(|e| e.pid == pid && !e.is_thread && !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited))
        .map(|e| if e.pgid != 0 { e.pgid } else { e.pid })
        .ok_or(-3)
}

/// POSIX `getsid(pid)`.
pub fn get_process_sid(pid: u64) -> Result<u64, i64> {
    if pid == 0 {
        return Ok(get_active_sid());
    }
    let table = SCHEDULER_LOCK.lock();
    table
        .iter()
        .find(|e| e.pid == pid && !e.is_thread && !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited))
        .map(|e| if e.sid != 0 { e.sid } else { e.pid })
        .ok_or(-3)
}
