//! Process, thread and process-group signal delivery.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use super::{
    is_default_fatal_signal, is_default_ignored_signal, set_fatal_signal, sig_bit,
    ProcessSlotDescriptor, TaskSlotState, MAX_PROCESSES, MAX_SIGNALS, SCHEDULER_LOCK,
    SLOT_SIG_EPOCHS, SLOT_SIG_SENDERS,
};
use crate::scheduler::{
    self, slots::{SLOT_BG_DOWNLOADER, SLOT_DAEMON, SLOT_SHELL},
    smp_idle::{CPU_CONTROLS, MAX_CPUS},
    BG_DOWNLOADER_ACTIVE, BG_DOWNLOADER_PID, BG_HTTPD_ACTIVE, BG_HTTPD_PID, DAEMON_ACTIVE,
    DAEMON_PID, SHELL_PID,
};

fn deliver_to_table_index(
    mut table: crate::sync::SpinLockGuard<'_, [ProcessSlotDescriptor; MAX_PROCESSES]>,
    i: usize,
    sig: usize,
    peers: Vec<(u64, u64)>,
) -> Result<(), i64> {
    if sig == 0 {
        return Ok(());
    }
    if sig > MAX_SIGNALS {
        return Err(-22);
    }
    let bit = sig_bit(sig);
    let target_slot = table[i].slot;
    let tid = table[i].tid;
    let blocked = table[i].blocked_signals;
    let is_caught = (table[i].caught_sig_mask & bit) != 0;
    let is_ignored = (table[i].ignored_sig_mask & bit) != 0;
    let state = table[i].state;

    if sig != 9 && sig != 19 && is_ignored {
        return Ok(());
    }
    if !is_caught && !is_ignored && is_default_ignored_signal(sig) && (blocked & bit) == 0 {
        return Ok(());
    }

    let unblocked = sig == 9 || (blocked & bit) == 0;
    let fatal_now = sig == 9 || (!is_caught && !is_ignored && is_default_fatal_signal(sig) && unblocked);

    // kill/tgkill carry no payload here. Count additional occurrences of
    // each pending RT number under the same lock as the per-thread bitmap.
    if sig >= 32 && table[i].pending_signals & bit != 0 {
        let count = &mut table[i].rt_repeats[sig - 32];
        *count = count.checked_add(1).ok_or(-11i64)?;
    }
    let caller_slot = scheduler::active_slot() as usize;
    let sender_pid = if caller_slot < MAX_PROCESSES && table[caller_slot].state != TaskSlotState::Free {
        table[caller_slot].pid as u32
    } else {
        0
    };
    if i < MAX_PROCESSES {
        SLOT_SIG_SENDERS.lock()[i][sig - 1] = sender_pid;
        SLOT_SIG_EPOCHS[i].fetch_add(1, Ordering::Release);
    }
    if fatal_now {
        let target_pid = table[i].pid;
        table[i].pending_signals |= bit;
        if let Some(sl) = table[i].sleep.as_mut() {
            sl.deadline = 0;
        }
        set_fatal_signal(target_slot, sig as u8);
        // Keep identity, cause and all peers in one scheduler transaction,
        // including Starting tasks. Futex cancellation runs after unlocking.
        if target_pid != 0 {
            scheduler::reap::terminate_group_locked(table, target_pid, Some(target_slot),
                sig as i32, peers);
        } else {
            drop(table);
        }
        scheduler::futex::cancel_waiters_for_signal(target_slot, tid);
        scheduler::kick_one_idle_cpu();
        return Ok(());
    }
    if state == TaskSlotState::Starting {
        table[i].pending_signals |= bit;
        return Ok(());
    }

    table[i].pending_signals |= bit;
    let was_sleeping = table[i].sleep.is_some();
    let mut woke_signalfd_io = false;
    if unblocked {
        if let Some(ref mut sl) = table[i].sleep {
            if !matches!(sl.kind, scheduler::SleepKind::VforkWait { .. }) {
                sl.deadline = 0;
            }
        }
    } else {
        // Publish before a concurrent park even if the leader is not asleep yet.
        scheduler::sleep::bump_io_wake_epoch();
        let pid = table[i].pid;
        for task in table.iter_mut().filter(|task| task.pid == pid) {
            if let Some(sl) = task.sleep.as_mut() {
                if matches!(sl.kind, scheduler::SleepKind::RetryIo { .. }) && sl.deadline != 0 {
                    sl.deadline = 0;
                    woke_signalfd_io = true;
                }
            }
        }
    }
    let need_ipi = woke_signalfd_io || (unblocked && was_sleeping);
    drop(table);

    if unblocked && state == TaskSlotState::Blocked {
        scheduler::futex::cancel_waiters_for_signal(target_slot, tid);
    } else if need_ipi {
        scheduler::kick_one_idle_cpu();
    }
    Ok(())
}

fn peer_buffer(sig: usize) -> Vec<(u64, u64)> {
    Vec::with_capacity(if is_default_fatal_signal(sig) { MAX_PROCESSES } else { 0 })
}

/// Sends signal `sig` (`0..=64`) to process `pid` (preferring an unblocked thread, leader first).
pub fn send_signal(pid: u64, sig: usize) -> Result<(), i64> {
    if sig > MAX_SIGNALS {
        return Err(-22);
    }
    let bit = if sig > 0 { sig_bit(sig) } else { 0 };
    let peers = peer_buffer(sig);
    let table = SCHEDULER_LOCK.lock();
    let live = |e: &ProcessSlotDescriptor| !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie);
    let matches_proc = |e: &ProcessSlotDescriptor| {
        live(e) && e.pid == pid
    };

    // POSIX process-directed delivery: prefer leader if unblocked, then any unblocked thread, then leader.
    let idx = table
        .iter()
        .position(|e| matches_proc(e) && !e.is_thread && (e.blocked_signals & bit) == 0)
        .or_else(|| table.iter().position(|e| matches_proc(e) && (e.blocked_signals & bit) == 0))
        .or_else(|| table.iter().position(|e| matches_proc(e) && !e.is_thread))
        .or_else(|| table.iter().position(matches_proc));

    let Some(i) = idx else {
        let daemon_pid = DAEMON_PID.load(Ordering::Relaxed);
        let bg_pid = BG_DOWNLOADER_PID.load(Ordering::Relaxed);
        if pid == daemon_pid || pid == bg_pid
            || table.iter().any(|e| e.pid == pid && e.state == TaskSlotState::Zombie)
        {
            return Ok(());
        }
        return Err(-3);
    };
    if sig == 9 && pid != 0 {
        // kill(pid, SIGKILL) is process-directed. A sleeping leader can
        // be retired by finish_pending_smp_signal without returning to user.
        scheduler::reap::terminate_group_locked(table, pid, None, 9, peers);
        return Ok(());
    }
    deliver_to_table_index(table, i, sig, peers)
}

/// Sends signal `sig` (`0..=64`) specifically to thread `tid` (optionally verifying `tgid`).
pub fn send_signal_tid(tgid: Option<u64>, tid: u64, sig: usize) -> Result<(), i64> {
    if sig > MAX_SIGNALS {
        return Err(-22);
    }
    let peers = peer_buffer(sig);
    let table = SCHEDULER_LOCK.lock();
    let idx = table.iter().position(|e| {
        e.tid == tid
            && tgid.is_none_or(|p| e.pid == p)
            && !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie)
    });
    let Some(i) = idx else {
        return Err(-3); // -ESRCH
    };
    deliver_to_table_index(table, i, sig, peers)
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
                SLOT_BG_DOWNLOADER,
                SLOT_DAEMON,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }
        return Ok(bg_pid);
    }

    send_signal(target, sig as usize)?;
    Ok(target)
}

/// Sends signal `sig` (`0..=64`) to every active process in process group `pgid`.
pub fn send_signal_pgrp(sid: u64, pgid: u64, sig: usize) -> Result<(), i64> {
    if sid == 0 || pgid == 0 || sig > MAX_SIGNALS {
        return Err(-22); // -EINVAL
    }
    let mut targets: Vec<(usize, u64)> = Vec::with_capacity(MAX_PROCESSES);
    {
        let table = SCHEDULER_LOCK.lock();
        for (i, e) in table.iter().enumerate() {
            if !e.is_thread
                && !matches!(
                    e.state,
                    TaskSlotState::Free
                        | TaskSlotState::Exited
                        | TaskSlotState::Zombie
                        | TaskSlotState::Starting
                )
            {
                let eff_pgid = if e.pgid != 0 { e.pgid } else { e.pid };
                if eff_pgid == pgid
                    && e.sid == sid
                    && !matches!(e.slot, SLOT_SHELL | SLOT_DAEMON | SLOT_BG_DOWNLOADER)
                    && !(BG_HTTPD_ACTIVE.load(Ordering::Acquire)
                        && e.pid == BG_HTTPD_PID.load(Ordering::Acquire))
                {
                    targets.push((i, e.pid));
                }
            }
        }
    }
    if targets.is_empty() {
        return Err(-3); // -ESRCH
    }
    let mut delivered = 0usize;
    for &(idx, pid) in &targets {
        let peers = peer_buffer(sig);
        let table = SCHEDULER_LOCK.lock();
        let e = &table[idx];
        let eff_pgid = if e.pgid != 0 { e.pgid } else { e.pid };
        if !e.is_thread
            && e.pid == pid
            && e.sid == sid
            && eff_pgid == pgid
            && !matches!(
                e.state,
                TaskSlotState::Free
                    | TaskSlotState::Exited
                    | TaskSlotState::Zombie
                    | TaskSlotState::Starting
            )
            && deliver_to_table_index(table, idx, sig, peers).is_ok()
        {
            delivered += 1;
        }
    }
    if delivered > 0 { Ok(()) } else { Err(-3) }
}
