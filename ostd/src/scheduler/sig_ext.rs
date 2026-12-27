//! Synchronous `SIGSYS` (`SECCOMP_RET_TRAP`) & Ordered `SIGCHLD` Delivery (`ostd::scheduler::sig_ext`).

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::arch::sigframe::{SA_NOCLDWAIT, SA_NODEFER, SA_RESETHAND};
use super::signals::{
    set_fatal_signal, sig_bit, SLOT_SIG_ACTIONS, SLOT_SIG_EPOCHS, SLOT_SIG_SENDERS, UNMASKABLE,
};
use super::slots::{
    ProcessSlotDescriptor, SigActionSpec, SignalAltStack, TaskSlotState, MAX_PROCESSES,
    SCHEDULER_LOCK,
};

/// Synchronously claims a caught, unblocked `SIGSYS (31)` disposition for `SECCOMP_RET_TRAP`.
/// If `SIGSYS` is blocked, ignored, or `SIG_DFL`, terminates the thread group with `SIGSYS (31)`.
pub(crate) fn take_sync_sigsys_action(slot: u64) -> Option<(SigActionSpec, u64, SignalAltStack)> {
    const SIGSYS: usize = 31;
    let idx = slot as usize;
    if idx >= MAX_PROCESSES {
        return None;
    }
    let bit = sig_bit(SIGSYS);
    let peers = Vec::with_capacity(MAX_PROCESSES);
    let mut table = SCHEDULER_LOCK.lock();
    if table[idx].state == TaskSlotState::Free {
        return None;
    }
    let pid = table[idx].pid;
    let blocked = (table[idx].blocked_signals & bit) != 0;
    let caught = (table[idx].caught_sig_mask & bit) != 0;
    if blocked || !caught {
        set_fatal_signal(slot, SIGSYS as u8);
        super::reap::terminate_group_locked(table, pid, Some(slot), SIGSYS as i32, peers);
        crate::early_println!(
            "[seccomp] SIGSYS undeliverable pid={} slot={} blocked={} caught={}",
            pid,
            slot,
            blocked,
            caught
        );
        return None;
    }
    let mut actions = SLOT_SIG_ACTIONS.lock();
    let spec = actions[idx][SIGSYS - 1];
    if (spec.flags & SA_RESETHAND) != 0 {
        for (i, e) in table.iter_mut().enumerate() {
            if e.pid == pid && e.state != TaskSlotState::Free {
                actions[i][SIGSYS - 1] = SigActionSpec::empty();
                e.caught_sig_mask &= !bit;
                e.ignored_sig_mask &= !bit;
            }
        }
    }
    drop(actions);
    let entry = &mut table[idx];
    let old_mask = entry.saved_poll_mask.take().unwrap_or(entry.blocked_signals);
    let extra = if (spec.flags & SA_NODEFER) != 0 { spec.mask } else { spec.mask | bit };
    entry.blocked_signals = (entry.blocked_signals | extra) & !UNMASKABLE;
    Some((spec, old_mask, entry.alt_stack))
}

/// Synchronously claims a caught, unblocked hardware-fault signal (`SIGSEGV`/`SIGILL`/`SIGFPE`/
/// `SIGTRAP`/`SIGBUS`) for Ring 3 delivery. Returns `None` if blocked, ignored, or `SIG_DFL`
/// so the exception dispatcher falls back to fatal `recover_from_user_fault`.
pub(crate) fn take_sync_fault_sigaction(
    slot: u64,
    sig: usize,
) -> Option<(SigActionSpec, u64, SignalAltStack)> {
    let idx = slot as usize;
    if idx >= MAX_PROCESSES || sig == 0 || sig > super::slots::MAX_SIGNALS {
        return None;
    }
    let bit = sig_bit(sig);
    let mut table = SCHEDULER_LOCK.lock();
    if table[idx].state == TaskSlotState::Free {
        return None;
    }
    let pid = table[idx].pid;
    let blocked = (table[idx].blocked_signals & bit) != 0;
    let caught = (table[idx].caught_sig_mask & bit) != 0;
    if blocked || !caught {
        return None;
    }
    let mut actions = SLOT_SIG_ACTIONS.lock();
    let spec = actions[idx][sig - 1];
    if spec.handler <= 1 {
        return None;
    }
    if (spec.flags & SA_RESETHAND) != 0 {
        for (i, e) in table.iter_mut().enumerate() {
            if e.pid == pid && e.state != TaskSlotState::Free {
                actions[i][sig - 1] = SigActionSpec::empty();
                e.caught_sig_mask &= !bit;
                e.ignored_sig_mask &= !bit;
            }
        }
    }
    drop(actions);
    let entry = &mut table[idx];
    let old_mask = entry.saved_poll_mask.take().unwrap_or(entry.blocked_signals);
    let extra = if (spec.flags & SA_NODEFER) != 0 { spec.mask } else { spec.mask | bit };
    entry.blocked_signals = (entry.blocked_signals | extra) & !UNMASKABLE;
    Some((spec, old_mask, entry.alt_stack))
}

/// Returns `true` iff process `ppid` explicitly configured `SIG_IGN` or `SA_NOCLDWAIT` for `SIGCHLD`.
/// Caller MUST hold `SCHEDULER_LOCK`.
pub(super) fn parent_auto_reaps_children_locked(
    table: &[ProcessSlotDescriptor; MAX_PROCESSES],
    ppid: u64,
) -> bool {
    let Some(pi) = table.iter().position(|e| {
        e.pid == ppid
            && !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie)
    }) else {
        return false;
    };
    let spec = SLOT_SIG_ACTIONS.lock()[pi][16]; // SIGCHLD = 17 -> index 16
    spec.handler == 1 || (spec.flags & SA_NOCLDWAIT) != 0
}

/// Publishes `SIGCHLD (17)` to `ppid` under `SCHEDULER_LOCK`, choosing an unblocked thread
/// (leader first) and waking any `WaitChild` / `RetryIo` / `futex` waiters safely.
pub(super) fn notify_parent_sigchld_locked(
    table: &mut [ProcessSlotDescriptor; MAX_PROCESSES],
    ppid: u64,
    child_pid: u64,
) -> (Option<(u64, u64)>, bool) {
    const SIGCHLD_BIT: u64 = 1u64 << 16;
    let mut wake_ipi = false;
    for p in table.iter_mut().filter(|e| e.pid == ppid && e.state != TaskSlotState::Free) {
        if let Some(sl) = p.sleep.as_mut().filter(|s| matches!(s.kind, super::SleepKind::WaitChild { .. })) {
            sl.deadline = 0;
            wake_ipi = true;
        }
    }
    let live = |e: &ProcessSlotDescriptor| {
        e.pid == ppid
            && !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie)
    };
    let target_idx = table
        .iter()
        .position(|e| live(e) && !e.is_thread && (e.blocked_signals & SIGCHLD_BIT) == 0)
        .or_else(|| table.iter().position(|e| live(e) && (e.blocked_signals & SIGCHLD_BIT) == 0))
        .or_else(|| table.iter().position(|e| live(e) && !e.is_thread))
        .or_else(|| table.iter().position(live));
    let Some(i) = target_idx else {
        return (None, wake_ipi);
    };
    let caught = (table[i].caught_sig_mask & SIGCHLD_BIT) != 0;
    let ignored = (table[i].ignored_sig_mask & SIGCHLD_BIT) != 0;
    let blocked = (table[i].blocked_signals & SIGCHLD_BIT) != 0;
    if ignored || (!caught && !blocked) {
        return (None, wake_ipi);
    }
    table[i].pending_signals |= SIGCHLD_BIT;
    SLOT_SIG_SENDERS.lock()[i][16] = child_pid as u32;
    SLOT_SIG_EPOCHS[i].fetch_add(1, Ordering::Release);
    if !blocked {
        if let Some(sl) = table[i].sleep.as_mut() {
            if !matches!(sl.kind, super::SleepKind::VforkWait { .. }) {
                sl.deadline = 0;
                wake_ipi = true;
            }
        }
        let futex_wake =
            (table[i].state == TaskSlotState::Blocked).then_some((table[i].slot, table[i].tid));
        (futex_wake, wake_ipi)
    } else {
        super::sleep::bump_io_wake_epoch();
        for task in table.iter_mut().filter(|t| t.pid == ppid) {
            if let Some(sl) = task.sleep.as_mut() {
                if matches!(sl.kind, super::SleepKind::RetryIo { .. }) && sl.deadline != 0 {
                    sl.deadline = 0;
                    wake_ipi = true;
                }
            }
        }
        (None, wake_ipi)
    }
}
