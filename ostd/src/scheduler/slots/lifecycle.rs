//! Slot teardown, vfork parent wakeup, zombie publication and collection.

use super::{
    ProcessSlotDescriptor, Publication, SignalAltStack, TaskSlotState, DE_THREAD_VICTIM_FLAGS,
    FD_OWNER_SLOTS, INITIAL_CAP_MASK, IS_THREAD_FLAGS, MAX_PROCESSES, SCHEDULER_LOCK,
    SLOT_CLEAR_TID, SMP_TASK_FLAGS,
};
use crate::scheduler::{self, telemetry::{mark_slot_reclaimed_external, reset_slot_ticks}};
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

pub(crate) fn collect_cr3_for_free(cr3_phys: u64, out: &mut Vec<u64>) {
    if cr3_phys != 0
        && cr3_phys != crate::mm::master_kernel_cr3()
        && cr3_phys != crate::mm::active_cr3()
        && !out.contains(&cr3_phys)
    {
        out.push(cr3_phys);
    }
}

pub(crate) fn free_reaped_cr3s(cr3s: Vec<u64>) {
    for cr3 in cr3s {
        if !is_cr3_referenced(cr3) {
            let _ = crate::mm::destroy_process_vm_space(cr3);
        }
    }
}

/// Wakes a parent blocked in `SleepKind::VforkWait` when its `CLONE_VFORK` child execs or exits.
fn wake_vfork_parent_locked(
    table: &mut [ProcessSlotDescriptor; MAX_PROCESSES],
    child_idx: usize,
) -> bool {
    let Some(p_slot) = table[child_idx].vfork_parent_slot.take() else {
        return false;
    };
    let p_pid = table[child_idx].vfork_parent_pid;
    let c_slot = table[child_idx].slot;
    let c_pid = table[child_idx].pid;
    table[child_idx].vfork_parent_pid = 0;
    let pi = p_slot as usize;
    if pi < MAX_PROCESSES && table[pi].pid == p_pid && table[pi].state != TaskSlotState::Free {
        if let Some(sleep) = table[pi].sleep.as_mut() {
            if matches!(
                sleep.kind,
                scheduler::SleepKind::VforkWait { child_slot, child_pid }
                    if child_slot == c_slot && child_pid == c_pid
            ) {
                sleep.deadline = 0;
                return true;
            }
        }
    }
    false
}

/// Releases a `CLONE_VFORK` parent waiting for `child_slot` (invoked once child commits `execve`).
pub fn release_vfork_parent(child_slot: u64) {
    let woke = {
        let idx = child_slot as usize;
        if idx >= MAX_PROCESSES {
            return;
        }
        let mut table = SCHEDULER_LOCK.lock();
        wake_vfork_parent_locked(&mut table, idx)
    };
    if woke {
        scheduler::kick_one_idle_cpu();
    }
}

/// Returns `true` if `slot` is currently a `CLONE_VFORK` child with a suspended parent.
pub fn is_slot_vfork_child(slot: u64) -> bool {
    let idx = slot as usize;
    if idx >= MAX_PROCESSES {
        return false;
    }
    SCHEDULER_LOCK.lock()[idx].vfork_parent_slot.is_some()
}

pub(crate) fn reset_slot_to_free(entry: &mut ProcessSlotDescriptor) {
    let slot = entry.slot;
    // A zombie queued cleanup at exit. Reaping must not enqueue it again,
    // even if another CPU has already claimed (or finished) that cleanup.
    if entry.state != TaskSlotState::Zombie {
        mark_slot_reclaimed_external(slot);
    }
    reset_slot_ticks(slot);
    crate::audit::clear_slot_crash_flag(slot);
    scheduler::sleep::clear_poll_retry(slot);
    scheduler::signals::clear_slot_sig_actions(slot);
    if (slot as usize) < MAX_PROCESSES {
        scheduler::DIAGNOSTIC_PIDS[slot as usize].store(0, Ordering::Release);
        FD_OWNER_SLOTS[slot as usize].store(slot, Ordering::Release);
        SMP_TASK_FLAGS[slot as usize].store(false, Ordering::Release);
        IS_THREAD_FLAGS[slot as usize].store(false, Ordering::Release);
        DE_THREAD_VICTIM_FLAGS[slot as usize].store(false, Ordering::Release);
        SLOT_CLEAR_TID[slot as usize].store(0, Ordering::Release);
    }
    entry.state = TaskSlotState::Free;
    entry.is_running = false;
    entry.pid = 0;
    entry.ppid = 0;
    entry.pgid = 0;
    entry.execed = false;
    entry.sid = 0;
    entry.tid = 0;
    entry.leader_slot = slot;
    entry.assigned_cpu = 0;
    entry.pinned_cpu = 0;
    entry.is_thread = false;
    entry.is_smp_task = false;
    entry.cr3_phys = 0;
    entry.ticks = 0;
    entry.switches = 0;
    entry.sleep = None;
    scheduler::signals::set_fatal_signal(slot, 0);
    entry.pending_signals = 0;
    entry.rt_repeats = [0; 33];
    entry.blocked_signals = 0;
    entry.caught_sig_mask = 0;
    entry.ignored_sig_mask = 0;
    entry.saved_poll_mask = None;
    entry.alt_stack = SignalAltStack::disabled();
    entry.vfork_parent_slot = None;
    entry.vfork_parent_pid = 0;
    entry.clear_child_tid = 0;
    entry.cap_mask = INITIAL_CAP_MASK;
    entry.sandbox_flags = 0;
    entry.auto_reap = false;
    entry.publication = Publication::Pending;
    entry.group_exit_status = None;
    entry.name = [0; 32];
    entry.name_len = 0;
}

pub(crate) fn reap_orphan_and_bg_zombies(
    table: &mut [ProcessSlotDescriptor; MAX_PROCESSES],
    freed_cr3s: &mut Vec<u64>,
) {
    for i in 2..MAX_PROCESSES {
        if table[i].state == TaskSlotState::Zombie {
            let ppid = table[i].ppid;
            let parent_alive = ppid > 1
                && table.iter().any(|p| {
                    p.pid == ppid
                        && p.state != TaskSlotState::Free
                        && p.state != TaskSlotState::Zombie
                        && p.state != TaskSlotState::Exited
                });
            let child_pid = table[i].pid;
            let has_live_peers = table.iter().any(|peer| {
                peer.is_thread
                    && peer.pid == child_pid
                    && !matches!(
                        peer.state,
                        TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie
                    )
            });
            if !has_live_peers
                && (table[i].auto_reap || table[i].is_thread || !parent_alive)
            {
                let _ = wake_vfork_parent_locked(table, i);
                let cr3 = table[i].cr3_phys;
                let still_shared = cr3 != 0
                    && table
                        .iter()
                        .enumerate()
                        .any(|(j, p)| j != i && p.cr3_phys == cr3 && p.state != TaskSlotState::Free);
                if !still_shared {
                    collect_cr3_for_free(cr3, freed_cr3s);
                }
                reset_slot_to_free(&mut table[i]);
            }
        }
    }
}

/// Returns `true` if any active slot in `SCHEDULER_LOCK` still holds a reference to `cr3_phys`.
pub fn is_vm_space_referenced(vm: crate::mm::VmSpaceToken) -> bool {
    vm.registered_phys().is_some_and(is_cr3_referenced)
}

fn is_cr3_referenced(cr3_phys: u64) -> bool {
    if cr3_phys == 0 {
        return false;
    }
    let table = SCHEDULER_LOCK.lock();
    table.iter().any(|e| {
        e.state != TaskSlotState::Free
            && e.state != TaskSlotState::Exited
            && e.cr3_phys == cr3_phys
    })
}

/// Marks a terminating process as `Zombie` (or auto-reaps if background/orphaned/thread).
pub fn mark_process_exit(pid: u64, raw_status: i32) -> Option<(u64, u64)> {
    let active = scheduler::active_slot();
    mark_slot_exit(active, pid, raw_status)
}

/// Marks a specific terminating slot (`slot` or `pid` match) as exited with normal exit code `raw_status`.
pub fn mark_slot_exit(target_slot: u64, pid: u64, raw_status: i32) -> Option<(u64, u64)> {
    mark_slot_exit_wait_status(target_slot, pid, (raw_status & 0xff) << 8)
}

/// Marks a specific terminating slot as `Zombie`/`Free` with pre-encoded POSIX `wait_status`
/// (`(code & 0xff) << 8` for `WIFEXITED`, or `sig & 0x7f` for `WIFSIGNALED`) and delivers
/// `SIGCHLD` strictly after the zombie is published and all sibling threads have exited.
pub fn mark_slot_exit_wait_status(target_slot: u64, pid: u64, wait_status: i32) -> Option<(u64, u64)> {
    let mut freed_cr3s = Vec::new();
    let mut wake_waiters = false;
    let mut futex_sig_wake: Option<(u64, u64)> = None;
    let pending_exit;
    let mut publish_leader = None;
    let res = {
        let mut table = SCHEDULER_LOCK.lock();
        let idx = if (target_slot as usize) < MAX_PROCESSES
            && table[target_slot as usize].state != TaskSlotState::Free
        {
            target_slot as usize
        } else if target_slot >= MAX_PROCESSES as u64 {
            table.iter().position(|e| e.pid == pid && !e.is_thread && e.state != TaskSlotState::Free)?
        } else {
            return None;
        };
        let ppid = table[idx].ppid;
        let child_pid = table[idx].pid;
        let is_thread = table[idx].is_thread;
        let slot = table[idx].slot;
        // Reject duplicate completion and stale slot indices after PID reuse.
        if slot < 2 || child_pid != pid
            || matches!(table[idx].state, TaskSlotState::Exited | TaskSlotState::Zombie)
        {
            return None;
        }
        wake_waiters |= wake_vfork_parent_locked(&mut table, idx);
        let old_cr3 = table[idx].cr3_phys;
        table[idx].cr3_phys = 0;
        if old_cr3 != 0
            && !table
                .iter()
                .enumerate()
                .any(|(j, p)| j != idx && p.cr3_phys == old_cr3 && p.state != TaskSlotState::Free)
        {
            collect_cr3_for_free(old_cr3, &mut freed_cr3s);
        }
        table[idx].exit_code = table[idx].group_exit_status.unwrap_or(wait_status);
        pending_exit = scheduler::terminal_exit::plan_terminal_exit(&*table, slot);
        if is_thread || table[idx].auto_reap || ppid <= 1 {
            reset_slot_to_free(&mut table[idx]);
        } else {
            mark_slot_reclaimed_external(slot);
            table[idx].state = TaskSlotState::Zombie;
            table[idx].is_running = false;
        }
        // The last exit samples the disposition once under the same lock as
        // wait4/waitid and sigaction. Later sweeps cannot revoke the status.
        if let Some(leader) = table.iter().position(|e| {
            e.pid == child_pid && !e.is_thread && e.state == TaskSlotState::Zombie
        }) {
            let parent = table[leader].ppid;
            let workers = table.iter().any(|e| {
                e.pid == child_pid && e.is_thread
                    && !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie)
            });
            let mut state = table[leader].publication;
            if state.begin_close(workers, || scheduler::sig_ext::parent_auto_reaps_children_locked(&table, parent)) {
                table[leader].publication = state;
                publish_leader = Some(leader);
            }
        }
        reap_orphan_and_bg_zombies(&mut table, &mut freed_cr3s);
        Some((ppid, slot))
    };
    wake_waiters |= scheduler::terminal_exit::finish_terminal_exit(pending_exit);
    // A successful wait must observe the last descriptor close. Keep FD and
    // epoll callbacks outside SCHEDULER_LOCK. An orphan may already be gone.
    if let Some(leader) = publish_leader {
        let mut table = SCHEDULER_LOCK.lock();
        let entry = &mut table[leader];
        if entry.pid == pid && entry.state == TaskSlotState::Zombie && entry.publication.publish() {
            let parent = entry.ppid;
            let discard = entry.publication == Publication::Discard;
            let (fw, wi) = scheduler::sig_ext::notify_parent_sigchld_locked(&mut table, parent, pid);
            futex_sig_wake = fw;
            wake_waiters |= wi;
            if discard {
                reset_slot_to_free(&mut table[leader]);
            }
        }
    }
    free_reaped_cr3s(freed_cr3s);
    if let Some((p_slot, p_tid)) = futex_sig_wake {
        scheduler::futex::cancel_waiters_for_signal(p_slot, p_tid);
    }
    if wake_waiters {
        scheduler::kick_one_idle_cpu();
    }
    res
}

/// Collects an exited non-thread child process in `Zombie` state and returns `Ok((pid, status, slot, cr3))`.
pub fn collect_zombie_child(parent_pid: u64, target_pid: i64) -> Result<(u64, i32, u64, u64), i32> {
    wait_zombie_child(parent_pid, target_pid, None, false)
}

pub fn wait_zombie_child(parent_pid: u64, target_pid: i64, group: Option<u64>, peek: bool)
    -> Result<(u64, i32, u64, u64), i32>
{
    let result = {
        let mut table = SCHEDULER_LOCK.lock();
        let mut found = false;
        let mut result = None;
        for e in table.iter_mut() {
            if e.ppid != parent_pid || (target_pid > 0 && e.pid != target_pid as u64)
                || group.is_some_and(|g| e.pgid != g)
                || matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited)
            {
                continue;
            }
            // During exec de_thread the old leader is demoted before promotion.
            // A live member still identifies the child, but cannot be collected.
            found = true;
            if !e.is_thread && e.state == TaskSlotState::Zombie && e.publication == Publication::Waitable {
                result = Some((e.pid, e.exit_code, e.slot, if peek { 0 } else { e.cr3_phys }));
                // FD cleanup owns a separate reservation (RECLAIMED/CLEANING).
                // reset preserves exit_code. Reuse waits until both bits clear.
                if !peek { reset_slot_to_free(e); }
                break;
            }
        }
        result.ok_or(if found { 0 } else { -10 })
    };
    if let Ok((_, _, _, residual_cr3)) = result {
        if residual_cr3 != 0
            && residual_cr3 != crate::mm::active_cr3()
            && residual_cr3 != crate::mm::master_kernel_cr3()
            && !is_cr3_referenced(residual_cr3)
        {
            let _ = crate::mm::destroy_process_vm_space(residual_cr3);
        }
    }
    result
}
