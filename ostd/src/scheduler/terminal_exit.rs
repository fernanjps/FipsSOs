//! Lock-order safe FD-table teardown: plan under `SCHEDULER_LOCK`, run callbacks unlocked.
#[cfg(not(test))]
use super::{telemetry::CLEANING_SLOTS, ProcessSlotDescriptor, TaskSlotState};
#[cfg(not(test))]
use crate::sync::SpinLock;

/// Pure teardown decision computed under `SCHEDULER_LOCK` and executed strictly after unlocking.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PendingTerminalExit {
    pub detach_sid: u64,
    pub close_owner: Option<u64>,
}

/// Pure lock-free multithreaded group teardown decision used by both Ring 0 and host tests.
/// Determines whether the exiting thread is the last live member of its session leader / FD table.
pub fn compute_terminal_exit_plan(
    exiting_slot: u64,
    exiting_pid: u64,
    exiting_sid: u64,
    owner_slot: u64,
    live_peers: impl Iterator<Item = (u64, u64, u64)>,
) -> PendingTerminalExit {
    let mut has_same_pid_peer = false;
    let mut has_same_owner_peer = false;
    for (slot, pid, leader_slot) in live_peers {
        if slot == exiting_slot {
            continue;
        }
        if pid == exiting_pid {
            has_same_pid_peer = true;
        }
        if leader_slot == owner_slot {
            has_same_owner_peer = true;
        }
    }
    let detach_sid = if exiting_sid != 0 && exiting_pid == exiting_sid && !has_same_pid_peer {
        exiting_sid
    } else {
        0
    };
    let close_owner = (!has_same_owner_peer).then_some(owner_slot);
    PendingTerminalExit { detach_sid, close_owner }
}

/// Pure rule deciding whether a fatally terminating thread must tear down its sibling threads.
/// Only explicit `de_thread_for_exec` victims exit individually; worker-thread faults kill the group.
#[inline]
pub const fn should_terminate_group_on_fatal(de_thread_victim: bool, signal: i32) -> bool {
    !de_thread_victim || signal != 9
}

#[cfg(not(test))]
#[derive(Clone, Copy)]
pub struct TerminalExitHooks {
    pub close_fds: fn(u64) -> bool,
    pub detach_session: fn(u64),
    pub deliver_hangups: fn(),
    pub cleanup_vm: fn(crate::mm::VmSpaceToken),
    pub finish_foreground: fn(i32, u64, i32),
}

#[cfg(not(test))]
static HOOKS: SpinLock<Option<TerminalExitHooks>> = SpinLock::new(None);

#[cfg(not(test))]
pub fn register_terminal_exit_hooks(hooks: TerminalExitHooks) {
    *HOOKS.lock() = Some(hooks);
}

/// Linear ownership of the two reservations, including callback-free exits.
#[cfg(not(test))]
pub(super) struct ExitReservation {
    plan: PendingTerminalExit,
    exiting: Option<u64>,
}

#[cfg(not(test))]
impl Drop for ExitReservation {
    fn drop(&mut self) {
        for slot in [self.plan.close_owner, self.exiting].into_iter().flatten() {
            CLEANING_SLOTS.unpin(slot);
        }
        super::reap::set_deferred_reap_pending(true);
    }
}

#[cfg(not(test))]
pub(super) fn plan_terminal_exit(table: &[ProcessSlotDescriptor], slot: u64) -> ExitReservation {
    let entry = &table[slot as usize];
    let owner = entry.leader_slot;
    let live_peers = table
        .iter()
        .filter(|e| {
            e.slot != slot
                && !matches!(
                    e.state,
                    TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie
                )
        })
        .map(|e| (e.slot, e.pid, e.leader_slot));
    let mut plan = compute_terminal_exit_plan(slot, entry.pid, entry.sid, owner, live_peers);
    plan.close_owner = plan.close_owner.filter(|&s| CLEANING_SLOTS.pin(s));
    let exiting = (slot != owner && CLEANING_SLOTS.pin(slot)).then_some(slot);
    ExitReservation { plan, exiting }
}

/// Keep pins until every callback returns. Never acquire FD/epoll locks under the scheduler.
#[cfg(not(test))]
pub(super) fn finish_terminal_exit(reservation: ExitReservation) -> bool {
    let hooks = *HOOKS.lock();
    let Some(hooks) = hooks else { return false };
    let pending = reservation.plan;
    if pending.detach_sid != 0 {
        (hooks.detach_session)(pending.detach_sid);
    }
    let woke = pending.close_owner.is_some_and(hooks.close_fds);
    if woke {
        super::sleep::wake_io_waiters();
    }
    (hooks.deliver_hangups)();
    woke
}

#[cfg(not(test))]
pub(super) fn cleanup_vm(vm: crate::mm::VmSpaceToken) {
    let hooks = *HOOKS.lock();
    if let Some(hooks) = hooks {
        (hooks.cleanup_vm)(vm);
    }
}

#[cfg(not(test))]
pub(crate) fn finish_foreground_exit(code: i32, rip: u64, status: i32) {
    let hooks = *HOOKS.lock();
    if let Some(hooks) = hooks {
        (hooks.finish_foreground)(code, rip, status);
    } else {
        super::on_exit_child(rip, status);
    }
}
