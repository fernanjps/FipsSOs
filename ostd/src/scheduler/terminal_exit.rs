//! FD-table teardown under the runqueue lock; signal delivery after unlocking.
use super::{slot_fd_owner, ProcessSlotDescriptor, TaskSlotState};
use crate::sync::SpinLock;

#[derive(Clone, Copy)]
pub struct TerminalExitHooks {
    pub close_fds: fn(u64) -> bool,
    pub detach_session: fn(u64),
    pub deliver_hangups: fn(),
    pub cleanup_vm: fn(crate::mm::VmSpaceToken),
    pub finish_foreground: fn(i32, u64, i32),
}

static HOOKS: SpinLock<Option<TerminalExitHooks>> = SpinLock::new(None);

pub fn register_terminal_exit_hooks(hooks: TerminalExitHooks) {
    *HOOKS.lock() = Some(hooks);
}

pub(super) fn deliver_exit_hangups() {
    let hooks = *HOOKS.lock();
    if let Some(hooks) = hooks { (hooks.deliver_hangups)(); }
}

pub(super) fn close_last_pipe_table(table: &mut [ProcessSlotDescriptor], slot: u64) -> bool {
    let Some(hooks) = *HOOKS.lock() else { return false; };
    let owner = slot_fd_owner(slot);
    let entry = &table[slot as usize];
    let live_peer = |e: &&ProcessSlotDescriptor| e.slot != slot &&
        !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie);
    if entry.sid != 0 && entry.pid == entry.sid &&
        !table.iter().filter(live_peer).any(|e| e.pid == entry.pid) {
        (hooks.detach_session)(entry.sid);
    }
    if table.iter().filter(live_peer).any(|e| e.leader_slot == owner) {
        return false;
    }
    (hooks.close_fds)(owner) && super::sleep::wake_io_waiters_locked(table)
}

pub(super) fn cleanup_vm(vm: crate::mm::VmSpaceToken) {
    let hooks = *HOOKS.lock();
    if let Some(hooks) = hooks {
        (hooks.cleanup_vm)(vm);
    }
}

pub(crate) fn finish_foreground_exit(code: i32, rip: u64, status: i32) {
    let hooks = *HOOKS.lock();
    if let Some(hooks) = hooks {
        (hooks.finish_foreground)(code, rip, status);
    } else {
        super::on_exit_child(rip, status);
    }
}
