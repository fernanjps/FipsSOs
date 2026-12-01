//! Park a syscall context until a monotonic PIT deadline, child exit, I/O wakeup, or signal.
use crate::arch::{
    fpu::FpuState,
    idt::{timer_ticks, RESCHED_IPI_VECTOR},
    sigframe::UserCpuContext,
    smp::send_ipi_all_excluding_self,
    syscall::TrapFrame,
};
use super::{
    active_slot_on, set_active_slot_on, TaskSlotState, SCHEDULER_LOCK, SLOT_CONTEXTS, SLOT_DAEMON,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SleepKind {
    Timer {
        remainder: u64,
        /// Subtract tick rounding when reporting a relative EINTR remainder.
        padding_ns: u32,
    },
    WaitChild,
    RetryIo,
}

#[derive(Debug, Clone, Copy)]
pub struct Sleep {
    pub deadline: u64,
    pub kind: SleepKind,
}

impl Sleep {
    pub const fn timer(deadline: u64, remainder: u64, padding_ns: u32) -> Self {
        Self { deadline, kind: SleepKind::Timer { remainder, padding_ns } }
    }

    pub const fn wait_child(deadline: u64) -> Self {
        Self { deadline, kind: SleepKind::WaitChild }
    }

    pub const fn retry_io(deadline: u64) -> Self {
        Self { deadline, kind: SleepKind::RetryIo }
    }
}

pub(crate) fn park(cpu: usize, frame: &TrapFrame, sleep: Sleep) {
    let mut fpu = FpuState::new();
    fpu.save();
    let ctx =
        UserCpuContext::from_syscall_trap(frame, &fpu, crate::arch::syscall::get_user_fs_base());
    let mut table = SCHEDULER_LOCK.lock();
    let idx = active_slot_on(cpu) as usize;
    SLOT_CONTEXTS.lock()[idx] = ctx;
    let entry = &mut table[idx];
    entry.cr3_phys = crate::mm::active_cr3();
    entry.sleep = Some(sleep);
    entry.state = TaskSlotState::Ready;
    entry.is_running = false;
    // Detach before another CPU can acquire this context (including an immediate signal wakeup).
    crate::mm::vm_space::switch_cr3(crate::mm::master_kernel_cr3());
    set_active_slot_on(cpu, SLOT_DAEMON);
}

pub(super) fn due(entry: &super::ProcessSlotDescriptor) -> bool {
    entry.sleep.is_none_or(|s| {
        timer_ticks() >= s.deadline
            || super::signals::fatal_signal(entry.slot) != 0
            || super::signals::caught_signal(entry).is_some()
    })
}

/// Called in the incoming address space, outside the runqueue and context locks.
pub(super) fn finish(sleep: Option<Sleep>, ctx: &mut UserCpuContext) {
    if super::signals::fatal_signal(super::active_slot()) != 0 {
        return;
    }
    if let Some(sleep) = sleep {
        match sleep.kind {
            SleepKind::Timer { remainder, padding_ns } => {
                let remaining = sleep.deadline.saturating_sub(timer_ticks());
                ctx.tf.rax = 0;
                if remaining != 0 {
                    ctx.tf.rax = (-4i64) as u64;
                    if remainder != 0 {
                        let ns = (u128::from(remaining) * 10_000_000).saturating_sub(u128::from(padding_ns));
                        let mut ts = [0u8; 16];
                        ts[..8].copy_from_slice(&((ns / 1_000_000_000) as u64).to_le_bytes());
                        ts[8..].copy_from_slice(&((ns % 1_000_000_000) as u64).to_le_bytes());
                        if crate::arch::syscall::write_user_bytes(remainder, &ts).is_err() {
                            ctx.tf.rax = (-14i64) as u64;
                        }
                    }
                }
            }
            SleepKind::WaitChild | SleepKind::RetryIo => {
                if !has_pending_caught_signal() {
                    // SYSCALL is two bytes. Keep RAX and all six argument registers for retry.
                    ctx.tf.rip -= 2;
                    return;
                }
                // A signal handler must save the post-syscall RIP and the EINTR result.
                ctx.tf.rax = (-4i64) as u64;
            }
        }
    }
    crate::arch::sigframe::deliver_signal_to_context(ctx);
}

/// Wakes any Ring 3 task parked in cooperative pipe/I/O retry sleep.
pub fn wake_io_waiters() {
    let mut woke = false;
    {
        let mut table = SCHEDULER_LOCK.lock();
        for entry in table.iter_mut() {
            if let Some(sleep) = entry.sleep.as_mut().filter(|s| s.kind == SleepKind::RetryIo && s.deadline != 0) {
                sleep.deadline = 0;
                woke = true;
            }
        }
    }
    if woke {
        let _ = send_ipi_all_excluding_self(RESCHED_IPI_VECTOR as u8);
    }
}

/// Returns `true` if the active slot has a pending unblocked signal with a user handler.
pub fn has_pending_caught_signal() -> bool {
    let slot = super::active_slot();
    let table = SCHEDULER_LOCK.lock();
    table
        .iter()
        .find(|e| e.slot == slot && e.state != TaskSlotState::Free)
        .is_some_and(super::signals::caught_signal_present)
}

/// Resets caught signal dispositions (`handler > 1`) to `SIG_DFL` on POSIX `execve`, preserving `SIG_IGN`.
pub fn reset_sigactions_for_exec(slot: u64) {
    let mut table = SCHEDULER_LOCK.lock();
    if let Some(entry) = table.iter_mut().find(|e| e.slot == slot && e.state != TaskSlotState::Free) {
        for action in &mut entry.sig_actions {
            if action.handler > 1 {
                *action = Default::default();
            }
        }
    }
}
