//! Park a syscall context until a monotonic PIT deadline or a caught signal.
use super::{
    active_slot_on, set_active_slot_on, TaskSlotState, SCHEDULER_LOCK, SLOT_CONTEXTS, SLOT_DAEMON,
};
use crate::arch::{fpu::FpuState, idt::timer_ticks, sigframe::UserCpuContext, syscall::TrapFrame};

#[derive(Debug, Clone, Copy)]
pub struct Sleep {
    pub deadline: u64,
    pub remainder: u64,
    /// Subtract tick rounding when reporting a relative EINTR remainder.
    pub padding_ns: u32,
}

pub(crate) fn park(cpu: usize, frame: &TrapFrame, sleep: Sleep) {
    let mut fpu = FpuState::new();
    fpu.save();
    let mut ctx =
        UserCpuContext::from_syscall_trap(frame, &fpu, crate::arch::syscall::get_user_fs_base());
    ctx.tf.rax = 0;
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
    let Some(sleep) = sleep else { return };
    let remaining = sleep.deadline.saturating_sub(timer_ticks());
    if remaining == 0 {
        return;
    }
    ctx.tf.rax = (-4i64) as u64;
    if sleep.remainder != 0 {
        let ns = (u128::from(remaining) * 10_000_000).saturating_sub(u128::from(sleep.padding_ns));
        let mut ts = [0u8; 16];
        ts[..8].copy_from_slice(&((ns / 1_000_000_000) as u64).to_le_bytes());
        ts[8..].copy_from_slice(&((ns % 1_000_000_000) as u64).to_le_bytes());
        if crate::arch::syscall::write_user_bytes(sleep.remainder, &ts).is_err() {
            ctx.tf.rax = (-14i64) as u64;
        }
    }
    crate::arch::sigframe::deliver_signal_to_context(ctx);
}
