//! Park a syscall context until a monotonic PIT deadline, child exit, I/O wakeup, or signal.
use core::sync::atomic::{AtomicU64, Ordering};

use super::{
    active_slot_on, set_active_slot_on, ProcessSlotDescriptor, TaskSlotState, MAX_PROCESSES,
    SCHEDULER_LOCK, SLOT_CONTEXTS, SLOT_DAEMON,
};
use crate::arch::{
    fpu::FpuState,
    idt::timer_ticks,
    sigframe::UserCpuContext,
    syscall::TrapFrame,
};
use crate::sync::SpinLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SleepKind {
    Timer {
        remainder: u64,
        /// Subtract tick rounding when reporting a relative EINTR remainder.
        padding_ns: u32,
    },
    WaitChild { epoch: u64 },
    VforkWait {
        child_slot: u64,
        child_pid: u64,
    },
    SigSuspend,
    RetryIo {
        epoch: u64,
        poll_deadline: Option<u64>,
        restartable: bool,
        select_timeval: u64,
    },
}

#[derive(Debug, Clone, Copy)]
pub struct Sleep {
    pub deadline: u64,
    pub kind: SleepKind,
}

impl Sleep {
    pub const fn timer(deadline: u64, remainder: u64, padding_ns: u32) -> Self {
        Self {
            deadline,
            kind: SleepKind::Timer {
                remainder,
                padding_ns,
            },
        }
    }

    pub const fn wait_child(deadline: u64, epoch: u64) -> Self {
        Self {
            deadline,
            kind: SleepKind::WaitChild { epoch },
        }
    }

    pub const fn vfork_wait(child_slot: u64, child_pid: u64) -> Self {
        Self {
            deadline: u64::MAX,
            kind: SleepKind::VforkWait { child_slot, child_pid },
        }
    }

    pub const fn sigsuspend() -> Self {
        Self {
            deadline: u64::MAX,
            kind: SleepKind::SigSuspend,
        }
    }

    pub const fn retry_io(deadline: u64, epoch: u64) -> Self {
        Self::retry_read_or_io(deadline, epoch, None)
    }

    /// TTY reads need their original start tick for VTIME. Its presence
    /// does not turn read/readv into non-restartable polling operations.
    pub const fn retry_read_or_io(deadline: u64, epoch: u64, start: Option<u64>) -> Self {
        Self {
            deadline,
            kind: SleepKind::RetryIo {
                epoch,
                poll_deadline: start,
                restartable: true,
                select_timeval: 0,
            },
        }
    }

    pub const fn retry_poll(deadline: u64, epoch: u64, expires_tick: u64) -> Self {
        Self::retry_select(deadline, epoch, expires_tick, 0)
    }

    pub const fn retry_select(deadline: u64, epoch: u64, expires_tsc: u64, timeval: u64) -> Self {
        Self {
            deadline,
            kind: SleepKind::RetryIo {
                epoch,
                poll_deadline: Some(expires_tsc),
                restartable: false,
                select_timeval: timeval,
            },
        }
    }
}

static IO_EPOCH: AtomicU64 = AtomicU64::new(0);

type PollCall = [u64; 6];
static POLL_RETRIES: SpinLock<[Option<(PollCall, u64)>; MAX_PROCESSES]> =
    SpinLock::new([None; MAX_PROCESSES]);

/// Save and replace only the calling thread's mask in one scheduler critical section.
pub fn enter_temp_sigmask(mask: u64) {
    let slot = super::active_slot() as usize;
    let mut table = SCHEDULER_LOCK.lock();
    if let Some(entry) = table.get_mut(slot) {
        if entry.saved_poll_mask.is_none() {
            entry.saved_poll_mask = Some(entry.blocked_signals);
            entry.blocked_signals = mask & !super::signals::UNMASKABLE;
        }
    }
}

pub fn restore_temp_sigmask() {
    let slot = super::active_slot() as usize;
    let mut table = SCHEDULER_LOCK.lock();
    if let Some(entry) = table.get_mut(slot) {
        if let Some(old) = entry.saved_poll_mask.take() {
            entry.blocked_signals = old;
        }
    }
}

pub fn io_wake_epoch() -> u64 {
    IO_EPOCH.load(Ordering::Acquire)
}

pub(super) fn bump_io_wake_epoch() {
    IO_EPOCH.fetch_add(1, Ordering::Release);
}

/// Updates the remaining time for Linux select, including a signal wakeup before the syscall replays.
pub fn write_select_timeval(addr: u64, deadline_tsc: u64) {
    if addr == 0 {
        return;
    }
    let remaining = u128::from(deadline_tsc.saturating_sub(crate::time::read_tsc()));
    let usec = remaining * 1_000_000 / u128::from(crate::time::tsc_hz());
    let mut tv = [0u8; 16];
    tv[..8].copy_from_slice(&((usec / 1_000_000) as i64).to_le_bytes());
    tv[8..].copy_from_slice(&((usec % 1_000_000) as i64).to_le_bytes());
    // Linux keeps the select result if the original timeval cannot be updated.
    let _ = crate::arch::syscall::write_user_bytes(addr, &tv);
}

/// Carries the original absolute timeout through a replay of this exact syscall.
pub fn take_poll_deadline(frame: &TrapFrame) -> Option<u64> {
    let slot = super::active_slot() as usize;
    let call = [
        frame.user_rip,
        frame.user_rsp,
        frame.rax,
        frame.rdi,
        frame.rsi,
        frame.rdx,
    ];
    POLL_RETRIES.lock()[slot]
        .take_if(|(saved, _)| *saved == call)
        .map(|(_, deadline)| deadline)
}

pub(super) fn clear_poll_retry(slot: u64) {
    let idx = slot as usize;
    if idx < MAX_PROCESSES {
        POLL_RETRIES.lock()[idx] = None;
    }
}

pub(crate) fn park(cpu: usize, frame: &TrapFrame, mut sleep: Sleep) {
    let mut fpu = FpuState::new();
    fpu.save();
    let ctx =
        UserCpuContext::from_syscall_trap(frame, &fpu, crate::arch::syscall::get_user_fs_base());
    let mut table = SCHEDULER_LOCK.lock();
    if let SleepKind::RetryIo { epoch, .. } = sleep.kind {
        if epoch != io_wake_epoch() {
            sleep.deadline = 0;
        }
    } else if let SleepKind::WaitChild { epoch } = sleep.kind {
        // Close the scan-to-park gap even for default or blocked SIGCHLD.
        if epoch != super::child_exit_epoch() {
            sleep.deadline = 0;
        }
    } else if let SleepKind::VforkWait { child_slot, child_pid } = sleep.kind {
        let ci = child_slot as usize;
        let still_vforking = ci < MAX_PROCESSES
            && table[ci].pid == child_pid
            && table[ci].vfork_parent_slot == Some(active_slot_on(cpu))
            && !matches!(table[ci].state, TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie);
        if !still_vforking {
            sleep.deadline = 0;
        }
    }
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
    entry.sleep.is_none_or(|s| match s.kind {
        SleepKind::VforkWait { .. } => {
            s.deadline == 0 || super::signals::fatal_signal(entry.slot) != 0
        }
        SleepKind::SigSuspend => {
            super::signals::fatal_signal(entry.slot) != 0
                || super::signals::caught_signal(entry).is_some()
        }
        _ => {
            timer_ticks() >= s.deadline
                || super::signals::fatal_signal(entry.slot) != 0
                || super::signals::caught_signal(entry).is_some()
        }
    })
}

/// Atomically takes any pending sleep descriptor for the active slot outside interrupt context.
pub(crate) fn take_active_sleep() -> Option<Sleep> {
    let slot = super::active_slot();
    let mut table = SCHEDULER_LOCK.lock();
    table
        .iter_mut()
        .find(|e| e.slot == slot && e.state != TaskSlotState::Free)
        .and_then(|e| e.sleep.take())
}

/// Called in the incoming address space, outside the runqueue and context locks.
pub(super) fn finish(sleep: Option<Sleep>, ctx: &mut UserCpuContext) {
    if super::signals::fatal_signal(super::active_slot()) != 0 {
        return;
    }
    if let Some(sleep) = sleep {
        match sleep.kind {
            SleepKind::Timer {
                remainder,
                padding_ns,
            } => {
                let remaining = sleep.deadline.saturating_sub(timer_ticks());
                ctx.tf.rax = 0;
                if remaining != 0 {
                    ctx.tf.rax = (-4i64) as u64;
                    if remainder != 0 {
                        let ns = (u128::from(remaining) * 10_000_000)
                            .saturating_sub(u128::from(padding_ns));
                        let mut ts = [0u8; 16];
                        ts[..8].copy_from_slice(&((ns / 1_000_000_000) as u64).to_le_bytes());
                        ts[8..].copy_from_slice(&((ns % 1_000_000_000) as u64).to_le_bytes());
                        if crate::arch::syscall::write_user_bytes(remainder, &ts).is_err() {
                            ctx.tf.rax = (-14i64) as u64;
                        }
                    }
                }
            }
            SleepKind::VforkWait { child_pid, .. } => {
                ctx.tf.rax = child_pid;
            }
            SleepKind::SigSuspend => {
                ctx.tf.rax = (-4i64) as u64; // -EINTR
            }
            SleepKind::WaitChild { .. } | SleepKind::RetryIo { .. } => {
                let interrupted = has_pending_caught_signal();
                let restartable = matches!(sleep.kind, SleepKind::WaitChild { .. }
                    | SleepKind::RetryIo { restartable: true, .. });
                let restart = interrupted && restartable
                    && super::signals::peek_caught_signal_flags(super::active_slot())
                        & crate::arch::sigframe::SA_RESTART != 0;
                if !interrupted || restart {
                    if let SleepKind::RetryIo { poll_deadline: Some(deadline), .. } = sleep.kind {
                        let tf = &ctx.tf;
                        let call = [tf.rip, tf.rsp, tf.rax, tf.rdi, tf.rsi, tf.rdx];
                        POLL_RETRIES.lock()[super::active_slot() as usize] = Some((call, deadline));
                    }
                    // Keep RAX and the argument registers. If interrupted, the
                    // signal frame must contain the RIP of the SYSCALL itself.
                    ctx.tf.rip -= 2;
                    if !interrupted {
                        return;
                    }
                } else {
                    // A signal handler must save the post-syscall RIP and the EINTR result.
                    if let SleepKind::RetryIo { poll_deadline: Some(deadline), select_timeval, .. } = sleep.kind {
                        write_select_timeval(select_timeval, deadline);
                    }
                    ctx.tf.rax = (-4i64) as u64;
                }
            }
        }
    }
    crate::arch::sigframe::deliver_signal_to_context(ctx);
    restore_temp_sigmask();
}

/// Publishes an I/O transition while holding the runqueue lock used by park().
pub(super) fn wake_io_waiters_locked(table: &mut [ProcessSlotDescriptor]) -> bool {
    IO_EPOCH.fetch_add(1, Ordering::Release);
    let mut woke = false;
    for entry in table {
        if let Some(sleep) = entry
            .sleep
            .as_mut()
            .filter(|s| matches!(s.kind, SleepKind::RetryIo { .. }) && s.deadline != 0)
        {
            sleep.deadline = 0;
            woke = true;
        }
    }
    woke
}

/// Wakes any Ring 3 task parked in cooperative pipe/I/O retry sleep.
pub fn wake_io_waiters() {
    let woke = wake_io_waiters_locked(&mut *SCHEDULER_LOCK.lock());
    if woke {
        super::kick_one_idle_cpu();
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
    let idx = slot as usize;
    if idx >= MAX_PROCESSES {
        return;
    }
    let mut table = SCHEDULER_LOCK.lock();
    let entry = &mut table[idx];
    if entry.state != TaskSlotState::Free {
        entry.execed = true;
        super::signals::reset_slot_caught_actions_locked(entry);
    }
}
