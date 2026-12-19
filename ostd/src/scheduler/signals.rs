//! POSIX & Real-Time (`1..=64`) Signal Dispatch, Per-Thread Mask & Alt-Stack (`ostd::scheduler::signals`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use crate::arch::idt::RESCHED_IPI_VECTOR;
use crate::arch::sigframe::{SA_NODEFER, SA_RESETHAND};
use crate::arch::smp::send_ipi_all_excluding_self;
use crate::sync::SpinLock;
use super::slots::{
    ProcessSlotDescriptor, SigActionSpec, SignalAltStack, TaskSlotState, MAX_PROCESSES,
    MAX_SIGNALS, SCHEDULER_LOCK, SLOT_BG_DOWNLOADER, SLOT_DAEMON, SLOT_SHELL,
};
use super::smp_idle::{CPU_CONTROLS, MAX_CPUS};
use super::{
    BG_DOWNLOADER_ACTIVE, BG_DOWNLOADER_PID, BG_HTTPD_ACTIVE, BG_HTTPD_PID, DAEMON_ACTIVE,
    DAEMON_PID, SHELL_PID,
};

/// Per-slot signal disposition table (`256 * 64 * 32 = 512 KiB` in `.bss`).
/// Lock order invariant: ALWAYS acquire `SCHEDULER_LOCK` before `SLOT_SIG_ACTIONS`.
static SLOT_SIG_ACTIONS: SpinLock<[[SigActionSpec; MAX_SIGNALS]; MAX_PROCESSES]> =
    SpinLock::new([[SigActionSpec::empty(); MAX_SIGNALS]; MAX_PROCESSES]);

/// Per-slot last sender PID per signal (`256 * 64 * 4 = 64 KiB` in `.bss`, `SCHEDULER_LOCK` before lock).
static SLOT_SIG_SENDERS: SpinLock<[[u32; MAX_SIGNALS]; MAX_PROCESSES]> =
    SpinLock::new([[0u32; MAX_SIGNALS]; MAX_PROCESSES]);

/// Per-slot monotonic signal delivery epoch for `signalfd4` `EPOLLET` edge detection.
static SLOT_SIG_EPOCHS: [AtomicU64; MAX_PROCESSES] = [const { AtomicU64::new(0) }; MAX_PROCESSES];

// Linux sigset_t numbers signal N (1..=64) at bit (N - 1). SIGKILL=9 (bit 8), SIGSTOP=19 (bit 18).
pub(super) const UNMASKABLE: u64 = (1u64 << 8) | (1u64 << 18);

/// Returns `true` if `sig` (`1..=64`) terminates the process by default under POSIX (`SIG_DFL`).
#[inline]
pub const fn is_default_fatal_signal(sig: usize) -> bool {
    matches!(sig, 1..=15 | 24..=27 | 29..=64)
}

/// Returns `true` if `sig` (`1..=64`) is ignored by default under POSIX (`SIG_DFL`).
#[inline]
pub const fn is_default_ignored_signal(sig: usize) -> bool {
    matches!(sig, 17 | 18 | 23 | 28) // SIGCHLD, SIGCONT, SIGURG, SIGWINCH
}

#[inline]
fn sig_bit(sig: usize) -> u64 {
    debug_assert!((1..=MAX_SIGNALS).contains(&sig));
    1u64 << (sig - 1)
}

fn recompute_sig_masks(actions: &[SigActionSpec; MAX_SIGNALS]) -> (u64, u64) {
    let mut caught = 0u64;
    let mut ignored = 0u64;
    for (idx, act) in actions.iter().enumerate() {
        let bit = 1u64 << idx;
        if act.handler > 1 {
            caught |= bit;
        } else if act.handler == 1 {
            ignored |= bit;
        }
    }
    (caught, ignored)
}

/// Clears all signal actions for `slot` (caller must hold `SCHEDULER_LOCK`).
pub(crate) fn clear_slot_sig_actions(slot: u64) {
    let idx = slot as usize;
    if idx < MAX_PROCESSES {
        let mut tbl = SLOT_SIG_ACTIONS.lock();
        tbl[idx] = [SigActionSpec::empty(); MAX_SIGNALS];
        SLOT_SIG_SENDERS.lock()[idx] = [0u32; MAX_SIGNALS];
    }
}

/// Copies signal actions from `src_slot` to `dst_slot`, optionally resetting caught handlers for `exec`.
/// Caller must hold `SCHEDULER_LOCK`. Returns `(caught_sig_mask, ignored_sig_mask)`.
pub(crate) fn copy_slot_sig_actions(
    src_slot: u64,
    dst_slot: u64,
    reset_caught: bool,
) -> (u64, u64) {
    let si = src_slot as usize;
    let di = dst_slot as usize;
    if si >= MAX_PROCESSES || di >= MAX_PROCESSES {
        return (0, 0);
    }
    let mut tbl = SLOT_SIG_ACTIONS.lock();
    let mut copied = tbl[si];
    if reset_caught {
        for act in &mut copied {
            if act.handler > 1 {
                *act = SigActionSpec::empty();
            }
        }
    }
    tbl[di] = copied;
    recompute_sig_masks(&tbl[di])
}

/// Resets caught signal dispositions (`handler > 1`) to `SIG_DFL` on POSIX `execve`, preserving `SIG_IGN`.
pub(crate) fn reset_slot_caught_actions_locked(entry: &mut ProcessSlotDescriptor) {
    let idx = entry.slot as usize;
    if idx >= MAX_PROCESSES {
        return;
    }
    let mut tbl = SLOT_SIG_ACTIONS.lock();
    for act in &mut tbl[idx] {
        if act.handler > 1 {
            *act = SigActionSpec::empty();
        }
    }
    let (caught, ignored) = recompute_sig_masks(&tbl[idx]);
    entry.caught_sig_mask = caught;
    entry.ignored_sig_mask = ignored;
    entry.alt_stack = SignalAltStack::disabled();
}

/// Updates `sig_actions[signum - 1]` across all slots belonging to process/thread-group `pid`.
pub fn set_sigaction_spec(pid: u64, signum: usize, spec: SigActionSpec) -> Result<SigActionSpec, i32> {
    if signum == 0 || signum > MAX_SIGNALS || signum == 9 || signum == 19 {
        return Err(-22); // -EINVAL
    }
    let mut table = SCHEDULER_LOCK.lock();
    let mut actions = SLOT_SIG_ACTIONS.lock();
    let first_idx = table
        .iter()
        .position(|e| {
            e.pid == pid
                && e.state != TaskSlotState::Free
        })
        .ok_or(-3i32)?;
    let old = actions[first_idx][signum - 1];
    let bit = sig_bit(signum);

    for (idx, entry) in table.iter_mut().enumerate() {
        if entry.pid == pid
            && entry.state != TaskSlotState::Free
        {
            actions[idx][signum - 1] = spec;
            if spec.handler > 1 {
                entry.caught_sig_mask |= bit;
                entry.ignored_sig_mask &= !bit;
            } else if spec.handler == 1 {
                entry.caught_sig_mask &= !bit;
                entry.ignored_sig_mask |= bit;
                entry.pending_signals &= !bit;
                if signum >= 32 {
                    entry.rt_repeats[signum - 32] = 0;
                }
            } else {
                entry.caught_sig_mask &= !bit;
                entry.ignored_sig_mask &= !bit;
            }
        }
    }
    Ok(old)
}

/// Returns the current `SigActionSpec` registered for `signum` (`1..=64`) in `pid`.
pub fn get_sigaction_spec(pid: u64, signum: usize) -> SigActionSpec {
    if signum == 0 || signum > MAX_SIGNALS {
        return SigActionSpec::default();
    }
    let table = SCHEDULER_LOCK.lock();
    let Some(idx) = table.iter().position(|e| {
        e.pid == pid
            && e.state != TaskSlotState::Free
    }) else {
        return SigActionSpec::default();
    };
    SLOT_SIG_ACTIONS.lock()[idx][signum - 1]
}

pub fn set_sigaction(pid: u64, signum: usize, handler: u64) -> Result<u64, i32> {
    let old = set_sigaction_spec(pid, signum, SigActionSpec { handler, ..Default::default() })?;
    Ok(old.handler)
}

pub fn get_sigaction(pid: u64, signum: usize) -> u64 {
    get_sigaction_spec(pid, signum).handler
}

/// Checks whether unblocking signals exposed a pending default-fatal signal on `entry`.
fn check_unblocked_default_fatal(entry: &ProcessSlotDescriptor) {
    let deliverable = entry.pending_signals & !entry.blocked_signals;
    let dfl = deliverable & !entry.caught_sig_mask & !entry.ignored_sig_mask;
    if dfl == 0 {
        return;
    }
    let mut bits = dfl;
    while bits != 0 {
        let tz = bits.trailing_zeros() as usize;
        let sig = tz + 1;
        if is_default_fatal_signal(sig) {
            set_fatal_signal(entry.slot, sig as u8);
            return;
        }
        bits &= bits - 1;
    }
}

/// Updates the blocked signal mask strictly for thread `slot` (per-thread POSIX `sigprocmask`).
/// `how`: 0 = SIG_BLOCK, 1 = SIG_UNBLOCK, 2 = SIG_SETMASK.
pub fn set_sigprocmask_for_slot(slot: u64, how: i32, set: u64) -> Result<u64, i32> {
    let idx = slot as usize;
    if idx >= MAX_PROCESSES {
        return Err(-3);
    }
    let mut table = SCHEDULER_LOCK.lock();
    let entry = &mut table[idx];
    if entry.state == TaskSlotState::Free {
        return Err(-3);
    }
    let old = entry.blocked_signals;
    let mut new_mask = match how {
        0 => old | set,
        1 => old & !set,
        2 => set,
        _ => return Err(-22),
    };
    new_mask &= !UNMASKABLE;
    entry.blocked_signals = new_mask;
    check_unblocked_default_fatal(entry);
    Ok(old)
}

/// Returns the per-thread blocked signal mask of `slot`.
pub fn get_sigprocmask_for_slot(slot: u64) -> u64 {
    let idx = slot as usize;
    if idx >= MAX_PROCESSES {
        return 0;
    }
    let table = SCHEDULER_LOCK.lock();
    if table[idx].state != TaskSlotState::Free {
        table[idx].blocked_signals
    } else {
        0
    }
}

pub fn set_sigprocmask(_pid: u64, how: i32, set: u64) -> Result<u64, i32> {
    set_sigprocmask_for_slot(super::active_slot(), how, set)
}

pub fn get_sigprocmask(_pid: u64) -> u64 {
    get_sigprocmask_for_slot(super::active_slot())
}

/// Returns the pending signal bitmask of `slot` (`rt_sigpending (127)`).
pub fn get_pending_signals_for_slot(slot: u64) -> u64 {
    let idx = slot as usize;
    if idx >= MAX_PROCESSES {
        return 0;
    }
    let table = SCHEDULER_LOCK.lock();
    if table[idx].state != TaskSlotState::Free {
        table[idx].pending_signals
    } else {
        0
    }
}

/// Take the pending mask and its edge epoch under the same lock. Thread readers
/// also observe new blocked signals delivered to their process leader.
pub fn signalfd_readiness(slot: u64, mask: u64) -> (u64, u64) {
    let idx = slot as usize;
    let eff_mask = mask & !UNMASKABLE;
    if idx >= MAX_PROCESSES || eff_mask == 0 { return (0, 0); }
    let table = SCHEDULER_LOCK.lock();
    if table[idx].state == TaskSlotState::Free { return (0, 0); }
    let mut hits = table[idx].pending_signals & eff_mask;
    let mut epoch = SLOT_SIG_EPOCHS[idx].load(Ordering::Acquire);
    if table[idx].is_thread {
        let pid = table[idx].pid;
        if let Some((i, leader)) = table.iter().enumerate().find(|(_, e)| {
            e.pid == pid && !e.is_thread && e.state != TaskSlotState::Free
        }) {
            hits |= leader.pending_signals & leader.blocked_signals & eff_mask;
            epoch = epoch.wrapping_add(SLOT_SIG_EPOCHS[i].load(Ordering::Acquire));
        }
    }
    (hits, epoch)
}

/// Atomically pops the lowest pending signal matching `mask` for `signalfd4` `read(2)`.
/// Returns `Some((signo, sender_pid, sender_uid, si_code))`.
pub fn pop_pending_signal_for_signalfd(slot: u64, mask: u64) -> Option<(u32, u32, u32, i32)> {
    let idx = slot as usize;
    let eff_mask = mask & !UNMASKABLE;
    if idx >= MAX_PROCESSES || eff_mask == 0 {
        return None;
    }
    let mut table = SCHEDULER_LOCK.lock();
    if table[idx].state == TaskSlotState::Free {
        return None;
    }
    let target_idx = if (table[idx].pending_signals & eff_mask) != 0 {
        idx
    } else if table[idx].is_thread {
        let pid = table[idx].pid;
        table
            .iter()
            .position(|e| {
                e.pid == pid
                    && !e.is_thread
                    && e.state != TaskSlotState::Free
                    && (e.pending_signals & e.blocked_signals & eff_mask) != 0
            })?
    } else {
        return None;
    };
    let mut avail = table[target_idx].pending_signals & eff_mask;
    if target_idx != idx { avail &= table[target_idx].blocked_signals; }
    if avail == 0 {
        return None;
    }
    let tz = avail.trailing_zeros() as usize;
    let sig = tz + 1;
    let bit = sig_bit(sig);
    let entry = &mut table[target_idx];
    if sig >= 32 && entry.rt_repeats[sig - 32] != 0 {
        entry.rt_repeats[sig - 32] -= 1;
    } else {
        entry.pending_signals &= !bit;
    }
    let sender_pid = SLOT_SIG_SENDERS.lock()[target_idx][sig - 1];
    Some((sig as u32, sender_pid, 0, 0))
}

/// Inspects and/or updates the per-thread alternate signal stack (`sigaltstack (131)`).
pub fn sigaltstack_for_slot(
    slot: u64,
    new_ss: Option<SignalAltStack>,
    cur_user_rsp: u64,
) -> Result<SignalAltStack, i32> {
    let idx = slot as usize;
    if idx >= MAX_PROCESSES {
        return Err(-3);
    }
    let mut table = SCHEDULER_LOCK.lock();
    let entry = &mut table[idx];
    if entry.state == TaskSlotState::Free {
        return Err(-3);
    }
    let on_stack = entry.alt_stack.contains_sp(cur_user_rsp);
    let mut old = entry.alt_stack;
    if on_stack {
        old.flags |= SignalAltStack::SS_ONSTACK;
    }
    if let Some(ss) = new_ss {
        if on_stack {
            return Err(-1); // -EPERM: cannot modify altstack while executing on it
        }
        let known_flags = SignalAltStack::SS_DISABLE | SignalAltStack::SS_ONSTACK;
        if (ss.flags & !known_flags) != 0 {
            return Err(-22); // -EINVAL
        }
        if (ss.flags & SignalAltStack::SS_DISABLE) != 0 {
            entry.alt_stack = SignalAltStack::disabled();
        } else {
            if ss.size < SignalAltStack::MINSIGSTKSZ {
                return Err(-12); // -ENOMEM
            }
            if ss.sp < crate::mm::USER_SPACE_LOW_BASE
                || ss.sp.checked_add(ss.size).is_none_or(|end| {
                    !crate::arch::x86_64::exec_stack::is_canonical_user_addr(end)
                })
            {
                return Err(-14); // -EFAULT
            }
            entry.alt_stack = SignalAltStack { sp: ss.sp, flags: 0, size: ss.size };
        }
    }
    Ok(old)
}

/// Restores `blocked_signals` for `slot` when returning from a signal handler (`SYS_RT_SIGRETURN`).
pub fn restore_sigprocmask_for_slot(slot: u64, mask: u64) {
    let idx = slot as usize;
    if idx >= MAX_PROCESSES {
        return;
    }
    let mut table = SCHEDULER_LOCK.lock();
    let entry = &mut table[idx];
    if entry.state != TaskSlotState::Free {
        entry.blocked_signals = mask & !UNMASKABLE;
        check_unblocked_default_fatal(entry);
    }
}

// A fatal request belongs to the task until its CPU exits Ring 3. The sender never
// recycles its slot or address space while a syscall on another CPU is still using them.
static FATAL_SIGNALS: [AtomicU8; MAX_PROCESSES] = [const { AtomicU8::new(0) }; MAX_PROCESSES];

pub(crate) fn set_fatal_signal(slot: u64, sig: u8) {
    let idx = slot as usize;
    if idx < MAX_PROCESSES {
        FATAL_SIGNALS[idx].store(sig, Ordering::Release);
    }
}

/// Forces an immediate fatal signal (e.g., `SIGSEGV (11)` when signal frame write faults).
pub fn force_fatal_signal(slot: u64, sig: u8) {
    set_fatal_signal(slot, sig);
}

pub(crate) fn fatal_signal(slot: u64) -> u8 {
    let idx = slot as usize;
    if idx < MAX_PROCESSES {
        FATAL_SIGNALS[idx].load(Ordering::Acquire)
    } else {
        0
    }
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
    mut table: crate::sync::SpinLockGuard<'_, [ProcessSlotDescriptor; MAX_PROCESSES]>,
    i: usize,
    sig: usize,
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
    let assigned_cpu = table[i].assigned_cpu as usize;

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
    let caller_slot = super::active_slot() as usize;
    let sender_pid = if caller_slot < MAX_PROCESSES && table[caller_slot].state != TaskSlotState::Free {
        table[caller_slot].pid as u32
    } else {
        0
    };
    if i < MAX_PROCESSES {
        SLOT_SIG_SENDERS.lock()[i][sig - 1] = sender_pid;
        SLOT_SIG_EPOCHS[i].fetch_add(1, Ordering::Release);
    }
    if state == TaskSlotState::Starting {
        if fatal_now {
            set_fatal_signal(target_slot, sig as u8);
        }
        table[i].pending_signals |= bit;
        return Ok(());
    }
    if fatal_now {
        set_fatal_signal(target_slot, sig as u8);
        table[i].pending_signals |= bit;
        if let Some(ref mut sl) = table[i].sleep {
            sl.deadline = 0;
        }
        drop(table);
        super::futex::cancel_waiters_for_signal(target_slot, tid);
        let _ = send_ipi_all_excluding_self(RESCHED_IPI_VECTOR as u8);
        return Ok(());
    }

    table[i].pending_signals |= bit;
    let was_sleeping = table[i].sleep.is_some();
    let mut woke_signalfd_io = false;
    if unblocked {
        if let Some(ref mut sl) = table[i].sleep {
            if !matches!(sl.kind, super::SleepKind::VforkWait { .. }) {
                sl.deadline = 0;
            }
        }
    } else {
        // Publish before a concurrent park even if the leader is not asleep yet.
        super::sleep::bump_io_wake_epoch();
        let pid = table[i].pid;
        for task in table.iter_mut().filter(|task| task.pid == pid) {
            if let Some(sl) = task.sleep.as_mut() {
                if matches!(sl.kind, super::SleepKind::RetryIo { .. }) && sl.deadline != 0 {
                    sl.deadline = 0;
                    woke_signalfd_io = true;
                }
            }
        }
    }
    let need_ipi = woke_signalfd_io
        || (unblocked
            && (was_sleeping
                || (state == TaskSlotState::Running && assigned_cpu != crate::arch::current_cpu_index())));
    drop(table);

    if unblocked && state == TaskSlotState::Blocked {
        super::futex::cancel_waiters_for_signal(target_slot, tid);
    } else if need_ipi {
        let _ = send_ipi_all_excluding_self(RESCHED_IPI_VECTOR as u8);
    }
    Ok(())
}

/// Sends signal `sig` (`0..=64`) to process `pid` (preferring an unblocked thread, leader first).
pub fn send_signal(pid: u64, sig: usize) -> Result<(), i64> {
    if sig > MAX_SIGNALS {
        return Err(-22);
    }
    let bit = if sig > 0 { sig_bit(sig) } else { 0 };
    let kill_group = (sig == 9 && pid != 0).then(|| Vec::with_capacity(MAX_PROCESSES));
    let table = SCHEDULER_LOCK.lock();
    let live = |e: &ProcessSlotDescriptor| !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited);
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
        if pid == daemon_pid || pid == bg_pid {
            return Ok(());
        }
        return Err(-3);
    };
    if let Some(peers) = kill_group {
        // kill(pid, SIGKILL) is process-directed. A sleeping leader can
        // be retired by finish_pending_smp_signal without returning to user.
        super::reap::terminate_group_locked(table, pid, None, 9, peers);
        return Ok(());
    }
    deliver_to_table_index(table, i, sig)
}

/// Sends signal `sig` (`0..=64`) specifically to thread `tid` (optionally verifying `tgid`).
pub fn send_signal_tid(tgid: Option<u64>, tid: u64, sig: usize) -> Result<(), i64> {
    if sig > MAX_SIGNALS {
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

/// Lock-free O(1) check for the lowest pending unblocked caught signal (`1..=64`).
#[inline]
pub(super) fn caught_signal(entry: &ProcessSlotDescriptor) -> Option<usize> {
    let deliverable = entry.pending_signals & !entry.blocked_signals & entry.caught_sig_mask;
    if deliverable == 0 {
        None
    } else {
        Some((deliverable.trailing_zeros() as usize) + 1)
    }
}

#[inline]
pub(super) fn caught_signal_present(entry: &ProcessSlotDescriptor) -> bool {
    caught_signal(entry).is_some()
}

/// Returns the `sa_flags` of the next deliverable caught signal for `slot` (used by `SA_RESTART`).
pub(super) fn peek_caught_signal_flags(slot: u64) -> u64 {
    let idx = slot as usize;
    if idx >= MAX_PROCESSES {
        return 0;
    }
    let table = SCHEDULER_LOCK.lock();
    let entry = &table[idx];
    if entry.state == TaskSlotState::Free {
        return 0;
    }
    let Some(sig) = caught_signal(entry) else {
        return 0;
    };
    SLOT_SIG_ACTIONS.lock()[idx][sig - 1].flags
}

fn pop_sig_from_table(
    table: &mut [ProcessSlotDescriptor; MAX_PROCESSES],
    idx: usize,
) -> Option<(usize, SigActionSpec, u64, SignalAltStack)> {
    let sig = caught_signal(&table[idx])?;
    let mut actions = SLOT_SIG_ACTIONS.lock();
    let spec = actions[idx][sig - 1];
    let bit = sig_bit(sig);
    let pid = table[idx].pid;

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
    if sig >= 32 && entry.rt_repeats[sig - 32] != 0 {
        entry.rt_repeats[sig - 32] -= 1;
    } else {
        entry.pending_signals &= !bit;
    }
    let old_mask = entry.saved_poll_mask.take().unwrap_or(entry.blocked_signals);
    let nodefer = (spec.flags & SA_NODEFER) != 0;
    let extra = if nodefer { spec.mask } else { spec.mask | bit };
    entry.blocked_signals = (entry.blocked_signals | extra) & !UNMASKABLE;
    let alt_stack = entry.alt_stack;
    Some((sig, spec, old_mask, alt_stack))
}

/// Pops lowest pending unblocked caught signal for `slot` (safe for syscall/user-return path).
pub fn pop_pending_sigaction_for_slot(
    slot: u64,
) -> Option<(usize, SigActionSpec, u64, SignalAltStack)> {
    let idx = slot as usize;
    if idx >= MAX_PROCESSES {
        return None;
    }
    let mut table = SCHEDULER_LOCK.lock();
    if table[idx].state == TaskSlotState::Free {
        return None;
    }
    pop_sig_from_table(&mut table, idx)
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
            && deliver_to_table_index(table, idx, sig).is_ok()
        {
            delivered += 1;
        }
    }
    if delivered > 0 { Ok(()) } else { Err(-3) }
}

pub fn get_active_pgid() -> u64 {
    let idx = super::active_slot() as usize;
    if idx >= MAX_PROCESSES {
        return 0;
    }
    let table = SCHEDULER_LOCK.lock();
    let e = &table[idx];
    if e.state != TaskSlotState::Free {
        if e.pgid != 0 { e.pgid } else { e.pid.max(1) }
    } else {
        0
    }
}

pub fn get_active_sid() -> u64 {
    let idx = super::active_slot() as usize;
    if idx >= MAX_PROCESSES {
        return 0;
    }
    let table = SCHEDULER_LOCK.lock();
    let e = &table[idx];
    if e.state != TaskSlotState::Free {
        if e.sid != 0 { e.sid } else { e.pid.max(1) }
    } else {
        0
    }
}

/// POSIX `setsid()`: creates a new session and process group led by the caller.
pub fn create_new_session() -> Result<u64, i64> {
    let slot = super::active_slot();
    let cur_pid = super::active_pid().max(1);
    let mut table = SCHEDULER_LOCK.lock();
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
    let live = |e: &&ProcessSlotDescriptor| {
        !e.is_thread
            && !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie)
    };
    let caller = table.iter().filter(live).find(|e| e.pid == cur_pid).ok_or(-3i64)?;
    let target = table.iter().filter(live).find(|e| e.pid == target_pid).ok_or(-3i64)?;
    if target.pid != cur_pid && target.ppid != cur_pid { return Err(-3); }
    if target.pid != cur_pid && target.execed { return Err(-13); }
    if target.sid != caller.sid || target.sid == target.pid { return Err(-1); }
    if target_pgid != target_pid
        && !table.iter().filter(live).any(|e| e.sid == target.sid && e.pgid == target_pgid)
    {
        return Err(-1);
    }
    let mut found = false;
    for e in table.iter_mut() {
        if e.pid == target_pid
            && !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie)
        {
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
