//! Kernel Futex Wait Queues, Requeue, and Deadline Expiration (`ostd::scheduler::futex`).

use core::sync::atomic::{AtomicU64, Ordering};
use crate::arch::idt::RESCHED_IPI_VECTOR;
use crate::arch::sigframe::UserCpuContext;
use crate::arch::smp::send_ipi_all_excluding_self;
use crate::sync::SpinLock;
use super::preempt::SLOT_CONTEXTS;
use super::slots::{SCHEDULER_LOCK, TaskSlotState};

pub const FUTEX_WAIT: u64 = 0;
pub const FUTEX_WAKE: u64 = 1;
pub const FUTEX_REQUEUE: u64 = 3;
pub const FUTEX_CMP_REQUEUE: u64 = 4;
pub const FUTEX_WAIT_BITSET: u64 = 9;
pub const FUTEX_WAKE_BITSET: u64 = 10;
pub const FUTEX_BITSET_MATCH_ANY: u32 = 0xFFFF_FFFF;

const MAX_FUTEX_WAITERS: usize = 64;

#[derive(Clone, Copy)]
struct FutexWaiter {
    used: bool,
    slot: u64,
    phys_key: u64,
    bitset: u32,
    deadline_tick: Option<u64>,
}

impl FutexWaiter {
    const fn empty() -> Self {
        Self { used: false, slot: 0, phys_key: 0, bitset: 0, deadline_tick: None }
    }
}

static FUTEX_WAITERS: SpinLock<[FutexWaiter; MAX_FUTEX_WAITERS]> =
    SpinLock::new([FutexWaiter::empty(); MAX_FUTEX_WAITERS]);

pub(crate) static FUTEX_WAIT_CALLS: AtomicU64 = AtomicU64::new(0);
pub(crate) static FUTEX_WAKE_CALLS: AtomicU64 = AtomicU64::new(0);
pub(crate) static FUTEX_WOKEN_THREADS: AtomicU64 = AtomicU64::new(0);

#[inline]
unsafe fn read_phys_u32(phys_addr: u64) -> u32 {
    let virt = crate::mm::phys_to_virt(phys_addr) as *const u32;
    core::ptr::read_volatile(virt)
}

/// Atomically compares `*phys_key == expected_val` and sleeps `caller_slot` if equal.
pub fn futex_prepare_wait(
    phys_key: u64,
    expected_val: u32,
    bitset: u32,
    deadline_tick: Option<u64>,
    caller_slot: u64,
    save_ctx: &UserCpuContext,
) -> Result<(), i64> {
    if bitset == 0 {
        return Err(-22); // -EINVAL
    }
    FUTEX_WAIT_CALLS.fetch_add(1, Ordering::Relaxed);

    let mut waiters = FUTEX_WAITERS.lock();
    // SAFETY: `phys_key` was resolved from a mapped Lower-Half user page in active CR3.
    let current_val = unsafe { read_phys_u32(phys_key) };
    if current_val != expected_val {
        return Err(-11); // -EAGAIN / -EWOULDBLOCK
    }

    let mut table = SCHEDULER_LOCK.lock();
    let idx = table
        .iter()
        .position(|e| e.slot == caller_slot && e.state != TaskSlotState::Free)
        .ok_or(-3i64)?;

    if (table[idx].pending_signals & !table[idx].blocked_signals) != 0 {
        return Err(-4); // -EINTR
    }

    let empty_w = waiters
        .iter_mut()
        .find(|w| !w.used)
        .ok_or(-12i64)?; // -ENOMEM

    {
        let mut ctxs = SLOT_CONTEXTS.lock();
        let mut ctx = *save_ctx;
        ctx.tf.rax = 0; // Return 0 on successful wakeup
        ctxs[idx] = ctx;
    }

    table[idx].state = TaskSlotState::Blocked;
    table[idx].is_running = false;
    *empty_w = FutexWaiter {
        used: true,
        slot: caller_slot,
        phys_key,
        bitset,
        deadline_tick,
    };
    Ok(())
}

/// Wakes up to `max_wake` threads blocked on `phys_key` matching `bitset`.
pub fn futex_wake(phys_key: u64, max_wake: u32, bitset: u32) -> usize {
    if bitset == 0 {
        return 0;
    }
    FUTEX_WAKE_CALLS.fetch_add(1, Ordering::Relaxed);

    let woken = if max_wake == 0 {
        0
    } else {
        let mut woken_cnt = 0usize;
        let mut waiters = FUTEX_WAITERS.lock();
        let mut table = SCHEDULER_LOCK.lock();
        for w in waiters.iter_mut() {
            if woken_cnt >= max_wake as usize {
                break;
            }
            if w.used && w.phys_key == phys_key && (w.bitset & bitset) != 0 {
                let slot = w.slot;
                w.used = false;
                if let Some(entry) = table.iter_mut().find(|e| e.slot == slot) {
                    if entry.state == TaskSlotState::Blocked {
                        entry.state = TaskSlotState::Ready;
                        entry.is_running = false;
                        woken_cnt += 1;
                    }
                }
            }
        }
        woken_cnt
    };

    if woken > 0 {
        FUTEX_WOKEN_THREADS.fetch_add(woken as u64, Ordering::Relaxed);
        let _ = send_ipi_all_excluding_self(RESCHED_IPI_VECTOR as u8);
    }
    woken
}

/// Wakes up to `max_wake` waiters on `phys_key1` and requeues up to `max_requeue` onto `phys_key2`.
pub fn futex_requeue(
    phys_key1: u64,
    max_wake: u32,
    phys_key2: u64,
    max_requeue: u32,
    cmp_val: Option<u32>,
) -> Result<usize, i64> {
    FUTEX_WAKE_CALLS.fetch_add(1, Ordering::Relaxed);

    let (woken, total) = {
        let mut waiters = FUTEX_WAITERS.lock();
        if let Some(expected) = cmp_val {
            // SAFETY: `phys_key1` resolved from mapped Lower-Half user page.
            let cur = unsafe { read_phys_u32(phys_key1) };
            if cur != expected {
                return Err(-11); // -EAGAIN
            }
        }
        let mut table = SCHEDULER_LOCK.lock();
        let mut woken_cnt = 0usize;
        let mut req_cnt = 0usize;
        for w in waiters.iter_mut() {
            if !w.used || w.phys_key != phys_key1 {
                continue;
            }
            if woken_cnt < max_wake as usize {
                let slot = w.slot;
                w.used = false;
                if let Some(entry) = table.iter_mut().find(|e| e.slot == slot) {
                    if entry.state == TaskSlotState::Blocked {
                        entry.state = TaskSlotState::Ready;
                        entry.is_running = false;
                        woken_cnt += 1;
                    }
                }
            } else if req_cnt < max_requeue as usize {
                w.phys_key = phys_key2;
                req_cnt += 1;
            } else {
                break;
            }
        }
        (woken_cnt, woken_cnt + req_cnt)
    };

    if woken > 0 {
        FUTEX_WOKEN_THREADS.fetch_add(woken as u64, Ordering::Relaxed);
        let _ = send_ipi_all_excluding_self(RESCHED_IPI_VECTOR as u8);
    }
    Ok(total)
}

/// Wakes expired `FUTEX_WAIT` sleepers from the hardware timer tick (strictly lock-safe via `try_lock`).
pub fn wake_expired_waiters(now_tick: u64) {
    let Some(mut waiters) = FUTEX_WAITERS.try_lock() else {
        return;
    };
    let has_expired = waiters
        .iter()
        .any(|w| w.used && w.deadline_tick.is_some_and(|dl| now_tick >= dl));
    if !has_expired {
        return;
    }
    let Some(mut table) = SCHEDULER_LOCK.try_lock() else {
        return;
    };
    let Some(mut ctxs) = SLOT_CONTEXTS.try_lock() else {
        return;
    };

    let mut woken = 0usize;
    for w in waiters.iter_mut() {
        if w.used && w.deadline_tick.is_some_and(|dl| now_tick >= dl) {
            let slot = w.slot;
            w.used = false;
            if let Some(idx) = table.iter().position(|e| e.slot == slot && e.state == TaskSlotState::Blocked) {
                ctxs[idx].tf.rax = (-110i64) as u64; // -ETIMEDOUT
                table[idx].state = TaskSlotState::Ready;
                table[idx].is_running = false;
                woken += 1;
            }
        }
    }
    drop(ctxs);
    drop(table);
    drop(waiters);

    if woken > 0 {
        FUTEX_WOKEN_THREADS.fetch_add(woken as u64, Ordering::Relaxed);
        let _ = send_ipi_all_excluding_self(RESCHED_IPI_VECTOR as u8);
    }
}

/// Interrupts a futex wait on `slot` with `-EINTR` when an unblocked signal is delivered.
pub(super) fn cancel_waiters_for_signal(slot: u64, tid: u64) {
    let mut woken = false;
    {
        let mut waiters = FUTEX_WAITERS.lock();
        let mut table = SCHEDULER_LOCK.lock();
        if table[slot as usize].tid != tid { return; }
        let mut ctxs = SLOT_CONTEXTS.lock();
        for w in waiters.iter_mut() {
            if w.used && w.slot == slot {
                w.used = false;
                if let Some(idx) = table.iter().position(|e| e.slot == slot && e.state == TaskSlotState::Blocked) {
                    ctxs[idx].tf.rax = (-4i64) as u64; // -EINTR
                    table[idx].state = TaskSlotState::Ready;
                    table[idx].is_running = false;
                    woken = true;
                }
            }
        }
    }
    if woken {
        let _ = send_ipi_all_excluding_self(RESCHED_IPI_VECTOR as u8);
    }
}

/// Drops any stale futex waiters referencing a terminating slot.
pub fn remove_waiters_for_slot(slot: u64) {
    let mut waiters = FUTEX_WAITERS.lock();
    for w in waiters.iter_mut() {
        if w.used && w.slot == slot {
            w.used = false;
        }
    }
}
