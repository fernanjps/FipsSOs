//! Publication and reservation of idle CPUs, shared with the host concurrency tests.

use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

static IDLE_CPU_MASK: AtomicU64 = AtomicU64::new(0);
static RESCHED_PENDING_MASK: AtomicU64 = AtomicU64::new(0);

/// Caller keeps interrupts masked from publication to the atomic enable-and-halt.
/// An enqueue before publication is visible to the recheck under the runqueue lock.
/// A later enqueue sees the bit and can leave an interrupt pending for STI.
pub(super) fn idle_once(cpu: usize, ready: impl FnOnce() -> bool, halt: impl FnOnce()) -> bool {
    let bit = 1u64 << cpu;
    IDLE_CPU_MASK.fetch_or(bit, SeqCst);
    let sleep = !ready();
    if sleep {
        halt();
    }
    IDLE_CPU_MASK.fetch_and(!bit, SeqCst);
    sleep
}

/// Withdraw idle eligibility before permitting another reservation.
pub(super) fn acknowledge(cpu: usize) {
    let bit = 1u64 << cpu;
    if RESCHED_PENDING_MASK.load(SeqCst) & bit != 0 {
        IDLE_CPU_MASK.fetch_and(!bit, SeqCst);
        RESCHED_PENDING_MASK.fetch_and(!bit, SeqCst);
    }
}

pub(super) fn kick(current: usize, send: impl FnOnce(usize) -> bool) {
    let mut candidates = IDLE_CPU_MASK.load(SeqCst) & !(1u64 << current);
    if candidates == 0 {
        return;
    }
    candidates &= !RESCHED_PENDING_MASK.load(SeqCst);
    while candidates != 0 {
        let cpu = candidates.trailing_zeros() as usize;
        let bit = 1u64 << cpu;
        candidates &= !bit;
        if RESCHED_PENDING_MASK.fetch_or(bit, SeqCst) & bit != 0 {
            continue;
        }
        // Another IRQ may have brought the selected CPU out of HLT.
        if IDLE_CPU_MASK.load(SeqCst) & bit == 0 {
            RESCHED_PENDING_MASK.fetch_and(!bit, SeqCst);
            // If it already parked again, an enqueue during our reservation
            // may have coalesced with us. Recheck *after* releasing the bit.
            candidates |= IDLE_CPU_MASK.load(SeqCst) & bit;
            continue;
        }
        if !send(cpu) {
            RESCHED_PENDING_MASK.fetch_and(!bit, SeqCst);
        }
        return;
    }
}
