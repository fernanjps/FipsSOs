//! Futex waiter transfer, including the single-bucket fast path.

use super::{
    drain_deferred_futex_frames, record_timed_sub, FutexWord, TaskSlotState,
    BUCKET_TIMED_COUNTS, COW_PAGE_LOCK, FUTEX_BUCKETS, FUTEX_WAKE_CALLS, FUTEX_WOKEN_THREADS,
    MAX_PROCESSES, MAX_WAITERS_PER_BUCKET, NO_BUCKET, SCHEDULER_LOCK, SLOT_FUTEX_BUCKET,
};
use crate::scheduler;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

/// Wakes up to `max_wake` waiters on `from_addr` and requeues up to `max_requeue` onto `to_addr`.
pub fn futex_requeue(
    from_addr: u64,
    max_wake: u32,
    to_addr: u64,
    max_requeue: u32,
    cmp_val: Option<u32>,
    private: bool,
) -> Result<usize, i64> {
    drain_deferred_futex_frames();
    FUTEX_WAKE_CALLS.fetch_add(1, Ordering::Relaxed);

    let from = FutexWord::lookup(from_addr, private)?;
    let to = FutexWord::lookup(to_addr, private)?;
    if from.key == to.key {
        return Err(-22);
    }

    let b_from = from.bucket_index();
    let b_to = to.bucket_index();
    let mut dropped = Vec::new();
    let limit = (max_wake as usize).saturating_add(max_requeue as usize).min(MAX_PROCESSES);
    dropped.try_reserve(limit).map_err(|_| -12i64)?;

    let (woken, total) = if b_from == b_to {
        let mut bucket = FUTEX_BUCKETS[b_from].lock();
        let _pages = COW_PAGE_LOCK.lock();
        from.check_mapping_locked()?;
        to.check_mapping_locked()?;
        if let Some(expected) = cmp_val {
            if from.atomic().load(Ordering::Acquire) != expected {
                return Err(-11); // -EAGAIN
            }
        }
        let mut table = SCHEDULER_LOCK.lock();
        let mut woken_cnt = 0usize;
        let mut req_cnt = 0usize;
        let mut i = 0usize;
        while i < bucket.waiters.len() {
            if bucket.waiters[i].word.key != from.key {
                i += 1;
                continue;
            }
            if woken_cnt < max_wake as usize {
                let w = bucket.waiters.remove(i);
                let slot = w.slot;
                if (slot as usize) < MAX_PROCESSES {
                    SLOT_FUTEX_BUCKET[slot as usize].store(NO_BUCKET, Ordering::Release);
                }
                if w.deadline_ns.is_some() {
                    record_timed_sub(b_from);
                }
                dropped.push(w.word);
                if let Some(entry) = table.get_mut(slot as usize) {
                    if entry.state == TaskSlotState::Blocked {
                        entry.state = TaskSlotState::Ready;
                        entry.is_running = false;
                        woken_cnt += 1;
                    }
                }
            } else if req_cnt < max_requeue as usize {
                let prev = core::mem::replace(&mut bucket.waiters[i].word, to.clone());
                dropped.push(prev);
                req_cnt += 1;
                i += 1;
            } else {
                break;
            }
        }
        (woken_cnt, woken_cnt + req_cnt)
    } else {
        // Canonical lock order: always acquire lower bucket index before higher index.
        let (lo, hi) = scheduler::futex_hash::bucket_order(b_from, b_to);
        let mut g_lo = FUTEX_BUCKETS[lo].lock();
        let mut g_hi = FUTEX_BUCKETS[hi].lock();
        let (from_b, to_b) = if b_from < b_to {
            (&mut *g_lo, &mut *g_hi)
        } else {
            (&mut *g_hi, &mut *g_lo)
        };
        let _pages = COW_PAGE_LOCK.lock();
        from.check_mapping_locked()?;
        to.check_mapping_locked()?;
        if let Some(expected) = cmp_val {
            if from.atomic().load(Ordering::Acquire) != expected {
                return Err(-11);
            }
        }
        let max_move = (max_requeue as usize)
            .min(from_b.waiters.len())
            .min(MAX_WAITERS_PER_BUCKET.saturating_sub(to_b.waiters.len()));
        if to_b.waiters.try_reserve(max_move).is_err() {
            return Err(-12);
        }
        let mut table = SCHEDULER_LOCK.lock();
        let mut woken_cnt = 0usize;
        let mut req_cnt = 0usize;
        let mut i = 0usize;
        while i < from_b.waiters.len() {
            if from_b.waiters[i].word.key != from.key {
                i += 1;
                continue;
            }
            if woken_cnt < max_wake as usize {
                let w = from_b.waiters.remove(i);
                let slot = w.slot;
                if (slot as usize) < MAX_PROCESSES {
                    SLOT_FUTEX_BUCKET[slot as usize].store(NO_BUCKET, Ordering::Release);
                }
                if w.deadline_ns.is_some() {
                    record_timed_sub(b_from);
                }
                dropped.push(w.word);
                if let Some(entry) = table.get_mut(slot as usize) {
                    if entry.state == TaskSlotState::Blocked {
                        entry.state = TaskSlotState::Ready;
                        entry.is_running = false;
                        woken_cnt += 1;
                    }
                }
            } else if req_cnt < max_move {
                let mut w = from_b.waiters.remove(i);
                if w.deadline_ns.is_some() {
                    BUCKET_TIMED_COUNTS[b_from].fetch_sub(1, Ordering::AcqRel);
                    BUCKET_TIMED_COUNTS[b_to].fetch_add(1, Ordering::AcqRel);
                }
                if (w.slot as usize) < MAX_PROCESSES {
                    SLOT_FUTEX_BUCKET[w.slot as usize].store(b_to as u8, Ordering::Release);
                }
                let prev = core::mem::replace(&mut w.word, to.clone());
                dropped.push(prev);
                to_b.waiters.push(w);
                req_cnt += 1;
            } else {
                break;
            }
        }
        (woken_cnt, woken_cnt + req_cnt)
    };
    drop(dropped);
    drop(from);
    drop(to);

    if woken > 0 {
        FUTEX_WOKEN_THREADS.fetch_add(woken as u64, Ordering::Relaxed);
        scheduler::kick_one_idle_cpu();
    }
    Ok(total)
}
