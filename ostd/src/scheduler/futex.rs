//! Partitioned Hash-Bucket Kernel Futex Wait Queues, Requeue, and Monotonic/TSC Deadlines (`ostd::scheduler::futex`).

mod requeue;
pub use requeue::futex_requeue;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use crate::arch::sigframe::UserCpuContext;
use crate::mm::frame::{deallocate_frame, inc_frame_ref};
use crate::mm::vm_space::{
    with_writable_user_page, lookup_user_leaf_pte_mut, COW_PAGE_LOCK, PTE_ADDR_MASK, PTE_MMIO, PTE_SHARED,
};
use crate::mm::{active_vm_space_token, validate_user_buffer, VmSpaceToken, PAGE_SIZE};
use crate::sync::SpinLock;
use super::preempt::SLOT_CONTEXTS;
use super::slots::{MAX_PROCESSES, SCHEDULER_LOCK, TaskSlotState};

pub const FUTEX_WAIT: u64 = 0;
pub const FUTEX_WAKE: u64 = 1;
pub const FUTEX_REQUEUE: u64 = 3;
pub const FUTEX_CMP_REQUEUE: u64 = 4;
pub const FUTEX_WAIT_BITSET: u64 = 9;
pub const FUTEX_WAKE_BITSET: u64 = 10;
pub const FUTEX_BITSET_MATCH_ANY: u32 = 0xFFFF_FFFF;

/// Number of independent hash buckets partitioning futex waiters (power of two).
pub use super::futex_hash::{futex_bucket_index, FUTEX_BUCKET_COUNT};
const MAX_WAITERS_PER_BUCKET: usize = MAX_PROCESSES;
const MAX_DEFERRED_FUTEX: usize = MAX_PROCESSES * 2;
const NO_BUCKET: u8 = u8::MAX;
const _: () = assert!(FUTEX_BUCKET_COUNT <= NO_BUCKET as usize);

static DEFERRED_FUTEX_FRAMES: [AtomicU64; MAX_DEFERRED_FUTEX] =
    [const { AtomicU64::new(0) }; MAX_DEFERRED_FUTEX];
static DEFERRED_FUTEX_PENDING: AtomicBool = AtomicBool::new(false);

// Transfer the pin only after reserving space. On saturation the waiter
// retains its reference until the next tick or an ordinary wake.
fn defer_futex_frame(word: FutexWord) -> Result<(), FutexWord> {
    let frame = word.frame();
    debug_assert_ne!(frame, 0);
    for slot in &DEFERRED_FUTEX_FRAMES {
        if slot.compare_exchange(0, frame, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            core::mem::forget(word);
            DEFERRED_FUTEX_PENDING.store(true, Ordering::Release);
            return Ok(());
        }
    }
    Err(word)
}

pub(crate) fn has_deferred_futex_frames() -> bool {
    DEFERRED_FUTEX_PENDING.load(Ordering::Acquire)
}

pub(crate) fn drain_deferred_futex_frames() {
    if !DEFERRED_FUTEX_PENDING.swap(false, Ordering::AcqRel) {
        return;
    }
    for slot in &DEFERRED_FUTEX_FRAMES {
        let frame = slot.swap(0, Ordering::AcqRel);
        if frame != 0 {
            deallocate_frame(frame);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FutexKey {
    Private(VmSpaceToken, u64),
    Shared(u64, u64), // (phys_frame, page_offset)
}

impl FutexKey {
    #[inline]
    fn bucket_index(self) -> usize {
        match self {
            Self::Private(vm, vaddr) => futex_bucket_index(vm.phys_addr(), vaddr),
            Self::Shared(frame, offset) => futex_bucket_index(frame, offset),
        }
    }
}

/// A validated futex word with its resolved `(phys_frame, offset)` and pinned backing frame.
pub struct FutexWord {
    addr: u64,
    key: FutexKey,
    phys_addr: u64,
}

impl FutexWord {
    /// Resolves `(phys_frame, offset)` and pins the backing frame before taking any futex bucket lock.
    pub fn lookup(addr: u64, private: bool) -> Result<Self, i64> {
        Self::resolve(addr, private, false)
    }

    fn resolve(addr: u64, private: bool, clear: bool) -> Result<Self, i64> {
        if addr == 0 || addr & 3 != 0 {
            return Err(-22);
        }
        validate_user_buffer(addr, 4, clear).map_err(|_| -14i64)?;
        let vm = active_vm_space_token();
        let pin = || Self::pin_locked(vm, addr, private, clear);
        // Pin under the leaf lock, but fault missing private pages only after
        // releasing it. Retry the actual pin so a racing unmap cannot leave a stale PFN.
        let attempt = || {
            if !clear {
                let _pages = COW_PAGE_LOCK.lock();
                return pin();
            }
            // A separate ensure-writable pass loses the clear if fork marks
            // the TID page CoW between that pass and the atomic store.
            with_writable_user_page(addr, pin).ok_or(-14i64)?
        };
        match attempt() {
            Err(-14) if crate::mm::vm_space::demand_zero::try_demand_zero_anon_page(addr, clear) => attempt(),
            result => result,
        }
    }

    fn pin_locked(vm: VmSpaceToken, addr: u64, private: bool, clear: bool) -> Result<Self, i64> {
        // SAFETY: The active VM and page-table lock protect this traversal from unmap and CoW.
        let pte = unsafe { lookup_user_leaf_pte_mut(vm.phys_addr(), addr) }.ok_or(-14i64)?;
        let entry = unsafe { AtomicU64::from_ptr(pte) };
        let flags = entry.load(Ordering::Acquire);
        let frame = flags & PTE_ADDR_MASK;
        let required = if clear { 7 } else { 5 }; // present, user, optionally writable
        if flags & (required | PTE_MMIO) != required || inc_frame_ref(frame) == 0 {
            return Err(-14);
        }
        let offset = addr & ((PAGE_SIZE as u64) - 1);
        let phys_addr = frame + offset;
        let key = if private || flags & PTE_SHARED == 0 {
            FutexKey::Private(vm, addr)
        } else {
            FutexKey::Shared(frame, offset)
        };
        let word = Self { addr, key, phys_addr };
        if clear {
            entry.fetch_or(0x60, Ordering::Relaxed);
            word.atomic().store(0, Ordering::Release);
        }
        Ok(word)
    }

    #[inline]
    fn check_mapping_locked(&self) -> Result<(), i64> {
        // Pinning prevents PFN reuse, not CoW or munmap. Revalidate while the
        // bucket is locked, before comparing the word or publishing a waiter.
        let root = crate::mm::active_cr3();
        let ptr = unsafe { lookup_user_leaf_pte_mut(root, self.addr) }.ok_or(-14i64)?;
        let leaf = unsafe { AtomicU64::from_ptr(ptr) }.load(Ordering::Acquire);
        if leaf & (5 | PTE_MMIO) != 5 {
            return Err(-14);
        }
        if leaf & PTE_ADDR_MASK != self.frame()
            || matches!(self.key, FutexKey::Shared(..)) && leaf & PTE_SHARED == 0
        {
            return Err(-11);
        }
        Ok(())
    }

    fn frame(&self) -> u64 {
        self.phys_addr & PTE_ADDR_MASK
    }

    #[inline]
    fn bucket_index(&self) -> usize {
        self.key.bucket_index()
    }

    #[inline]
    fn atomic(&self) -> &AtomicU32 {
        // SAFETY: The user word is naturally aligned and its backing frame is pinned.
        let ptr = crate::mm::phys_to_virt(self.phys_addr) as *mut u32;
        unsafe { AtomicU32::from_ptr(ptr) }
    }
}

impl Clone for FutexWord {
    fn clone(&self) -> Self {
        inc_frame_ref(self.frame());
        Self { addr: self.addr, key: self.key, phys_addr: self.phys_addr }
    }
}

impl Drop for FutexWord {
    fn drop(&mut self) {
        deallocate_frame(self.frame());
    }
}

struct FutexWaiter {
    word: FutexWord,
    slot: u64,
    bitset: u32,
    deadline_ns: Option<u64>,
}

struct FutexBucket {
    waiters: Vec<FutexWaiter>,
}

impl FutexBucket {
    const fn new() -> Self {
        Self { waiters: Vec::new() }
    }
}

static FUTEX_BUCKETS: [SpinLock<FutexBucket>; FUTEX_BUCKET_COUNT] =
    [const { SpinLock::new(FutexBucket::new()) }; FUTEX_BUCKET_COUNT];
static BUCKET_TIMED_COUNTS: [AtomicU32; FUTEX_BUCKET_COUNT] =
    [const { AtomicU32::new(0) }; FUTEX_BUCKET_COUNT];
static TOTAL_TIMED_WAITERS: AtomicU32 = AtomicU32::new(0);
static SLOT_FUTEX_BUCKET: [AtomicU8; MAX_PROCESSES] =
    [const { AtomicU8::new(NO_BUCKET) }; MAX_PROCESSES];

pub(crate) static FUTEX_WAIT_CALLS: AtomicU64 = AtomicU64::new(0);
pub(crate) static FUTEX_WAKE_CALLS: AtomicU64 = AtomicU64::new(0);
pub(crate) static FUTEX_WOKEN_THREADS: AtomicU64 = AtomicU64::new(0);

#[inline]
fn record_timed_add(bucket_idx: usize) {
    BUCKET_TIMED_COUNTS[bucket_idx].fetch_add(1, Ordering::AcqRel);
    TOTAL_TIMED_WAITERS.fetch_add(1, Ordering::AcqRel);
}

#[inline]
fn record_timed_sub(bucket_idx: usize) {
    BUCKET_TIMED_COUNTS[bucket_idx].fetch_sub(1, Ordering::AcqRel);
    TOTAL_TIMED_WAITERS.fetch_sub(1, Ordering::AcqRel);
}

pub(crate) fn clear_child_tid(addr: u64) {
    if addr & 3 != 0 {
        let _ = crate::mm::write_user_bytes(addr, &0u32.to_le_bytes());
        return;
    }
    if let Ok(word) = FutexWord::resolve(addr, false, true) {
        // Wake the exact key captured at the store. A later CoW can change
        // the PFN, but not the private (VM, address) key of a sleeping joiner.
        let _ = wake_key(word.key, 1, FUTEX_BITSET_MATCH_ANY, None);
    }
}

/// Compares and enqueues under the target hash bucket lock after resolving `(phys_frame, offset)`.
/// `deadline_ns` is an absolute monotonic nanosecond timestamp (`ostd::time::monotonic_ns()`).
pub fn futex_prepare_wait(
    addr: u64,
    private: bool,
    expected_val: u32,
    bitset: u32,
    deadline_ns: Option<u64>,
    caller_slot: u64,
    save_ctx: &UserCpuContext,
) -> Result<(), i64> {
    drain_deferred_futex_frames();
    if bitset == 0 {
        return Err(-22); // -EINVAL
    }
    let idx = caller_slot as usize;
    if idx >= MAX_PROCESSES {
        return Err(-3); // -ESRCH
    }
    FUTEX_WAIT_CALLS.fetch_add(1, Ordering::Relaxed);

    // Resolve (phys_frame, offset) and pin frame strictly BEFORE taking any bucket lock.
    let word = FutexWord::lookup(addr, private)?;
    let b_idx = word.bucket_index();
    let res = {
        let mut bucket = FUTEX_BUCKETS[b_idx].lock();
        let _pages = COW_PAGE_LOCK.lock();
        word.check_mapping_locked()?;
        let current_val = word.atomic().load(Ordering::Acquire);
        if current_val != expected_val {
            Err(-11) // -EAGAIN / -EWOULDBLOCK
        } else if deadline_ns.is_some_and(|dl| crate::time::monotonic_ns() >= dl) {
            Err(-110) // -ETIMEDOUT after checking the futex value
        } else if bucket.waiters.len() >= MAX_WAITERS_PER_BUCKET
            || bucket.waiters.try_reserve(1).is_err()
        {
            Err(-12) // -ENOMEM
        } else {
            let mut table = SCHEDULER_LOCK.lock();
            if table[idx].state == TaskSlotState::Free {
                Err(-3)
            } else if super::signals::caught_signal(&table[idx]).is_some()
                || super::signals::fatal_signal(table[idx].slot) != 0
            {
                Err(-4) // -EINTR
            } else {
                {
                    let mut ctxs = SLOT_CONTEXTS.lock();
                    let mut ctx = *save_ctx;
                    ctx.tf.rax = 0; // Return 0 on successful wakeup
                    ctxs[idx] = ctx;
                }
                table[idx].state = TaskSlotState::Blocked;
                table[idx].is_running = false;
                SLOT_FUTEX_BUCKET[idx].store(b_idx as u8, Ordering::Release);
                if deadline_ns.is_some() {
                    record_timed_add(b_idx);
                }
                bucket.waiters.push(FutexWaiter {
                    word,
                    slot: caller_slot,
                    bitset,
                    deadline_ns,
                });
                return Ok(());
            }
        }
    };
    res
}

/// Wakes up to `max_wake` threads blocked on `word` matching `bitset`.
pub fn futex_wake(word: &FutexWord, max_wake: u32, bitset: u32) -> Result<usize, i64> {
    wake_key(word.key, max_wake, bitset, Some(word))
}

fn wake_key(key: FutexKey, max_wake: u32, bitset: u32, validate: Option<&FutexWord>) -> Result<usize, i64> {
    drain_deferred_futex_frames();
    if bitset == 0 {
        return Ok(0);
    }
    FUTEX_WAKE_CALLS.fetch_add(1, Ordering::Relaxed);
    if max_wake == 0 {
        return Ok(0);
    }

    let b_idx = key.bucket_index();
    let mut inline_drop: [Option<FutexWord>; 8] = [const { None }; 8];
    let mut inline_len = 0usize;
    let mut spill_drop: Vec<FutexWord> = Vec::new();
    let woken = {
        let mut bucket = FUTEX_BUCKETS[b_idx].lock();
        let _pages = COW_PAGE_LOCK.lock();
        if let Some(word) = validate { word.check_mapping_locked()?; }
        if bucket.waiters.is_empty() {
            0
        } else {
            let max_possible = (max_wake as usize).min(bucket.waiters.len());
            if max_possible > inline_drop.len() {
                spill_drop.try_reserve(max_possible - inline_drop.len()).map_err(|_| -12i64)?;
            }
            let mut table = SCHEDULER_LOCK.lock();
            let mut woken_cnt = 0usize;
            let mut i = 0usize;
            while i < bucket.waiters.len() && woken_cnt < max_wake as usize {
                if bucket.waiters[i].word.key == key
                    && (bucket.waiters[i].bitset & bitset) != 0
                {
                    let w = bucket.waiters.remove(i);
                    let slot = w.slot;
                    if (slot as usize) < MAX_PROCESSES {
                        SLOT_FUTEX_BUCKET[slot as usize].store(NO_BUCKET, Ordering::Release);
                    }
                    if w.deadline_ns.is_some() {
                        record_timed_sub(b_idx);
                    }
                    if inline_len < inline_drop.len() {
                        inline_drop[inline_len] = Some(w.word);
                        inline_len += 1;
                    } else {
                        spill_drop.push(w.word);
                    }
                    if let Some(entry) = table.get_mut(slot as usize) {
                        if entry.state == TaskSlotState::Blocked {
                            entry.state = TaskSlotState::Ready;
                            entry.is_running = false;
                            woken_cnt += 1;
                        }
                    }
                } else {
                    i += 1;
                }
            }
            woken_cnt
        }
    };
    drop(inline_drop);
    drop(spill_drop);

    if woken > 0 {
        FUTEX_WOKEN_THREADS.fetch_add(woken as u64, Ordering::Relaxed);
        super::kick_one_idle_cpu();
    }
    Ok(woken)
}

/// Wakes expired `FUTEX_WAIT` sleepers using monotonic/TSC nanosecond timestamps.
/// Strictly ISR-safe: uses `try_lock`, zero heap allocation, and defers `FutexWord` frame release.
pub fn wake_expired_waiters(_now_tick: u64) {
    if TOTAL_TIMED_WAITERS.load(Ordering::Acquire) == 0 {
        return;
    }
    let now_ns = crate::time::monotonic_ns_irq_safe();
    let mut woken = 0usize;

    for b_idx in 0..FUTEX_BUCKET_COUNT {
        if BUCKET_TIMED_COUNTS[b_idx].load(Ordering::Acquire) == 0 {
            continue;
        }
        let Some(mut bucket) = FUTEX_BUCKETS[b_idx].try_lock() else {
            continue;
        };
        let has_expired = bucket
            .waiters
            .iter()
            .any(|w| w.deadline_ns.is_some_and(|dl| now_ns >= dl));
        if !has_expired {
            continue;
        }
        let Some(mut table) = SCHEDULER_LOCK.try_lock() else {
            continue;
        };
        let Some(mut ctxs) = SLOT_CONTEXTS.try_lock() else {
            continue;
        };

        let mut i = 0usize;
        while i < bucket.waiters.len() {
            if bucket.waiters[i].deadline_ns.is_some_and(|dl| now_ns >= dl) {
                let w = bucket.waiters.remove(i);
                let slot = w.slot;
                if let Err(word) = defer_futex_frame(w.word) {
                    bucket.waiters.insert(
                        i,
                        FutexWaiter { word, slot, bitset: w.bitset, deadline_ns: w.deadline_ns },
                    );
                    break;
                }
                if (slot as usize) < MAX_PROCESSES {
                    SLOT_FUTEX_BUCKET[slot as usize].store(NO_BUCKET, Ordering::Release);
                }
                record_timed_sub(b_idx);
                if let Some(entry) = table.get_mut(slot as usize) {
                    if entry.state == TaskSlotState::Blocked {
                        ctxs[slot as usize].tf.rax = (-110i64) as u64; // -ETIMEDOUT
                        entry.state = TaskSlotState::Ready;
                        entry.is_running = false;
                        woken += 1;
                    }
                }
            } else {
                i += 1;
            }
        }
    }

    if woken > 0 {
        FUTEX_WOKEN_THREADS.fetch_add(woken as u64, Ordering::Relaxed);
        super::kick_one_idle_cpu();
    }
}

/// Interrupts a futex wait on `slot` with `-EINTR` when an unblocked signal is delivered.
pub(super) fn cancel_waiters_for_signal(slot: u64, tid: u64) {
    let s_idx = slot as usize;
    if s_idx >= MAX_PROCESSES {
        return;
    }
    let mut woken = false;
    let mut dropped: Option<FutexWord> = None;

    loop {
        let b = SLOT_FUTEX_BUCKET[s_idx].load(Ordering::Acquire);
        if b as usize >= FUTEX_BUCKET_COUNT {
            break;
        }
        let b_idx = b as usize;
        let mut bucket = FUTEX_BUCKETS[b_idx].lock();
        if SLOT_FUTEX_BUCKET[s_idx].load(Ordering::Acquire) != b {
            continue; // Raced with requeue or wake; re-check new bucket.
        }
        let mut table = SCHEDULER_LOCK.lock();
        if table[s_idx].tid != tid {
            break;
        }
        let mut ctxs = SLOT_CONTEXTS.lock();
        if let Some(pos) = bucket.waiters.iter().position(|w| w.slot == slot) {
            let w = bucket.waiters.remove(pos);
            SLOT_FUTEX_BUCKET[s_idx].store(NO_BUCKET, Ordering::Release);
            if w.deadline_ns.is_some() {
                record_timed_sub(b_idx);
            }
            dropped = Some(w.word);
            if table[s_idx].state == TaskSlotState::Blocked {
                ctxs[s_idx].tf.rax = (-4i64) as u64; // -EINTR
                table[s_idx].state = TaskSlotState::Ready;
                table[s_idx].is_running = false;
                woken = true;
            }
        }
        break;
    }
    drop(dropped);
    if woken {
        super::kick_one_idle_cpu();
    }
}

/// Drops any stale futex waiters referencing a terminating slot outside all bucket locks.
pub fn remove_waiters_for_slot(slot: u64) {
    let s_idx = slot as usize;
    if s_idx >= MAX_PROCESSES {
        return;
    }
    let mut dropped: Vec<FutexWord> = Vec::new();
    loop {
        let b = SLOT_FUTEX_BUCKET[s_idx].load(Ordering::Acquire);
        if b as usize >= FUTEX_BUCKET_COUNT {
            break;
        }
        let b_idx = b as usize;
        let mut bucket = FUTEX_BUCKETS[b_idx].lock();
        if SLOT_FUTEX_BUCKET[s_idx].load(Ordering::Acquire) != b {
            continue;
        }
        let mut i = 0usize;
        while i < bucket.waiters.len() {
            if bucket.waiters[i].slot == slot {
                let w = bucket.waiters.remove(i);
                if w.deadline_ns.is_some() {
                    record_timed_sub(b_idx);
                }
                dropped.push(w.word);
            } else {
                i += 1;
            }
        }
        SLOT_FUTEX_BUCKET[s_idx].store(NO_BUCKET, Ordering::Release);
        break;
    }
    drop(dropped);
}
