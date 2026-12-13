//! Kernel Futex Wait Queues, Requeue, and Deadline Expiration (`ostd::scheduler::futex`).

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use crate::arch::idt::RESCHED_IPI_VECTOR;
use crate::arch::sigframe::UserCpuContext;
use crate::arch::smp::send_ipi_all_excluding_self;
use crate::mm::{active_vm_space_token, validate_user_buffer, VmSpaceToken, PAGE_SIZE};
use crate::mm::frame::{deallocate_frame, inc_frame_ref};
use crate::mm::vm_space::{
    ensure_writable_user_range, lookup_user_leaf_pte_mut, COW_PAGE_LOCK, PTE_ADDR_MASK, PTE_SHARED,
};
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
const MAX_DEFERRED_FUTEX: usize = 128;

static DEFERRED_FUTEX_FRAMES: [AtomicU64; MAX_DEFERRED_FUTEX] =
    [const { AtomicU64::new(0) }; MAX_DEFERRED_FUTEX];
static DEFERRED_FUTEX_PENDING: AtomicBool = AtomicBool::new(false);

fn defer_futex_frame(frame: u64) {
    if frame == 0 {
        return;
    }
    for slot in &DEFERRED_FUTEX_FRAMES {
        if slot.compare_exchange(0, frame, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            DEFERRED_FUTEX_PENDING.store(true, Ordering::Release);
            return;
        }
    }
    crate::early_println!("[futex] deferred frame queue full; skipping drop of {:#x}", frame);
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
    Shared(u64),
}

/// A validated futex word with a reference to its backing frame.
pub struct FutexWord {
    key: FutexKey,
    phys_addr: u64,
}

impl FutexWord {
    pub fn lookup(addr: u64, private: bool) -> Result<Self, i64> {
        Self::resolve(addr, private, false)
    }

    fn resolve(addr: u64, private: bool, clear: bool) -> Result<Self, i64> {
        if addr == 0 || addr & 3 != 0 {
            return Err(-22);
        }
        validate_user_buffer(addr, 4, clear).map_err(|_| -14i64)?;
        if clear {
            ensure_writable_user_range(addr, 4).map_err(|_| -14i64)?;
        }
        let vm = active_vm_space_token();
        let _pages = COW_PAGE_LOCK.lock();
        // SAFETY: The active VM and page-table lock protect this traversal from unmap and CoW.
        let pte = unsafe { lookup_user_leaf_pte_mut(vm.phys_addr(), addr) }.ok_or(-14i64)?;
        let entry = unsafe { AtomicU64::from_ptr(pte) };
        let flags = entry.load(Ordering::Acquire);
        let frame = flags & PTE_ADDR_MASK;
        let required = if clear { 7 } else { 5 }; // present, user, optionally writable
        if flags & required != required || inc_frame_ref(frame) == 0 {
            return Err(-14);
        }
        let phys_addr = frame + addr % PAGE_SIZE as u64;
        let key = if private || flags & PTE_SHARED == 0 {
            FutexKey::Private(vm, addr)
        } else {
            FutexKey::Shared(phys_addr)
        };
        let word = Self { key, phys_addr };
        if clear {
            entry.fetch_or(0x60, Ordering::Relaxed);
            word.atomic().store(0, Ordering::Release);
        }
        Ok(word)
    }

    fn frame(&self) -> u64 {
        self.phys_addr & PTE_ADDR_MASK
    }

    fn into_raw_frame(self) -> u64 {
        let frame = self.frame();
        core::mem::forget(self);
        frame
    }

    fn atomic(&self) -> &AtomicU32 {
        // SAFETY: The user word is naturally aligned and its backing frame is pinned.
        let ptr = crate::mm::phys_to_virt(self.phys_addr) as *mut u32;
        unsafe { AtomicU32::from_ptr(ptr) }
    }
}

impl Clone for FutexWord {
    fn clone(&self) -> Self {
        inc_frame_ref(self.frame());
        Self { key: self.key, phys_addr: self.phys_addr }
    }
}

impl Drop for FutexWord {
    fn drop(&mut self) {
        deallocate_frame(self.frame());
    }
}

struct FutexWaiter {
    word: Option<FutexWord>,
    slot: u64,
    bitset: u32,
    deadline_tick: Option<u64>,
}

impl FutexWaiter {
    const fn empty() -> Self {
        Self { word: None, slot: 0, bitset: 0, deadline_tick: None }
    }

    fn matches(&self, word: &FutexWord) -> bool {
        self.word.as_ref().is_some_and(|saved| saved.key == word.key)
    }
}

static FUTEX_WAITERS: SpinLock<[FutexWaiter; MAX_FUTEX_WAITERS]> =
    SpinLock::new([const { FutexWaiter::empty() }; MAX_FUTEX_WAITERS]);

pub(crate) static FUTEX_WAIT_CALLS: AtomicU64 = AtomicU64::new(0);
pub(crate) static FUTEX_WAKE_CALLS: AtomicU64 = AtomicU64::new(0);
pub(crate) static FUTEX_WOKEN_THREADS: AtomicU64 = AtomicU64::new(0);

pub(crate) fn clear_child_tid(addr: u64) {
    if addr & 3 != 0 {
        let _ = crate::mm::write_user_bytes(addr, &0u32.to_le_bytes());
        return;
    }
    if let Ok(word) = FutexWord::resolve(addr, false, true) {
        futex_wake(&word, 1, FUTEX_BITSET_MATCH_ANY);
    }
}

/// Compares and enqueues under the same lock used by wake and requeue.
pub fn futex_prepare_wait(
    addr: u64,
    private: bool,
    expected_val: u32,
    bitset: u32,
    deadline_tick: Option<u64>,
    caller_slot: u64,
    save_ctx: &UserCpuContext,
) -> Result<(), i64> {
    drain_deferred_futex_frames();
    if bitset == 0 {
        return Err(-22); // -EINVAL
    }
    FUTEX_WAIT_CALLS.fetch_add(1, Ordering::Relaxed);

    let word = FutexWord::lookup(addr, private)?;
    let res = {
        let mut waiters = FUTEX_WAITERS.lock();
        let current_val = word.atomic().load(Ordering::Relaxed);
        if current_val != expected_val {
            Err(-11) // -EAGAIN / -EWOULDBLOCK
        } else if deadline_tick.is_some_and(|deadline| crate::arch::idt::timer_ticks() >= deadline) {
            Err(-110) // -ETIMEDOUT after checking the futex value
        } else {
            let mut table = SCHEDULER_LOCK.lock();
            if let Some(idx) = table
                .iter()
                .position(|e| e.slot == caller_slot && e.state != TaskSlotState::Free)
            {
                if (table[idx].pending_signals & !table[idx].blocked_signals) != 0 {
                    Err(-4) // -EINTR
                } else if let Some(empty_w) = waiters.iter_mut().find(|w| w.word.is_none()) {
                    {
                        let mut ctxs = SLOT_CONTEXTS.lock();
                        let mut ctx = *save_ctx;
                        ctx.tf.rax = 0; // Return 0 on successful wakeup
                        ctxs[idx] = ctx;
                    }
                    table[idx].state = TaskSlotState::Blocked;
                    table[idx].is_running = false;
                    *empty_w = FutexWaiter {
                        word: Some(word),
                        slot: caller_slot,
                        bitset,
                        deadline_tick,
                    };
                    return Ok(());
                } else {
                    Err(-12) // -ENOMEM
                }
            } else {
                Err(-3)
            }
        }
    };
    res
}

/// Wakes up to `max_wake` threads blocked on `word` matching `bitset`.
pub fn futex_wake(word: &FutexWord, max_wake: u32, bitset: u32) -> usize {
    drain_deferred_futex_frames();
    if bitset == 0 {
        return 0;
    }
    FUTEX_WAKE_CALLS.fetch_add(1, Ordering::Relaxed);

    let mut dropped: [Option<FutexWord>; MAX_FUTEX_WAITERS] = [const { None }; MAX_FUTEX_WAITERS];
    let mut dropped_len = 0usize;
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
            if w.matches(word) && (w.bitset & bitset) != 0 {
                let slot = w.slot;
                dropped[dropped_len] = w.word.take();
                dropped_len += 1;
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
    drop(dropped);

    if woken > 0 {
        FUTEX_WOKEN_THREADS.fetch_add(woken as u64, Ordering::Relaxed);
        let _ = send_ipi_all_excluding_self(RESCHED_IPI_VECTOR as u8);
    }
    woken
}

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

    let mut dropped: [Option<FutexWord>; MAX_FUTEX_WAITERS] = [const { None }; MAX_FUTEX_WAITERS];
    let mut dropped_len = 0usize;
    let (woken, total) = {
        let mut waiters = FUTEX_WAITERS.lock();
        if let Some(expected) = cmp_val {
            let cur = from.atomic().load(Ordering::Relaxed);
            if cur != expected {
                drop(waiters);
                return Err(-11); // -EAGAIN
            }
        }
        let mut table = SCHEDULER_LOCK.lock();
        let mut woken_cnt = 0usize;
        let mut req_cnt = 0usize;
        for w in waiters.iter_mut() {
            if !w.matches(&from) {
                continue;
            }
            if woken_cnt < max_wake as usize {
                let slot = w.slot;
                dropped[dropped_len] = w.word.take();
                dropped_len += 1;
                if let Some(entry) = table.iter_mut().find(|e| e.slot == slot) {
                    if entry.state == TaskSlotState::Blocked {
                        entry.state = TaskSlotState::Ready;
                        entry.is_running = false;
                        woken_cnt += 1;
                    }
                }
            } else if req_cnt < max_requeue as usize {
                dropped[dropped_len] = w.word.replace(to.clone());
                dropped_len += 1;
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
        let _ = send_ipi_all_excluding_self(RESCHED_IPI_VECTOR as u8);
    }
    Ok(total)
}

/// Wakes expired `FUTEX_WAIT` sleepers from the hardware timer tick (strictly lock-safe via `try_lock`,
/// deferring `FutexWord` frame release outside the ISR).
pub fn wake_expired_waiters(now_tick: u64) {
    let Some(mut waiters) = FUTEX_WAITERS.try_lock() else {
        return;
    };
    let has_expired = waiters
        .iter()
        .any(|w| w.word.is_some() && w.deadline_tick.is_some_and(|dl| now_tick >= dl));
    if !has_expired {
        return;
    }
    let Some(mut table) = SCHEDULER_LOCK.try_lock() else {
        return;
    };
    let Some(mut ctxs) = SLOT_CONTEXTS.try_lock() else {
        return;
    };

    let mut deferred = [0u64; MAX_FUTEX_WAITERS];
    let mut deferred_len = 0usize;
    let mut woken = 0usize;
    for w in waiters.iter_mut() {
        if w.word.is_some() && w.deadline_tick.is_some_and(|dl| now_tick >= dl) {
            let slot = w.slot;
            if let Some(word) = w.word.take() {
                deferred[deferred_len] = word.into_raw_frame();
                deferred_len += 1;
            }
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

    for &frame in &deferred[..deferred_len] {
        defer_futex_frame(frame);
    }
    if woken > 0 {
        FUTEX_WOKEN_THREADS.fetch_add(woken as u64, Ordering::Relaxed);
        let _ = send_ipi_all_excluding_self(RESCHED_IPI_VECTOR as u8);
    }
}

/// Interrupts a futex wait on `slot` with `-EINTR` when an unblocked signal is delivered.
pub(super) fn cancel_waiters_for_signal(slot: u64, tid: u64) {
    let mut woken = false;
    let mut dropped: [Option<FutexWord>; MAX_FUTEX_WAITERS] = [const { None }; MAX_FUTEX_WAITERS];
    let mut dropped_len = 0usize;
    {
        let mut waiters = FUTEX_WAITERS.lock();
        let mut table = SCHEDULER_LOCK.lock();
        if table[slot as usize].tid != tid { return; }
        let mut ctxs = SLOT_CONTEXTS.lock();
        for w in waiters.iter_mut() {
            if w.word.is_some() && w.slot == slot {
                dropped[dropped_len] = w.word.take();
                dropped_len += 1;
                if let Some(idx) = table.iter().position(|e| e.slot == slot && e.state == TaskSlotState::Blocked) {
                    ctxs[idx].tf.rax = (-4i64) as u64; // -EINTR
                    table[idx].state = TaskSlotState::Ready;
                    table[idx].is_running = false;
                    woken = true;
                }
            }
        }
    }
    drop(dropped);
    if woken {
        let _ = send_ipi_all_excluding_self(RESCHED_IPI_VECTOR as u8);
    }
}

/// Drops any stale futex waiters referencing a terminating slot outside `FUTEX_WAITERS`.
pub fn remove_waiters_for_slot(slot: u64) {
    let mut dropped: [Option<FutexWord>; MAX_FUTEX_WAITERS] = [const { None }; MAX_FUTEX_WAITERS];
    let mut dropped_len = 0usize;
    {
        let mut waiters = FUTEX_WAITERS.lock();
        for w in waiters.iter_mut() {
            if w.word.is_some() && w.slot == slot {
                dropped[dropped_len] = w.word.take();
                dropped_len += 1;
            }
        }
    }
    drop(dropped);
}
