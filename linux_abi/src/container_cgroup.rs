#![forbid(unsafe_code)]

//! Lock-Free Atomic Memory Cgroup Accounting & Deferred Container Exit Queue (`L12-29`).
//!
//! Packs `(vm_pages: u32, extra_pages: u32)` into a single `AtomicU64` per container so
//! `brk`, `mmap`, `file_mmap`, `cap_ipc` VMOs, CoW faults, and RAM/tmpfs files share one
//! race-free CAS reservation with zero TOCTOU and zero `SpinLock` nesting.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::container::MAX_CONTAINERS;

const MAX_SLOTS: usize = ostd::scheduler::MAX_PROCESS_SLOTS;

/// Packed `(vm_pages: u32, extra_pages: u32)` atomic memory counter for one container slot.
pub struct AtomicCgroupSlot {
    cid: AtomicU32,
    limit_pages: AtomicU64,
    /// Low 32 bits = `vm_pages` (CR3 mapped pages), High 32 bits = `extra_pages` (VMOs + RAM/tmpfs).
    packed_pages: AtomicU64,
    peak_pages: AtomicU64,
    vm_changes: AtomicU32,
    last_refresh_tick: AtomicU64,
}

impl AtomicCgroupSlot {
    pub const fn empty() -> Self {
        Self {
            cid: AtomicU32::new(0),
            limit_pages: AtomicU64::new(0),
            packed_pages: AtomicU64::new(0),
            peak_pages: AtomicU64::new(0),
            vm_changes: AtomicU32::new(0),
            last_refresh_tick: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn unpack(packed: u64) -> (u64, u64) {
        (packed & 0xFFFF_FFFF, packed >> 32)
    }

    #[inline]
    pub fn pack(vm: u64, extra: u64) -> u64 {
        let lo = vm.min(u32::MAX as u64);
        let hi = extra.min(u32::MAX as u64);
        (hi << 32) | lo
    }

    /// Atomically reserves `delta` pages into either `vm_pages` or `extra_pages` iff
    /// `limit == 0 || (vm + extra + delta) <= limit`. Returns `Ok(new_total)` or `Err(-12)`.
    pub fn try_charge(&self, delta: u64, into_extra: bool) -> Result<u64, i64> {
        if delta == 0 {
            return Ok(self.total_pages());
        }
        let limit = self.limit_pages.load(Ordering::Acquire);
        loop {
            let cur = self.packed_pages.load(Ordering::Acquire);
            let (vm, extra) = Self::unpack(cur);
            let field = if into_extra { extra } else { vm };
            if delta > u64::from(u32::MAX) - field { return Err(-12); }
            let next_total = vm.saturating_add(extra).saturating_add(delta);
            if limit > 0 && next_total > limit {
                return Err(-12); // -ENOMEM
            }
            let next = if into_extra {
                Self::pack(vm, extra.saturating_add(delta))
            } else {
                Self::pack(vm.saturating_add(delta), extra)
            };
            if self
                .packed_pages
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.peak_pages.fetch_max(next_total, Ordering::AcqRel);
                return Ok(next_total);
            }
        }
    }

    pub fn uncharge_extra(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        loop {
            let cur = self.packed_pages.load(Ordering::Acquire);
            let (vm, extra) = Self::unpack(cur);
            let next = Self::pack(vm, extra.saturating_sub(delta));
            if self
                .packed_pages
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return;
            }
        }
    }

    pub fn sync_vm_pages(&self, measure: impl Fn() -> (u64, u32)) -> (u64, u32) {
        let has_limit = self.limit_pages.load(Ordering::Acquire) != 0;
        if !has_limit {
            let (live_vm, pids) = measure();
            loop {
                let cur = self.packed_pages.load(Ordering::Acquire);
                let (_, extra) = Self::unpack(cur);
                let next = Self::pack(live_vm, extra);
                if self
                    .packed_pages
                    .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    let total = live_vm.saturating_add(extra);
                    self.peak_pages.fetch_max(total, Ordering::AcqRel);
                    return (total, pids);
                }
            }
        }
        for attempt in 0..4u32 {
            let before = self.packed_pages.load(Ordering::Acquire);
            let (before_vm, _) = Self::unpack(before);
            let (live_vm, pids) = measure();
            loop {
                let cur = self.packed_pages.load(Ordering::Acquire);
                let (cur_vm, cur_extra) = Self::unpack(cur);
                // Re-measure only if `vm` itself raced under a quota (never when only `extra` changed).
                if cur_vm != before_vm && attempt < 3 {
                    break;
                }
                let committed_vm = if cur_vm != before_vm {
                    live_vm.max(cur_vm)
                } else {
                    live_vm
                };
                let next = Self::pack(committed_vm, cur_extra);
                if self
                    .packed_pages
                    .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    let total = committed_vm.saturating_add(cur_extra);
                    self.peak_pages.fetch_max(total, Ordering::AcqRel);
                    return (total, pids);
                }
            }
        }
        let cur = self.packed_pages.load(Ordering::Acquire);
        let (vm, extra) = Self::unpack(cur);
        (vm.saturating_add(extra), 0)
    }

    #[inline]
    pub fn total_pages(&self) -> u64 {
        let (vm, extra) = Self::unpack(self.packed_pages.load(Ordering::Acquire));
        vm.saturating_add(extra)
    }

    #[inline]
    pub fn peak_pages(&self) -> u64 {
        self.peak_pages.load(Ordering::Acquire)
    }
}

static CGROUP_SLOTS: [AtomicCgroupSlot; MAX_CONTAINERS] =
    [const { AtomicCgroupSlot::empty() }; MAX_CONTAINERS];
static SLOT_CIDS: [AtomicU32; MAX_SLOTS] = [const { AtomicU32::new(0) }; MAX_SLOTS];

/// Lock-free ISR-safe ring buffer for deferred container process exits (`((cid << 32) | exit_code)`).
const EXIT_RING_CAP: usize = MAX_SLOTS;
static DEFERRED_EXITS: [AtomicU64; EXIT_RING_CAP] = [const { AtomicU64::new(0) }; EXIT_RING_CAP];

#[inline]
pub fn set_slot_container_id(slot: u64, cid: u32) {
    let idx = slot as usize;
    if idx < MAX_SLOTS {
        SLOT_CIDS[idx].store(cid, Ordering::Release);
    }
}

#[inline]
pub fn get_slot_container_id_fast(slot: u64) -> u32 {
    let idx = slot as usize;
    if idx < MAX_SLOTS {
        SLOT_CIDS[idx].load(Ordering::Acquire)
    } else {
        0
    }
}

pub fn init_cgroup_slot(slot_idx: usize, cid: u32, limit_pages: u64) {
    if slot_idx < MAX_CONTAINERS {
        let cg = &CGROUP_SLOTS[slot_idx];
        cg.packed_pages.store(0, Ordering::Release);
        cg.peak_pages.store(0, Ordering::Release);
        cg.vm_changes.store(0, Ordering::Relaxed);
        cg.last_refresh_tick.store(0, Ordering::Release);
        cg.limit_pages.store(limit_pages, Ordering::Release);
        cg.cid.store(cid, Ordering::Release);
    }
}

pub fn release_cgroup_slot_by_cid(cid: u32) {
    if cid == 0 {
        return;
    }
    for cg in &CGROUP_SLOTS {
        if cg.cid.load(Ordering::Acquire) == cid {
            cg.cid.store(0, Ordering::Release);
            cg.limit_pages.store(0, Ordering::Release);
            cg.packed_pages.store(0, Ordering::Release);
            cg.peak_pages.store(0, Ordering::Release);
            cg.last_refresh_tick.store(0, Ordering::Release);
            return;
        }
    }
}

fn find_cg(cid: u32) -> Option<&'static AtomicCgroupSlot> {
    if cid == 0 {
        return None;
    }
    CGROUP_SLOTS.iter().find(|cg| cg.cid.load(Ordering::Acquire) == cid)
}

/// Lock-free atomic reservation for VM pages (`brk`, `mmap`, `file_mmap`, `VMO_MAP`, `fork`).
pub fn charge_vm_pages_for(cid: u32, add_pages: usize) -> Result<u64, i64> {
    if add_pages == 0 || cid == 0 {
        return Ok(0);
    }
    let Some(cg) = find_cg(cid) else {
        return Ok(0);
    };
    cg.try_charge(add_pages as u64, false)
}

/// Lock-free atomic reservation for non-CR3 pages (`VMO_CREATE`, RAM/tmpfs file creation/growth).
pub fn charge_extra_pages_for(cid: u32, add_pages: usize) -> Result<u64, i64> {
    if add_pages == 0 || cid == 0 {
        return Ok(0);
    }
    let Some(cg) = find_cg(cid) else {
        return Ok(0);
    };
    cg.try_charge(add_pages as u64, true)
}

/// Releases previously charged non-CR3 pages (on RAM file truncate/unlink or VMO creation rollback).
pub fn uncharge_extra_pages_for(cid: u32, pages: usize) {
    if pages == 0 || cid == 0 {
        return;
    }
    if let Some(cg) = find_cg(cid) {
        cg.uncharge_extra(pages as u64);
    }
}

/// Syncs the `vm_pages` component of `cid` to live CR3 count while preserving `extra_pages`.
pub fn reconcile_usage(cid: u32, measure: impl Fn() -> (u64, u32)) -> (u64, u64, u32) {
    if let Some(cg) = find_cg(cid) {
        // Retry the measurement if a fault or a RAM charge raced the page walk.
        let (total, pids) = cg.sync_vm_pages(measure);
        (total, cg.peak_pages(), pids)
    } else {
        let (live, pids) = measure();
        (live, live, pids)
    }
}

#[cfg(test)]
pub fn sync_live_vm_pages(cid: u32, live_vm: u64) -> (u64, u64) {
    let (total, peak, _) = reconcile_usage(cid, || (live_vm, 0));
    (total, peak)
}

pub(crate) fn has_memory_limit(cid: u32) -> bool {
    find_cg(cid).is_some_and(|cg| cg.limit_pages.load(Ordering::Acquire) != 0)
}

/// Quotas require immediate reconciliation. For unbounded groups, amortize
/// full page-table walks over bursts of VM edits. Inspection and process exit
/// call reconcile_usage directly and always obtain a live measurement.
pub(crate) fn vm_refresh_due(cid: u32) -> bool {
    find_cg(cid).is_some_and(|cg| {
        cg.limit_pages.load(Ordering::Acquire) != 0
            || cg.vm_changes.fetch_add(1, Ordering::Relaxed) % 32 == 0
    })
}

#[allow(dead_code)]
pub(crate) fn try_claim_unbounded_refresh(cid: u32, now_tick: u64, min_interval_ticks: u64) -> bool {
    let Some(cg) = find_cg(cid) else {
        return false;
    };
    if cg.limit_pages.load(Ordering::Acquire) != 0 {
        return true;
    }
    let last = cg.last_refresh_tick.load(Ordering::Acquire);
    if last != 0 && now_tick.saturating_sub(last) < min_interval_ticks {
        return false;
    }
    cg.last_refresh_tick
        .compare_exchange(last, now_tick.max(1), Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

pub fn snapshot_usage(cid: u32) -> Option<(u64, u64)> {
    find_cg(cid).map(|cg| (cg.total_pages(), cg.peak_pages()))
}

/// Lock-free CoW fault charge hook registered with `ostd::mm::register_cow_cgroup_charge_hook`.
/// Reserve a CoW frame or an entire stack extension. Negative deltas roll back failed mappings.
pub fn cow_cgroup_charge_hook(slot: u64, delta: i64) -> bool {
    let cid = get_slot_container_id_fast(slot);
    if cid == 0 {
        return true;
    }
    let Some(cg) = find_cg(cid) else {
        return true;
    };
    if cg.limit_pages.load(Ordering::Acquire) == 0 {
        return true;
    }
    if delta < 0 {
        cg.packed_pages.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            let (vm, extra) = AtomicCgroupSlot::unpack(cur);
            Some(AtomicCgroupSlot::pack(vm.saturating_sub(delta.unsigned_abs()), extra))
        }).is_ok()
    } else {
        cg.try_charge(delta as u64, false).is_ok()
    }
}

/// Enqueues a container process exit event lock-freely (safe even inside ISR / spinlock contexts).
pub fn enqueue_deferred_exit(cid: u32, exit_code: i32) {
    if cid == 0 {
        return;
    }
    let packed = ((cid as u64) << 32) | ((exit_code as u32) as u64);
    for slot in &DEFERRED_EXITS {
        if slot
            .compare_exchange(0, packed, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            ostd::scheduler::reap::set_deferred_reap_pending(true);
            return;
        }
    }
    // Ring full: overwrite last entry with latest cid exit so reap always reconciles.
    DEFERRED_EXITS[EXIT_RING_CAP - 1].store(packed, Ordering::Release);
    ostd::scheduler::reap::set_deferred_reap_pending(true);
}

/// Pops one queued `(cid, exit_code)` from the lock-free exit ring buffer.
pub fn pop_deferred_exit() -> Option<(u32, i32)> {
    for slot in &DEFERRED_EXITS {
        let val = slot.swap(0, Ordering::AcqRel);
        if val != 0 {
            let cid = (val >> 32) as u32;
            let code = (val & 0xFFFF_FFFF) as u32 as i32;
            return Some((cid, code));
        }
    }
    None
}
