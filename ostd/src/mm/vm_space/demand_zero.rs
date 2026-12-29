//! Demand-Zero Paging for `VmaKind::AnonPrivate` & Physical-Frame Reclamation on `madvise`
//! (`ostd::mm::vm_space::demand_zero`).
//!
//! Eliminates eager physical-frame commitment on `mmap(MAP_PRIVATE | MAP_ANONYMOUS)` and
//! `mprotect(PROT_NONE -> R/RW)` while ensuring `madvise(MADV_DONTNEED | MADV_FREE)` returns
//! private anonymous frames directly to the physical `FrameAllocator` (`v10.14.0`).

use core::sync::atomic::{AtomicU64, Ordering};

use super::super::{
    frame::{allocate_frame, deallocate_frame},
    VirtAddr, PAGE_SIZE,
};
use super::{
    active_cr3, cow_fault, page_table, tlb, with_active_vm_space, VmaKind, COW_PAGE_LOCK,
    PTE_PRESENT, PTE_PROT_NONE, USER_SPACE_LOW_BASE, USER_SPACE_MAX_VADDR,
};

const PTE_WRITABLE: u64 = 1 << 1;
const PTE_USER: u64 = 1 << 2;

static DEMAND_ANON_PAGES: AtomicU64 = AtomicU64::new(0);
static MADVISE_RECLAIMED_FRAMES: AtomicU64 = AtomicU64::new(0);

#[inline]
pub fn demand_anon_pages() -> u64 {
    DEMAND_ANON_PAGES.load(Ordering::Relaxed)
}

#[inline]
pub fn madvise_reclaimed_frames() -> u64 {
    MADVISE_RECLAIMED_FRAMES.load(Ordering::Relaxed)
}

#[inline]
pub(super) fn record_madvise_reclaimed(frames: u64) {
    if frames > 0 {
        MADVISE_RECLAIMED_FRAMES.fetch_add(frames, Ordering::Relaxed);
    }
}

/// Transparently allocates and maps a single zeroed 4 KiB frame for an untouched page inside
/// a `VmaKind::AnonPrivate` non-executable VMA (`#PF` not-present or kernel `uaccess`/`futex`).
///
/// Lock order is strictly `PROCESS_VM_SPACES -> COW_PAGE_LOCK`, matching `cloning.rs` and
/// `mapping.rs`. Returns `true` if the page is now mapped with permissions covering the access.
pub(crate) fn try_demand_zero_anon_page(fault_addr: VirtAddr, require_write: bool) -> bool {
    if fault_addr < USER_SPACE_LOW_BASE || fault_addr >= USER_SPACE_MAX_VADDR {
        return false;
    }
    let page = fault_addr & !((PAGE_SIZE as u64) - 1);
    let cr3 = active_cr3();

    // Fast pre-check: confirm VMA eligibility before allocating any physical frame.
    let eligible = with_active_vm_space(|space| {
        space.find_region_covering(page).is_some_and(|r| {
            r.kind == VmaKind::AnonPrivate
                && r.readable
                && !r.executable
                && (!require_write || r.writable)
        })
    });
    if !eligible {
        return false;
    }

    // Check if another SMP core already faulted this page in.
    {
        let _pages = COW_PAGE_LOCK.lock();
        if let Some(ptr) = unsafe { cow_fault::lookup_user_leaf_pte_mut(cr3, page) } {
            let leaf = unsafe { AtomicU64::from_ptr(ptr) }.load(Ordering::Acquire);
            if (leaf & PTE_PROT_NONE) != 0 {
                return false;
            }
            if (leaf & (PTE_PRESENT | PTE_USER)) == (PTE_PRESENT | PTE_USER) {
                if !require_write || (leaf & PTE_WRITABLE) != 0 {
                    tlb::flush_local_page(page);
                    return true;
                }
                return false;
            }
        }
    }

    // Enforce cgroup accounting and allocate one zeroed 4 KiB physical frame outside page locks.
    if !cow_fault::charge_active_pages(1) {
        return false;
    }
    let Some(frame) = allocate_frame() else {
        cow_fault::charge_active_pages(-1);
        return false;
    };

    // Revalidate VMA and install the leaf PTE atomically under `PROCESS_VM_SPACES -> COW_PAGE_LOCK`.
    enum Outcome {
        Installed,
        AlreadyMapped(bool),
        Rejected,
    }

    let (outcome, retired) = with_active_vm_space(|space| {
        let Some(reg) = space.find_region_covering(page) else {
            return (Ok(Outcome::Rejected), None);
        };
        if reg.kind != VmaKind::AnonPrivate
            || !reg.readable
            || reg.executable
            || (require_write && !reg.writable)
        {
            return (Ok(Outcome::Rejected), None);
        }
        let writable = reg.writable;
        let (res, retired) = page_table::edit_pages(|edits| {
            if let Some(ptr) = unsafe { cow_fault::lookup_user_leaf_pte_mut(cr3, page) } {
                let leaf = unsafe { AtomicU64::from_ptr(ptr) }.load(Ordering::Acquire);
                if (leaf & PTE_PROT_NONE) != 0 {
                    return Ok(Outcome::AlreadyMapped(false));
                }
                if (leaf & (PTE_PRESENT | PTE_USER)) == (PTE_PRESENT | PTE_USER) {
                    let ok = !require_write || (leaf & PTE_WRITABLE) != 0;
                    if ok {
                        tlb::flush_local_page(page);
                    }
                    return Ok(Outcome::AlreadyMapped(ok));
                }
            }
            unsafe {
                page_table::map_user_4k_page_with_flags(edits, page, frame, writable, false, 0)?;
            }
            Ok(Outcome::Installed)
        });
        (res, Some(retired))
    });

    if let Some(retired) = retired {
        if retired.needs_flush() {
            retired.retire(tlb::shootdown_tlb(cr3, page, 1));
        }
    }

    match outcome {
        Ok(Outcome::Installed) => {
            DEMAND_ANON_PAGES.fetch_add(1, Ordering::Relaxed);
            true
        }
        Ok(Outcome::AlreadyMapped(ok)) => {
            deallocate_frame(frame);
            cow_fault::charge_active_pages(-1);
            ok
        }
        Ok(Outcome::Rejected) | Err(_) => {
            deallocate_frame(frame);
            cow_fault::charge_active_pages(-1);
            false
        }
    }
}
