//! Demand-Zero Paging for `VmaKind::AnonPrivate` & Physical-Frame Reclamation on `madvise`
//! (`ostd::mm::vm_space::demand_zero`).
//!
//! Eliminates eager physical-frame commitment on `mmap(MAP_PRIVATE | MAP_ANONYMOUS)` and
//! `mprotect(PROT_NONE -> R/RW)` while ensuring `madvise(MADV_DONTNEED | MADV_FREE)` returns
//! private anonymous frames directly to the physical `FrameAllocator` (`v10.14.0`).

use core::sync::atomic::{AtomicU64, Ordering};

use super::super::{
    frame::{allocate_user_frame, deallocate_frame},
    VirtAddr, PAGE_SIZE,
};
use super::{
    active_cr3, anon_policy::{fault, Fault}, cow_fault, page_table, tlb, PROCESS_VM_SPACES,
    USER_SPACE_LOW_BASE, USER_SPACE_MAX_VADDR,
};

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

    let (outcome, retired) = {
        let spaces = PROCESS_VM_SPACES.lock();
        let Some(region) = spaces.iter().find(|s| s.pml4_phys == cr3)
            .and_then(|s| s.find_region_covering(page)) else { return false; };
        page_table::edit_pages(|edits| {
            let leaf = unsafe { cow_fault::lookup_user_leaf_pte_mut(cr3, page) }
                .map_or(0, |ptr| unsafe { AtomicU64::from_ptr(ptr) }.load(Ordering::Acquire));
            fault(region, require_write, leaf, cow_fault::charge_active_pages, |writable| {
                let frame = allocate_user_frame().ok_or("Sin marco para demanda anonima")?;
                // SAFETY: the VMA and empty leaf stay locked through publication.
                let mapped = unsafe {
                    page_table::map_user_4k_page_with_flags(edits, page, frame, writable, false, 0)
                };
                if mapped.is_err() { deallocate_frame(frame); }
                mapped
            })
        })
    };
    if retired.needs_flush() {
        retired.retire(tlb::shootdown_tlb(cr3, page, 1));
    }
    match outcome {
        Ok(Fault::Installed) => {
            DEMAND_ANON_PAGES.fetch_add(1, Ordering::Relaxed);
            true
        }
        Ok(Fault::Present) => {
            tlb::flush_local_page(page);
            true
        }
        Ok(Fault::Cow) => cow_fault::with_writable_user_page(page, || ()).is_some(),
        Ok(Fault::Denied) => false,
        Err(_) => {
            crate::audit::emit(crate::audit::Event::DemandZeroOom, -12);
            false
        }
    }
}
