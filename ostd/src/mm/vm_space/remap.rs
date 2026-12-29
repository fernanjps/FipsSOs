//! Lazy `PROT_NONE` Reservations, `MAP_FIXED_NOREPLACE` Overlap Checks, `mremap`,
//! and `madvise(MADV_DONTNEED)` (`ostd::mm::vm_space::remap`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use super::super::{
    frame::{allocate_frame, deallocate_frame, frame_refcount, inc_frame_ref},
    phys_to_virt, PhysAddr, VirtAddr, PAGE_SIZE,
};
use super::shared_map::PTE_SHARED_ANON;
use super::{
    active_cr3, cow_fault::lookup_user_leaf_pte_mut, mapping::map_user_4k_page_with_flags,
    mapping::unmap_user_pages_checked, tlb,
    with_active_vm_space, COW_PAGE_LOCK, PTE_ADDR_MASK, PTE_COW, PTE_MMIO, PTE_PRESENT,
    PTE_PROT_NONE, PTE_SHARED, USER_SPACE_LOW_BASE, USER_SPACE_MAX_VADDR,
};

/// Returns `true` if `[vaddr, align_up(vaddr + len))` overlaps any registered `UserVmRegion`
/// or resident hardware leaf PTE in the active address space (for `MAP_FIXED_NOREPLACE`).
pub fn has_user_mapping_overlap(vaddr: VirtAddr, len: usize) -> bool {
    if len == 0 || vaddr < USER_SPACE_LOW_BASE {
        return false;
    }
    let aligned_size = match len.div_ceil(PAGE_SIZE).checked_mul(PAGE_SIZE) {
        Some(n) if n > 0 => n,
        _ => return true,
    };
    let Some(end) = vaddr.checked_add(aligned_size as u64) else {
        return true;
    };
    if end > USER_SPACE_MAX_VADDR {
        return true;
    }
    let cr3 = active_cr3();
    with_active_vm_space(|space| {
        if space.overlaps_any_region(vaddr, aligned_size) {
            return true;
        }
        let _pages = COW_PAGE_LOCK.lock();
        const SPAN_PD: u64 = 1u64 << 21;
        let mut va = vaddr;
        while va < end {
            if let Some(ptr) = unsafe { lookup_user_leaf_pte_mut(cr3, va) } {
                let leaf = unsafe { AtomicU64::from_ptr(ptr) }.load(Ordering::Acquire);
                if (leaf & (PTE_PRESENT | PTE_PROT_NONE)) != 0 {
                    return true;
                }
                va += PAGE_SIZE as u64;
            } else {
                va = ((va & !(SPAN_PD - 1)) + SPAN_PD).min(end);
            }
        }
        false
    })
}

/// Reserves a virtual range `[base, base + aligned_size)` with `PROT_NONE` **without** allocating
/// any physical frames (`L12-07`: prevents `ld-musl` `.so` reservations from wasting RAM).
pub fn reserve_user_prot_none_at(
    target_vaddr: VirtAddr,
    len: usize,
) -> Result<VirtAddr, &'static str> {
    if len == 0 {
        return Err("Reserva PROT_NONE de tamano cero");
    }
    let aligned_size = len
        .div_ceil(PAGE_SIZE)
        .checked_mul(PAGE_SIZE)
        .ok_or("Tamano PROT_NONE fuera de rango")?;

    if target_vaddr != 0 {
        if (target_vaddr as usize) % PAGE_SIZE != 0
            || target_vaddr < USER_SPACE_LOW_BASE
            || target_vaddr.saturating_add(aligned_size as u64) > USER_SPACE_MAX_VADDR
        {
            return Err("Direccion MAP_FIXED PROT_NONE invalida");
        }
        if !unmap_user_pages_checked(target_vaddr, aligned_size)? {
            return Err("Sin ACK SMP al reemplazar reserva PROT_NONE");
        }
        with_active_vm_space(|space| {
            space.upsert_region(target_vaddr, aligned_size, false, false, false);
        });
        return Ok(target_vaddr);
    }

    with_active_vm_space(|space| {
        let base = space.find_free_mmap_gap(aligned_size)?;
        space.upsert_region(base, aligned_size, false, false, false);
        Ok(base)
    })
}

/// Materializes anonymous zeroed frames for unmapped pages inside `[page_aligned_start, +num_pages)`
/// that belong to lazy `VmaKind::AnonPrivate` reservations when `mprotect` upgrades them to
/// executable (`RX`) so two-phase W^X and instruction fetch always see resident leaves.
pub(super) fn materialize_lazy_anon_pages(
    page_aligned_start: VirtAddr,
    num_pages: usize,
    writable: bool,
    executable: bool,
) -> Result<(), &'static str> {
    let cr3 = active_cr3();
    // Journal all leaves together. Publish only inaccessible pages until
    // mprotect has validated the *entire* range and split any CoW aliases.
    let (result, retired) = with_active_vm_space(|space| {
        super::page_table::edit_pages(|edits| {
            for i in 0..num_pages {
                let va = page_aligned_start + (i * PAGE_SIZE) as u64;
                if leaf_locked(cr3, va).is_some() {
                    unsafe {
                        super::page_table::check_user_page_protection(cr3, va, writable, executable)?;
                    }
                    continue;
                }
                let lazy = space
                    .find_region_covering(va)
                    .is_some_and(|r| r.kind == super::VmaKind::AnonPrivate && !r.executable);
                if !lazy {
                    return Err("Hueco sin reserva en mprotect");
                }
                let frame = allocate_frame().ok_or("Sin marcos para mprotect")?;
                if let Err(e) = unsafe {
                    map_user_4k_page_with_flags(edits, va, frame, false, false, PTE_PROT_NONE)
                } {
                    deallocate_frame(frame);
                    return Err(e);
                }
            }
            Ok(())
        })
    });
    if retired.needs_flush() {
        retired.retire(tlb::shootdown_tlb(cr3, page_aligned_start, num_pages));
    }
    result
}

// Caller holds COW_PAGE_LOCK. A page table can exist with an empty leaf.
fn leaf_locked(cr3: PhysAddr, va: VirtAddr) -> Option<u64> {
    let ptr = unsafe { lookup_user_leaf_pte_mut(cr3, va) }?;
    let leaf = unsafe { AtomicU64::from_ptr(ptr) }.load(Ordering::Acquire);
    (leaf & (PTE_PRESENT | PTE_PROT_NONE) != 0).then_some(leaf)
}

/// Implements Linux `madvise(addr, len, MADV_DONTNEED | MADV_FREE)` on private mappings:
/// - For non-executable `VmaKind::AnonPrivate` pages (Scudo, SpiderMonkey, WebRender), clears
///   the leaf PTE and immediately returns the physical frame(s) to `FrameAllocator` after SMP
///   TLB shootdown so future touches demand-zero fresh frames (`v10.14.0`).
/// - For non-`AnonPrivate` private pages (`BrkHeap`, `Stack`, `FilePrivate`), zeroes exclusive
///   pages in-place and replaces CoW-shared pages with fresh zeroed frames.
/// - Per Linux semantics, leaves `PTE_SHARED` and `PTE_MMIO` mappings untouched.
pub fn madvise_dontneed(addr: VirtAddr, len: usize) -> Result<(), i64> {
    if (addr as usize) % PAGE_SIZE != 0 || addr < USER_SPACE_LOW_BASE || addr >= USER_SPACE_MAX_VADDR {
        return Err(-22); // -EINVAL
    }
    if len == 0 {
        return Ok(());
    }
    let aligned_size = len
        .div_ceil(PAGE_SIZE)
        .checked_mul(PAGE_SIZE)
        .ok_or(-12i64)?;
    if addr.checked_add(aligned_size as u64).is_none_or(|e| e > USER_SPACE_MAX_VADDR) {
        return Err(-12); // -ENOMEM
    }

    let cr3 = active_cr3();
    let num_pages = aligned_size / PAGE_SIZE;
    let end = addr + aligned_size as u64;
    let mut retired_frames: Vec<PhysAddr> = Vec::new();
    let mut reclaimed_anon = 0u64;
    let mut oom = false;
    let flush_each = num_pages <= 32;

    with_active_vm_space(|space| {
        const SPAN_PD: u64 = 1u64 << 21;
        let _pages = COW_PAGE_LOCK.lock();
        let mut va = addr;
        while va < end {
            let Some(ptr) = (unsafe { lookup_user_leaf_pte_mut(cr3, va) }) else {
                va = ((va & !(SPAN_PD - 1)) + SPAN_PD).min(end);
                continue;
            };
            let atom = unsafe { AtomicU64::from_ptr(ptr) };
            let leaf = atom.load(Ordering::Acquire);
            if (leaf & (PTE_PRESENT | PTE_PROT_NONE)) == 0 {
                va += PAGE_SIZE as u64;
                continue;
            }
            // Per Linux semantics, MADV_DONTNEED never zeroes or zaps MAP_SHARED or MMIO pages.
            if (leaf & (PTE_SHARED | PTE_MMIO)) != 0 {
                va += PAGE_SIZE as u64;
                continue;
            }
            let old_frame = leaf & PTE_ADDR_MASK;
            if old_frame == 0 {
                va += PAGE_SIZE as u64;
                continue;
            }
            let can_zap_anon = space
                .find_region_covering(va)
                .is_some_and(|r| r.kind == super::VmaKind::AnonPrivate && !r.executable);
            if can_zap_anon {
                if retired_frames.try_reserve(1).is_err() {
                    oom = true;
                    break;
                }
                atom.store(0, Ordering::Release);
                if flush_each {
                    tlb::flush_local_page(va);
                }
                retired_frames.push(old_frame);
                reclaimed_anon += 1;
            } else if (leaf & PTE_COW) != 0 || frame_refcount(old_frame) > 1 {
                if retired_frames.try_reserve(1).is_err() {
                    oom = true;
                    break;
                }
                let Some(new_frame) = allocate_frame() else {
                    oom = true;
                    break;
                };
                // Keep exact permissions, drop PTE_COW, install newly zeroed frame.
                let mut new_flags = leaf & !PTE_ADDR_MASK & !PTE_COW;
                if (leaf & PTE_COW) != 0 && (leaf & PTE_PRESENT) != 0 {
                    new_flags |= 1 << 1; // Restore PTE_WRITABLE on newly exclusive private page
                }
                atom.store((new_frame & PTE_ADDR_MASK) | new_flags, Ordering::Release);
                if flush_each {
                    tlb::flush_local_page(va);
                }
                retired_frames.push(old_frame);
            } else {
                // Exclusive non-AnonPrivate frame (`refcount == 1`): zero in-place.
                unsafe {
                    core::ptr::write_bytes(phys_to_virt(old_frame) as *mut u8, 0, PAGE_SIZE);
                }
            }
            va += PAGE_SIZE as u64;
        }
    });

    if !retired_frames.is_empty() {
        let acked = tlb::shootdown_tlb(cr3, addr, num_pages);
        for frame in retired_frames {
            if acked {
                deallocate_frame(frame);
            } else {
                tlb::quarantine_frame(frame);
            }
        }
        if acked {
            super::demand_zero::record_madvise_reclaimed(reclaimed_anon);
        }
    }
    if oom { Err(-12) } else { Ok(()) }
}

/// Implements Linux `mremap` (`25`) for anonymous mappings, supporting shrink, in-place grow,
/// `MREMAP_MAYMOVE`, and `MREMAP_FIXED` while preserving existing page contents and zeroing growth.
pub fn mremap_anonymous_user_memory(
    old_addr: VirtAddr,
    old_size: usize,
    new_size: usize,
    may_move: bool,
    fixed_new_addr: Option<VirtAddr>,
) -> Result<VirtAddr, i64> {
    if (old_addr as usize) % PAGE_SIZE != 0
        || old_addr < USER_SPACE_LOW_BASE
        || old_addr >= USER_SPACE_MAX_VADDR
        || old_size == 0
        || new_size == 0
    {
        return Err(-22); // -EINVAL
    }
    let old_aligned = old_size.div_ceil(PAGE_SIZE).checked_mul(PAGE_SIZE).ok_or(-12i64)?;
    let new_aligned = new_size.div_ceil(PAGE_SIZE).checked_mul(PAGE_SIZE).ok_or(-12i64)?;
    let old_end = old_addr
        .checked_add(old_aligned as u64)
        .filter(|&e| e <= USER_SPACE_MAX_VADDR)
        .ok_or(-14i64)?;

    if fixed_new_addr.is_some() && !may_move {
        return Err(-22);
    }
    if let Some(dst) = fixed_new_addr {
        let end = dst.checked_add(new_aligned as u64).ok_or(-22i64)?;
        if dst as usize % PAGE_SIZE != 0 || dst < USER_SPACE_LOW_BASE
            || end > USER_SPACE_MAX_VADDR || (dst < old_end && old_addr < end)
        {
            return Err(-22);
        }
    }
    let cr3 = active_cr3();
    let region = with_active_vm_space(|space| {
        let r = space.find_region_covering(old_addr).ok_or(-14i64)?;
        if old_end > r.start_vaddr + r.size_bytes as u64 {
            return Err(-14);
        }
        // A split at either boundary and insertion must not allocate after commit.
        space.regions.try_reserve(3).map_err(|_| -12i64)?;
        Ok::<_, i64>(r)
    })?;
    let (readable, writable, executable) = (region.readable, region.writable, region.executable);
    let lazy = !readable && !writable && !executable;
    let sparse_anon = region.kind == super::VmaKind::AnonPrivate && !executable;
    let shared;
    {
        let _pages = COW_PAGE_LOCK.lock();
        shared = (0..old_aligned / PAGE_SIZE).any(|i| {
            leaf_locked(cr3, old_addr + (i * PAGE_SIZE) as u64)
                .is_some_and(|pte| pte & PTE_SHARED_ANON != 0)
        });
        let expected = if shared { PTE_SHARED | PTE_SHARED_ANON } else { 0 };
        for i in 0..old_aligned / PAGE_SIZE {
            match leaf_locked(cr3, old_addr + (i * PAGE_SIZE) as u64) {
                None if (!lazy && !sparse_anon) || shared => return Err(-14),
                Some(pte) if pte & (PTE_SHARED | PTE_SHARED_ANON | PTE_MMIO) != expected => {
                    return Err(-22);
                }
                _ => {}
            }
        }
    }
    let dst = if let Some(target) = fixed_new_addr {
        target
    } else if new_aligned <= old_aligned {
        if new_aligned < old_aligned {
            unmap_user_pages_checked(old_addr + new_aligned as u64, old_aligned - new_aligned)
                .map_err(|_| -12i64)?;
        }
        return Ok(old_addr);
    } else if !has_user_mapping_overlap(old_end, new_aligned - old_aligned) {
        old_addr
    } else if may_move {
        with_active_vm_space(|space| space.find_free_mmap_gap(new_aligned)).map_err(|_| -12i64)?
    } else {
        return Err(-12);
    };
    let old_pages = old_aligned / PAGE_SIZE;
    let new_pages = new_aligned / PAGE_SIZE;
    // Journal both ranges together. Preserve CoW, inaccessible resident data,
    // and lazy holes. Never pre-unmap a fixed destination on a fallible path.
    let (result, retired) = super::page_table::edit_pages(|edits| {
        let first = if dst == old_addr { old_pages } else { 0 };
        for i in first..new_pages {
            let addr = dst + (i * PAGE_SIZE) as u64;
            let src = if i < old_pages {
                leaf_locked(cr3, old_addr + (i * PAGE_SIZE) as u64)
            } else {
                None
            };
            if src.is_none() && (lazy || sparse_anon) && !shared {
                edits.clear_leaf(cr3, addr)?;
                continue;
            }
            let (frame, flags, write, exec) = if let Some(leaf) = src {
                let frame = leaf & PTE_ADDR_MASK;
                if leaf & PTE_MMIO != 0 || inc_frame_ref(frame) == 0 {
                    return Err("Origen invalido en mremap");
                }
                let leaf_w = leaf & 2 != 0;
                let leaf_x = (leaf & super::wx_policy::PTE_NX_BIT) == 0 && (leaf & PTE_PRESENT) != 0;
                if leaf_w && leaf_x {
                    deallocate_frame(frame);
                    return Err("Violacion W^X en mremap");
                }
                let keep_flags = leaf
                    & (PTE_COW
                        | PTE_PROT_NONE
                        | PTE_SHARED
                        | PTE_SHARED_ANON
                        | super::wx_policy::PTE_CAP_RO
                        | super::wx_policy::PTE_CAP_NX);
                (frame, keep_flags, leaf_w, leaf_x)
            } else {
                if i < old_pages {
                    return Err("Origen sin mapear en mremap");
                }
                if writable && executable {
                    return Err("Violacion W^X en mremap");
                }
                let flags = if shared { PTE_SHARED | PTE_SHARED_ANON } else { 0 }
                    | if lazy { PTE_PROT_NONE } else { 0 };
                (allocate_frame().ok_or("Sin marcos en mremap")?, flags, writable, executable)
            };
            if let Err(err) = unsafe {
                map_user_4k_page_with_flags(edits, addr, frame, write, exec, flags)
            } {
                deallocate_frame(frame);
                return Err(err);
            }
        }
        if dst != old_addr {
            for i in 0..old_pages {
                edits.clear_leaf(cr3, old_addr + (i * PAGE_SIZE) as u64)?;
            }
        }
        Ok(())
    });
    if retired.needs_flush() {
        let src_ack = dst == old_addr || tlb::shootdown_tlb(cr3, old_addr, old_pages);
        let dst_ack = tlb::shootdown_tlb(cr3, dst, new_pages);
        retired.retire(src_ack && dst_ack);
    }
    result.map_err(|_| -12i64)?;
    with_active_vm_space(|space| {
        space.unmap_regions(old_addr, old_aligned);
        space.upsert_region_typed(
            dst,
            new_aligned,
            readable,
            writable,
            executable,
            region.kind,
            region.backing_id,
            region.file_offset,
        );
    });
    Ok(dst)
}
