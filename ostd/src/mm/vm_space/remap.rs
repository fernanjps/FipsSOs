//! Lazy `PROT_NONE` Reservations, `MAP_FIXED_NOREPLACE` Overlap Checks, `mremap`,
//! and `madvise(MADV_DONTNEED)` (`ostd::mm::vm_space::remap`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use super::super::{
    frame::{allocate_frame, deallocate_frame, frame_refcount, inc_frame_ref},
    phys_to_virt, PhysAddr, VirtAddr, PAGE_SIZE,
};
use super::{
    active_cr3, cow_fault::lookup_user_leaf_pte_mut, mapping::map_user_4k_page_with_flags,
    mapping::map_user_pages_raw, mapping::unmap_user_pages_checked, register_user_region, tlb,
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
        let num_pages = aligned_size / PAGE_SIZE;
        for i in 0..num_pages {
            let va = vaddr + (i * PAGE_SIZE) as u64;
            if let Some(ptr) = unsafe { lookup_user_leaf_pte_mut(cr3, va) } {
                let leaf = unsafe { AtomicU64::from_ptr(ptr) }.load(Ordering::Acquire);
                if (leaf & (PTE_PRESENT | PTE_PROT_NONE)) != 0 {
                    return true;
                }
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

/// Materializes anonymous zeroed frames for pages inside `[page_aligned_start, +num_pages)`
/// that currently exist only as lazy `PROT_NONE` virtual reservations when `mprotect` upgrades
/// them to readable/writable/executable.
pub(super) fn materialize_lazy_prot_none_pages(
    page_aligned_start: VirtAddr,
    num_pages: usize,
    writable: bool,
    executable: bool,
) -> Result<(), &'static str> {
    let cr3 = active_cr3();
    let mut missing_pages: Vec<VirtAddr> = Vec::new();
    with_active_vm_space(|space| {
        let _pages = COW_PAGE_LOCK.lock();
        for i in 0..num_pages {
            let va = page_aligned_start + (i * PAGE_SIZE) as u64;
            let has_pte = unsafe { lookup_user_leaf_pte_mut(cr3, va) }.is_some_and(|ptr| {
                let leaf = unsafe { AtomicU64::from_ptr(ptr) }.load(Ordering::Acquire);
                (leaf & (PTE_PRESENT | PTE_PROT_NONE)) != 0
            });
            if !has_pte {
                if let Some(reg) = space.find_region_covering(va) {
                    if !reg.readable && !reg.writable && !reg.executable {
                        missing_pages.push(va);
                    }
                }
            }
        }
    });
    for va in missing_pages {
        map_user_pages_raw(va, PAGE_SIZE, writable, executable)?;
    }
    Ok(())
}

/// Implements Linux `madvise(addr, len, MADV_DONTNEED)` on private anonymous mappings:
/// zeroes exclusive private pages in-place and replaces CoW-shared private pages with fresh zeroed
/// frames (`L12-03`), leaving `PTE_SHARED` and `PTE_MMIO` mappings untouched.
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
    let mut retired_frames: Vec<PhysAddr> = Vec::new();
    let mut flushed_any = false;

    {
        let _pages = COW_PAGE_LOCK.lock();
        for i in 0..num_pages {
            let va = addr + (i * PAGE_SIZE) as u64;
            let Some(ptr) = (unsafe { lookup_user_leaf_pte_mut(cr3, va) }) else {
                continue;
            };
            let atom = unsafe { AtomicU64::from_ptr(ptr) };
            let leaf = atom.load(Ordering::Acquire);
            if (leaf & (PTE_PRESENT | PTE_PROT_NONE)) == 0 {
                continue;
            }
            // Per Linux semantics, MADV_DONTNEED never zeroes MAP_SHARED or MMIO pages.
            if (leaf & (PTE_SHARED | PTE_MMIO)) != 0 {
                continue;
            }
            let old_frame = leaf & PTE_ADDR_MASK;
            if old_frame == 0 {
                continue;
            }
            if (leaf & PTE_COW) != 0 || frame_refcount(old_frame) > 1 {
                let Some(new_frame) = allocate_frame() else {
                    return Err(-12); // -ENOMEM
                };
                // Keep exact permissions, drop PTE_COW, install newly zeroed frame.
                let mut new_flags = leaf & !PTE_ADDR_MASK & !PTE_COW;
                if (leaf & PTE_COW) != 0 && (leaf & PTE_PRESENT) != 0 {
                    new_flags |= 1 << 1; // Restore PTE_WRITABLE on newly exclusive private page
                }
                atom.store((new_frame & PTE_ADDR_MASK) | new_flags, Ordering::Release);
                tlb::flush_local_page(va);
                retired_frames.push(old_frame);
                flushed_any = true;
            } else {
                // Exclusive private frame (`refcount == 1`): zero in-place (zero frame delta).
                unsafe {
                    core::ptr::write_bytes(phys_to_virt(old_frame) as *mut u8, 0, PAGE_SIZE);
                }
            }
        }
    }

    if flushed_any {
        let acked = tlb::shootdown_tlb(cr3, addr, num_pages);
        for frame in retired_frames {
            if acked {
                deallocate_frame(frame);
            } else {
                tlb::quarantine_frame(frame);
            }
        }
    }
    Ok(())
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

    let region = with_active_vm_space(|space| space.find_region_covering(old_addr)).ok_or(-14i64)?;
    let (readable, writable, executable) = (region.readable, region.writable, region.executable);
    let is_prot_none = !readable && !writable && !executable;

    // 1. Shrink or unchanged size without fixed relocation.
    if new_aligned <= old_aligned && fixed_new_addr.is_none() {
        if new_aligned < old_aligned {
            let tail = old_addr + new_aligned as u64;
            unmap_user_pages_checked(tail, old_aligned - new_aligned).map_err(|_| -12i64)?;
        }
        return Ok(old_addr);
    }

    // 2. Try in-place expansion if no fixed address was requested.
    if fixed_new_addr.is_none() && new_aligned > old_aligned {
        let extra = new_aligned - old_aligned;
        if !has_user_mapping_overlap(old_end, extra) {
            if is_prot_none {
                with_active_vm_space(|space| {
                    space.upsert_region(old_end, extra, false, false, false);
                });
            } else {
                map_user_pages_raw(old_end, extra, writable, executable).map_err(|_| -12i64)?;
                register_user_region(old_end, extra, readable, writable, executable);
            }
            return Ok(old_addr);
        }
        if !may_move {
            return Err(-12); // -ENOMEM
        }
    }

    // 3. Relocate mapping to `fixed_new_addr` or a fresh virtual gap.
    let dst_addr = if let Some(target) = fixed_new_addr {
        if (target as usize) % PAGE_SIZE != 0
            || target < USER_SPACE_LOW_BASE
            || target.checked_add(new_aligned as u64).is_none_or(|e| e > USER_SPACE_MAX_VADDR)
        {
            return Err(-22);
        }
        let target_end = target + new_aligned as u64;
        if target < old_end && old_addr < target_end {
            return Err(-22); // Linux rejects overlapping MREMAP_FIXED source & destination
        }
        unmap_user_pages_checked(target, new_aligned).map_err(|_| -12i64)?;
        with_active_vm_space(|space| {
            space.upsert_region(target, new_aligned, false, false, false);
        });
        target
    } else {
        with_active_vm_space(|space| -> Result<VirtAddr, i64> {
            let base = space.find_free_mmap_gap(new_aligned).map_err(|_| -12i64)?;
            space.upsert_region(base, new_aligned, false, false, false);
            Ok(base)
        })?
    };

    if is_prot_none {
        let _ = unmap_user_pages_checked(old_addr, old_aligned);
        return Ok(dst_addr);
    }

    let cr3 = active_cr3();
    let copy_pages = (old_aligned.min(new_aligned)) / PAGE_SIZE;
    let total_new_pages = new_aligned / PAGE_SIZE;

    let (map_res, retired) = super::page_table::edit_pages(|edits| {
        for i in 0..total_new_pages {
            let dst_va = dst_addr + (i * PAGE_SIZE) as u64;
            if i < copy_pages {
                let src_va = old_addr + (i * PAGE_SIZE) as u64;
                if let Some(src_ptr) = unsafe { lookup_user_leaf_pte_mut(cr3, src_va) } {
                    let leaf = unsafe { AtomicU64::from_ptr(src_ptr) }.load(Ordering::Acquire);
                    if (leaf & (PTE_PRESENT | PTE_PROT_NONE)) != 0 {
                        if (leaf & PTE_MMIO) != 0 {
                            return Err("mremap no soporta regiones MMIO");
                        }
                        let src_frame = leaf & PTE_ADDR_MASK;
                        if (leaf & PTE_SHARED) != 0 {
                            if inc_frame_ref(src_frame) == 0 {
                                return Err("Overflow refcount en mremap compartido");
                            }
                            if let Err(err) = unsafe {
                                map_user_4k_page_with_flags(
                                    edits, dst_va, src_frame, writable, executable, PTE_SHARED,
                                )
                            } {
                                deallocate_frame(src_frame);
                                return Err(err);
                            }
                            continue;
                        }
                        let dst_frame = allocate_frame().ok_or("Sin marcos en mremap")?;
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                phys_to_virt(src_frame) as *const u8,
                                phys_to_virt(dst_frame) as *mut u8,
                                PAGE_SIZE,
                            );
                        }
                        if let Err(err) = unsafe {
                            map_user_4k_page_with_flags(edits, dst_va, dst_frame, writable, executable, 0)
                        } {
                            deallocate_frame(dst_frame);
                            return Err(err);
                        }
                        continue;
                    }
                }
            }
            let dst_frame = allocate_frame().ok_or("Sin marcos en mremap")?;
            if let Err(err) = unsafe {
                map_user_4k_page_with_flags(edits, dst_va, dst_frame, writable, executable, 0)
            } {
                deallocate_frame(dst_frame);
                return Err(err);
            }
        }
        Ok(())
    });

    if retired.needs_flush() {
        let acked = tlb::shootdown_tlb(cr3, dst_addr, total_new_pages);
        retired.retire(acked);
    }
    if map_res.is_err() {
        with_active_vm_space(|space| space.unmap_regions(dst_addr, new_aligned));
        return Err(-12);
    }
    register_user_region(dst_addr, new_aligned, readable, writable, executable);
    let _ = unmap_user_pages_checked(old_addr, old_aligned);
    Ok(dst_addr)
}
