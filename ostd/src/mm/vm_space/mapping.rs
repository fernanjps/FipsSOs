//! Lower-Half User Virtual Memory Mapping and Protection (`ostd::mm::vm_space::mapping`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use super::super::{
    frame::{allocate_frame, deallocate_frame, frame_refcount},
    phys_to_virt, DmaBuffer, PhysAddr, VirtAddr, PAGE_SIZE,
};
use super::{
    active_cr3, register_user_region, tlb, with_active_vm_space, MappedVmoCacheEntry,
    PTE_ADDR_MASK, PTE_MMIO, PTE_PRESENT, PTE_PROT_NONE, USER_SPACE_LOW_BASE,
    USER_SPACE_MAX_VADDR,
};

/// Maps frames owned by a DMA buffer into the current space. Every installed
/// PTE retains its own frame reference, independent of the buffer's lifetime.
pub fn map_vmo_to_user_at(
    target_vaddr: VirtAddr,
    buffer: &DmaBuffer,
    offset: usize,
    size_bytes: usize,
    writable: bool,
    executable: bool,
) -> Result<VirtAddr, &'static str> {
    if size_bytes == 0 {
        return Err("El tamano del mapeo VMO no puede ser cero");
    }
    if writable && executable {
        return Err("Violacion W^X en map_vmo_to_user_at");
    }
    if offset % PAGE_SIZE != 0 || offset.saturating_add(size_bytes) > buffer.size_bytes() {
        return Err("Rango invalido en el buffer DMA");
    }
    let phys_addr = buffer.paddr() + offset as u64;

    let num_pages = size_bytes.div_ceil(PAGE_SIZE);
    let aligned_size = num_pages * PAGE_SIZE;

    let user_base = if target_vaddr != 0 {
        if (target_vaddr as usize) % PAGE_SIZE != 0
            || target_vaddr < USER_SPACE_LOW_BASE
            || target_vaddr.saturating_add(aligned_size as u64) > USER_SPACE_MAX_VADDR
        {
            return Err("Direccion MAP_FIXED fuera de rango o no alineada a 4 KiB");
        }
        if !unmap_user_pages_checked(target_vaddr, aligned_size)? {
            return Err("Sin ACK SMP al reemplazar mapeo VMO");
        }
        target_vaddr
    } else {
        let cached_or_base = with_active_vm_space(|space| {
            if !executable {
                for item in &space.vmo_cache {
                    if item.phys_addr == phys_addr
                        && item.aligned_size == aligned_size
                        && item.writable == writable
                    {
                        return Ok((Some(item.user_vaddr), 0));
                    }
                }
            }
            let base = space.find_free_mmap_gap(aligned_size)?;
            space.upsert_region(base, aligned_size, false, false, false);
            Ok((None, base))
        })?;
        if let Some(existing_vaddr) = cached_or_base.0 {
            return Ok(existing_vaddr);
        }
        cached_or_base.1
    };

    if user_base.saturating_add(aligned_size as u64) > USER_SPACE_MAX_VADDR {
        if target_vaddr == 0 {
            with_active_vm_space(|space| space.unmap_regions(user_base, aligned_size));
        }
        return Err("Rango VMO fuera del espacio de usuario");
    }
    let frames = (0..num_pages).map(|i| phys_addr + (i * PAGE_SIZE) as u64);
    let (installed, replaced) =
        super::shared_map::install_shared_pages(user_base, frames, writable, executable, 0);
    let acked = tlb::shootdown_tlb(active_cr3(), user_base, num_pages);
    replaced.retire(acked);
    if installed != aligned_size {
        let _ = unmap_user_pages_checked(user_base, installed);
        with_active_vm_space(|space| space.unmap_regions(user_base, aligned_size));
        return Err("Sin memoria para tablas de paginas DMA");
    }

    with_active_vm_space(|space| {
        space.upsert_region(user_base, aligned_size, true, writable, executable);
        if !executable {
            space.vmo_cache.push(MappedVmoCacheEntry {
                phys_addr,
                aligned_size,
                writable,
                user_vaddr: user_base,
            });
        }
    });
    Ok(user_base)
}

/// Allocates and maps anonymous 4 KiB frames in `[vaddr, vaddr + size_bytes)` without altering
/// `ProcessVmSpace.regions` (shared helper for `map_user_segment` and demand stack growth).
pub(crate) fn map_user_pages_raw(
    vaddr: VirtAddr,
    size_bytes: usize,
    writable: bool,
    executable: bool,
) -> Result<(VirtAddr, usize), &'static str> {
    map_user_pages_with_preserve(vaddr, size_bytes, writable, executable, false)
}

fn map_user_pages_with_preserve(
    vaddr: VirtAddr,
    size_bytes: usize,
    writable: bool,
    executable: bool,
    preserve_existing: bool,
) -> Result<(VirtAddr, usize), &'static str> {
    if size_bytes == 0 {
        return Err("Segmento de usuario de tamano cero");
    }
    if writable && executable {
        return Err("Violacion W^X: un segmento no puede ser WRITABLE y EXECUTABLE simultaneamente");
    }
    if vaddr < USER_SPACE_LOW_BASE || vaddr >= USER_SPACE_MAX_VADDR {
        return Err("Direccion virtual de segmento fuera de Lower-Half User Space");
    }

    let page_aligned_start = vaddr & !((PAGE_SIZE as u64) - 1);
    let end = vaddr
        .checked_add(size_bytes as u64)
        .filter(|&end| end <= USER_SPACE_MAX_VADDR)
        .ok_or("Rango de segmento fuera del espacio de usuario")?;
    let page_aligned_end = (end + (PAGE_SIZE as u64) - 1) & !((PAGE_SIZE as u64) - 1);
    let total_aligned_bytes = (page_aligned_end - page_aligned_start) as usize;
    let num_pages = total_aligned_bytes / PAGE_SIZE;

    let cr3 = active_cr3();
    let mut changed_existing = false;

    // Exclude fork and CoW faults through rollback, including previously mapped leaves.
    let (map_result, retired) = super::page_table::edit_pages(|edits| {
        edits.reserve(num_pages.saturating_add(num_pages / 512).saturating_add(8))?;
        for i in 0..num_pages {
            let page_vaddr = page_aligned_start + ((i * PAGE_SIZE) as u64);
            let (frame_paddr, reused_exclusive) =
                match unsafe { lookup_existing_user_4k_leaf(page_vaddr) } {
                    Some(leaf) => {
                        if (leaf & PTE_MMIO) != 0 {
                            return Err("El mapeo MMIO requiere desmapeo explicito");
                        }
                        let existing_paddr = leaf & PTE_ADDR_MASK;
                        changed_existing = true;
                        if preserve_existing && frame_refcount(existing_paddr) == 1 {
                            (existing_paddr, true)
                        } else {
                            let p = allocate_frame()
                                .ok_or("Sin marcos fisicos para mapear segmento de usuario")?;
                            if preserve_existing {
                                unsafe {
                                    core::ptr::copy_nonoverlapping(
                                        phys_to_virt(existing_paddr) as *const u8,
                                        phys_to_virt(p) as *mut u8,
                                        PAGE_SIZE,
                                    );
                                }
                            }
                            (p, false)
                        }
                    }
                    None => {
                        let p = allocate_frame()
                            .ok_or("Sin marcos fisicos para mapear segmento de usuario")?;
                        (p, false)
                    }
                };

            if let Err(err) = unsafe {
                map_user_4k_page_with_flags(edits, page_vaddr, frame_paddr, writable, executable, 0)
            } {
                if !reused_exclusive {
                    deallocate_frame(frame_paddr);
                }
                return Err(err);
            }
        }
        Ok(())
    });

    let acked = if changed_existing || retired.needs_flush() {
        tlb::shootdown_tlb(cr3, page_aligned_start, num_pages)
    } else {
        true
    };
    retired.retire(acked);
    map_result?;
    if !acked {
        return Err("Sin ACK SMP al remapear segmento");
    }

    Ok((page_aligned_start, total_aligned_bytes))
}

/// Allocates and maps anonymous 4 KiB frames in Lower-Half User Space for an ELF `PT_LOAD`
/// segment or User Stack at `[vaddr, vaddr + size_bytes)`, enforcing strict `W^X` (`Write XOR Execute`).
pub fn map_user_segment(
    vaddr: VirtAddr,
    size_bytes: usize,
    writable: bool,
    executable: bool,
) -> Result<VirtAddr, &'static str> {
    let (page_aligned_start, total_aligned_bytes) =
        map_user_pages_raw(vaddr, size_bytes, writable, executable)?;
    register_user_region(page_aligned_start, total_aligned_bytes, true, writable, executable);
    Ok(page_aligned_start)
}

/// Variant of `map_user_segment` that preserves bytes already populated in an exclusive
/// existing 4 KiB page (for adjacent ELF `PT_LOAD` segments sharing a boundary page).
pub fn map_user_segment_preserve(
    vaddr: VirtAddr,
    size_bytes: usize,
    writable: bool,
    executable: bool,
) -> Result<VirtAddr, &'static str> {
    let (page_aligned_start, total_aligned_bytes) =
        map_user_pages_with_preserve(vaddr, size_bytes, writable, executable, true)?;
    register_user_region(page_aligned_start, total_aligned_bytes, true, writable, executable);
    Ok(page_aligned_start)
}

/// Dynamically maps anonymous zeroed memory at `target_vaddr` (`MAP_FIXED` if non-zero) or in the
/// lowest free gap over `space.regions` (reusing ranges freed by `munmap` and avoiding `MAP_FIXED`).
pub fn map_anonymous_user_memory_at(
    target_vaddr: VirtAddr,
    len: usize,
    writable: bool,
    executable: bool,
) -> Result<VirtAddr, &'static str> {
    if len == 0 {
        return Err("Tamano anonimo de longitud cero");
    }
    if writable && executable {
        return Err("Violacion W^X en map_anonymous_user_memory_at");
    }
    let aligned_size = len.div_ceil(PAGE_SIZE).checked_mul(PAGE_SIZE)
        .ok_or("Longitud anonima fuera de rango")?;

    let base_vaddr = if target_vaddr != 0 {
        if (target_vaddr as usize) % PAGE_SIZE != 0
            || target_vaddr < USER_SPACE_LOW_BASE
            || target_vaddr.saturating_add(aligned_size as u64) > USER_SPACE_MAX_VADDR
        {
            return Err("Direccion MAP_FIXED anonima invalida o no alineada");
        }
        if !unmap_user_pages_checked(target_vaddr, aligned_size)? {
            return Err("Sin ACK SMP al reemplazar mapeo anonimo");
        }
        with_active_vm_space(|space| {
            space.upsert_region(target_vaddr, aligned_size, false, false, false);
        });
        target_vaddr
    } else {
        with_active_vm_space(|space| {
            let base = space.find_free_mmap_gap(aligned_size)?;
            space.upsert_region(base, aligned_size, false, false, false);
            Ok(base)
        })?
    };

    if let Err(err) = map_user_pages_raw(base_vaddr, aligned_size, writable, executable) {
        with_active_vm_space(|space| space.unmap_regions(base_vaddr, aligned_size));
        return Err(err);
    }
    register_user_region(base_vaddr, aligned_size, true, writable, executable);
    Ok(base_vaddr)
}

/// Dynamically maps anonymous zeroed memory at a free gap (`sys_mmap(MAP_ANONYMOUS)`).
pub fn map_anonymous_user_memory(len: usize, writable: bool) -> Result<VirtAddr, &'static str> {
    map_anonymous_user_memory_at(0, len, writable, false)
}

/// Strictly ordered `munmap`: (1) clear PTEs (including `PTE_PROT_NONE`), (2) local + SMP TLB
/// shootdown ACK, (3) deallocate non-MMIO frames on ACK (or drainable quarantine on timeout).
pub fn unmap_user_pages_checked(vaddr: VirtAddr, len: usize) -> Result<bool, &'static str> {
    unmap_user_pages_inner(vaddr, len, None)
}

/// Unmaps pages and returns the dirty virtual addresses captured when their PTEs were cleared.
pub fn unmap_user_pages_with_dirty(
    vaddr: VirtAddr,
    len: usize,
) -> Result<(bool, Vec<VirtAddr>), &'static str> {
    let mut dirty = Vec::new();
    let acked = unmap_user_pages_inner(vaddr, len, Some(&mut dirty))?;
    Ok((acked, dirty))
}

fn unmap_user_pages_inner(
    vaddr: VirtAddr,
    len: usize,
    mut dirty: Option<&mut Vec<VirtAddr>>,
) -> Result<bool, &'static str> {
    if len == 0 {
        return Ok(true);
    }
    if vaddr < USER_SPACE_LOW_BASE || vaddr >= USER_SPACE_MAX_VADDR {
        return Err("Direccion virtual de desmapeo fuera de Lower-Half User Space");
    }

    let page_aligned_start = vaddr & !((PAGE_SIZE as u64) - 1);
    let end = vaddr
        .checked_add(len as u64)
        .filter(|&end| end <= USER_SPACE_MAX_VADDR)
        .ok_or("Rango de munmap fuera del espacio de usuario")?;
    let page_aligned_end = (end + (PAGE_SIZE as u64) - 1) & !((PAGE_SIZE as u64) - 1);
    let total_aligned_bytes = (page_aligned_end - page_aligned_start) as usize;
    let num_pages = total_aligned_bytes / PAGE_SIZE;

    const PTE_HUGE: u64 = 1 << 7;
    const SPAN_PML4: u64 = 1u64 << 39;
    const SPAN_PDPT: u64 = 1u64 << 30;
    const SPAN_PD: u64 = 1u64 << 21;
    let cr3 = active_cr3();
    let pml4_ptr = phys_to_virt(cr3 & PTE_ADDR_MASK) as *mut u64;
    let mut frames_to_free = Vec::new();
    let flush_each = num_pages <= 32;

    with_active_vm_space(|space| {
        let _pages = super::COW_PAGE_LOCK.lock();
        let mut page_vaddr = page_aligned_start;
        while page_vaddr < page_aligned_end {
            let pml4_idx = ((page_vaddr >> 39) & 0x1FF) as usize;
            if pml4_idx >= 256 {
                break;
            }
            let pml4_entry = unsafe { core::ptr::read_volatile(pml4_ptr.add(pml4_idx)) };
            if (pml4_entry & PTE_PRESENT) == 0 {
                page_vaddr = ((page_vaddr & !(SPAN_PML4 - 1)) + SPAN_PML4).min(page_aligned_end);
                continue;
            }
            let pdpt_ptr = phys_to_virt(pml4_entry & PTE_ADDR_MASK) as *mut u64;
            let pdpt_entry =
                unsafe { core::ptr::read_volatile(pdpt_ptr.add(((page_vaddr >> 30) & 0x1FF) as usize)) };
            if (pdpt_entry & PTE_PRESENT) == 0 || (pdpt_entry & PTE_HUGE) != 0 {
                page_vaddr = ((page_vaddr & !(SPAN_PDPT - 1)) + SPAN_PDPT).min(page_aligned_end);
                continue;
            }
            let pd_ptr = phys_to_virt(pdpt_entry & PTE_ADDR_MASK) as *mut u64;
            let pd_entry =
                unsafe { core::ptr::read_volatile(pd_ptr.add(((page_vaddr >> 21) & 0x1FF) as usize)) };
            if (pd_entry & PTE_PRESENT) == 0 || (pd_entry & PTE_HUGE) != 0 {
                page_vaddr = ((page_vaddr & !(SPAN_PD - 1)) + SPAN_PD).min(page_aligned_end);
                continue;
            }
            let pt_ptr = phys_to_virt(pd_entry & PTE_ADDR_MASK) as *mut u64;
            super::service_pending_tlb_shootdown();
            let pt_end = ((page_vaddr & !(SPAN_PD - 1)) + SPAN_PD).min(page_aligned_end);
            while page_vaddr < pt_end {
                let pt_idx = ((page_vaddr >> 12) & 0x1FF) as usize;
                let pt_entry = unsafe { AtomicU64::from_ptr(pt_ptr.add(pt_idx)) }
                    .swap(0, Ordering::AcqRel);
                if (pt_entry & (PTE_PRESENT | PTE_PROT_NONE)) != 0 {
                    if (pt_entry & super::PTE_DIRTY) != 0 {
                        if let Some(dirty) = dirty.as_mut() {
                            dirty.push(page_vaddr);
                        }
                    }
                    let leaf_frame = pt_entry & PTE_ADDR_MASK;
                    if flush_each {
                        tlb::flush_local_page(page_vaddr);
                    }
                    if leaf_frame != 0 && (pt_entry & PTE_MMIO) == 0 {
                        frames_to_free.push(leaf_frame);
                    }
                }
                page_vaddr += PAGE_SIZE as u64;
            }
        }
        space.unmap_regions(page_aligned_start, total_aligned_bytes);
    });

    let acked = tlb::shootdown_tlb(cr3 & PTE_ADDR_MASK, page_aligned_start, num_pages);
    for frame in frames_to_free {
        if acked {
            deallocate_frame(frame);
        } else {
            tlb::quarantine_frame(frame);
        }
    }
    Ok(acked)
}

/// Unmaps `[vaddr, vaddr + len)` safely with shootdown barrier and frame deallocation/quarantine.
pub fn unmap_user_pages(vaddr: VirtAddr, len: usize) -> Result<(), &'static str> {
    unmap_user_pages_checked(vaddr, len).map(|_| ())
}

/// Reads the current 4 KiB leaf (`PTE_PRESENT` or `PTE_PROT_NONE`) while holding `COW_PAGE_LOCK`.
unsafe fn lookup_existing_user_4k_leaf(user_vaddr: VirtAddr) -> Option<u64> {
    const PTE_USER: u64 = 1 << 2;
    let ptr = unsafe { super::cow_fault::lookup_user_leaf_pte_mut(active_cr3(), user_vaddr) }?;
    let leaf = unsafe { AtomicU64::from_ptr(ptr) }.load(Ordering::Acquire);
    ((leaf & (PTE_PRESENT | PTE_PROT_NONE)) != 0 && (leaf & PTE_USER) != 0).then_some(leaf)
}

/// Applies strict `W^X` and `PROT_NONE` hardware page protections atomically under one
/// `COW_PAGE_LOCK` critical section (resolving CoW without a `fork()` TOCTOU window, `L0-03`).
pub fn protect_user_segment(
    vaddr: VirtAddr,
    size_bytes: usize,
    readable: bool,
    writable: bool,
    executable: bool,
) -> Result<(), &'static str> {
    if size_bytes == 0 {
        return Err("Segmento de usuario de tamano cero");
    }
    if writable && executable {
        return Err("Violacion W^X: un segmento no puede ser WRITABLE y EXECUTABLE simultaneamente");
    }
    if vaddr < USER_SPACE_LOW_BASE || vaddr >= USER_SPACE_MAX_VADDR {
        return Err("Direccion virtual de segmento fuera de Lower-Half User Space");
    }

    let page_aligned_start = vaddr & !((PAGE_SIZE as u64) - 1);
    let end = vaddr
        .checked_add(size_bytes as u64)
        .filter(|&end| end <= USER_SPACE_MAX_VADDR)
        .ok_or("Rango de segmento fuera del espacio de usuario")?;
    let page_aligned_end = (end + (PAGE_SIZE as u64) - 1) & !((PAGE_SIZE as u64) - 1);
    let total_aligned_bytes = (page_aligned_end - page_aligned_start) as usize;
    let num_pages = total_aligned_bytes / PAGE_SIZE;

    let effective_readable = readable || writable || executable;
    if effective_readable {
        super::remap::materialize_lazy_prot_none_pages(
            page_aligned_start,
            num_pages,
            writable,
            executable,
        )?;
    }
    let lazy_prot_none_ranges: Vec<(VirtAddr, VirtAddr)> = if !effective_readable {
        with_active_vm_space(|space| {
            space
                .regions
                .iter()
                .filter(|r| !r.readable && !r.writable && !r.executable)
                .map(|r| (r.start_vaddr, r.start_vaddr.saturating_add(r.size_bytes as u64)))
                .collect()
        })
    } else {
        Vec::new()
    };
    let cr3 = active_cr3();
    let mut replaced_cow_frames: Vec<PhysAddr> = Vec::new();
    let mut cow_oom = false;
    let flush_each = num_pages <= 32;

    let check_res: Result<(), &'static str> = {
        let _pages = super::COW_PAGE_LOCK.lock();
        let mut res = Ok(());
        let mut addr = page_aligned_start;
        while addr < page_aligned_end {
            if let Err(e) =
                unsafe { super::page_table::check_user_page_protection(cr3, addr, writable, executable) }
            {
                if !effective_readable {
                    if let Some(&(_, r_end)) =
                        lazy_prot_none_ranges.iter().find(|&&(s, e)| addr >= s && addr < e)
                    {
                        let skip_end = r_end.min(page_aligned_end);
                        if unsafe { super::cow_fault::lookup_user_leaf_pte_mut(cr3, addr) }.is_none() {
                            const SPAN_PD: u64 = 1u64 << 21;
                            let next_pd = (addr & !(SPAN_PD - 1)) + SPAN_PD;
                            addr = next_pd.min(skip_end);
                            continue;
                        }
                        addr += PAGE_SIZE as u64;
                        continue;
                    }
                }
                res = Err(e);
                break;
            }
            addr += PAGE_SIZE as u64;
        }
        if res.is_ok() && writable {
            let mut waddr = page_aligned_start;
            while waddr < page_aligned_end {
                match super::cow_fault::break_private_cow_for_mprotect_locked(cr3, waddr) {
                    Some(super::cow_fault::CowChange::Replaced(old_frame)) => {
                        replaced_cow_frames.push(old_frame);
                    }
                    Some(_) => {}
                    None => {
                        cow_oom = true;
                        break;
                    }
                }
                waddr += PAGE_SIZE as u64;
            }
        }
        if res.is_ok() && !cow_oom {
            let mut paddr = page_aligned_start;
            while paddr < page_aligned_end {
                if !effective_readable {
                    if unsafe { super::cow_fault::lookup_user_leaf_pte_mut(cr3, paddr) }.is_none() {
                        const SPAN_PD: u64 = 1u64 << 21;
                        paddr = ((paddr & !(SPAN_PD - 1)) + SPAN_PD).min(page_aligned_end);
                        continue;
                    }
                    if unsafe { lookup_existing_user_4k_leaf(paddr) }.is_none() {
                        paddr += PAGE_SIZE as u64;
                        continue;
                    }
                }
                // SAFETY: Verified all leaves and resolved private CoW under the same lock.
                unsafe {
                    super::page_table::protect_user_4k_page(
                        cr3,
                        paddr,
                        effective_readable,
                        writable,
                        executable,
                        flush_each,
                    );
                }
                paddr += PAGE_SIZE as u64;
            }
        }
        res
    };

    if cow_oom {
        let acked = tlb::shootdown_tlb(cr3, page_aligned_start, num_pages);
        for old_frame in replaced_cow_frames {
            super::cow_fault::retire_cow_frame(old_frame, acked);
        }
        return Err("Sin marcos fisicos al romper CoW en protect_user_segment");
    }
    check_res?;

    let acked = tlb::shootdown_tlb(cr3, page_aligned_start, num_pages);
    for old_frame in replaced_cow_frames {
        super::cow_fault::retire_cow_frame(old_frame, acked);
    }
    // Always sync `UserVmRegion` with the already-updated hardware PTEs (even on shootdown timeout).
    register_user_region(
        page_aligned_start,
        total_aligned_bytes,
        effective_readable,
        writable,
        executable,
    );
    if !acked {
        return Err("Sin ACK SMP al proteger el rango");
    }
    Ok(())
}

pub(super) use super::page_table::map_user_4k_page_with_flags;
