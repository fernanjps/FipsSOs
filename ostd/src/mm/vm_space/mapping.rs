//! Lower-Half User Virtual Memory Mapping and Protection (`ostd::mm::vm_space::mapping`).

use super::super::{
    frame::{allocate_frame, deallocate_frame, frame_refcount},
    phys_to_virt, DmaBuffer, PhysAddr, VirtAddr, PAGE_SIZE,
};
use super::{
    active_cr3, register_user_region, tlb, with_active_vm_space, MappedVmoCacheEntry,
    PTE_COW, USER_SPACE_LOW_BASE, USER_SPACE_MAX_VADDR,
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
        let (cached_hit, base) = with_active_vm_space(|space| {
            if !executable {
                for item in &space.vmo_cache {
                    if item.phys_addr == phys_addr
                        && item.aligned_size == aligned_size
                        && item.writable == writable
                    {
                        return (Some(item.user_vaddr), 0);
                    }
                }
            }
            let base = space.next_mmap_vaddr;
            space.next_mmap_vaddr = space.next_mmap_vaddr.saturating_add(aligned_size as u64);
            (None, base)
        });
        if let Some(existing_vaddr) = cached_hit {
            return Ok(existing_vaddr);
        }
        base
    };

    if user_base.saturating_add(aligned_size as u64) > USER_SPACE_MAX_VADDR {
        return Err("Rango VMO fuera del espacio de usuario");
    }
    let frames = (0..num_pages).map(|i| phys_addr + (i * PAGE_SIZE) as u64);
    let installed = super::shared_map::install_shared_pages(user_base, frames, writable, executable, 0);
    if installed != aligned_size {
        unmap_user_pages_checked(user_base, installed)?;
        return Err("Sin memoria para tablas de paginas DMA");
    }

    with_active_vm_space(|space| {
        space.upsert_region(user_base, aligned_size, writable, executable);
        if !executable {
            space.vmo_cache.push(MappedVmoCacheEntry {
                phys_addr,
                aligned_size,
                writable,
                user_vaddr: user_base,
            });
        }
    });
    tlb::shootdown_tlb(active_cr3(), user_base, num_pages);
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

    let mut replaced_frames = alloc::vec::Vec::new();
    let mut changed_existing = false;
    let map_result = (|| {
        for i in 0..num_pages {
            let page_vaddr = page_aligned_start + ((i * PAGE_SIZE) as u64);
            let _pages = super::COW_PAGE_LOCK.lock();
            // Reuse existing anonymous frame ONLY when refcount == 1 (preserve prior PT_LOAD tail when requested).
            let frame_paddr = match unsafe { lookup_existing_user_4k_frame(page_vaddr) } {
                Some(existing_paddr) => {
                    changed_existing = true;
                    if frame_refcount(existing_paddr) == 1 {
                        if !preserve_existing {
                            unsafe {
                                core::ptr::write_bytes(phys_to_virt(existing_paddr) as *mut u8, 0, PAGE_SIZE);
                            }
                        }
                        existing_paddr
                    } else {
                        let p = allocate_frame().ok_or("Sin marcos fisicos para mapear segmento de usuario")?;
                        replaced_frames.push(existing_paddr);
                        if preserve_existing {
                            unsafe { core::ptr::copy_nonoverlapping(phys_to_virt(existing_paddr) as *const u8, phys_to_virt(p) as *mut u8, PAGE_SIZE); }
                        } else {
                            unsafe { core::ptr::write_bytes(phys_to_virt(p) as *mut u8, 0, PAGE_SIZE); }
                        }
                        p
                    }
                }
                None => {
                    let p = allocate_frame().ok_or("Sin marcos fisicos para mapear segmento de usuario")?;
                    unsafe {
                        core::ptr::write_bytes(phys_to_virt(p) as *mut u8, 0, PAGE_SIZE);
                    }
                    p
                }
            };
            // SAFETY: Writing updated leaf PTE before TLB shootdown.
            if let Err(err) = unsafe { map_user_4k_page_with_flags(page_vaddr, frame_paddr, writable, executable, 0) } {
                // New intermediate tables can be needed only for an absent leaf.
                deallocate_frame(frame_paddr);
                return Err(err);
            }
        }
        Ok::<(), &'static str>(())
    })();
    if changed_existing {
        let acked = tlb::shootdown_tlb(active_cr3(), page_aligned_start, num_pages);
        for old_frame in replaced_frames {
            if acked {
                deallocate_frame(old_frame);
            } else {
                tlb::quarantine_frame(old_frame);
            }
        }
        if !acked { return Err("Sin ACK SMP al remapear segmento"); }
    }
    map_result?;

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
    register_user_region(page_aligned_start, total_aligned_bytes, writable, executable);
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
    register_user_region(page_aligned_start, total_aligned_bytes, writable, executable);
    Ok(page_aligned_start)
}

/// Dynamically maps anonymous zeroed memory at `target_vaddr` (`MAP_FIXED` if non-zero) or at
/// `next_mmap_vaddr` with strict `W^X` permissions.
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
    let aligned_size = len.div_ceil(PAGE_SIZE) * PAGE_SIZE;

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
        target_vaddr
    } else {
        with_active_vm_space(|space| {
            let base = space.next_mmap_vaddr;
            space.next_mmap_vaddr = space.next_mmap_vaddr.saturating_add(aligned_size as u64);
            base
        })
    };

    map_user_segment(base_vaddr, aligned_size, writable, executable)?;
    Ok(base_vaddr)
}

/// Dynamically maps anonymous zeroed memory at `next_mmap_vaddr` (`sys_mmap(MAP_ANONYMOUS)`).
pub fn map_anonymous_user_memory(len: usize, writable: bool) -> Result<VirtAddr, &'static str> {
    map_anonymous_user_memory_at(0, len, writable, false)
}

/// Strictly ordered `munmap`: (1) clear PTEs, (2) invalidate local TLB + wait for SMP
/// shootdown ACK, (3) deallocate non-VMO frames on ACK (or quarantine on timeout).
pub fn unmap_user_pages_checked(vaddr: VirtAddr, len: usize) -> Result<bool, &'static str> {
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

    const PTE_PRESENT: u64 = 1 << 0;
    const PTE_HUGE: u64 = 1 << 7;
    const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

    let cr3 = active_cr3();
    let pml4_ptr = phys_to_virt(cr3 & PTE_ADDR_MASK) as *mut u64;
    let mut frames_to_free = alloc::vec::Vec::new();

    with_active_vm_space(|space| {
        let _pages = super::COW_PAGE_LOCK.lock();
        for i in 0..num_pages {
            let page_vaddr = page_aligned_start + ((i * PAGE_SIZE) as u64);
            let pml4_idx = ((page_vaddr >> 39) & 0x1FF) as usize;
            if pml4_idx >= 256 {
                continue;
            }
            let pml4_entry = unsafe { core::ptr::read_volatile(pml4_ptr.add(pml4_idx)) };
            if (pml4_entry & PTE_PRESENT) == 0 {
                continue;
            }
            let pdpt_ptr = phys_to_virt(pml4_entry & PTE_ADDR_MASK) as *mut u64;
            let pdpt_entry = unsafe { core::ptr::read_volatile(pdpt_ptr.add(((page_vaddr >> 30) & 0x1FF) as usize)) };
            if (pdpt_entry & PTE_PRESENT) == 0 || (pdpt_entry & PTE_HUGE) != 0 {
                continue;
            }
            let pd_ptr = phys_to_virt(pdpt_entry & PTE_ADDR_MASK) as *mut u64;
            let pd_entry = unsafe { core::ptr::read_volatile(pd_ptr.add(((page_vaddr >> 21) & 0x1FF) as usize)) };
            if (pd_entry & PTE_PRESENT) == 0 || (pd_entry & PTE_HUGE) != 0 {
                continue;
            }
            let pt_ptr = phys_to_virt(pd_entry & PTE_ADDR_MASK) as *mut u64;
            let pt_idx = ((page_vaddr >> 12) & 0x1FF) as usize;
            let pt_entry = unsafe { core::ptr::read_volatile(pt_ptr.add(pt_idx)) };
            if (pt_entry & PTE_PRESENT) != 0 {
                let leaf_frame = pt_entry & PTE_ADDR_MASK;
                // SAFETY: Phase 1 - Clear PTE before TLB shootdown and frame deallocation.
                unsafe {
                    core::ptr::write_volatile(pt_ptr.add(pt_idx), 0u64);
                    core::arch::asm!("invlpg [{}]", in(reg) page_vaddr, options(nostack, preserves_flags));
                }
                if leaf_frame != 0 {
                    frames_to_free.push(leaf_frame);
                }
            }
        }
        space.unmap_regions(page_aligned_start, total_aligned_bytes);
    });

    // Phase 2: Local + SMP TLB shootdown waiting for remote ACK before frame reuse.
    let acked = tlb::shootdown_tlb(cr3 & PTE_ADDR_MASK, page_aligned_start, num_pages);

    // Phase 3: Recycle frames only after shootdown ACK; otherwise quarantine against UAF.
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

/// Returns the physical frame backing `user_vaddr` if an anonymous 4 KiB `PTE_USER` leaf entry
/// is already present in `CR3`.
unsafe fn lookup_existing_user_4k_frame(user_vaddr: VirtAddr) -> Option<PhysAddr> {
    const PTE_PRESENT: u64 = 1 << 0;
    const PTE_USER: u64 = 1 << 2;
    const PTE_HUGE: u64 = 1 << 7;
    const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

    let cr3: u64;
    // SAFETY: Reading CR3 in Ring 0.
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
    }

    let mut table_ptr = phys_to_virt(cr3 & PTE_ADDR_MASK) as *const u64;
    let indices = [
        ((user_vaddr >> 39) & 0x1FF) as usize,
        ((user_vaddr >> 30) & 0x1FF) as usize,
        ((user_vaddr >> 21) & 0x1FF) as usize,
    ];

    for &idx in &indices {
        // SAFETY: Reading valid page-table entry via HHDM.
        let entry = unsafe { core::ptr::read_volatile(table_ptr.add(idx)) };
        if (entry & PTE_PRESENT) == 0 || (entry & PTE_HUGE) != 0 {
            return None;
        }
        table_ptr = phys_to_virt(entry & PTE_ADDR_MASK) as *const u64;
    }

    let pt_idx = ((user_vaddr >> 12) & 0x1FF) as usize;
    // SAFETY: Reading leaf PTE in PT.
    let leaf = unsafe { core::ptr::read_volatile(table_ptr.add(pt_idx)) };
    if (leaf & (PTE_PRESENT | PTE_USER)) == (PTE_PRESENT | PTE_USER) {
        Some(leaf & PTE_ADDR_MASK)
    } else {
        None
    }
}

/// Applies final strict `W^X` (`Write XOR Execute`) hardware page protections to a mapped
/// Lower-Half User Space segment after `Elf64Loader` finishes copying segment data:
/// - If `writable == false`, clears `PTE_WRITABLE` (`1 << 1`) on all leaf PTEs.
/// - If `executable == false`, sets `PTE_NX_BIT` (`1 << 63`) on all leaf PTEs.
/// - Rejects `writable && executable`.
pub fn protect_user_segment(
    vaddr: VirtAddr,
    size_bytes: usize,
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

    if writable {
        super::cow_fault::ensure_writable_user_range(page_aligned_start, total_aligned_bytes)?;
    }

    for i in 0..num_pages {
        let page_vaddr = page_aligned_start + ((i * PAGE_SIZE) as u64);
        let _pages = super::COW_PAGE_LOCK.lock();
        // SAFETY: Updating PTE flags and flushing TLB for a mapped Lower-Half user page.
        unsafe {
            protect_user_4k_page(page_vaddr, writable, executable)?;
        }
    }

    if !tlb::shootdown_tlb(active_cr3(), page_aligned_start, num_pages) {
        return Err("Sin ACK SMP al proteger el rango");
    }
    register_user_region(page_aligned_start, total_aligned_bytes, writable, executable);
    Ok(())
}

/// Maps a single 4 KiB physical frame at `user_vaddr` in the active `CR3` 4-level page table
/// with `PRESENT | USER` and strict `W^X` (`WRITABLE` vs `PTE_NX_BIT`) flags.
pub(crate) unsafe fn map_user_4k_page_with_flags(
    user_vaddr: VirtAddr,
    frame_paddr: PhysAddr,
    writable: bool,
    executable: bool,
    extra_flags: u64,
) -> Result<(), &'static str> {
    const PTE_PRESENT: u64 = 1 << 0;
    const PTE_WRITABLE: u64 = 1 << 1;
    const PTE_USER: u64 = 1 << 2;
    const PTE_HUGE: u64 = 1 << 7;
    const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
    const PTE_NX_BIT: u64 = 1 << 63;
    const INTERMEDIATE_FLAGS: u64 = PTE_PRESENT | PTE_WRITABLE | PTE_USER;

    let cr3: u64;
    // SAFETY: Reading CR3 in Ring 0.
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
    }

    let pml4_paddr = cr3 & PTE_ADDR_MASK;
    let pml4_ptr = phys_to_virt(pml4_paddr) as *mut u64;

    let indices = [
        ((user_vaddr >> 39) & 0x1FF) as usize,
        ((user_vaddr >> 30) & 0x1FF) as usize,
        ((user_vaddr >> 21) & 0x1FF) as usize,
    ];

    let mut table_ptr = pml4_ptr;
    for &idx in &indices {
        // SAFETY: `table_ptr` points to a valid 4 KiB page table mapped via HHDM.
        let entry = unsafe { core::ptr::read_volatile(table_ptr.add(idx)) };
        let next_table_paddr = if (entry & PTE_PRESENT) == 0 || (entry & PTE_HUGE) != 0 {
            let new_table = allocate_frame()
                .ok_or("Sin marco fisico para tabla de paginas")?;
            // SAFETY: Writing intermediate PTE.
            unsafe {
                core::ptr::write_volatile(table_ptr.add(idx), new_table | INTERMEDIATE_FLAGS);
            }
            new_table
        } else {
            let updated = (entry | INTERMEDIATE_FLAGS) & !PTE_NX_BIT;
            // SAFETY: Ensuring intermediate PTE has USER_ACCESSIBLE and WRITABLE set.
            unsafe {
                core::ptr::write_volatile(table_ptr.add(idx), updated);
            }
            entry & PTE_ADDR_MASK
        };
        table_ptr = phys_to_virt(next_table_paddr) as *mut u64;
    }

    let pt_idx = ((user_vaddr >> 12) & 0x1FF) as usize;
    let mut leaf_flags = PTE_PRESENT | PTE_USER | extra_flags;
    if writable {
        leaf_flags |= PTE_WRITABLE;
    }
    if !executable {
        leaf_flags |= PTE_NX_BIT;
    }

    // SAFETY: Writing leaf PTE and invalidating TLB entry.
    unsafe {
        core::ptr::write_volatile(
            table_ptr.add(pt_idx),
            (frame_paddr & PTE_ADDR_MASK) | leaf_flags,
        );
        core::arch::asm!("invlpg [{}]", in(reg) user_vaddr, options(nostack, preserves_flags));
    }
    Ok(())
}

/// Updates the `PTE_WRITABLE` and `PTE_NX_BIT` flags on an already-mapped 4 KiB leaf PTE.
pub(crate) unsafe fn protect_user_4k_page(
    user_vaddr: VirtAddr,
    writable: bool,
    executable: bool,
) -> Result<(), &'static str> {
    const PTE_PRESENT: u64 = 1 << 0;
    const PTE_WRITABLE: u64 = 1 << 1;
    const PTE_USER: u64 = 1 << 2;
    const PTE_HUGE: u64 = 1 << 7;
    const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
    const PTE_NX_BIT: u64 = 1 << 63;

    let cr3: u64;
    // SAFETY: Reading CR3 in Ring 0.
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
    }

    let pml4_paddr = cr3 & PTE_ADDR_MASK;
    let mut table_ptr = phys_to_virt(pml4_paddr) as *mut u64;

    let indices = [
        ((user_vaddr >> 39) & 0x1FF) as usize,
        ((user_vaddr >> 30) & 0x1FF) as usize,
        ((user_vaddr >> 21) & 0x1FF) as usize,
    ];

    for &idx in &indices {
        // SAFETY: `table_ptr` points to a valid 4 KiB page table mapped via HHDM.
        let entry = unsafe { core::ptr::read_volatile(table_ptr.add(idx)) };
        if (entry & PTE_PRESENT) == 0 || (entry & PTE_HUGE) != 0 {
            return Err("Tabla de paginas intermedia no mapeada al aplicar protect_user_segment");
        }
        table_ptr = phys_to_virt(entry & PTE_ADDR_MASK) as *mut u64;
    }

    let pt_idx = ((user_vaddr >> 12) & 0x1FF) as usize;
    // SAFETY: Reading leaf PTE in PT.
    let leaf_entry = unsafe { core::ptr::read_volatile(table_ptr.add(pt_idx)) };
    if (leaf_entry & PTE_PRESENT) == 0 {
        return Err("PTE hoja no presente al aplicar protect_user_segment");
    }

    if (executable && leaf_entry & super::shared_map::PTE_CAP_NX != 0)
        || (writable && leaf_entry & super::shared_map::PTE_CAP_RO != 0) {
        return Err(super::CAP_PROTECTION_DENIED);
    }
    let mut updated_entry = (leaf_entry & !(PTE_WRITABLE | PTE_NX_BIT | PTE_COW)) | PTE_PRESENT | PTE_USER;
    if writable {
        updated_entry |= PTE_WRITABLE;
    }
    if !executable {
        updated_entry |= PTE_NX_BIT;
    }

    // SAFETY: Writing updated leaf PTE and flushing TLB entry.
    unsafe {
        core::ptr::write_volatile(table_ptr.add(pt_idx), updated_entry);
        core::arch::asm!("invlpg [{}]", in(reg) user_vaddr, options(nostack, preserves_flags));
    }

    Ok(())
}


