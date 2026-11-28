//! User Space Process Cloning and Frame Recycling (`ostd::mm::vm_space::cloning`).

use alloc::vec::Vec;
use super::super::{
    frame::{allocate_frame, deallocate_frame, inc_frame_ref},
    phys_to_virt, PhysAddr, PAGE_SIZE,
};
use super::{
    active_cr3, master_kernel_cr3, switch_cr3, tlb,
    ProcessVmSpace, COW_PAGE_LOCK, PROCESS_VM_SPACES,
    PTE_ADDR_MASK, PTE_COW, PTE_SHARED, USER_HEAP_BASE_VADDR, USER_MMAP_BASE_VADDR,
};

/// Deallocates all Lower-Half User Space page tables (PT, PD, PDPT) and user memory frames
/// allocated for the given process `pml4_phys`, cleans up its `ProcessVmSpace` entry, and frees
/// the root PML4 frame.
///
/// SAFETY & INTEGRITY:
/// - Refuses to destroy `MASTER_KERNEL_PML4` or null physical address.
/// - If `pml4_phys` is the currently active `CR3`, automatically switches hardware `CR3` back to
///   `MASTER_KERNEL_PML4` before modifying or freeing page tables.
/// - Releases one reference for each leaf mapping.
/// Safe token-based wrapper destroying an isolated user address space.
pub fn destroy_process_vm_space_token(token: super::VmSpaceToken) -> Result<(), &'static str> {
    if crate::scheduler::is_vm_space_referenced(token) {
        return Err("El espacio VM sigue referenciado por el scheduler");
    }
    destroy_registered_space(token.phys_addr(), Some(token), false)
}

pub(crate) fn destroy_process_vm_space(pml4_phys: PhysAddr) -> Result<(), &'static str> {
    destroy_registered_space(pml4_phys, None, false)
}

fn destroy_registered_space(pml4_phys: PhysAddr, token: Option<super::VmSpaceToken>, partial_clone: bool) -> Result<(), &'static str> {
    const PTE_PRESENT: u64 = 1 << 0;
    const PTE_HUGE: u64 = 1 << 7;

    let master = master_kernel_cr3();
    if pml4_phys == 0 || pml4_phys == master {
        return Err("No se puede destruir el PML4 maestro del kernel o direccion nula");
    }

    {
        let mut spaces = PROCESS_VM_SPACES.lock();
        let position = spaces.iter().position(|space| {
            space.pml4_phys == pml4_phys && token.is_none_or(|t| t.matches(space))
        });
        if position.is_none() && !partial_clone {
            return Err("Token VM vencido");
        }
        if active_cr3() == pml4_phys {
            switch_cr3(master);
        }
        if super::is_loaded_on_cpu(pml4_phys) {
            // Quarantine the root and all its frames while another CPU uses it.
            return Err("El espacio VM permanece activo en otro nucleo");
        }
        if let Some(position) = position {
            let mut removed = spaces.remove(position);
            removed.vmo_cache.clear();
            removed.regions.clear();
        }
    }

    // 3. Walk Lower-Half entries (0..256) and reclaim all leaf frames and intermediate page tables
    let pml4_ptr = phys_to_virt(pml4_phys) as *mut u64;

    for pml4_idx in 0..256 {
        // SAFETY: Reading PML4 entry in HHDM.
        let pml4_entry = unsafe { core::ptr::read_volatile(pml4_ptr.add(pml4_idx)) };
        if (pml4_entry & PTE_PRESENT) == 0 {
            continue;
        }

        let pdpt_paddr = pml4_entry & PTE_ADDR_MASK;
        let pdpt_ptr = phys_to_virt(pdpt_paddr) as *mut u64;

        for pdpt_idx in 0..512 {
            let pdpt_entry = unsafe { core::ptr::read_volatile(pdpt_ptr.add(pdpt_idx)) };
            if (pdpt_entry & PTE_PRESENT) == 0 {
                continue;
            }
            if (pdpt_entry & PTE_HUGE) != 0 {
                let frame = pdpt_entry & PTE_ADDR_MASK;
                deallocate_frame(frame);
                continue;
            }

            let pd_paddr = pdpt_entry & PTE_ADDR_MASK;
            let pd_ptr = phys_to_virt(pd_paddr) as *mut u64;

            for pd_idx in 0..512 {
                let pd_entry = unsafe { core::ptr::read_volatile(pd_ptr.add(pd_idx)) };
                if (pd_entry & PTE_PRESENT) == 0 {
                    continue;
                }
                if (pd_entry & PTE_HUGE) != 0 {
                    let frame = pd_entry & PTE_ADDR_MASK;
                    deallocate_frame(frame);
                    continue;
                }

                let pt_paddr = pd_entry & PTE_ADDR_MASK;
                let pt_ptr = phys_to_virt(pt_paddr) as *mut u64;

                for pt_idx in 0..512 {
                    let pt_entry = unsafe { core::ptr::read_volatile(pt_ptr.add(pt_idx)) };
                    if (pt_entry & PTE_PRESENT) == 0 {
                        continue;
                    }
                    let leaf_frame = pt_entry & PTE_ADDR_MASK;
                    if leaf_frame != 0 {
                        deallocate_frame(leaf_frame);
                    }
                }

                // Deallocate the PT table frame
                deallocate_frame(pt_paddr);
            }

            // Deallocate the PD table frame
            deallocate_frame(pd_paddr);
        }

        // Deallocate the PDPT table frame
        deallocate_frame(pdpt_paddr);
    }

    // 4. Deallocate the root PML4 frame itself
    deallocate_frame(pml4_phys);

    crate::early_println!(
        "[ostd::mm::vm_space] destroy_process_vm_space({:#x}) -> PML4 y tablas Lower-Half liberadas exitosamente",
        pml4_phys
    );

    Ok(())
}

/// Duplicates the user virtual address space (Lower-Half 0..256) of a parent process into a fresh
/// PML4 root for POSIX `sys_fork` / `sys_clone` using **Copy-on-Write (CoW)** sharing:
/// - Allocates a new child PML4/PDPT/PD/PT hierarchy with kernel Higher-Half (256..512) shared.
/// - Increments atomic frame refcounts and marks writable parent/child leaf PTEs read-only + `PTE_COW`
///   without copying 4 KiB user data frames upfront.
/// - Performs an SMP TLB shootdown on `parent_cr3` so stale writable TLB entries are invalidated.
pub fn clone_user_vm_space(parent: super::VmSpaceToken) -> Result<super::VmSpaceToken, &'static str> {
    let parent_cr3 = parent.phys_addr();
    if active_cr3() != parent_cr3 || super::active_vm_space_token() != parent {
        return Err("Token VM padre inactivo o vencido");
    }
    const PTE_PRESENT: u64 = 1 << 0;
    const PTE_WRITABLE: u64 = 1 << 1;
    const PTE_USER: u64 = 1 << 2;
    const PTE_HUGE: u64 = 1 << 7;
    let _ = PAGE_SIZE;

    let master = master_kernel_cr3();
    if parent_cr3 == 0 {
        return Err("parent_cr3 no puede ser nulo en clone_user_vm_space");
    }

    // 1. Allocate root PML4 frame for the child process
    let child_pml4 = allocate_frame().ok_or("Sin marcos libres para PML4 hijo en clone_user_vm_space")?;
    let child_pml4_ptr = phys_to_virt(child_pml4) as *mut u64;

    // Zero out child Lower-Half entries (0..256)
    for i in 0..256 {
        unsafe { core::ptr::write_volatile(child_pml4_ptr.add(i), 0); }
    }

    // Copy Higher-Half kernel mappings (256..512) from MASTER_KERNEL_PML4
    let master_pml4_ptr = phys_to_virt(master) as *const u64;
    for i in 256..512 {
        let entry = unsafe { core::ptr::read_volatile(master_pml4_ptr.add(i)) };
        unsafe { core::ptr::write_volatile(child_pml4_ptr.add(i), entry); }
    }

    // 2. Clone metadata (regions, current_brk, mapped_brk_end, next_mmap_vaddr, vmo_cache)
    let (regions, vmo_cache, current_brk, mapped_brk_end, next_mmap_vaddr) = {
        let spaces = PROCESS_VM_SPACES.lock();
        if let Some(parent_space) = spaces.iter().find(|s| s.pml4_phys == parent_cr3) {
            (
                parent_space.regions.clone(),
                parent_space.vmo_cache.clone(),
                parent_space.current_brk,
                parent_space.mapped_brk_end,
                parent_space.next_mmap_vaddr,
            )
        } else {
            (
                Vec::new(),
                Vec::new(),
                USER_HEAP_BASE_VADDR,
                USER_HEAP_BASE_VADDR,
                USER_MMAP_BASE_VADDR,
            )
        }
    };



    // 3. Walk parent Lower-Half page tables, mark writable leaves CoW, and share frames via refcount
    let walk_res: Result<(), &'static str> = (|| {
        let _cow_guard = COW_PAGE_LOCK.lock();
        let parent_pml4_ptr = phys_to_virt(parent_cr3) as *const u64;

        for pml4_idx in 0..256 {
            let parent_pml4_e = unsafe { core::ptr::read_volatile(parent_pml4_ptr.add(pml4_idx)) };
            if (parent_pml4_e & PTE_PRESENT) == 0 {
                continue;
            }

            let child_pdpt = allocate_frame().ok_or("Sin marcos libres para PDPT hijo")?;
            let child_pdpt_ptr = phys_to_virt(child_pdpt) as *mut u64;
            for j in 0..512 {
                unsafe { core::ptr::write_volatile(child_pdpt_ptr.add(j), 0); }
            }
            let intermediate_flags = parent_pml4_e & (PTE_PRESENT | PTE_WRITABLE | PTE_USER);
            unsafe {
                core::ptr::write_volatile(child_pml4_ptr.add(pml4_idx), child_pdpt | intermediate_flags);
            }

            let parent_pdpt_paddr = parent_pml4_e & PTE_ADDR_MASK;
            let parent_pdpt_ptr = phys_to_virt(parent_pdpt_paddr) as *const u64;

            for pdpt_idx in 0..512 {
                let parent_pdpt_e = unsafe { core::ptr::read_volatile(parent_pdpt_ptr.add(pdpt_idx)) };
                if (parent_pdpt_e & PTE_PRESENT) == 0 {
                    continue;
                }
                if (parent_pdpt_e & PTE_HUGE) != 0 {
                    unsafe { core::ptr::write_volatile(child_pdpt_ptr.add(pdpt_idx), parent_pdpt_e); }
                    continue;
                }

                let child_pd = allocate_frame().ok_or("Sin marcos libres para PD hijo")?;
                let child_pd_ptr = phys_to_virt(child_pd) as *mut u64;
                for j in 0..512 {
                    unsafe { core::ptr::write_volatile(child_pd_ptr.add(j), 0); }
                }
                let pd_flags = parent_pdpt_e & (PTE_PRESENT | PTE_WRITABLE | PTE_USER);
                unsafe {
                    core::ptr::write_volatile(child_pdpt_ptr.add(pdpt_idx), child_pd | pd_flags);
                }

                let parent_pd_paddr = parent_pdpt_e & PTE_ADDR_MASK;
                let parent_pd_ptr = phys_to_virt(parent_pd_paddr) as *const u64;

                for pd_idx in 0..512 {
                    let parent_pd_e = unsafe { core::ptr::read_volatile(parent_pd_ptr.add(pd_idx)) };
                    if (parent_pd_e & PTE_PRESENT) == 0 {
                        continue;
                    }
                    if (parent_pd_e & PTE_HUGE) != 0 {
                        unsafe { core::ptr::write_volatile(child_pd_ptr.add(pd_idx), parent_pd_e); }
                        continue;
                    }

                    let child_pt = allocate_frame().ok_or("Sin marcos libres para PT hijo")?;
                    let child_pt_ptr = phys_to_virt(child_pt) as *mut u64;
                    for j in 0..512 {
                        unsafe { core::ptr::write_volatile(child_pt_ptr.add(j), 0); }
                    }
                    let pt_flags = parent_pd_e & (PTE_PRESENT | PTE_WRITABLE | PTE_USER);
                    unsafe {
                        core::ptr::write_volatile(child_pd_ptr.add(pd_idx), child_pt | pt_flags);
                    }

                    let parent_pt_paddr = parent_pd_e & PTE_ADDR_MASK;
                    let parent_pt_ptr = phys_to_virt(parent_pt_paddr) as *mut u64;

                    for pt_idx in 0..512 {
                        let parent_pt_e = unsafe { core::ptr::read_volatile(parent_pt_ptr.add(pt_idx)) };
                        if (parent_pt_e & PTE_PRESENT) == 0 {
                            continue;
                        }
                        let parent_leaf_frame = parent_pt_e & PTE_ADDR_MASK;
                        let leaf_flags = parent_pt_e & !PTE_ADDR_MASK;

                        if parent_leaf_frame != 0 && (leaf_flags & PTE_SHARED) != 0 {
                            let _ = inc_frame_ref(parent_leaf_frame);
                            unsafe {
                                core::ptr::write_volatile(
                                    child_pt_ptr.add(pt_idx),
                                    parent_leaf_frame | leaf_flags,
                                );
                            }
                        } else if parent_leaf_frame != 0 {
                            let _ = inc_frame_ref(parent_leaf_frame);
                            let entry_val = if (leaf_flags & (PTE_WRITABLE | PTE_COW)) != 0 {
                                let cow_flags = (leaf_flags & !PTE_WRITABLE) | PTE_COW;
                                let cow_e = parent_leaf_frame | cow_flags;
                                unsafe {
                                    core::ptr::write_volatile(parent_pt_ptr.add(pt_idx), cow_e);
                                }
                                cow_e
                            } else {
                                parent_leaf_frame | leaf_flags
                            };
                            unsafe {
                                core::ptr::write_volatile(child_pt_ptr.add(pt_idx), entry_val);
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    })();

    if let Err(err) = walk_res {
        let _ = destroy_registered_space(child_pml4, None, true);
        return Err(err);
    }

    // Flush parent TLB entries across BSP + SMP APs so writable->CoW downgrade takes effect everywhere.
    if !tlb::shootdown_tlb(parent_cr3, 0, 1024) {
        let _ = destroy_registered_space(child_pml4, None, true);
        return Err("Sin ACK SMP al proteger el espacio padre para CoW");
    }

    // 4. Register child space in PROCESS_VM_SPACES
    {
        let mut spaces = PROCESS_VM_SPACES.lock();
        spaces.push(ProcessVmSpace {
            generation: super::NEXT_VM_GENERATION.fetch_add(1, core::sync::atomic::Ordering::Relaxed),
            pml4_phys: child_pml4,
            regions,
            vmo_cache,
            current_brk,
            mapped_brk_end,
            next_mmap_vaddr,
        });
    }

    crate::early_println!(
        "[ostd::mm::vm_space] clone_user_vm_space({:#x}) -> Nuevo PML4 hijo {:#x} creado con CoW Zero-Copy",
        parent_cr3,
        child_pml4
    );

    Ok(super::VmSpaceToken::for_registered_cr3(child_pml4))
}

/// Counts live present 4 KiB pages mapped in the Lower-Half (user space) of `pml4_phys`.
pub fn count_user_pages(token: super::VmSpaceToken) -> usize {
    let spaces = PROCESS_VM_SPACES.lock();
    if !spaces.iter().any(|space| token.matches(space)) {
        return 0;
    }
    let _pages = COW_PAGE_LOCK.lock();
    let pml4_phys = token.phys_addr();
    if pml4_phys == 0 || pml4_phys == master_kernel_cr3() {
        return 0;
    }

    let mut pages = 0usize;
    // SAFETY: `pml4_phys` is a 4 KiB-aligned PML4 page table reachable via HHDM.
    let pml4 = unsafe { &*(phys_to_virt(pml4_phys) as *const [u64; 512]) };
    for &pml4_e in &pml4[0..256] {
        if (pml4_e & 1) == 0 {
            continue;
        }
        let pdpt_phys = pml4_e & PTE_ADDR_MASK;
        if pdpt_phys == 0 {
            continue;
        }
        // SAFETY: `pdpt_phys` is a valid present PDPT physical frame reachable via HHDM.
        let pdpt = unsafe { &*(phys_to_virt(pdpt_phys) as *const [u64; 512]) };
        for &pdpt_e in pdpt.iter() {
            if (pdpt_e & 1) == 0 {
                continue;
            }
            if (pdpt_e & (1 << 7)) != 0 {
                pages += 512 * 512;
                continue;
            }
            let pd_phys = pdpt_e & PTE_ADDR_MASK;
            if pd_phys == 0 {
                continue;
            }
            // SAFETY: `pd_phys` is a valid present PD physical frame reachable via HHDM.
            let pd = unsafe { &*(phys_to_virt(pd_phys) as *const [u64; 512]) };
            for &pd_e in pd.iter() {
                if (pd_e & 1) == 0 {
                    continue;
                }
                if (pd_e & (1 << 7)) != 0 {
                    pages += 512;
                    continue;
                }
                let pt_phys = pd_e & PTE_ADDR_MASK;
                if pt_phys == 0 {
                    continue;
                }
                // SAFETY: `pt_phys` is a valid present PT physical frame reachable via HHDM.
                let pt = unsafe { &*(phys_to_virt(pt_phys) as *const [u64; 512]) };
                for &pt_e in pt.iter() {
                    if (pt_e & 1) != 0 {
                        pages += 1;
                    }
                }
            }
        }
    }
    pages
}

