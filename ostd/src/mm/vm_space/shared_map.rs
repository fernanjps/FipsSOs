//! Shared Page Cache Frame Mapping & Direct Physical Page R/W Helpers (`ostd::mm::vm_space::shared_map`).

use alloc::sync::Arc;

use super::super::{
    frame::inc_frame_ref, VmFrame, VirtAddr, PAGE_SIZE,
};
use super::{
    active_cr3, cow_fault::lookup_user_leaf_pte_mut, mapping::map_user_4k_page_with_flags,
    mapping::unmap_user_pages_checked, tlb, with_active_vm_space, COW_PAGE_LOCK, PTE_DIRTY,
    PTE_PRESENT, PTE_SHARED, USER_SPACE_LOW_BASE, USER_SPACE_MAX_VADDR,
};

/// Maps existing physical 4 KiB `frames` (e.g., from Page Cache) into the active `CR3`
/// Lower-Half User Space with `PTE_SHARED` so writes remain coherent across `fork()` and processes.
///
/// Increments `inc_frame_ref(frame)` for every mapped frame so `munmap` / process teardown
/// cleanly drops the process's reference without prematurely freeing Page Cache frames.
pub fn map_shared_frames_to_user(
    target_vaddr: VirtAddr,
    frames: &[Arc<VmFrame>],
    writable: bool,
    executable: bool,
) -> Result<VirtAddr, &'static str> {
    if frames.is_empty() {
        return Err("Lista vacia de marcos compartidos");
    }
    if writable && executable {
        return Err("Violacion W^X en map_shared_frames_to_user");
    }
    let num_pages = frames.len();
    let aligned_size = num_pages.checked_mul(PAGE_SIZE).ok_or("Rango compartido demasiado grande")?;

    let user_base = if target_vaddr != 0 {
        if (target_vaddr as usize) % PAGE_SIZE != 0
            || target_vaddr < USER_SPACE_LOW_BASE
            || target_vaddr.saturating_add(aligned_size as u64) > USER_SPACE_MAX_VADDR
        {
            return Err("Direccion MAP_FIXED compartida fuera de rango o no alineada");
        }
        if !unmap_user_pages_checked(target_vaddr, aligned_size)? {
            return Err("Sin ACK SMP al reemplazar mapeo compartido");
        }
        target_vaddr
    } else {
        with_active_vm_space(|space| {
            let base = space.next_mmap_vaddr;
            space.next_mmap_vaddr = space.next_mmap_vaddr.saturating_add(aligned_size as u64);
            base
        })
    };

    if user_base.saturating_add(aligned_size as u64) > USER_SPACE_MAX_VADDR {
        return Err("Rango compartido fuera del espacio de usuario");
    }
    let cr3 = active_cr3();
    with_active_vm_space(|space| {
        let _guard = COW_PAGE_LOCK.lock();
        for (i, frame) in frames.iter().enumerate() {
            let page_vaddr = user_base + ((i * PAGE_SIZE) as u64);
            inc_frame_ref(frame.paddr());
            // SAFETY: The borrowed frame stays live while its PTE reference is installed.
            unsafe { map_user_4k_page_with_flags(page_vaddr, frame.paddr(), writable, executable, PTE_SHARED); }
        }
        space.upsert_region(user_base, aligned_size, writable, executable);
    });
    tlb::shootdown_tlb(cr3, user_base, num_pages);
    Ok(user_base)
}

/// Inspects and clears hardware `PTE_DIRTY` (`1 << 6`) on the leaf PTE of `cr3` at `user_vaddr`.
pub fn check_and_clear_pte_dirty_in_cr3(token: super::VmSpaceToken, user_vaddr: VirtAddr) -> bool {
    let cr3 = token.phys_addr();
    if cr3 == 0 || user_vaddr < USER_SPACE_LOW_BASE || user_vaddr >= USER_SPACE_MAX_VADDR {
        return false;
    }
    let page_vaddr = user_vaddr & !((PAGE_SIZE as u64) - 1);
    let was_dirty = {
        let spaces = super::PROCESS_VM_SPACES.lock();
        if !spaces.iter().any(|space| token.matches(space)) {
            return false;
        }
        let _guard = COW_PAGE_LOCK.lock();
        // SAFETY: Reading and clearing `PTE_DIRTY` on valid Lower-Half leaf PTE via HHDM.
        unsafe {
            if let Some(pte_ptr) = lookup_user_leaf_pte_mut(cr3, page_vaddr) {
                let leaf = core::ptr::read_volatile(pte_ptr);
                if (leaf & PTE_PRESENT) != 0 && (leaf & PTE_DIRTY) != 0 {
                    core::ptr::write_volatile(pte_ptr, leaf & !PTE_DIRTY);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        }
    };
    if was_dirty {
        tlb::shootdown_tlb(cr3, page_vaddr, 1);
    }
    was_dirty
}

/// Inspects and clears hardware `PTE_DIRTY` on the active `CR3` at `user_vaddr`.
pub fn check_and_clear_pte_dirty(user_vaddr: VirtAddr) -> bool {
    check_and_clear_pte_dirty_in_cr3(super::active_vm_space_token(), user_vaddr)
}
