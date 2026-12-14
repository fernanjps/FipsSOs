use core::sync::atomic::{AtomicU64, Ordering};

use crate::mm::{frame::allocate_frame, phys_to_virt, PhysAddr, VirtAddr};
use super::{PTE_COW, PTE_PRESENT, PTE_PROT_NONE};

/// Maps a single 4 KiB physical frame at `user_vaddr` in the active `CR3` 4-level page table
/// with `PRESENT | USER` and strict `W^X` (`WRITABLE` vs `PTE_NX_BIT`) flags.
pub(crate) unsafe fn map_user_4k_page_with_flags(
    user_vaddr: VirtAddr,
    frame_paddr: PhysAddr,
    writable: bool,
    executable: bool,
    extra_flags: u64,
) -> Result<(), &'static str> {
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
    let old = unsafe { core::ptr::read_volatile(table_ptr.add(pt_idx)) };
    if old & (PTE_PRESENT | PTE_PROT_NONE) != 0 && (old & super::PTE_MMIO) != 0 {
        return Err("El mapeo MMIO requiere desmapeo explicito");
    }
    let mut leaf_flags = PTE_PRESENT | PTE_USER | (extra_flags & !PTE_PROT_NONE);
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

/// Checks that a mapped leaf (`PTE_PRESENT` or `PTE_PROT_NONE`) permits the requested access
/// while the caller holds `COW_PAGE_LOCK`.
pub(super) unsafe fn check_user_page_protection(
    cr3: PhysAddr,
    user_vaddr: VirtAddr,
    writable: bool,
    executable: bool,
) -> Result<(), &'static str> {
    let ptr = unsafe { super::cow_fault::lookup_user_leaf_pte_mut(cr3, user_vaddr) }
        .ok_or("Tabla de paginas intermedia no mapeada al aplicar protect_user_segment")?;
    let leaf_entry = unsafe { AtomicU64::from_ptr(ptr) }.load(Ordering::Acquire);
    if (leaf_entry & (PTE_PRESENT | PTE_PROT_NONE)) == 0 {
        return Err("PTE hoja no mapeada al aplicar protect_user_segment");
    }

    if (executable && leaf_entry & super::shared_map::PTE_CAP_NX != 0)
        || (writable && leaf_entry & super::shared_map::PTE_CAP_RO != 0)
    {
        return Err(super::CAP_PROTECTION_DENIED);
    }
    Ok(())
}

/// Updates hardware access permissions while preserving the leaf's backing frame, ownership,
/// cache, capability, and hardware dirty flags.
/// Supports true `PROT_NONE` (`!readable && !writable && !executable`) via `PTE_PRESENT = 0` + `PTE_PROT_NONE`.
pub(super) unsafe fn protect_user_4k_page(
    cr3: PhysAddr,
    user_vaddr: VirtAddr,
    readable: bool,
    writable: bool,
    executable: bool,
) {
    const PTE_WRITABLE: u64 = 1 << 1;
    const PTE_USER: u64 = 1 << 2;
    const PTE_NX_BIT: u64 = 1 << 63;

    let ptr = unsafe { super::cow_fault::lookup_user_leaf_pte_mut(cr3, user_vaddr) }
        .expect("La pagina verificada debe permanecer mapeada bajo COW_PAGE_LOCK");
    let leaf = unsafe { AtomicU64::from_ptr(ptr) };
    let is_prot_none = !readable && !writable && !executable;

    let (set_bits, clear_bits) = if is_prot_none {
        (
            PTE_USER | PTE_PROT_NONE | PTE_NX_BIT,
            PTE_PRESENT | PTE_WRITABLE,
        )
    } else {
        (
            PTE_PRESENT
                | PTE_USER
                | if writable { PTE_WRITABLE } else { 0 }
                | if executable { 0 } else { PTE_NX_BIT },
            PTE_PROT_NONE
                | PTE_WRITABLE
                | PTE_NX_BIT
                | if writable { PTE_COW } else { 0 },
        )
    };

    let mut entry = leaf.load(Ordering::Acquire);
    loop {
        let updated = (entry & !clear_bits) | set_bits;
        match leaf.compare_exchange_weak(entry, updated, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(actual) => entry = actual,
        }
    }
    super::tlb::flush_local_page(user_vaddr);
}
