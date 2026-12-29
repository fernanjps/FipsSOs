//! Safe User Memory Access, Physical Resolution & Signal Trampoline Installation (`ostd::mm::vm_space::uaccess`).

use core::sync::atomic::{AtomicU64, Ordering};

use super::super::{
    frame::{allocate_frame, deallocate_frame},
    phys_to_virt, PhysAddr, VirtAddr, PAGE_SIZE,
};
use super::{
    active_cr3, cow_fault, page_table::map_user_4k_page_with_flags, register_user_region_typed, tlb,
    with_active_vm_space, VmaKind, COW_PAGE_LOCK, PTE_ADDR_MASK, PTE_COW, PTE_MMIO, PTE_PRESENT,
    USER_SPACE_LOW_BASE, USER_SPACE_MAX_VADDR,
};
use crate::sync::IoMutex;

const PTE_WRITABLE: u64 = 1 << 1;
const PTE_USER: u64 = 1 << 2;
const PTE_ACCESSED: u64 = 1 << 5;
const PTE_DIRTY: u64 = 1 << 6;
const PTE_NX_BIT: u64 = 1 << 63;

static TRAMPOLINE_LOCK: IoMutex<()> = IoMutex::new(());

/// Validates that `[user_vaddr, user_vaddr + len)` lies entirely within canonical
/// Lower-Half User Space without `u64` wrap-around (even before chunked/clamped I/O).
#[inline]
pub fn validate_user_range_bounds(user_vaddr: VirtAddr, len: usize) -> Result<(), &'static str> {
    super::bounds::check_range(user_vaddr, len, USER_SPACE_LOW_BASE, USER_SPACE_MAX_VADDR)
}

/// Validates whether `[user_vaddr, user_vaddr + len)` lies entirely within readable (and, if
/// `require_write`, writable) mapped Lower-Half User Space regions of the active `CR3`.
pub fn validate_user_buffer(
    user_vaddr: VirtAddr,
    len: usize,
    require_write: bool,
) -> Result<(), &'static str> {
    if len == 0 {
        return Ok(());
    }
    validate_user_range_bounds(user_vaddr, len)?;
    let end = user_vaddr + (len as u64);

    let mut cursor = user_vaddr;
    let mut retried = false;
    while cursor < end {
        let step = with_active_vm_space(|space| {
            let Some(reg) = space.find_region_covering(cursor) else {
                return Err(None);
            };
            if !reg.readable {
                return Err(Some("Pagina sin permiso de lectura (PROT_NONE)"));
            }
            if require_write && !reg.writable {
                return Err(Some("Pagina sin permiso de escritura"));
            }
            Ok(reg.start_vaddr + reg.size_bytes as u64)
        });
        match step {
            Ok(next) => {
                cursor = next;
                retried = false;
            }
            Err(Some(msg)) => return Err(msg),
            Err(None) => {
                // A concurrent unmap or a PTE without a region must not
                // leave this syscall spinning forever at the same address.
                if !retried && cow_fault::try_grow_user_stack_for_uaccess(cursor) {
                    retried = true;
                    continue;
                }
                return Err("Pagina sin region");
            }
        }
    }
    Ok(())
}

/// Safely reads bytes from any mapped Lower-Half User Space buffer into `dst`.
pub fn read_user_bytes(user_vaddr: VirtAddr, dst: &mut [u8]) -> Result<(), &'static str> {
    validate_user_buffer(user_vaddr, dst.len(), false)?;

    copy_user_pages(user_vaddr, dst.len(), false, |ptr, is_mmio, off, size| {
        if is_mmio {
            for (i, byte) in dst[off..off + size].iter_mut().enumerate() {
                // SAFETY: `ptr` points to valid HHDM-mapped MMIO page within `PAGE_SIZE` bounds.
                *byte = unsafe { core::ptr::read_volatile(ptr.add(i)) };
            }
        } else {
            // SAFETY: `ptr` points to valid HHDM RAM within `PAGE_SIZE`, non-overlapping with `dst`.
            unsafe {
                core::ptr::copy_nonoverlapping(ptr as *const u8, dst.as_mut_ptr().add(off), size);
            }
        }
    })
}

/// Safely writes bytes from `src` into a writable Lower-Half User Space buffer,
/// breaking CoW atomically even under concurrent `fork()`.
pub fn write_user_bytes(user_vaddr: VirtAddr, src: &[u8]) -> Result<(), &'static str> {
    validate_user_buffer(user_vaddr, src.len(), true)?;
    cow_fault::ensure_writable_user_range(user_vaddr, src.len())?;

    copy_user_pages(user_vaddr, src.len(), true, |ptr, is_mmio, off, size| {
        if is_mmio {
            for (i, &byte) in src[off..off + size].iter().enumerate() {
                // SAFETY: `ptr` points to valid HHDM-mapped MMIO page within `PAGE_SIZE` bounds.
                unsafe {
                    core::ptr::write_volatile(ptr.add(i), byte);
                }
            }
        } else {
            // SAFETY: `ptr` points to valid writable HHDM RAM within `PAGE_SIZE`, non-overlapping with `src`.
            unsafe {
                core::ptr::copy_nonoverlapping(src.as_ptr().add(off), ptr, size);
            }
        }
    })
}

// Rechecks the live PTE under `COW_PAGE_LOCK` per page and retries CoW if a concurrent `fork()`
// downgraded the leaf between `ensure_writable_user_range` and the page copy.
fn copy_user_pages(
    base: u64,
    len: usize,
    write: bool,
    mut copy: impl FnMut(*mut u8, bool, usize, usize),
) -> Result<(), &'static str> {
    let cr3 = active_cr3();
    let mut done = 0usize;
    while done < len {
        let addr = base + done as u64;
        let offset = addr as usize % PAGE_SIZE;
        let count = (PAGE_SIZE - offset).min(len - done);
        let mut retries = 0u32;
        loop {
            enum RetryKind {
                Done,
                Cow,
                DemandZero,
            }
            let retry = {
                let _guard = COW_PAGE_LOCK.lock();
                // SAFETY: Holding `COW_PAGE_LOCK` prevents concurrent unmap/CoW teardown on `cr3`.
                if let Some(leaf) = unsafe { cow_fault::lookup_user_leaf_pte_mut(cr3, addr) } {
                    let entry = unsafe { AtomicU64::from_ptr(leaf) };
                    let pte = entry.load(Ordering::Acquire);
                    let required = if write {
                        PTE_PRESENT | PTE_USER | PTE_WRITABLE
                    } else {
                        PTE_PRESENT | PTE_USER
                    };
                    if (pte & (PTE_PRESENT | super::PTE_PROT_NONE)) == 0 {
                        if retries < 8 {
                            RetryKind::DemandZero
                        } else {
                            return Err("Pagina ausente");
                        }
                    } else if (pte & required) != required {
                        if write
                            && (pte & (PTE_PRESENT | PTE_USER | PTE_COW))
                                == (PTE_PRESENT | PTE_USER | PTE_COW)
                            && retries < 8
                        {
                            RetryKind::Cow
                        } else {
                            return Err("Permisos de pagina de usuario insuficientes");
                        }
                    } else {
                        let ad_bits = if write {
                            PTE_ACCESSED | PTE_DIRTY
                        } else {
                            PTE_ACCESSED
                        };
                        entry.fetch_or(ad_bits, Ordering::Relaxed);
                        let is_mmio = (pte & PTE_MMIO) != 0;
                        let dst_ptr = (phys_to_virt(pte & PTE_ADDR_MASK) + offset as u64) as *mut u8;
                        copy(dst_ptr, is_mmio, done, count);
                        RetryKind::Done
                    }
                } else if retries < 8 {
                    RetryKind::DemandZero
                } else {
                    return Err("Pagina ausente");
                }
            };
            match retry {
                RetryKind::Done => break,
                RetryKind::Cow => {
                    retries += 1;
                    cow_fault::ensure_writable_user_range(addr, count)?;
                }
                RetryKind::DemandZero => {
                    retries += 1;
                    if !super::demand_zero::try_demand_zero_anon_page(addr, write) {
                        return Err("Pagina ausente");
                    }
                }
            }
        }
        done += count;
    }
    Ok(())
}

/// Walks the active 4-level `CR3` page tables under `COW_PAGE_LOCK` to resolve the physical
/// address backing `user_vaddr`.
pub fn resolve_user_phys_addr(user_vaddr: VirtAddr, require_writable: bool) -> Option<PhysAddr> {
    if user_vaddr < USER_SPACE_LOW_BASE || user_vaddr >= USER_SPACE_MAX_VADDR {
        return None;
    }
    if require_writable && cow_fault::ensure_writable_user_range(user_vaddr, 4).is_err() {
        return None;
    }

    let cr3 = active_cr3();
    for _ in 0..8 {
        enum Retry {
            Cow,
            DemandZero,
        }
        let retry = {
            let _guard = COW_PAGE_LOCK.lock();
            // SAFETY: Holding `COW_PAGE_LOCK` prevents concurrent unmap/CoW teardown on `cr3`.
            if let Some(leaf_ptr) = unsafe { cow_fault::lookup_user_leaf_pte_mut(cr3, user_vaddr) } {
                let leaf = unsafe { AtomicU64::from_ptr(leaf_ptr) }.load(Ordering::Acquire);
                if (leaf & (PTE_PRESENT | super::PTE_PROT_NONE)) == 0 {
                    Retry::DemandZero
                } else if (leaf & (PTE_PRESENT | PTE_USER)) != (PTE_PRESENT | PTE_USER) {
                    return None;
                } else if require_writable && (leaf & PTE_WRITABLE) == 0 {
                    if (leaf & PTE_COW) != 0 {
                        Retry::Cow
                    } else {
                        return None;
                    }
                } else {
                    return Some((leaf & PTE_ADDR_MASK) + (user_vaddr & 0xFFF));
                }
            } else {
                Retry::DemandZero
            }
        };
        match retry {
            Retry::Cow => {
                if cow_fault::ensure_writable_user_range(user_vaddr, 4).is_err() {
                    return None;
                }
            }
            Retry::DemandZero => {
                if !super::demand_zero::try_demand_zero_anon_page(user_vaddr, require_writable) {
                    return None;
                }
            }
        }
    }
    None
}

/// Lazily maps an immutable W^X (`R+X`, never mapped `R+W`) user-space trampoline page at
/// `tramp_vaddr`, serialized across threads via `TRAMPOLINE_LOCK`.
pub fn ensure_user_exec_trampoline(tramp_vaddr: VirtAddr, code: &[u8]) -> Result<(), &'static str> {
    if code.len() > PAGE_SIZE
        || (tramp_vaddr as usize) % PAGE_SIZE != 0
        || tramp_vaddr < USER_SPACE_LOW_BASE
        || tramp_vaddr.saturating_add(PAGE_SIZE as u64) > USER_SPACE_MAX_VADDR
    {
        return Err("Direccion o tamano invalido para trampolin ejecutable");
    }

    let _lock = TRAMPOLINE_LOCK.lock();
    let cr3 = active_cr3();
    {
        let _guard = COW_PAGE_LOCK.lock();
        if let Some(leaf_ptr) = unsafe { cow_fault::lookup_user_leaf_pte_mut(cr3, tramp_vaddr) } {
            let leaf = unsafe { AtomicU64::from_ptr(leaf_ptr) }.load(Ordering::Acquire);
            if (leaf & (PTE_PRESENT | PTE_USER)) == (PTE_PRESENT | PTE_USER)
                && (leaf & PTE_WRITABLE) == 0
                && (leaf & PTE_NX_BIT) == 0
            {
                return Ok(());
            }
        }
    }

    // Populate the trampoline bytes via HHDM BEFORE mapping it directly as immutable R+X.
    let frame = allocate_frame().ok_or("Sin marco fisico para trampolin de senales")?;
    let frame_virt = phys_to_virt(frame) as *mut u8;
    // SAFETY: `frame` is freshly allocated and exclusively owned in HHDM; `code.len() <= PAGE_SIZE`.
    unsafe {
        core::ptr::copy_nonoverlapping(code.as_ptr(), frame_virt, code.len());
    }

    let (install_res, retired) = super::page_table::edit_pages(|edits| {
        if let Some(leaf_ptr) = unsafe { cow_fault::lookup_user_leaf_pte_mut(cr3, tramp_vaddr) } {
            let leaf = unsafe { AtomicU64::from_ptr(leaf_ptr) }.load(Ordering::Acquire);
            if (leaf & (PTE_PRESENT | PTE_USER)) == (PTE_PRESENT | PTE_USER)
                && (leaf & PTE_WRITABLE) == 0
                && (leaf & PTE_NX_BIT) == 0
            {
                Ok(false)
            } else if leaf & (PTE_PRESENT | super::PTE_PROT_NONE) != 0 {
                Err("Trampolin de senales ocupado")
            } else {
                unsafe { map_user_4k_page_with_flags(edits, tramp_vaddr, frame, false, true, 0) }
                    .map(|()| true)
            }
        } else {
            unsafe { map_user_4k_page_with_flags(edits, tramp_vaddr, frame, false, true, 0) }.map(|()| true)
        }
    });
    if retired.needs_flush() {
        retired.retire(tlb::shootdown_tlb(cr3, tramp_vaddr, 1));
    }

    match install_res {
        Ok(true) => {
            register_user_region_typed(
                tramp_vaddr,
                PAGE_SIZE,
                true,
                false,
                true,
                VmaKind::Trampoline,
                0,
                0,
            );
            tlb::shootdown_tlb(cr3, tramp_vaddr, 1);
            Ok(())
        }
        Ok(false) => {
            deallocate_frame(frame);
            Ok(())
        }
        Err(err) => {
            deallocate_frame(frame);
            Err(err)
        }
    }
}
