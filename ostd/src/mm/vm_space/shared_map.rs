//! Shared Page Cache Frame Mapping & Direct Physical Page R/W Helpers (`ostd::mm::vm_space::shared_map`).

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use super::super::{
    frame::{deallocate_frame, inc_frame_ref},
    DmaBuffer, PhysAddr, VmFrame, VirtAddr, PAGE_SIZE,
};
use super::{
    active_cr3, cow_fault::lookup_user_leaf_pte_mut, mapping::map_user_4k_page_with_flags,
    mapping::unmap_user_pages_checked, tlb, with_active_vm_space, COW_PAGE_LOCK,
    PTE_DIRTY, PTE_MMIO, PTE_PRESENT, PTE_PROT_NONE, PTE_SHARED, USER_SPACE_LOW_BASE,
    USER_SPACE_MAX_VADDR,
};

/// Maps existing physical 4 KiB `frames` (e.g., from Page Cache) into the active `CR3`
/// Lower-Half User Space with `PTE_SHARED` so writes remain coherent across `fork()` and processes.
pub fn map_shared_frames_to_user(
    target_vaddr: VirtAddr,
    frames: &[Arc<VmFrame>],
    writable: bool,
    executable: bool,
    may_write: bool,
) -> Result<VirtAddr, &'static str> {
    map_frames_at(target_vaddr, frames, writable, executable, may_write, PTE_SHARED)
}

/// The page table owns a physical reference independently of the cache.
/// Keep the logical write grant in the VMA, but never install a writable leaf.
/// Unlike MAP_SHARED, fork, mprotect and kernel copyout must respect CoW.
pub fn map_private_frames_to_user(
    target_vaddr: VirtAddr,
    frames: &[Arc<VmFrame>],
    writable: bool,
    executable: bool,
) -> Result<VirtAddr, &'static str> {
    let flags = if writable { super::PTE_COW } else { 0 };
    map_frames_at(target_vaddr, frames, writable, executable, true, flags)
}

// Distinguish anonymous shared pages from page-cache, capability and device VMOs.
pub(super) const PTE_SHARED_ANON: u64 = 1 << 55;

fn map_frames_at(
    target_vaddr: VirtAddr,
    frames: &[Arc<VmFrame>],
    writable: bool,
    executable: bool,
    may_write: bool,
    kind: u64,
) -> Result<VirtAddr, &'static str> {
    if frames.is_empty() {
        return Err("Lista vacia de marcos compartidos");
    }
    if writable && (executable || !may_write) {
        return Err("Violacion W^X en map_shared_frames_to_user");
    }
    let num_pages = frames.len();
    let aligned_size = num_pages
        .checked_mul(PAGE_SIZE)
        .ok_or("Rango compartido demasiado grande")?;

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
            let base = space.find_free_mmap_gap(aligned_size)?;
            space.upsert_region(base, aligned_size, false, false, false);
            Ok(base)
        })?
    };

    if user_base.saturating_add(aligned_size as u64) > USER_SPACE_MAX_VADDR {
        if target_vaddr == 0 {
            with_active_vm_space(|space| space.unmap_regions(user_base, aligned_size));
        }
        return Err("Rango compartido fuera del espacio de usuario");
    }
    let cr3 = active_cr3();
    let limits = kind | if may_write { 0 } else { PTE_CAP_RO };
    let vma_kind = if kind & PTE_SHARED_ANON != 0 {
        super::VmaKind::AnonShared
    } else if kind & PTE_SHARED != 0 {
        super::VmaKind::FileShared
    } else {
        super::VmaKind::FilePrivate
    };
    let backing_id = super::alloc_vma_backing_id();
    let (installed, replaced) = with_active_vm_space(|space| {
        let (installed, replaced) =
            install_frames(user_base, frames.iter().map(|f| f.paddr()),
                           writable && kind & PTE_SHARED != 0, executable, limits);
        if installed > 0 {
            space.upsert_region_typed(
                user_base,
                installed,
                true,
                writable,
                executable,
                vma_kind,
                backing_id,
                0,
            );
        } else {
            space.unmap_regions(user_base, aligned_size);
        }
        (installed, replaced)
    });
    if replaced.needs_flush() {
        let acked = tlb::shootdown_tlb(cr3, user_base, num_pages);
        replaced.retire(acked);
    }
    if installed != aligned_size {
        let _ = unmap_user_pages_checked(user_base, installed);
        with_active_vm_space(|space| space.unmap_regions(user_base, aligned_size));
        return Err("Sin memoria para tablas de paginas compartidas");
    }
    Ok(user_base)
}

/// Allocates zeroed physical frames and maps them with `PTE_SHARED` so `MAP_SHARED | MAP_ANONYMOUS`
/// mappings remain mutually visible across `fork()` between parent and child (`L12-07`).
pub fn map_shared_anonymous_user_memory_at(
    target_vaddr: VirtAddr,
    len: usize,
    writable: bool,
    executable: bool,
) -> Result<VirtAddr, &'static str> {
    if len == 0 {
        return Err("Tamano compartido anonimo cero");
    }
    if writable && executable {
        return Err("Violacion W^X en map_shared_anonymous_user_memory_at");
    }
    let num_pages = len.div_ceil(PAGE_SIZE);
    let mut frames = alloc::vec::Vec::new();
    frames
        .try_reserve(num_pages)
        .map_err(|_| "Sin memoria de heap para lista de marcos compartidos")?;
    for _ in 0..num_pages {
        let frame = VmFrame::allocate_user()
            .map_err(|_| "Sin marcos fisicos para MAP_SHARED|MAP_ANONYMOUS")?;
        frames.push(Arc::new(frame));
    }
    map_frames_at(target_vaddr, &frames, writable, executable, true, PTE_SHARED | PTE_SHARED_ANON)
}

// Software bits on 4 KiB leaf entries, shared as single source of truth with `wx_policy`.
pub(super) use super::wx_policy::{PTE_CAP_NX, PTE_CAP_RO};
pub const CAP_PROTECTION_DENIED: &str = "Permisos exceden el mapeo de capacidad";

pub fn map_cap_frames(frames: &[Arc<VmFrame>], writable: bool) -> Result<VirtAddr, &'static str> {
    map_cap_pages(frames.iter().map(|f| f.paddr()), writable)
}

pub fn map_cap_dma(
    dma: &DmaBuffer,
    offset: usize,
    len: usize,
    writable: bool,
) -> Result<VirtAddr, &'static str> {
    if offset % PAGE_SIZE != 0
        || len % PAGE_SIZE != 0
        || offset.checked_add(len).is_none_or(|end| end > dma.size_bytes())
    {
        return Err("Rango DMA invalido");
    }
    let start = dma.paddr() + offset as u64;
    map_cap_pages((0..len / PAGE_SIZE).map(|i| start + (i * PAGE_SIZE) as u64), writable)
}

pub enum FbMapError {
    Unavailable,
    InvalidRange,
    NoMemory,
}

/// Returns whether the current address space contains resident user MMIO pages.
pub fn active_user_has_mmio() -> bool {
    let cr3 = super::active_cr3();
    let spaces = super::PROCESS_VM_SPACES.lock();
    let Some(space) = spaces.iter().find(|space| space.pml4_phys == cr3) else {
        return false;
    };
    let _pages = COW_PAGE_LOCK.lock();
    space.regions.iter().any(|region| {
        let end = region.start_vaddr + region.size_bytes as u64;
        (region.start_vaddr..end).step_by(PAGE_SIZE).any(|vaddr| {
            // SAFETY: the registered root and its page tables remain live under both locks.
            unsafe { lookup_user_leaf_pte_mut(cr3, vaddr) }.is_some_and(|ptr| {
                let entry = unsafe { AtomicU64::from_ptr(ptr) }.load(Ordering::Relaxed);
                (entry & (PTE_PRESENT | PTE_PROT_NONE)) != 0 && (entry & PTE_MMIO) != 0
            })
        })
    })
}

/// Maps pages of the boot framebuffer, with the same cache policy as the kernel alias.
pub fn map_fb_mmio_to_user(
    offset: usize,
    byte_len: usize,
    writable: bool,
    may_write: bool,
) -> Result<VirtAddr, FbMapError> {
    let (phys_base, fb_len) =
        crate::fb_console::framebuffer_phys_and_size().ok_or(FbMapError::Unavailable)?;
    let pages = byte_len.div_ceil(PAGE_SIZE);
    let offset_pages = offset / PAGE_SIZE;
    if byte_len == 0
        || offset % PAGE_SIZE != 0
        || (writable && !may_write)
        || offset_pages
            .checked_add(pages)
            .is_none_or(|end| end > fb_len.div_ceil(PAGE_SIZE))
    {
        return Err(FbMapError::InvalidRange);
    }
    let frames = (0..pages).map(|i| phys_base + offset as u64 + (i * PAGE_SIZE) as u64);
    let cache = super::mmio::kernel_alias_cache_flags(phys_base + offset as u64)
        .ok_or(FbMapError::Unavailable)?;
    if !frames
        .clone()
        .skip(1)
        .all(|phys| super::mmio::kernel_alias_cache_flags(phys) == Some(cache))
    {
        return Err(FbMapError::Unavailable);
    }
    let flags = PTE_MMIO | PTE_CAP_NX | cache | if may_write { 0 } else { PTE_CAP_RO };
    map_cap_pages_with_flags(frames, writable, flags).map_err(|_| FbMapError::NoMemory)
}

fn map_cap_pages(
    frames: impl ExactSizeIterator<Item = PhysAddr>,
    writable: bool,
) -> Result<VirtAddr, &'static str> {
    let flags = PTE_CAP_NX | if writable { 0 } else { PTE_CAP_RO };
    map_cap_pages_with_flags(frames, writable, flags)
}

fn map_cap_pages_with_flags(
    frames: impl ExactSizeIterator<Item = PhysAddr>,
    writable: bool,
    flags: u64,
) -> Result<VirtAddr, &'static str> {
    let num_pages = frames.len();
    let size = num_pages
        .checked_mul(PAGE_SIZE)
        .filter(|n| *n != 0)
        .ok_or("Rango VMO invalido")?;
    let cr3 = active_cr3();
    let vma_kind = if (flags & PTE_MMIO) != 0 {
        super::VmaKind::Mmio
    } else {
        super::VmaKind::VmoDma
    };
    let backing_id = super::alloc_vma_backing_id();
    let (base, installed, replaced) = with_active_vm_space(|space| {
        let base = space.find_free_mmap_gap(size)?;
        let (installed, replaced) = install_shared_pages(base, frames, writable, false, flags);
        if installed > 0 {
            space.upsert_region_typed(base, installed, true, writable, false, vma_kind, backing_id, 0);
        }
        Ok((base, installed, replaced))
    })?;
    if replaced.needs_flush() {
        let acked = tlb::shootdown_tlb(cr3, base, num_pages);
        replaced.retire(acked);
    }
    if installed != size {
        let _ = unmap_user_pages_checked(base, installed);
        return Err("Sin memoria para tablas de paginas VMO");
    }
    Ok(base)
}

/// Install all shared leaves or restore the previous tree before unlocking.
pub(super) fn install_shared_pages(
    base: VirtAddr,
    frames: impl Iterator<Item = PhysAddr>,
    writable: bool,
    executable: bool,
    flags: u64,
) -> (usize, super::page_table::RetiredPages) {
    install_frames(base, frames, writable, executable, PTE_SHARED | flags)
}

fn install_frames(
    base: VirtAddr,
    frames: impl Iterator<Item = PhysAddr>,
    writable: bool,
    executable: bool,
    flags: u64,
) -> (usize, super::page_table::RetiredPages) {
    let (result, retired) = super::page_table::edit_pages(|edits| {
        let is_mmio = (flags & PTE_MMIO) != 0;
        let mut installed = 0usize;
        for frame in frames {
            // A large file mapping holds PROCESS_VM_SPACES and COW_PAGE_LOCK
            // with IF=0. Service the lock-free mailbox once per 64 leaves.
            if installed % (64 * PAGE_SIZE) == 0 {
                super::service_pending_tlb_shootdown();
            }
            let va = base + installed as u64;
            if !is_mmio && inc_frame_ref(frame) == 0 {
                return Err("No se pudo retener el marco compartido");
            }
            if let Err(err) = unsafe {
                map_user_4k_page_with_flags(edits, va, frame, writable, executable, flags)
            } {
                if !is_mmio {
                    deallocate_frame(frame);
                }
                return Err(err);
            }
            installed += PAGE_SIZE;
        }
        Ok(installed)
    });
    (result.unwrap_or(0), retired)
}

/// Inspects and clears hardware `PTE_DIRTY` (`1 << 6`) on the leaf PTE of `token` at `user_vaddr`.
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
        unsafe {
            if let Some(pte_ptr) = lookup_user_leaf_pte_mut(cr3, page_vaddr) {
                let pte = AtomicU64::from_ptr(pte_ptr);
                let leaf = pte.fetch_and(!PTE_DIRTY, Ordering::Relaxed);
                (leaf & (PTE_PRESENT | PTE_PROT_NONE)) != 0 && (leaf & PTE_DIRTY) != 0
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
