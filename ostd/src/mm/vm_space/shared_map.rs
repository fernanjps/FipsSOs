//! Shared Page Cache Frame Mapping & Direct Physical Page R/W Helpers (`ostd::mm::vm_space::shared_map`).

use alloc::sync::Arc;

use super::super::{
    frame::inc_frame_ref, DmaBuffer, PhysAddr, VmFrame, VirtAddr, PAGE_SIZE,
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
    may_write: bool,
) -> Result<VirtAddr, &'static str> {
    if frames.is_empty() {
        return Err("Lista vacia de marcos compartidos");
    }
    if writable && (executable || !may_write) {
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
    let limits = if may_write { 0 } else { PTE_CAP_RO };
    let installed = with_active_vm_space(|space| {
        let installed = install_shared_pages(user_base, frames.iter().map(|f| f.paddr()), writable, executable, limits);
        if installed > 0 { space.upsert_region(user_base, installed, writable, executable); }
        installed
    });
    if installed != aligned_size {
        unmap_user_pages_checked(user_base, installed)?;
        return Err("Sin memoria para tablas de paginas compartidas");
    }
    tlb::shootdown_tlb(cr3, user_base, num_pages);
    Ok(user_base)
}

// Software bits on 4 KiB leaf entries, copied intact for PTE_SHARED on fork.
pub(super) const PTE_CAP_NX: u64 = 1 << 11;
pub(super) const PTE_CAP_RO: u64 = 1 << 52;
pub const CAP_PROTECTION_DENIED: &str = "Permisos exceden el mapeo de capacidad";

pub fn map_cap_frames(frames: &[Arc<VmFrame>], writable: bool) -> Result<VirtAddr, &'static str> {
    map_cap_pages(frames.iter().map(|f| f.paddr()), writable)
}

pub fn map_cap_dma(dma: &DmaBuffer, offset: usize, len: usize, writable: bool) -> Result<VirtAddr, &'static str> {
    if offset % PAGE_SIZE != 0 || len % PAGE_SIZE != 0 ||
        offset.checked_add(len).is_none_or(|end| end > dma.size_bytes()) {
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
    let required = PTE_PRESENT | super::PTE_MMIO;
    space.regions.iter().any(|region| {
        let end = region.start_vaddr + region.size_bytes as u64;
        (region.start_vaddr..end).step_by(PAGE_SIZE).any(|vaddr| {
            // SAFETY: the registered root and its page tables remain live under both locks.
            unsafe { lookup_user_leaf_pte_mut(cr3, vaddr) }.is_some_and(|ptr| {
                let entry = unsafe { core::sync::atomic::AtomicU64::from_ptr(ptr) };
                entry.load(core::sync::atomic::Ordering::Relaxed) & required == required
            })
        })
    })
}

/// Maps pages of the boot framebuffer, with the same cache policy as the kernel alias.
pub fn map_fb_mmio_to_user(
    offset: usize, byte_len: usize, writable: bool, may_write: bool,
) -> Result<VirtAddr, FbMapError> {
    let (phys_base, fb_len) = crate::fb_console::framebuffer_phys_and_size()
        .ok_or(FbMapError::Unavailable)?;
    let pages = byte_len.div_ceil(PAGE_SIZE);
    let offset_pages = offset / PAGE_SIZE;
    if byte_len == 0 || offset % PAGE_SIZE != 0 || (writable && !may_write)
        || offset_pages.checked_add(pages).is_none_or(|end| end > fb_len.div_ceil(PAGE_SIZE))
    {
        return Err(FbMapError::InvalidRange);
    }
    let frames = (0..pages).map(|i| phys_base + offset as u64 + (i * PAGE_SIZE) as u64);
    let cache = super::mmio::kernel_alias_cache_flags(phys_base + offset as u64)
        .ok_or(FbMapError::Unavailable)?;
    if !frames.clone().skip(1).all(|phys| super::mmio::kernel_alias_cache_flags(phys) == Some(cache)) {
        return Err(FbMapError::Unavailable);
    }
    let flags = super::PTE_MMIO | PTE_CAP_NX | cache | if may_write { 0 } else { PTE_CAP_RO };
    map_cap_pages_with_flags(frames, writable, flags).map_err(|_| FbMapError::NoMemory)
}

// Capability maps have independent lifetimes, including repeated maps of one DMA buffer.
fn map_cap_pages(frames: impl ExactSizeIterator<Item = PhysAddr>, writable: bool) -> Result<VirtAddr, &'static str> {
    let flags = PTE_CAP_NX | if writable { 0 } else { PTE_CAP_RO };
    map_cap_pages_with_flags(frames, writable, flags)
}

fn map_cap_pages_with_flags(
    frames: impl ExactSizeIterator<Item = PhysAddr>,
    writable: bool,
    flags: u64,
) -> Result<VirtAddr, &'static str> {
    let size = frames.len().checked_mul(PAGE_SIZE).filter(|n| *n != 0).ok_or("Rango VMO invalido")?;
    let (base, installed) = with_active_vm_space(|space| {
        let mut base = space.next_mmap_vaddr;
        loop {
            let end = base.checked_add(size as u64).filter(|end| *end <= USER_SPACE_MAX_VADDR)
                .ok_or("Sin espacio virtual para VMO")?;
            if let Some(r) = space.regions.iter().find(|r| r.start_vaddr < end && base < r.start_vaddr + r.size_bytes as u64) {
                base = r.start_vaddr + r.size_bytes as u64;
                continue;
            }
            space.next_mmap_vaddr = end;
            break;
        }
        let installed = install_shared_pages(base, frames, writable, false, flags);
        if installed > 0 { space.upsert_region(base, installed, writable, false); }
        Ok((base, installed))
    })?;
    if installed != size {
        unmap_user_pages_checked(base, installed)?;
        return Err("Sin memoria para tablas de paginas VMO");
    }
    Ok(base)
}

// The caller borrows the backing until each installed PTE has its own frame reference.
pub(super) fn install_shared_pages(
    base: VirtAddr, frames: impl Iterator<Item = PhysAddr>, writable: bool, executable: bool, flags: u64,
) -> usize {
    let _pages = COW_PAGE_LOCK.lock();
    let is_mmio = (flags & super::PTE_MMIO) != 0;
    let mut installed = 0;
    for frame in frames {
        let va = base + installed as u64;
        if unsafe { map_user_4k_page_with_flags(va, frame, writable, executable, PTE_SHARED | flags) }.is_err() {
            break;
        }
        if !is_mmio {
            inc_frame_ref(frame);
        }
        installed += PAGE_SIZE;
    }
    installed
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
                let pte = core::sync::atomic::AtomicU64::from_ptr(pte_ptr);
                let leaf = pte.fetch_and(!PTE_DIRTY, core::sync::atomic::Ordering::Relaxed);
                leaf & (PTE_PRESENT | PTE_DIRTY) == PTE_PRESENT | PTE_DIRTY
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
