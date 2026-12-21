//! User Space Process Cloning, Deferred Teardown and Frame Recycling (`ostd::mm::vm_space::cloning`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::super::{
    frame::{allocate_frame, deallocate_contiguous_frames, deallocate_frame, inc_frame_ref},
    phys_to_virt, PhysAddr, PAGE_SIZE,
};
use super::{
    active_cr3, install_cpu_root, master_kernel_cr3, tlb, ProcessVmSpace, COW_PAGE_LOCK,
    PROCESS_VM_SPACES, PTE_ADDR_MASK, PTE_COW, PTE_MMIO, PTE_PRESENT, PTE_PROT_NONE, PTE_SHARED,
    USER_HEAP_BASE_VADDR, USER_MMAP_BASE_VADDR,
};
use crate::sync::SpinLock;

// Process and thread exits share a reaper. Notify the page cache only once
// the last CPU has released the PTEs, including deferred SMP teardowns.
static RETIRED_VM: AtomicBool = AtomicBool::new(false);

pub fn take_retired_vm_notification() -> bool {
    RETIRED_VM.swap(false, Ordering::AcqRel)
}

static DEFERRED_VM_DESTROY: SpinLock<Vec<PhysAddr>> = SpinLock::new(Vec::new());
static DEFERRED_VM_PENDING: AtomicBool = AtomicBool::new(false);

/// Lock-free check for whether any retired `ProcessVmSpace` PML4 awaits deferred teardown.
#[inline]
pub(crate) fn has_deferred_vm_destroys() -> bool {
    DEFERRED_VM_PENDING.load(Ordering::Acquire)
}

/// Drains and frees any retired `ProcessVmSpace` PML4s no longer loaded on any CPU (`L0-09`).
pub(crate) fn drain_deferred_vm_destroys() {
    if !has_deferred_vm_destroys()
        || crate::sync::current_cpu_irq_depth() != 0
        || crate::sync::current_cpu_spinlock_depth() != 0
    {
        return;
    }
    let mut ready = Vec::new();
    {
        let mut queue = DEFERRED_VM_DESTROY.lock();
        let mut idx = 0;
        while idx < queue.len() {
            let pml4 = queue[idx];
            if !super::is_loaded_on_cpu(pml4) {
                ready.push(queue.swap_remove(idx));
            } else {
                idx += 1;
            }
        }
        DEFERRED_VM_PENDING.store(!queue.is_empty(), Ordering::Release);
    }
    for pml4 in ready {
        reclaim_pml4_tree(pml4);
    }
}

fn enqueue_deferred_vm_destroy(pml4_phys: PhysAddr) {
    let mut queue = DEFERRED_VM_DESTROY.lock();
    if !queue.contains(&pml4_phys) {
        queue.push(pml4_phys);
    }
    DEFERRED_VM_PENDING.store(true, Ordering::Release);
}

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

fn destroy_registered_space(
    pml4_phys: PhysAddr,
    token: Option<super::VmSpaceToken>,
    partial_clone: bool,
) -> Result<(), &'static str> {
    let master = master_kernel_cr3();
    if pml4_phys == 0 || pml4_phys == master {
        return Err("No se puede destruir el PML4 maestro del kernel o direccion nula");
    }

    let still_loaded = {
        let mut spaces = PROCESS_VM_SPACES.lock();
        let position = spaces.iter().position(|space| {
            space.pml4_phys == pml4_phys && token.is_none_or(|t| t.matches(space))
        });
        if position.is_none() && !partial_clone {
            return Err("Token VM vencido");
        }
        if let Some(position) = position {
            let mut removed = spaces.remove(position);
            removed.vmo_cache.clear();
            removed.regions.clear();
        }
        if active_cr3() == pml4_phys {
            install_cpu_root(master);
        }
        super::is_loaded_on_cpu(pml4_phys)
    };

    if still_loaded {
        // L0-09: Queue deferred destruction instead of discarding Err and leaking the PML4.
        enqueue_deferred_vm_destroy(pml4_phys);
        return Ok(());
    }

    reclaim_pml4_tree(pml4_phys);
    drain_deferred_vm_destroys();
    Ok(())
}

fn reclaim_pml4_tree(pml4_phys: PhysAddr) {
    const PTE_HUGE: u64 = 1 << 7;

    let pml4_ptr = phys_to_virt(pml4_phys) as *mut u64;
    for pml4_idx in 0..256 {
        // SAFETY: Reading PML4 entry in HHDM for exclusively retired address space.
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
                let frame = pdpt_entry & PTE_ADDR_MASK & !((1 << 30) - 1);
                if frame != 0 && (pdpt_entry & PTE_MMIO) == 0 {
                    deallocate_contiguous_frames(frame, 512 * 512);
                }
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
                    let frame = pd_entry & PTE_ADDR_MASK & !((1 << 21) - 1);
                    if frame != 0 && (pd_entry & PTE_MMIO) == 0 {
                        deallocate_contiguous_frames(frame, 512);
                    }
                    continue;
                }

                let pt_paddr = pd_entry & PTE_ADDR_MASK;
                let pt_ptr = phys_to_virt(pt_paddr) as *mut u64;

                for pt_idx in 0..512 {
                    let pt_entry = unsafe { core::ptr::read_volatile(pt_ptr.add(pt_idx)) };
                    if (pt_entry & (PTE_PRESENT | PTE_PROT_NONE)) == 0 {
                        continue;
                    }
                    let leaf_frame = pt_entry & PTE_ADDR_MASK;
                    if leaf_frame != 0 && (pt_entry & PTE_MMIO) == 0 {
                        deallocate_frame(leaf_frame);
                    }
                }
                deallocate_frame(pt_paddr);
            }
            deallocate_frame(pd_paddr);
        }
        deallocate_frame(pdpt_paddr);
    }

    deallocate_frame(pml4_phys);
    RETIRED_VM.store(true, Ordering::Release);
    crate::scheduler::reap::set_deferred_reap_pending(true);
    crate::early_println!(
        "[ostd::mm::vm_space] destroy_process_vm_space({:#x}) -> PML4 y tablas Lower-Half liberadas exitosamente",
        pml4_phys
    );
}

/// Duplicates the user virtual address space (Lower-Half 0..256) of a parent process into a fresh
/// PML4 root for POSIX `sys_fork` / `sys_clone` using **Copy-on-Write (CoW)** sharing:
/// - Updates parent leaf PTEs atomically preserving hardware Accessed/Dirty bits (`L0-02`).
/// - Completes parent SMP TLB shootdown before registering and exposing the child address space.
pub fn clone_user_vm_space(parent: super::VmSpaceToken) -> Result<super::VmSpaceToken, &'static str> {
    let parent_cr3 = parent.phys_addr();
    if active_cr3() != parent_cr3 || super::active_vm_space_token() != parent {
        return Err("Token VM padre inactivo o vencido");
    }
    const PTE_WRITABLE: u64 = 1 << 1;
    const PTE_USER: u64 = 1 << 2;
    const PTE_HUGE: u64 = 1 << 7;
    let _ = PAGE_SIZE;

    let master = master_kernel_cr3();
    if parent_cr3 == 0 {
        return Err("parent_cr3 no puede ser nulo en clone_user_vm_space");
    }

    let child_pml4 =
        allocate_frame().ok_or("Sin marcos libres para PML4 hijo en clone_user_vm_space")?;
    let child_pml4_ptr = phys_to_virt(child_pml4) as *mut u64;
    // SAFETY: `child_pml4_ptr` points to a freshly allocated zeroed 4 KiB frame in HHDM.
    unsafe {
        core::ptr::write_bytes(child_pml4_ptr, 0, 256);
    }

    // Hand-over-hand lock acquisition (`PROCESS_VM_SPACES -> COW_PAGE_LOCK`) snapshots metadata
    // atomically against concurrent `mmap`/`munmap` on the parent before walking its page tables.
    let (regions, vmo_cache, brk_base, current_brk, mapped_brk_end, next_mmap_vaddr,
        membarrier_registrations, walk_res) = {
        let spaces = PROCESS_VM_SPACES.lock();
        let meta = if let Some(parent_space) = spaces.iter().find(|s| s.pml4_phys == parent_cr3) {
            (
                parent_space.regions.clone(),
                parent_space.vmo_cache.clone(),
                parent_space.brk_base,
                parent_space.current_brk,
                parent_space.mapped_brk_end,
                parent_space.next_mmap_vaddr,
                parent_space.membarrier_registrations,
            )
        } else {
            (
                Vec::new(),
                Vec::new(),
                USER_HEAP_BASE_VADDR,
                USER_HEAP_BASE_VADDR,
                USER_HEAP_BASE_VADDR,
                USER_MMAP_BASE_VADDR,
                0,
            )
        };
        let _cow_guard = COW_PAGE_LOCK.lock();
        drop(spaces);

        let walk_res: Result<(), &'static str> = (|| {
            let parent_pml4_ptr = phys_to_virt(parent_cr3) as *const u64;
            for pml4_idx in 0..256 {
                let parent_pml4_e =
                    unsafe { core::ptr::read_volatile(parent_pml4_ptr.add(pml4_idx)) };
                if (parent_pml4_e & PTE_PRESENT) == 0 {
                    continue;
                }

                let child_pdpt = allocate_frame().ok_or("Sin marcos libres para PDPT hijo")?;
                let child_pdpt_ptr = phys_to_virt(child_pdpt) as *mut u64;
                let intermediate_flags = parent_pml4_e & (PTE_PRESENT | PTE_WRITABLE | PTE_USER);
                unsafe {
                    core::ptr::write_volatile(
                        child_pml4_ptr.add(pml4_idx),
                        child_pdpt | intermediate_flags,
                    );
                }

                let parent_pdpt_ptr = phys_to_virt(parent_pml4_e & PTE_ADDR_MASK) as *const u64;
                for pdpt_idx in 0..512 {
                    let parent_pdpt_e =
                        unsafe { core::ptr::read_volatile(parent_pdpt_ptr.add(pdpt_idx)) };
                    if (parent_pdpt_e & PTE_PRESENT) == 0 {
                        continue;
                    }
                    if (parent_pdpt_e & PTE_HUGE) != 0 {
                        return Err("Pagina de usuario de 1 GiB incompatible con CoW");
                    }

                    let child_pd = allocate_frame().ok_or("Sin marcos libres para PD hijo")?;
                    let child_pd_ptr = phys_to_virt(child_pd) as *mut u64;
                    let pd_flags = parent_pdpt_e & (PTE_PRESENT | PTE_WRITABLE | PTE_USER);
                    unsafe {
                        core::ptr::write_volatile(
                            child_pdpt_ptr.add(pdpt_idx),
                            child_pd | pd_flags,
                        );
                    }

                    let parent_pd_ptr = phys_to_virt(parent_pdpt_e & PTE_ADDR_MASK) as *const u64;
                    for pd_idx in 0..512 {
                        let parent_pd_e =
                            unsafe { core::ptr::read_volatile(parent_pd_ptr.add(pd_idx)) };
                        if (parent_pd_e & PTE_PRESENT) == 0 {
                            continue;
                        }
                        if (parent_pd_e & PTE_HUGE) != 0 {
                            return Err("Pagina de usuario de 2 MiB incompatible con CoW");
                        }

                        let child_pt = allocate_frame().ok_or("Sin marcos libres para PT hijo")?;
                        let child_pt_ptr = phys_to_virt(child_pt) as *mut u64;
                        let pt_flags = parent_pd_e & (PTE_PRESENT | PTE_WRITABLE | PTE_USER);
                        unsafe {
                            core::ptr::write_volatile(child_pd_ptr.add(pd_idx), child_pt | pt_flags);
                        }

                        let parent_pt_ptr = phys_to_virt(parent_pd_e & PTE_ADDR_MASK) as *mut u64;
                        super::service_pending_tlb_shootdown();
                        for pt_idx in 0..512 {
                            // SAFETY: Leaf slot inside live parent PT under `COW_PAGE_LOCK`.
                            let parent_atom = unsafe { AtomicU64::from_ptr(parent_pt_ptr.add(pt_idx)) };
                            let mut parent_pt_e = parent_atom.load(Ordering::Acquire);
                            if (parent_pt_e & (PTE_PRESENT | PTE_PROT_NONE)) == 0 {
                                continue;
                            }
                            let parent_leaf_frame = parent_pt_e & PTE_ADDR_MASK;
                            if parent_leaf_frame == 0 {
                                continue;
                            }
                            if (parent_pt_e & (PTE_SHARED | PTE_MMIO)) != 0 {
                                if (parent_pt_e & PTE_MMIO) == 0
                                    && inc_frame_ref(parent_leaf_frame) == 0
                                {
                                    return Err("Overflow de refcount al clonar pagina compartida");
                                }
                                unsafe {
                                    core::ptr::write_volatile(child_pt_ptr.add(pt_idx), parent_pt_e);
                                }
                            } else {
                                if inc_frame_ref(parent_leaf_frame) == 0 {
                                    return Err("Overflow de refcount al clonar pagina CoW");
                                }
                                let entry_val = if (parent_pt_e & (PTE_WRITABLE | PTE_COW)) != 0 {
                                    // L0-02: Atomic CAS preserves hardware Accessed/Dirty bits.
                                    loop {
                                        let cow_e = (parent_pt_e & !PTE_WRITABLE) | PTE_COW;
                                        match parent_atom.compare_exchange_weak(
                                            parent_pt_e,
                                            cow_e,
                                            Ordering::AcqRel,
                                            Ordering::Acquire,
                                        ) {
                                            Ok(_) => break cow_e,
                                            Err(actual) => parent_pt_e = actual,
                                        }
                                    }
                                } else {
                                    parent_pt_e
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
        (meta.0, meta.1, meta.2, meta.3, meta.4, meta.5, meta.6, walk_res)
    };

    // L0-02: Complete full parent TLB shootdown across BSP + APs before registering the child space.
    let flushed = tlb::shootdown_tlb(parent_cr3, 0, 0);
    if let Err(err) = walk_res {
        let _ = destroy_registered_space(child_pml4, None, true);
        return Err(err);
    }
    if !flushed {
        let _ = destroy_registered_space(child_pml4, None, true);
        return Err("Sin ACK SMP al proteger el espacio padre para CoW");
    }

    // Copy Higher-Half entries (256..512) and register child space atomically under `PROCESS_VM_SPACES`.
    let master_pml4_ptr = phys_to_virt(master) as *const u64;
    let generation = super::NEXT_VM_GENERATION.fetch_add(1, Ordering::Relaxed);
    {
        let _mmio = super::mmio::MMIO_MAP_LOCK.lock();
        let mut spaces = PROCESS_VM_SPACES.lock();
        // SAFETY: Copies live Higher-Half kernel PML4 entries synchronized with `mmio.rs`.
        unsafe {
            core::ptr::copy_nonoverlapping(master_pml4_ptr.add(256), child_pml4_ptr.add(256), 256);
        }
        spaces.push(ProcessVmSpace {
            generation,
            pml4_phys: child_pml4,
            regions,
            vmo_cache,
            membarrier_registrations,
            brk_base,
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

/// Counts live mapped 4 KiB pages (`PTE_PRESENT` or `PTE_PROT_NONE`) in the Lower-Half of `token`.
pub fn count_user_pages(token: super::VmSpaceToken) -> usize {
    walk_user_pages(token, |_| {})
}

/// Count shared fork pages once until a write actually breaks CoW. Keep the
/// frame numbers private to ostd and allocate scratch space outside page locks.
pub fn count_unique_user_pages(tokens: &[super::VmSpaceToken]) -> usize {
    // Even a single CR3 can alias a clean file page or a zero-filled tail.
    // Use one bit per physical frame for dense mappings. Keep the sorted
    // fallback for sparse high addresses (e.g. MMIO) so scratch memory never
    // exceeds the original one-word-per-mapping budget.
    let mut highest = 0;
    let upper: usize = tokens.iter().map(|&token| {
        walk_user_pages(token, |frame| highest = highest.max(frame))
    }).fold(0, usize::saturating_add);
    let words = highest as usize / PAGE_SIZE / 64 + 1;
    if words <= upper {
        let mut seen = Vec::<u64>::new();
        if seen.try_reserve_exact(words).is_ok() {
            seen.resize(words, 0);
            let mut duplicates = 0;
            let mut total = 0;
            for &token in tokens {
                total += walk_user_pages(token, |frame| {
                    if super::frame_bitmap::duplicate(&mut seen, frame / PAGE_SIZE as u64) {
                        duplicates += 1;
                    }
                });
            }
            return total - duplicates;
        }
    }
    let mut frames = alloc::vec::Vec::new();
    if frames.try_reserve_exact(upper).is_err() { return upper; }
    let mut total = 0;
    for &token in tokens {
        total += walk_user_pages(token, |frame| {
            if frames.len() < frames.capacity() { frames.push(frame); }
        });
    }
    let untracked = total - frames.len();
    frames.sort_unstable();
    frames.dedup();
    untracked + frames.len()
}

/// Number of distinct candidate frames already mapped by this cgroup.
/// The input is sorted and contains one frame per distinct file page.
pub fn resident_candidates(tokens: &[super::VmSpaceToken], candidates: &[u64]) -> usize {
    let mut seen = Vec::new();
    if seen.try_reserve_exact(candidates.len()).is_err() { return 0; }
    seen.resize(candidates.len(), false);
    for &token in tokens {
        walk_user_pages(token, |frame| {
            if let Ok(i) = candidates.binary_search(&frame) { seen[i] = true; }
        });
    }
    seen.into_iter().filter(|&hit| hit).count()
}

fn walk_user_pages(token: super::VmSpaceToken, mut visit: impl FnMut(u64)) -> usize {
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
    let pml4 = unsafe { &*(phys_to_virt(pml4_phys) as *const [u64; 512]) };
    for &pml4_e in &pml4[0..256] {
        if (pml4_e & PTE_PRESENT) == 0 {
            continue;
        }
        let pdpt_phys = pml4_e & PTE_ADDR_MASK;
        if pdpt_phys == 0 {
            continue;
        }
        let pdpt = unsafe { &*(phys_to_virt(pdpt_phys) as *const [u64; 512]) };
        for &pdpt_e in pdpt.iter() {
            if (pdpt_e & PTE_PRESENT) == 0 {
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
            let pd = unsafe { &*(phys_to_virt(pd_phys) as *const [u64; 512]) };
            for &pd_e in pd.iter() {
                if (pd_e & PTE_PRESENT) == 0 {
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
                let pt = unsafe { &*(phys_to_virt(pt_phys) as *const [u64; 512]) };
                super::service_pending_tlb_shootdown();
                for &pt_e in pt.iter() {
                    if (pt_e & (PTE_PRESENT | PTE_PROT_NONE)) != 0 {
                        pages += 1;
                        let frame = pt_e & PTE_ADDR_MASK;
                        if frame != 0 { visit(frame); }
                    }
                }
            }
        }
    }
    pages
}

/// Snapshots contiguous Lower-Half user virtual memory mappings `(start, end, read, write, exec)`
/// for `/proc/<pid>/maps` (capped at 2048 merged ranges for heavy dynamic binaries like libxul.so).
pub fn snapshot_user_vma_ranges(
    token: super::VmSpaceToken,
) -> alloc::vec::Vec<(u64, u64, bool, bool, bool)> {
    const MAX_RANGES: usize = 2048;
    const PTE_WRITABLE: u64 = 1 << 1;
    const PTE_NX: u64 = 1 << 63;
    let mut ranges: alloc::vec::Vec<(u64, u64, bool, bool, bool)> = alloc::vec::Vec::new();
    let spaces = PROCESS_VM_SPACES.lock();
    if !spaces.iter().any(|space| token.matches(space)) {
        return ranges;
    }
    let _pages = COW_PAGE_LOCK.lock();
    let pml4_phys = token.phys_addr();
    if pml4_phys == 0 || pml4_phys == master_kernel_cr3() {
        return ranges;
    }
    let pml4 = unsafe { &*(phys_to_virt(pml4_phys) as *const [u64; 512]) };
    for (p4_i, &pml4_e) in pml4[0..256].iter().enumerate() {
        if (pml4_e & PTE_PRESENT) == 0 {
            continue;
        }
        let pdpt_phys = pml4_e & PTE_ADDR_MASK;
        if pdpt_phys == 0 {
            continue;
        }
        let pdpt = unsafe { &*(phys_to_virt(pdpt_phys) as *const [u64; 512]) };
        for (p3_i, &pdpt_e) in pdpt.iter().enumerate() {
            if (pdpt_e & PTE_PRESENT) == 0 || (pdpt_e & (1 << 7)) != 0 {
                continue;
            }
            let pd_phys = pdpt_e & PTE_ADDR_MASK;
            if pd_phys == 0 {
                continue;
            }
            let pd = unsafe { &*(phys_to_virt(pd_phys) as *const [u64; 512]) };
            for (p2_i, &pd_e) in pd.iter().enumerate() {
                if (pd_e & PTE_PRESENT) == 0 || (pd_e & (1 << 7)) != 0 {
                    continue;
                }
                let pt_phys = pd_e & PTE_ADDR_MASK;
                if pt_phys == 0 {
                    continue;
                }
                let pt = unsafe { &*(phys_to_virt(pt_phys) as *const [u64; 512]) };
                for (p1_i, &pt_e) in pt.iter().enumerate() {
                    if (pt_e & (PTE_PRESENT | PTE_PROT_NONE)) == 0 {
                        continue;
                    }
                    let vaddr = ((p4_i as u64) << 39)
                        | ((p3_i as u64) << 30)
                        | ((p2_i as u64) << 21)
                        | ((p1_i as u64) << 12);
                    let prot_none = (pt_e & PTE_PROT_NONE) != 0 && (pt_e & PTE_PRESENT) == 0;
                    let r = !prot_none;
                    let w = !prot_none && ((pt_e & (PTE_WRITABLE | PTE_COW)) != 0);
                    let x = !prot_none && ((pt_e & PTE_NX) == 0);
                    let end = vaddr + 4096;
                    if let Some(last) = ranges.last_mut() {
                        if last.1 == vaddr && last.2 == r && last.3 == w && last.4 == x {
                            last.1 = end;
                            continue;
                        }
                    }
                    if ranges.len() >= MAX_RANGES {
                        return ranges;
                    }
                    ranges.push((vaddr, end, r, w, x));
                }
            }
        }
    }
    ranges
}
