//! Virtual Memory Space & User Space Isolation (`ostd::mm::vm_space`).
//!
//! Manages Lower-Half User Space (`0x0000_0000_0000_0000..0x0000_7FFF_FFFF_FFFF`)
//! for isolated Ring 3 processes, implementing Zero-Copy VMO mappings (`sys_mmap`),
//! dynamic Heap expansion (`sys_brk`), memory unmapping (`sys_munmap`), memory protection (`sys_mprotect`),
//! process duplication (`clone_user_vm_space` for `sys_fork`), and teardown (`destroy_process_vm_space`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use super::{
    frame::allocate_frame,
    phys_to_virt, PhysAddr, VirtAddr, PAGE_SIZE,
};
use crate::sync::SpinLock;

pub mod brk;
pub mod cloning;
pub mod cow_fault;
pub mod mapping;
pub mod mmio;
mod page_table;
pub mod remap;
mod frame_bitmap;
pub mod shared_map;
pub mod tlb;
pub mod uaccess;
mod wx_policy;

pub use brk::*;
pub use cloning::*;
pub use cow_fault::*;
pub use mapping::*;
pub use remap::*;
pub use shared_map::*;
pub use tlb::*;
pub use uaccess::*;

/// Services a pending shootdown while a syscall is waiting with interrupts masked.
pub fn service_pending_tlb_shootdown() {
    // Contention loops also run before the AP has a kernel GS base.
    if crate::scheduler::is_boot_complete() {
        tlb::on_tlb_shootdown_ipi();
    }
}
pub(crate) use mmio::map_kernel_mmio;

pub const USER_SPACE_LOW_BASE: VirtAddr = 0x0000_0000_0040_0000;
pub const USER_STACK_MIN_VADDR: VirtAddr = 0x0000_0000_0060_0000;
pub const USER_STACK_DEFAULT_BASE: VirtAddr = 0x0000_0000_0080_0000;
pub const USER_STACK_TOP_VADDR: VirtAddr = USER_STACK_DEFAULT_BASE + 4 * (PAGE_SIZE as u64);

pub(crate) const PTE_DIRTY: u64 = 1 << 6;
pub(crate) const PTE_PRESENT: u64 = 1 << 0;
pub(crate) const PTE_COW: u64 = 1 << 9;
/// Shared Page Cache `MAP_SHARED` software PTE flag (x86_64 available bit 10).
pub(crate) const PTE_SHARED: u64 = 1 << 10;
/// MMIO / physical framebuffer software PTE flag (bit 53; never freed to `FrameAllocator`).
pub(crate) const PTE_MMIO: u64 = 1 << 53;
/// `PROT_NONE` software PTE flag (bit 54; bit 10 is already `PTE_SHARED`). Paired with
/// `PTE_PRESENT = 0` so hardware traps all accesses while retaining the backing frame.
pub(crate) const PTE_PROT_NONE: u64 = 1 << 54;

pub const USER_HEAP_BASE_VADDR: VirtAddr = 0x0000_0000_0200_0000;
pub const USER_HEAP_MAX_VADDR: VirtAddr = 0x0000_0000_4000_0000;
pub const USER_MMAP_BASE_VADDR: VirtAddr = 0x0000_0000_4000_0000;
pub const USER_SPACE_MAX_VADDR: VirtAddr = 0x0000_7FFF_FFFF_FFFF;
pub(crate) const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Physical address of the master Kernel `PML4` root captured at boot (`ostd::mm::init`).
pub(crate) static MASTER_KERNEL_PML4: AtomicU64 = AtomicU64::new(0);

/// Tracked virtual memory region mapped in Lower-Half User Space for a process `PML4`.
#[derive(Debug, Clone, Copy)]
pub struct UserVmRegion {
    pub start_vaddr: VirtAddr,
    pub size_bytes: usize,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct MappedVmoCacheEntry {
    pub(crate) phys_addr: PhysAddr,
    pub(crate) aligned_size: usize,
    pub(crate) writable: bool,
    pub(crate) user_vaddr: VirtAddr,
}

/// Per-process Virtual Memory Space descriptor indexed by its hardware `CR3` (`PML4` physical frame).
pub(crate) struct ProcessVmSpace {
    pub(crate) pml4_phys: PhysAddr,
    generation: u64,
    pub regions: Vec<UserVmRegion>,
    pub(crate) vmo_cache: Vec<MappedVmoCacheEntry>,
    membarrier_registrations: u32,
    pub brk_base: VirtAddr,
    pub current_brk: VirtAddr,
    pub mapped_brk_end: VirtAddr,
    pub next_mmap_vaddr: VirtAddr,
}

impl ProcessVmSpace {
    pub(crate) fn new(pml4_phys: PhysAddr) -> Self {
        Self {
            pml4_phys,
            generation: NEXT_VM_GENERATION.fetch_add(1, Ordering::Relaxed),
            regions: Vec::new(),
            vmo_cache: Vec::new(),
            membarrier_registrations: 0,
            brk_base: USER_HEAP_BASE_VADDR,
            current_brk: USER_HEAP_BASE_VADDR,
            mapped_brk_end: USER_HEAP_BASE_VADDR,
            next_mmap_vaddr: USER_MMAP_BASE_VADDR,
        }
    }

    pub(crate) fn overlaps_any_region(&self, start_vaddr: VirtAddr, size_bytes: usize) -> bool {
        let end_vaddr = start_vaddr.saturating_add(size_bytes as u64);
        let idx = self
            .regions
            .partition_point(|r| r.start_vaddr.saturating_add(r.size_bytes as u64) <= start_vaddr);
        self.regions
            .get(idx)
            .is_some_and(|r| r.start_vaddr < end_vaddr)
    }

    pub(crate) fn find_region_covering(&self, page_vaddr: VirtAddr) -> Option<UserVmRegion> {
        let idx = self
            .regions
            .partition_point(|r| r.start_vaddr.saturating_add(r.size_bytes as u64) <= page_vaddr);
        self.regions
            .get(idx)
            .copied()
            .filter(|r| page_vaddr >= r.start_vaddr)
    }

    pub(crate) fn upsert_region(
        &mut self,
        start_vaddr: VirtAddr,
        size_bytes: usize,
        readable: bool,
        writable: bool,
        executable: bool,
    ) {
        if size_bytes == 0 {
            return;
        }
        self.unmap_regions(start_vaddr, size_bytes);
        let mut pos = self
            .regions
            .partition_point(|r| r.start_vaddr < start_vaddr);
        let mut start = start_vaddr;
        let mut end = start_vaddr.saturating_add(size_bytes as u64);
        if pos > 0 {
            let prev = self.regions[pos - 1];
            if prev.start_vaddr.saturating_add(prev.size_bytes as u64) == start
                && prev.readable == readable
                && prev.writable == writable
                && prev.executable == executable
            {
                start = prev.start_vaddr;
                self.regions.remove(pos - 1);
                pos -= 1;
            }
        }
        if pos < self.regions.len() {
            let next = self.regions[pos];
            if end == next.start_vaddr
                && next.readable == readable
                && next.writable == writable
                && next.executable == executable
            {
                end = next.start_vaddr.saturating_add(next.size_bytes as u64);
                self.regions.remove(pos);
            }
        }
        self.regions.insert(
            pos,
            UserVmRegion {
                start_vaddr: start,
                size_bytes: (end - start) as usize,
                readable,
                writable,
                executable,
            },
        );
    }

    pub(crate) fn unmap_regions(&mut self, start_vaddr: VirtAddr, size_bytes: usize) {
        let end_vaddr = start_vaddr.saturating_add(size_bytes as u64);
        let mut right = None;
        self.regions.retain_mut(|region| {
            let end = region.start_vaddr + region.size_bytes as u64;
            if end <= start_vaddr || region.start_vaddr >= end_vaddr {
                return true;
            }
            if end > end_vaddr {
                right = Some(UserVmRegion {
                    start_vaddr: end_vaddr,
                    size_bytes: (end - end_vaddr) as usize,
                    ..*region
                });
            }
            if region.start_vaddr >= start_vaddr {
                return false;
            }
            region.size_bytes = (start_vaddr - region.start_vaddr) as usize;
            true
        });
        if let Some(tail) = right {
            let pos = self
                .regions
                .partition_point(|r| r.start_vaddr < tail.start_vaddr);
            self.regions.insert(pos, tail);
        }
        self.vmo_cache.retain(|v| {
            let v_end = v.user_vaddr.saturating_add(v.aligned_size as u64);
            v_end <= start_vaddr || v.user_vaddr >= end_vaddr
        });
    }

    /// Finds the lowest free virtual gap `[base, base + aligned_size)` in `USER_MMAP_BASE_VADDR..USER_SPACE_MAX_VADDR`
    /// in a single O(N) scan over sorted `regions`, reusing gaps freed by `munmap`.
    pub(crate) fn find_free_mmap_gap(&mut self, aligned_size: usize) -> Result<VirtAddr, &'static str> {
        let size_u64 = aligned_size as u64;
        if size_u64 == 0 {
            return Err("Tamano virtual cero en find_free_mmap_gap");
        }
        let mut candidate = USER_MMAP_BASE_VADDR;
        let start_idx = self
            .regions
            .partition_point(|r| r.start_vaddr.saturating_add(r.size_bytes as u64) <= candidate);
        for r in &self.regions[start_idx..] {
            let end = candidate
                .checked_add(size_u64)
                .filter(|&e| e <= USER_SPACE_MAX_VADDR)
                .ok_or("Sin hueco virtual libre en espacio mmap")?;
            if r.start_vaddr >= end {
                self.next_mmap_vaddr = end;
                return Ok(candidate);
            }
            let r_end = r.start_vaddr.saturating_add(r.size_bytes as u64);
            if r_end > candidate {
                let aligned_next =
                    (r_end.saturating_add((PAGE_SIZE as u64) - 1)) & !((PAGE_SIZE as u64) - 1);
                if aligned_next <= candidate {
                    return Err("Overflow buscando hueco virtual mmap");
                }
                candidate = aligned_next;
            }
        }
        let end = candidate
            .checked_add(size_u64)
            .filter(|&e| e <= USER_SPACE_MAX_VADDR)
            .ok_or("Sin hueco virtual libre en espacio mmap")?;
        self.next_mmap_vaddr = end;
        Ok(candidate)
    }
}

static NEXT_VM_GENERATION: AtomicU64 = AtomicU64::new(1);
pub(crate) static PROCESS_VM_SPACES: SpinLock<Vec<ProcessVmSpace>> = SpinLock::new(Vec::new());
pub(crate) static COW_PAGE_LOCK: SpinLock<()> = SpinLock::new(());

/// Captures the bootloader's active Ring 0 `CR3` as the canonical `MASTER_KERNEL_PML4`.
pub(crate) fn init_kernel_vm_space() {
    let boot_cr3 = active_cr3();
    MASTER_KERNEL_PML4.store(boot_cr3, Ordering::Release);
    let mut spaces = PROCESS_VM_SPACES.lock();
    if !spaces.iter().any(|s| s.pml4_phys == boot_cr3) {
        spaces.push(ProcessVmSpace::new(boot_cr3));
    }
}

/// Propagates a Higher-Half PML4 entry (`256..512`) from `MASTER_KERNEL_PML4` to all registered spaces.
pub(super) fn sync_higher_half_pml4_entry(pml4_idx: usize, entry: u64) {
    if !(256..512).contains(&pml4_idx) {
        return;
    }
    let master = master_kernel_cr3();
    let spaces = PROCESS_VM_SPACES.lock();
    for space in spaces.iter() {
        if space.pml4_phys == 0 || space.pml4_phys == master {
            continue;
        }
        let ptr = phys_to_virt(space.pml4_phys) as *mut u64;
        // SAFETY: `space.pml4_phys` is a live registered 4 KiB PML4 frame in HHDM.
        unsafe {
            core::ptr::write_volatile(ptr.add(pml4_idx), entry);
        }
    }
}

/// Opaque verified handle to an allocated hardware `PML4` page-table root (`ProcessVmSpace`).
/// Cannot be forged from arbitrary physical integers outside `ostd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmSpaceToken {
    pml4_phys: PhysAddr,
    generation: u64,
}

impl VmSpaceToken {
    #[inline]
    pub(crate) fn for_registered_cr3(pml4_phys: PhysAddr) -> Self {
        Self::from_registry(&PROCESS_VM_SPACES.lock(), pml4_phys)
    }

    pub(crate) fn from_registry(spaces: &[ProcessVmSpace], pml4_phys: PhysAddr) -> Self {
        spaces.iter()
            .find(|space| space.pml4_phys == pml4_phys)
            .map_or(Self::null(), |space| Self {
                pml4_phys,
                generation: space.generation,
            })
    }

    pub(crate) fn registered_phys(self) -> Option<PhysAddr> {
        PROCESS_VM_SPACES
            .lock()
            .iter()
            .find(|space| self.matches(space))
            .map(|space| space.pml4_phys)
    }

    pub(super) fn matches(self, space: &ProcessVmSpace) -> bool {
        self.pml4_phys == space.pml4_phys && self.generation == space.generation
    }

    #[inline]
    pub const fn null() -> Self {
        Self { pml4_phys: 0, generation: 0 }
    }

    #[inline]
    pub const fn phys_addr(&self) -> PhysAddr {
        self.pml4_phys
    }
}

/// Returns the physical address of the master Ring 0 `PML4` page table.
#[inline]
pub fn master_kernel_cr3() -> PhysAddr {
    let master = MASTER_KERNEL_PML4.load(Ordering::Acquire);
    if master != 0 { master } else { active_cr3() }
}

/// Returns a verified `VmSpaceToken` bound to `MASTER_KERNEL_PML4`.
#[inline]
pub fn master_kernel_vm_token() -> VmSpaceToken {
    VmSpaceToken::for_registered_cr3(master_kernel_cr3())
}

/// Returns a verified `VmSpaceToken` representing the currently loaded `CR3`.
#[inline]
pub fn active_vm_space_token() -> VmSpaceToken {
    VmSpaceToken::for_registered_cr3(active_cr3())
}

/// Reads the physical `PML4` root address (`4 KiB` aligned) currently loaded in hardware `CR3`.
#[inline]
pub fn active_cr3() -> PhysAddr {
    let cr3: u64;
    // SAFETY: Reading control register `CR3` in Ring 0 has no side effects.
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
    }
    cr3 & PTE_ADDR_MASK
}

static CPU_VM_ROOTS: [AtomicU64; crate::scheduler::MAX_CPUS] =
    [const { AtomicU64::new(0) }; crate::scheduler::MAX_CPUS];

fn load_cr3(target: PhysAddr) {
    // SAFETY: The caller supplies the registered root or the bootloader's kernel root.
    // The write serializes page walks and flushes non-global translations (PCID is unused).
    unsafe {
        core::arch::asm!("mov cr3, {}", in(reg) target, options(nostack, preserves_flags));
    }
}

pub(crate) fn reload_active_cr3() {
    load_cr3(active_cr3());
}

pub(crate) fn init_ap_cr3() {
    // AP boot has not initialized kernel GS yet.
    load_cr3(master_kernel_cr3());
}

pub(super) fn install_cpu_root(target: PhysAddr) {
    crate::arch::without_interrupts(|| {
        let cpu = crate::arch::current_cpu_index();
        // Cover both the retiring and incoming root until MOV CR3 has flushed
        // the old translations. Never let the reaper free the active tree.
        CPU_VM_ROOTS[cpu].store(u64::MAX, Ordering::SeqCst);
        load_cr3(target);
        CPU_VM_ROOTS[cpu].store(target, Ordering::SeqCst);
    });
}

/// Lock-free CR3 switch used inside timer ISRs (`L0-13`) with `SeqCst` CPU root visibility.
pub(crate) fn switch_cr3_irq_safe(target: PhysAddr) {
    if target == 0 {
        return;
    }
    install_cpu_root(target);
}

pub(crate) fn switch_cr3(target: PhysAddr) {
    if target == master_kernel_cr3() {
        install_cpu_root(target);
        cloning::drain_deferred_vm_destroys();
        return;
    }
    {
        let spaces = PROCESS_VM_SPACES.lock();
        assert!(
            spaces.iter().any(|space| space.pml4_phys == target),
            "CR3 no registrado"
        );
        install_cpu_root(target);
    }
    cloning::drain_deferred_vm_destroys();
}

/// Switches to a live address-space generation issued by OSTD.
pub fn switch_to_vm_space(token: &VmSpaceToken) {
    {
        let spaces = PROCESS_VM_SPACES.lock();
        assert!(
            spaces.iter().any(|space| token.matches(space)),
            "switch_to_vm_space: token VM vencido"
        );
        install_cpu_root(token.pml4_phys);
    }
    cloning::drain_deferred_vm_destroys();
}

/// Snapshots CPUs currently running `target_cr3` via `SeqCst` `CPU_VM_ROOTS` visibility.
pub(crate) fn remote_cpus_for_cr3(target_cr3: PhysAddr, self_cpu: usize) -> Option<u64> {
    if target_cr3 == 0 || target_cr3 == master_kernel_cr3() {
        return None;
    }
    Some(
        (0..CPU_VM_ROOTS.len())
            .filter(|&cpu| cpu != self_cpu && cpu_has_vm_root(cpu, target_cr3))
            .fold(0u64, |mask, cpu| mask | (1 << cpu)),
    )
}

pub(super) fn cpu_has_vm_root(cpu: usize, root: PhysAddr) -> bool {
    let active = CPU_VM_ROOTS[cpu].load(Ordering::SeqCst);
    active == root || active == u64::MAX
}

pub(super) fn is_loaded_on_cpu(root: PhysAddr) -> bool {
    (0..CPU_VM_ROOTS.len()).any(|cpu| cpu_has_vm_root(cpu, root))
}

/// Allocates an isolated Ring 3 `PML4` and wraps it in an opaque verified `VmSpaceToken`.
pub fn create_process_vm_space() -> Result<VmSpaceToken, &'static str> {
    create_process_pml4().map(VmSpaceToken::for_registered_cr3)
}

/// Internal `PML4` allocator for `ostd` primitives.
pub(crate) fn create_process_pml4() -> Result<PhysAddr, &'static str> {
    let new_pml4_phys =
        allocate_frame().ok_or("Sin marcos fisicos para crear directorio raiz PML4 de proceso")?;
    let master_pml4_phys = master_kernel_cr3();

    let new_pml4_ptr = phys_to_virt(new_pml4_phys) as *mut u64;
    let master_pml4_ptr = phys_to_virt(master_pml4_phys) as *const u64;

    // Clear Lower-Half user entries (0..256) before acquiring `PROCESS_VM_SPACES`.
    // SAFETY: `new_pml4_ptr` points to a freshly allocated 4 KiB frame (`512 * u64`) in HHDM.
    unsafe {
        core::ptr::write_bytes(new_pml4_ptr, 0, 256);
    }

    // Copy Higher-Half kernel entries (256..512) under `PROCESS_VM_SPACES` so concurrent
    // `mmio::map_kernel_range` Higher-Half PML4 propagations cannot miss the newly created space.
    let _mmio = mmio::MMIO_MAP_LOCK.lock();
    let mut spaces = PROCESS_VM_SPACES.lock();
    // SAFETY: `master_pml4_ptr` points to the live master kernel PML4 in HHDM.
    unsafe {
        core::ptr::copy_nonoverlapping(master_pml4_ptr.add(256), new_pml4_ptr.add(256), 256);
    }
    if let Some(existing) = spaces.iter_mut().find(|s| s.pml4_phys == new_pml4_phys) {
        *existing = ProcessVmSpace::new(new_pml4_phys);
    } else {
        spaces.push(ProcessVmSpace::new(new_pml4_phys));
    }

    Ok(new_pml4_phys)
}

pub(crate) fn with_active_vm_space<R>(f: impl FnOnce(&mut ProcessVmSpace) -> R) -> R {
    let cr3 = active_cr3();
    let mut spaces = PROCESS_VM_SPACES.lock();
    if let Some(idx) = spaces.iter().position(|s| s.pml4_phys == cr3) {
        f(&mut spaces[idx])
    } else {
        spaces.push(ProcessVmSpace::new(cr3));
        let last = spaces.len() - 1;
        f(&mut spaces[last])
    }
}

/// Returns `true` if `vaddr` falls inside a registered `UserVmRegion` (including lazy `PROT_NONE`).
pub(crate) fn is_addr_in_user_region(vaddr: VirtAddr) -> bool {
    if vaddr < USER_SPACE_LOW_BASE || vaddr >= USER_SPACE_MAX_VADDR {
        return false;
    }
    with_active_vm_space(|space| space.find_region_covering(vaddr).is_some())
}

/// Registers or updates a Lower-Half User Space virtual memory range in the active `CR3` `ProcessVmSpace`.
pub(crate) fn register_user_region(
    start_vaddr: VirtAddr,
    size_bytes: usize,
    readable: bool,
    writable: bool,
    executable: bool,
) {
    with_active_vm_space(|space| {
        space.upsert_region(start_vaddr, size_bytes, readable, writable, executable);
    });
}
