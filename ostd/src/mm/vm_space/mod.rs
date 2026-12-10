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

pub mod cloning;
pub mod cow_fault;
pub mod mapping;
mod page_table;
pub mod mmio;
pub mod shared_map;
pub mod tlb;

pub use cloning::*;
pub use cow_fault::*;
pub use mapping::*;

/// Services a pending shootdown while a syscall is waiting with interrupts masked.
pub fn service_pending_tlb_shootdown() {
    tlb::on_tlb_shootdown_ipi();
}
pub(crate) use mmio::map_kernel_mmio;
pub use shared_map::*;
pub use tlb::*;

pub const USER_SPACE_LOW_BASE: VirtAddr = 0x0000_0000_0040_0000;

/// Lowest virtual address allowed for demand-growth user stack (`2 MiB` stack arena below `0x0080_4000`).
pub const USER_STACK_MIN_VADDR: VirtAddr = 0x0000_0000_0060_0000;

/// Canonical Lower-Half User Space default stack base (`0x0080_0000`).
pub const USER_STACK_DEFAULT_BASE: VirtAddr = 0x0000_0000_0080_0000;

/// Top of initial Ring 3 user stack (`0x0080_4000`).
pub const USER_STACK_TOP_VADDR: VirtAddr = USER_STACK_DEFAULT_BASE + 4 * (PAGE_SIZE as u64);

/// Hardware Dirty bit (`1 << 6`) set by x86_64 CPU upon writes to leaf PTEs.
pub(crate) const PTE_DIRTY: u64 = 1 << 6;

/// Hardware Present bit (`1 << 0`).
pub(crate) const PTE_PRESENT: u64 = 1 << 0;

/// Copy-on-Write software PTE flag stored in x86_64 available bit 9.
pub(crate) const PTE_COW: u64 = 1 << 9;

/// Shared Page Cache `MAP_SHARED` software PTE flag stored in x86_64 available bit 10.
/// Preserved writable across `fork()` without downgrading to `PTE_COW`.
pub(crate) const PTE_SHARED: u64 = 1 << 10;
/// MMIO / physical framebuffer software PTE flag stored in x86_64 available bit 53.
/// Never allocated from or returned to `frame::deallocate_frame`.
pub(crate) const PTE_MMIO: u64 = 1 << 53;
pub use shared_map::map_fb_mmio_to_user;

/// Canonical Lower-Half User Space dynamic Heap base for `sys_brk` (`0x0200_0000`).
pub const USER_HEAP_BASE_VADDR: VirtAddr = 0x0000_0000_0200_0000;

/// Maximum Lower-Half User Space dynamic Heap ceiling (`0x4000_0000`, ~992 MiB dynamic brk arena).
pub const USER_HEAP_MAX_VADDR: VirtAddr = 0x0000_0000_4000_0000;

/// Canonical Lower-Half User Space base for `sys_mmap` Zero-Copy VMO mappings (`0x4000_0000`).
pub const USER_MMAP_BASE_VADDR: VirtAddr = 0x0000_0000_4000_0000;

/// Upper bound of canonical Lower-Half User Space (`0x0000_7FFF_FFFF_FFFF`).
pub const USER_SPACE_MAX_VADDR: VirtAddr = 0x0000_7FFF_FFFF_FFFF;

pub(crate) const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Physical address of the master Kernel `PML4` root captured at boot (`ostd::mm::init`).
pub(crate) static MASTER_KERNEL_PML4: AtomicU64 = AtomicU64::new(0);

/// Tracked virtual memory region mapped in Lower-Half User Space for a process `PML4`.
#[derive(Debug, Clone, Copy)]
pub struct UserVmRegion {
    pub start_vaddr: VirtAddr,
    pub size_bytes: usize,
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
///
/// Isolates Lower-Half (`0..256`) `UserVmRegion` bounds, `sys_brk` heap cursors (`0x0200_0000+`),
/// and `sys_mmap` VMO cursors (`0x1000_0000+`) so every process owns an independent address space.
pub(crate) struct ProcessVmSpace {
    pub(crate) pml4_phys: PhysAddr,
    generation: u64,
    pub(crate) touched_cpus: u64,
    pub regions: Vec<UserVmRegion>,
    pub(crate) vmo_cache: Vec<MappedVmoCacheEntry>,
    pub current_brk: VirtAddr,
    pub mapped_brk_end: VirtAddr,
    pub next_mmap_vaddr: VirtAddr,
}

impl ProcessVmSpace {
    pub(crate) fn new(pml4_phys: PhysAddr) -> Self {
        Self {
            pml4_phys,
            generation: NEXT_VM_GENERATION.fetch_add(1, Ordering::Relaxed),
            touched_cpus: 0,
            regions: Vec::new(),
            vmo_cache: Vec::new(),
            current_brk: USER_HEAP_BASE_VADDR,
            mapped_brk_end: USER_HEAP_BASE_VADDR,
            next_mmap_vaddr: USER_MMAP_BASE_VADDR,
        }
    }

    pub(crate) fn upsert_region(
        &mut self,
        start_vaddr: VirtAddr,
        size_bytes: usize,
        writable: bool,
        executable: bool,
    ) {
        self.unmap_regions(start_vaddr, size_bytes);
        self.regions.push(UserVmRegion {
            start_vaddr,
            size_bytes,
            writable,
            executable,
        });
    }

    pub(crate) fn unmap_regions(&mut self, start_vaddr: VirtAddr, size_bytes: usize) {
        let end_vaddr = start_vaddr.saturating_add(size_bytes as u64);
        let mut right = None;
        self.regions.retain_mut(|region| {
            let end = region.start_vaddr + region.size_bytes as u64;
            if end <= start_vaddr || region.start_vaddr >= end_vaddr { return true; }
            if end > end_vaddr {
                right = Some(UserVmRegion { start_vaddr: end_vaddr, size_bytes: (end - end_vaddr) as usize, ..*region });
            }
            if region.start_vaddr >= start_vaddr { return false; }
            region.size_bytes = (start_vaddr - region.start_vaddr) as usize;
            true
        });
        self.regions.extend(right);
        self.vmo_cache.retain(|v| {
            let v_end = v.user_vaddr.saturating_add(v.aligned_size as u64);
            v_end <= start_vaddr || v.user_vaddr >= end_vaddr
        });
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
        PROCESS_VM_SPACES.lock().iter().find(|space| space.pml4_phys == pml4_phys)
            .map_or(Self::null(), |space| Self { pml4_phys, generation: space.generation })
    }

    pub(crate) fn registered_phys(self) -> Option<PhysAddr> {
        PROCESS_VM_SPACES.lock().iter().find(|space| self.matches(space))
            .map(|space| space.pml4_phys)
    }

    fn matches(self, space: &ProcessVmSpace) -> bool {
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
    if master != 0 {
        master
    } else {
        active_cr3()
    }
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
    unsafe { core::arch::asm!("mov cr3, {}", in(reg) target, options(nostack, preserves_flags)); }
}

pub(crate) fn reload_active_cr3() {
    load_cr3(active_cr3());
}

pub(crate) fn init_ap_cr3() {
    // AP boot has not initialized kernel GS yet.
    load_cr3(master_kernel_cr3());
}

fn install_cpu_root(target: PhysAddr) {
    load_cr3(target);
    CPU_VM_ROOTS[crate::arch::current_cpu_index()].store(target, Ordering::Release);
}

pub(crate) fn switch_cr3(target: PhysAddr) {
    if target == master_kernel_cr3() {
        install_cpu_root(target);
        return;
    }
    let cpu_bit = 1u64 << crate::arch::current_cpu_index();
    let mut spaces = PROCESS_VM_SPACES.lock();
    let space = spaces
        .iter_mut()
        .find(|space| space.pml4_phys == target)
        .expect("CR3 no registrado");
    space.touched_cpus |= cpu_bit;
    install_cpu_root(target);
}

/// Switches to a live address-space generation issued by OSTD.
pub fn switch_to_vm_space(token: &VmSpaceToken) {
    let cpu_bit = 1u64 << crate::arch::current_cpu_index();
    let mut spaces = PROCESS_VM_SPACES.lock();
    let space = spaces
        .iter_mut()
        .find(|space| token.matches(space))
        .expect("switch_to_vm_space: token VM vencido");
    space.touched_cpus |= cpu_bit;
    install_cpu_root(token.pml4_phys);
}

/// Snapshots CPUs currently running the target user root under the same lock used to load it.
/// If a CPU enters after the snapshot, the lock's Release/Acquire pair publishes the updated PTEs
/// before its serializing CR3 write. User PTEs are non-global, so switching away flushes them too.
pub(crate) fn remote_cpus_for_cr3(target_cr3: PhysAddr, self_cpu: usize) -> Option<u64> {
    if target_cr3 == 0 || target_cr3 == master_kernel_cr3() {
        return None;
    }
    let spaces = PROCESS_VM_SPACES.lock();
    let space = spaces.iter().find(|s| s.pml4_phys == target_cr3)?;
    Some((0..CPU_VM_ROOTS.len())
        .filter(|&cpu| cpu != self_cpu && space.touched_cpus & (1 << cpu) != 0
            && cpu_has_vm_root(cpu, target_cr3))
        .fold(0u64, |mask, cpu| mask | (1 << cpu)))
}

pub(super) fn cpu_has_vm_root(cpu: usize, root: PhysAddr) -> bool {
    CPU_VM_ROOTS[cpu].load(Ordering::Acquire) == root
}

fn is_loaded_on_cpu(root: PhysAddr) -> bool {
    CPU_VM_ROOTS.iter().any(|active| active.load(Ordering::Acquire) == root)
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

    // SAFETY: `new_pml4_ptr` points to a freshly allocated 4 KiB frame (`512 * u64`) in HHDM,
    // and `master_pml4_ptr` points to the active 4 KiB master kernel PML4 in HHDM.
    unsafe {
        // 1. Explicitly clear Lower-Half user entries (0..256) for strict Ring 3 isolation
        core::ptr::write_bytes(new_pml4_ptr, 0, 256);
        // 2. Share Higher-Half kernel entries (256..512) from the master kernel PML4
        core::ptr::copy_nonoverlapping(master_pml4_ptr.add(256), new_pml4_ptr.add(256), 256);
    }

    let mut spaces = PROCESS_VM_SPACES.lock();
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

/// Registers or updates a Lower-Half User Space virtual memory range in the active `CR3` `ProcessVmSpace`.
pub fn register_user_region(
    start_vaddr: VirtAddr,
    size_bytes: usize,
    writable: bool,
    executable: bool,
) {
    with_active_vm_space(|space| {
        space.upsert_region(start_vaddr, size_bytes, writable, executable);
    });
}

/// Validates whether `[user_vaddr, user_vaddr + len)` lies entirely within a mapped Lower-Half
/// User Space region (ELF segments, User Stack, Heap, or `mmap` VMO regions) of the active `CR3`.
pub fn validate_user_buffer(
    user_vaddr: VirtAddr,
    len: usize,
    require_write: bool,
) -> Result<(), &'static str> {
    if len == 0 {
        return Ok(());
    }
    let end = user_vaddr
        .checked_add(len as u64)
        .ok_or("Overflow en rango de direccion de usuario")?;

    if user_vaddr < USER_SPACE_LOW_BASE || end > USER_SPACE_MAX_VADDR {
        return Err("Direccion fuera del espacio Lower-Half de usuario");
    }

    with_active_vm_space(|space| {
        let mut cursor = user_vaddr;
        while cursor < end {
            let reg = space.regions.iter().find(|r| cursor >= r.start_vaddr
                && cursor < r.start_vaddr + r.size_bytes as u64).ok_or("Pagina sin region")?;
            if require_write && !reg.writable { return Err("Pagina sin permiso de escritura"); }
            cursor = reg.start_vaddr + reg.size_bytes as u64;
        }
        Ok(())
    })
}

/// Safely reads bytes from any mapped Lower-Half User Space buffer into `dst`.
pub fn read_user_bytes(user_vaddr: VirtAddr, dst: &mut [u8]) -> Result<(), &'static str> {
    validate_user_buffer(user_vaddr, dst.len(), false)?;

    copy_user_pages(user_vaddr, dst.len(), false, |ptr, off, size| {
        for (i, byte) in dst[off..off + size].iter_mut().enumerate() {
            *byte = unsafe { core::ptr::read_volatile(ptr.add(i)) };
        }
    })
}

/// Safely writes bytes from `src` into a writable Lower-Half User Space buffer.
pub fn write_user_bytes(user_vaddr: VirtAddr, src: &[u8]) -> Result<(), &'static str> {
    validate_user_buffer(user_vaddr, src.len(), true)?;
    cow_fault::ensure_writable_user_range(user_vaddr, src.len())?;

    copy_user_pages(user_vaddr, src.len(), true, |ptr, off, size| {
        for (i, &byte) in src[off..off + size].iter().enumerate() {
            unsafe { core::ptr::write_volatile(ptr.add(i), byte); }
        }
    })
}



// Recheck the live PTE while holding the same lock as unmap/CoW. The frame
// cannot be retired or gain a different owner during this page-sized copy.
fn copy_user_pages(base: u64, len: usize, write: bool, mut copy: impl FnMut(*mut u8, usize, usize)) -> Result<(), &'static str> {
    let cr3 = active_cr3();
    let mut done = 0;
    while done < len {
        let addr = base + done as u64;
        let offset = addr as usize % PAGE_SIZE;
        let count = (PAGE_SIZE - offset).min(len - done);
        let _guard = COW_PAGE_LOCK.lock();
        let leaf = unsafe { cow_fault::lookup_user_leaf_pte_mut(cr3, addr) }.ok_or("Pagina ausente")?;
        let entry = unsafe { core::sync::atomic::AtomicU64::from_ptr(leaf) };
        let pte = entry.load(Ordering::Acquire);
        let required = if write { 7 } else { 5 }; // present, user, optionally writable
        if pte & required != required { return Err("Permisos de pagina de usuario insuficientes"); }
        entry.fetch_or(if write { 0x60 } else { 0x20 }, Ordering::Relaxed);
        copy((phys_to_virt(pte & PTE_ADDR_MASK) + offset as u64) as *mut u8, done, count);
        done += count;
    }
    Ok(())
}

/// Resets the logical `sys_brk` program break of the active `CR3` `ProcessVmSpace` back to
/// `USER_HEAP_BASE_VADDR` (`0x0200_0000`) when launching a fresh child process, while retaining
/// any already-mapped 4 KiB heap pages inside that `PML4` for zero-leak frame reuse.
pub fn reset_user_brk() {
    with_active_vm_space(|space| {
        space.current_brk = USER_HEAP_BASE_VADDR;
    });
}

/// Implements the Linux `sys_brk` (`12`) dynamic User Heap manager in the active `CR3`
/// `ProcessVmSpace` starting at `USER_HEAP_BASE_VADDR` (`0x0000_0000_0200_0000`):
/// - When `new_addr == 0`, returns the current program break (`0x0200_0000+`).
/// - When `new_addr > current_brk` (within `USER_HEAP_BASE_VADDR..=USER_HEAP_MAX_VADDR`),
///   dynamically maps any required 4 KiB pages with strict `W^X` (`PRESENT | WRITABLE | USER | NX`),
///   registers the region in this `ProcessVmSpace`, and returns the updated program break.
pub fn expand_user_brk(new_addr: VirtAddr) -> VirtAddr {
    let (current, mapped_end) =
        with_active_vm_space(|space| (space.current_brk, space.mapped_brk_end));
    if new_addr == 0 {
        return current;
    }
    if !(USER_HEAP_BASE_VADDR..=USER_HEAP_MAX_VADDR).contains(&new_addr) {
        return current;
    }

    if new_addr > mapped_end {
        let required_end = (new_addr + (PAGE_SIZE as u64) - 1) & !((PAGE_SIZE as u64) - 1);
        let delta_bytes = (required_end - mapped_end) as usize;
        if map_user_segment(mapped_end, delta_bytes, true, false).is_err() {
            return current;
        }
        let total_mapped = (required_end - USER_HEAP_BASE_VADDR) as usize;
        with_active_vm_space(|space| {
            space.mapped_brk_end = required_end;
            space.upsert_region(USER_HEAP_BASE_VADDR, total_mapped, true, false);
            space.current_brk = new_addr;
        });
    } else {
        with_active_vm_space(|space| {
            space.current_brk = new_addr;
        });
    }

    new_addr
}

/// Returns how many additional 4 KiB pages `expand_user_brk(new_addr)` will map.
pub fn brk_additional_pages(new_addr: VirtAddr) -> usize {
    if new_addr == 0 || !(USER_HEAP_BASE_VADDR..=USER_HEAP_MAX_VADDR).contains(&new_addr) {
        return 0;
    }
    let mapped_end = with_active_vm_space(|space| space.mapped_brk_end);
    if new_addr > mapped_end {
        let required_end = (new_addr + (PAGE_SIZE as u64) - 1) & !((PAGE_SIZE as u64) - 1);
        ((required_end - mapped_end) as usize) / PAGE_SIZE
    } else {
        0
    }
}


/// Walks the active 4-level `CR3` page tables to resolve the physical address backing `user_vaddr`.
pub fn resolve_user_phys_addr(user_vaddr: VirtAddr, require_writable: bool) -> Option<PhysAddr> {
    const PTE_PRESENT: u64 = 1 << 0;
    const PTE_WRITABLE: u64 = 1 << 1;
    const PTE_USER: u64 = 1 << 2;
    const PTE_HUGE: u64 = 1 << 7;

    if user_vaddr < USER_SPACE_LOW_BASE || user_vaddr > USER_SPACE_MAX_VADDR {
        return None;
    }
    if require_writable && cow_fault::ensure_writable_user_range(user_vaddr, 4).is_err() {
        return None;
    }

    let cr3 = active_cr3();
    let mut table_ptr = phys_to_virt(cr3) as *const u64;
    let indices = [
        ((user_vaddr >> 39) & 0x1FF) as usize,
        ((user_vaddr >> 30) & 0x1FF) as usize,
        ((user_vaddr >> 21) & 0x1FF) as usize,
    ];
    for &idx in &indices {
        // SAFETY: Traversing valid HHDM-mapped 4 KiB page tables in `active_cr3`.
        let entry = unsafe { core::ptr::read_volatile(table_ptr.add(idx)) };
        if (entry & PTE_PRESENT) == 0 || (entry & PTE_HUGE) != 0 {
            return None;
        }
        table_ptr = phys_to_virt(entry & PTE_ADDR_MASK) as *const u64;
    }

    let pt_idx = ((user_vaddr >> 12) & 0x1FF) as usize;
    // SAFETY: Reading leaf PTE from `PT` via HHDM.
    let leaf = unsafe { core::ptr::read_volatile(table_ptr.add(pt_idx)) };
    if (leaf & PTE_PRESENT) == 0 || (leaf & PTE_USER) == 0 {
        return None;
    }
    if require_writable && (leaf & PTE_WRITABLE) == 0 {
        return None;
    }
    Some((leaf & PTE_ADDR_MASK) + (user_vaddr & 0xFFF))
}

/// Lazily maps an immutable W^X (`R+X`, non-writable) user-space trampoline page at `tramp_vaddr`.
pub fn ensure_user_exec_trampoline(tramp_vaddr: VirtAddr, code: &[u8]) -> Result<(), &'static str> {
    if resolve_user_phys_addr(tramp_vaddr, false).is_some() {
        return Ok(());
    }
    map_user_segment(tramp_vaddr, PAGE_SIZE, true, false)?;
    write_user_bytes(tramp_vaddr, code)?;
    protect_user_segment(tramp_vaddr, PAGE_SIZE, false, true)
}
