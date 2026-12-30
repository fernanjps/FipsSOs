//! Hardware Page Fault (`#PF` Vector 14) Copy-on-Write (CoW) & Demand User Stack Handler (`ostd::mm::vm_space::cow_fault`).

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use super::super::{
    frame::{allocate_user_frame, deallocate_frame, frame_refcount},
    phys_to_virt, PhysAddr, VirtAddr, PAGE_SIZE,
};
use super::{
    active_cr3, map_user_pages_raw, shared_map, tlb, with_active_vm_space, COW_PAGE_LOCK,
    PTE_ADDR_MASK, PTE_COW, PTE_MMIO, PTE_PRESENT, PTE_PROT_NONE, PTE_SHARED, USER_SPACE_LOW_BASE,
    USER_SPACE_MAX_VADDR, USER_STACK_DEFAULT_BASE, USER_STACK_MIN_VADDR, USER_STACK_TOP_VADDR,
};
use crate::sync::IoMutex;

const PTE_WRITABLE: u64 = 1 << 1;
const PTE_USER: u64 = 1 << 2;
const PTE_WRITE_THROUGH: u64 = 1 << 3;
const PTE_CACHE_DISABLE: u64 = 1 << 4;
const PTE_ACCESSED: u64 = 1 << 5;
const PTE_DIRTY: u64 = 1 << 6;
const PTE_PAT: u64 = 1 << 7;
const PTE_HUGE: u64 = 1 << 7;
const PTE_NX_BIT: u64 = 1 << 63;

/// Software/hardware PTE bits preserved when promoting or copying a CoW leaf page (`L0-01`).
const PTE_COW_PRESERVE_MASK: u64 = PTE_NX_BIT
    | shared_map::PTE_CAP_NX
    | PTE_WRITE_THROUGH
    | PTE_CACHE_DISABLE
    | PTE_PAT
    | PTE_ACCESSED
    | PTE_DIRTY;

static STACK_GROW_LOCK: IoMutex<()> = IoMutex::new(());

static COW_FAULTS: AtomicU64 = AtomicU64::new(0);
static COW_PROMOTIONS: AtomicU64 = AtomicU64::new(0);
static COW_COPIES: AtomicU64 = AtomicU64::new(0);
static DEMAND_STACK_PAGES: AtomicU64 = AtomicU64::new(0);
static COW_CGROUP_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Registers a lock-free cgroup page-charge hook `fn(slot: u64, delta: i64) -> bool` invoked before
/// CoW frame copies allocate a new physical frame (`L12-29`). Must never acquire locks.
pub fn register_cow_cgroup_charge_hook(hook: fn(u64, i64) -> bool) {
    COW_CGROUP_HOOK.store(hook as usize, Ordering::Release);
}

#[inline]
pub(super) fn charge_active_pages(delta: i64) -> bool {
    let raw = COW_CGROUP_HOOK.load(Ordering::Acquire);
    if raw == 0 {
        return true;
    }
    // SAFETY: `raw` was stored from a valid `fn(u64, i64) -> bool` in `register_cow_cgroup_charge_hook`.
    let hook: fn(u64, i64) -> bool = unsafe { core::mem::transmute(raw) };
    hook(crate::scheduler::active_slot(), delta)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct VmFaultStats {
    pub cow_faults: u64,
    pub cow_promotions: u64,
    pub cow_copies: u64,
    pub demand_stack_pages: u64,
}

pub fn vm_fault_stats() -> VmFaultStats {
    VmFaultStats {
        cow_faults: COW_FAULTS.load(Ordering::Relaxed),
        cow_promotions: COW_PROMOTIONS.load(Ordering::Relaxed),
        cow_copies: COW_COPIES.load(Ordering::Relaxed),
        demand_stack_pages: DEMAND_STACK_PAGES.load(Ordering::Relaxed),
    }
}

/// Walks the 4-level page table of `cr3` returning a mutable pointer to the 4 KiB leaf PTE slot if present.
pub(crate) unsafe fn lookup_user_leaf_pte_mut(cr3: PhysAddr, user_vaddr: VirtAddr) -> Option<*mut u64> {
    if cr3 == 0 || user_vaddr >= USER_SPACE_MAX_VADDR {
        return None;
    }
    let mut table_ptr = phys_to_virt(cr3 & PTE_ADDR_MASK) as *mut u64;
    let indices = [
        ((user_vaddr >> 39) & 0x1FF) as usize,
        ((user_vaddr >> 30) & 0x1FF) as usize,
        ((user_vaddr >> 21) & 0x1FF) as usize,
    ];
    for &idx in &indices {
        let entry = core::ptr::read_volatile(table_ptr.add(idx));
        if (entry & PTE_PRESENT) == 0 || (entry & PTE_HUGE) != 0 {
            return None;
        }
        table_ptr = phys_to_virt(entry & PTE_ADDR_MASK) as *mut u64;
    }
    let pt_idx = ((user_vaddr >> 12) & 0x1FF) as usize;
    Some(table_ptr.add(pt_idx))
}

pub(super) enum CowChange {
    Absent,
    Unchanged,
    AlreadyWritable,
    Promoted,
    Replaced(PhysAddr),
}

fn resolve_cow_page_locked(cr3: PhysAddr, page_vaddr: VirtAddr) -> Option<CowChange> {
    // SAFETY: Caller holds `COW_PAGE_LOCK`; `cr3` and `page_vaddr` are validated in Lower-Half.
    unsafe {
        let Some(pte_ptr) = lookup_user_leaf_pte_mut(cr3, page_vaddr) else {
            return Some(CowChange::Absent);
        };
        let atom = AtomicU64::from_ptr(pte_ptr);
        let leaf = atom.load(Ordering::Acquire);
        if (leaf & (PTE_PRESENT | PTE_PROT_NONE)) == 0 {
            return Some(CowChange::Absent);
        }
        if (leaf & PTE_PROT_NONE) != 0 {
            return Some(CowChange::Unchanged);
        }
        // L0-01: Another CPU/thread in the same CR3 already resolved this CoW fault.
        // Flush stale read-only entry from local TLB and resume without spurious SIGSEGV.
        if (leaf & (PTE_PRESENT | PTE_USER | PTE_WRITABLE)) == (PTE_PRESENT | PTE_USER | PTE_WRITABLE)
            && (leaf & PTE_COW) == 0
        {
            tlb::flush_local_page(page_vaddr);
            return Some(CowChange::AlreadyWritable);
        }
        if (leaf & (PTE_PRESENT | PTE_USER | PTE_COW)) != (PTE_PRESENT | PTE_USER | PTE_COW) {
            return Some(CowChange::Unchanged);
        }
        if (leaf & (shared_map::PTE_CAP_RO | PTE_MMIO)) != 0 || (leaf & PTE_NX_BIT) == 0 {
            return Some(CowChange::Unchanged);
        }
        let old_frame = leaf & PTE_ADDR_MASK;
        if old_frame == 0 {
            return Some(CowChange::Unchanged);
        }
        let preserved = leaf & PTE_COW_PRESERVE_MASK;
        if frame_refcount(old_frame) <= 1 {
            // Sole remaining owner: promote to writable in-place (Zero-Copy, same physical frame).
            let updated = old_frame | PTE_PRESENT | PTE_WRITABLE | PTE_USER | preserved;
            atom.store(updated, Ordering::Release);
            tlb::flush_local_page(page_vaddr);
            COW_FAULTS.fetch_add(1, Ordering::Relaxed);
            COW_PROMOTIONS.fetch_add(1, Ordering::Relaxed);
            Some(CowChange::Promoted)
        } else {
            let new_frame = allocate_user_frame()?;
            if !charge_active_pages(1) {
                deallocate_frame(new_frame);
                return None;
            }
            core::ptr::copy_nonoverlapping(
                phys_to_virt(old_frame) as *const u8,
                phys_to_virt(new_frame) as *mut u8,
                PAGE_SIZE,
            );
            let updated = new_frame | PTE_PRESENT | PTE_WRITABLE | PTE_USER | preserved;
            atom.store(updated, Ordering::Release);
            tlb::flush_local_page(page_vaddr);
            COW_FAULTS.fetch_add(1, Ordering::Relaxed);
            COW_COPIES.fetch_add(1, Ordering::Relaxed);
            Some(CowChange::Replaced(old_frame))
        }
    }
}

/// Breaks CoW sharing for any private leaf (`PTE_PRESENT` or `PTE_PROT_NONE`, non-`PTE_SHARED`,
/// non-`PTE_MMIO`) when `mprotect(..., PROT_WRITE)` runs inside the caller's single `COW_PAGE_LOCK`
/// critical section (`L0-03`), closing the TOCTOU window with concurrent `fork()`.
pub(super) fn break_private_cow_for_mprotect_locked(
    cr3: PhysAddr,
    page_vaddr: VirtAddr,
) -> Option<CowChange> {
    // SAFETY: Caller holds `COW_PAGE_LOCK` and already validated the leaf with `check_user_page_protection`.
    unsafe {
        let Some(pte_ptr) = lookup_user_leaf_pte_mut(cr3, page_vaddr) else {
            return Some(CowChange::Unchanged);
        };
        let atom = AtomicU64::from_ptr(pte_ptr);
        let leaf = atom.load(Ordering::Acquire);
        if (leaf & (PTE_PRESENT | PTE_PROT_NONE)) == 0
            || (leaf & (PTE_SHARED | PTE_MMIO)) != 0
            || (leaf & shared_map::PTE_CAP_RO) != 0
        {
            return Some(CowChange::Unchanged);
        }
        let old_frame = leaf & PTE_ADDR_MASK;
        if old_frame == 0 {
            return Some(CowChange::Unchanged);
        }
        if frame_refcount(old_frame) <= 1 {
            if (leaf & PTE_COW) != 0 {
                // Keep the grant until the full range passes the allocation phase.
                COW_PROMOTIONS.fetch_add(1, Ordering::Relaxed);
                return Some(CowChange::Promoted);
            }
            return Some(CowChange::Unchanged);
        }
        let new_frame = allocate_user_frame()?;
        if !charge_active_pages(1) {
            deallocate_frame(new_frame);
            return None;
        }
        core::ptr::copy_nonoverlapping(
            phys_to_virt(old_frame) as *const u8,
            phys_to_virt(new_frame) as *mut u8,
            PAGE_SIZE,
        );
        let flags = leaf & !PTE_ADDR_MASK;
        atom.store(new_frame | flags, Ordering::Release);
        COW_COPIES.fetch_add(1, Ordering::Relaxed);
        Some(CowChange::Replaced(old_frame))
    }
}

fn try_resolve_cow_write(fault_addr: VirtAddr) -> bool {
    with_writable_user_page(fault_addr, || ()).is_some()
}

/// Run a short, nonblocking operation on the current leaf before fork can
/// write-protect it again. Invalidate translations only after dropping the
/// page lock and retain any replaced frame until the shootdown completes.
pub(crate) fn with_writable_user_page<T>(addr: VirtAddr, op: impl FnOnce() -> T) -> Option<T> {
    if !(USER_SPACE_LOW_BASE..USER_SPACE_MAX_VADDR).contains(&addr) { return None; }
    let page = addr & !((PAGE_SIZE as u64) - 1);
    let cr3 = active_cr3();
    let (change, result) = {
        let _guard = COW_PAGE_LOCK.lock();
        let change = resolve_cow_page_locked(cr3, page)?;
        if matches!(change, CowChange::Unchanged | CowChange::Absent) { return None; }
        (change, op())
    };
    match change {
        CowChange::AlreadyWritable | CowChange::Promoted => {
            // Promoted kept the identical physical frame (RO -> RW only) and already flushed
            // locally; any remote core with a stale RO TLB entry self-heals via AlreadyWritable.
        }
        CowChange::Replaced(frame) => {
            let acked = tlb::shootdown_tlb(cr3, page, 1);
            retire_cow_frame(frame, acked);
        }
        CowChange::Unchanged | CowChange::Absent => {}
    }
    Some(result)
}

pub(super) fn retire_cow_frame(frame: PhysAddr, acked: bool) {
    if acked {
        deallocate_frame(frame);
    } else {
        tlb::quarantine_frame(frame);
    }
}

fn try_grow_user_stack_inner(
    fault_addr: VirtAddr,
    error_code: u64,
    user_rsp: VirtAddr,
    max_below_low: Option<u64>,
) -> bool {
    let page_vaddr = fault_addr & !((PAGE_SIZE as u64) - 1);
    if page_vaddr < USER_STACK_MIN_VADDR || page_vaddr >= USER_STACK_DEFAULT_BASE {
        return false;
    }
    // Enforce stack-pointer proximity on Ring 3 accesses (allow up to 256 KiB stack frames/VLAs).
    if (error_code & 0x4) != 0 && user_rsp != 0 && fault_addr < user_rsp.saturating_sub(256 * 1024) {
        return false;
    }

    let _stack_lock = STACK_GROW_LOCK.lock();
    let cr3 = active_cr3();
    {
        let _pages = COW_PAGE_LOCK.lock();
        if let Some(pte_ptr) = unsafe { lookup_user_leaf_pte_mut(cr3, page_vaddr) } {
            let leaf = unsafe { AtomicU64::from_ptr(pte_ptr) }.load(Ordering::Acquire);
            if (leaf & PTE_PROT_NONE) != 0 {
                // Guard page (`PROT_NONE`) must always deliver SIGSEGV.
                return false;
            }
            if (leaf & (PTE_PRESENT | PTE_USER)) == (PTE_PRESENT | PTE_USER) {
                tlb::flush_local_page(page_vaddr);
                return true;
            }
        }
    }

    let (cur_stack_low, stack_top, overlaps_other) = with_active_vm_space(|space| {
        let mut low = USER_STACK_DEFAULT_BASE;
        let mut top = 0;
        let mut overlaps = false;
        for r in &space.regions {
            let r_end = r.start_vaddr.saturating_add(r.size_bytes as u64);
            if r.readable
                && r.writable
                && r.start_vaddr >= USER_STACK_MIN_VADDR
                && r_end <= USER_STACK_TOP_VADDR + PAGE_SIZE as u64
                && r.start_vaddr <= USER_STACK_DEFAULT_BASE
                && r_end > USER_STACK_DEFAULT_BASE
            {
                if r.start_vaddr < low {
                    low = r.start_vaddr;
                }
                if r_end > top {
                    top = r_end;
                }
            } else if r_end > page_vaddr && r.start_vaddr < USER_STACK_DEFAULT_BASE {
                overlaps = true;
            }
        }
        (low, top, overlaps)
    });

    if stack_top == 0 || overlaps_other || page_vaddr >= cur_stack_low {
        return false;
    }
    if let Some(limit) = max_below_low {
        if page_vaddr < cur_stack_low.saturating_sub(limit) {
            return false;
        }
    }
    let grow_bytes = (cur_stack_low - page_vaddr) as usize;
    let pages = (grow_bytes / PAGE_SIZE) as i64;
    if !charge_active_pages(pages) { return false; }
    if map_user_pages_raw(page_vaddr, grow_bytes, true, false).is_err() {
        charge_active_pages(-pages);
        return false;
    }

    with_active_vm_space(|space| {
        space.regions.retain(|r| {
            !(r.readable
                && r.writable
                && r.start_vaddr >= USER_STACK_MIN_VADDR
                && r.start_vaddr <= USER_STACK_DEFAULT_BASE
                && r.start_vaddr.saturating_add(r.size_bytes as u64) == stack_top)
        });
        space.upsert_region_typed(
            page_vaddr,
            (stack_top - page_vaddr) as usize,
            true,
            true,
            false,
            super::VmaKind::Stack,
            0,
            0,
        );
    });

    let added_pages = (grow_bytes / PAGE_SIZE) as u64;
    DEMAND_STACK_PAGES.fetch_add(added_pages, Ordering::Relaxed);
    true
}

fn try_grow_user_stack(fault_addr: VirtAddr, error_code: u64, user_rsp: VirtAddr) -> bool {
    try_grow_user_stack_inner(fault_addr, error_code, user_rsp, None)
}

/// Transparently grows the demand user stack when a syscall `uaccess` buffer lies on an
/// untouched stack page within 256 KiB below the current stack bottom (e.g. `ld-musl` `ehdr`/`stat`).
pub(super) fn try_grow_user_stack_for_uaccess(addr: VirtAddr) -> bool {
    try_grow_user_stack_inner(addr, 0, 0, Some(256 * 1024))
}

/// Handles benign spurious instruction-fetch `#PF` when a remote core cached a transient `RO+NX`
/// TLB entry before Phase 2 of two-phase W^X promoted the leaf to `RX` (`P=1, U=1, W=0, NX=0`).
fn try_resolve_spurious_nx_fetch(fault_addr: VirtAddr) -> bool {
    let page = fault_addr & !((PAGE_SIZE as u64) - 1);
    let cr3 = active_cr3();
    let _guard = COW_PAGE_LOCK.lock();
    // SAFETY: `cr3` is the active Lower-Half root locked under `COW_PAGE_LOCK`.
    let Some(ptr) = (unsafe { lookup_user_leaf_pte_mut(cr3, page) }) else {
        return false;
    };
    let leaf = unsafe { AtomicU64::from_ptr(ptr) }.load(Ordering::Acquire);
    if (leaf & PTE_PROT_NONE) == 0
        && (leaf & (PTE_PRESENT | PTE_USER | PTE_WRITABLE | PTE_NX_BIT))
            == (PTE_PRESENT | PTE_USER)
    {
        tlb::flush_local_page(page);
        true
    } else {
        false
    }
}

/// Attempts to transparently resolve a Ring 3 / user `#PF` via Copy-on-Write, spurious NX TLB
/// self-heal after two-phase W^X upgrade, or demand stack growth.
/// Returns `true` if execution should resume on the faulting instruction; `false` triggers SIGSEGV/panic.
pub fn try_handle_user_page_fault(
    fault_addr: VirtAddr,
    error_code: u64,
    user_rsp: VirtAddr,
) -> bool {
    if fault_addr < USER_SPACE_LOW_BASE || fault_addr >= USER_SPACE_MAX_VADDR {
        return false;
    }
    // Case A: Write-protection violation on a Present page (`P=1` bit 0, `W=1` bit 1).
    if (error_code & 0x3) == 0x3 {
        return try_resolve_cow_write(fault_addr);
    }
    // Case B: Instruction-fetch violation on a Present page (`P=1` bit 0, `I/D=1` bit 4).
    if (error_code & 0x11) == 0x11 {
        return try_resolve_spurious_nx_fetch(fault_addr);
    }
    // Case C: Data access fault on a Not-Present page (`P=0`, `I/D=0` bit 4 == 0).
    if (error_code & 0x1) == 0 && (error_code & 0x10) == 0 {
        let require_write = (error_code & 0x2) != 0;
        if super::demand_zero::try_demand_zero_anon_page(fault_addr, require_write) {
            return true;
        }
        return try_grow_user_stack(fault_addr, error_code, user_rsp);
    }
    false
}

/// Breaks any CoW-shared pages in `[user_vaddr, user_vaddr + len)` before kernel `write_user_bytes`.
pub fn ensure_writable_user_range(user_vaddr: VirtAddr, len: usize) -> Result<(), &'static str> {
    if len == 0 {
        return Ok(());
    }
    let start_page = user_vaddr & !((PAGE_SIZE as u64) - 1);
    let end = user_vaddr
        .checked_add(len as u64)
        .filter(|&end| user_vaddr >= USER_SPACE_LOW_BASE && end <= USER_SPACE_MAX_VADDR)
        .ok_or("Overflow en ensure_writable_user_range")?;
    let end_page = (end + (PAGE_SIZE as u64) - 1) & !((PAGE_SIZE as u64) - 1);
    let cr3 = active_cr3();
    let mut touched_start = None;
    let mut replaced = alloc::vec::Vec::new();
    let mut last = None;
    let mut failed = false;

    let mut p = start_page;
    while p < end_page {
        let need_demand = {
            let _guard = COW_PAGE_LOCK.lock();
            match resolve_cow_page_locked(cr3, p) {
                Some(CowChange::Promoted) => {
                    touched_start.get_or_insert(p);
                    false
                }
                Some(CowChange::Replaced(frame)) => {
                    touched_start.get_or_insert(p);
                    if replaced.try_reserve(1).is_err() {
                        last = Some(frame);
                        failed = true;
                        break;
                    }
                    replaced.push(frame);
                    false
                }
                Some(CowChange::AlreadyWritable) => false,
                Some(CowChange::Absent) => true,
                Some(CowChange::Unchanged) | None => {
                    failed = true;
                    break;
                }
            }
        };
        if need_demand && !super::demand_zero::try_demand_zero_anon_page(p, true) {
            failed = true;
            break;
        }
        p += PAGE_SIZE as u64;
    }

    if !replaced.is_empty() || last.is_some() {
        if let Some(start) = touched_start {
            let acked = tlb::shootdown_tlb(cr3, start, ((end_page - start) as usize) / PAGE_SIZE);
            for frame in replaced.into_iter().chain(last) {
                retire_cow_frame(frame, acked);
            }
        }
    }
    if failed {
        Err("Fallo CoW / OOM al materializar pagina escribible")
    } else {
        Ok(())
    }
}
