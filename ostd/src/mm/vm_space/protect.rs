//! Optimized Strict-W^X `sys_mprotect` Engine with Two-Phase SMP Barrier & Fast Paths
//! (`ostd::mm::vm_space::protect`).

use alloc::vec::Vec;
use core::sync::atomic::{fence, AtomicU64, Ordering};

use super::super::{PhysAddr, VirtAddr, PAGE_SIZE};
use super::wx_policy::{plan_mprotect_leaf, PTE_PRESENT, PTE_PROT_NONE};
use super::{
    active_cr3, cow_fault, tlb, with_active_vm_space, COW_PAGE_LOCK, USER_SPACE_LOW_BASE,
    USER_SPACE_MAX_VADDR,
};

static MPROTECT_CALLS: AtomicU64 = AtomicU64::new(0);
static MPROTECT_NOOP: AtomicU64 = AtomicU64::new(0);
static MPROTECT_SINGLE_CPU: AtomicU64 = AtomicU64::new(0);
static MPROTECT_TWO_PHASE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, Default)]
pub struct MprotectStats {
    pub calls: u64,
    pub noops: u64,
    pub single_cpu_fast: u64,
    pub two_phase_wx: u64,
}

#[inline]
pub fn mprotect_stats() -> MprotectStats {
    MprotectStats {
        calls: MPROTECT_CALLS.load(Ordering::Relaxed),
        noops: MPROTECT_NOOP.load(Ordering::Relaxed),
        single_cpu_fast: MPROTECT_SINGLE_CPU.load(Ordering::Relaxed),
        two_phase_wx: MPROTECT_TWO_PHASE.load(Ordering::Relaxed),
    }
}

fn is_in_lazy_prot_none(ranges: &[(VirtAddr, VirtAddr)], addr: VirtAddr) -> Option<VirtAddr> {
    ranges
        .iter()
        .find(|&&(s, e)| addr >= s && addr < e)
        .map(|&(_, e)| e)
}

/// Applies strict `W^X` and `PROT_NONE` hardware page protections atomically under `COW_PAGE_LOCK`:
/// - Skips lazy materialization when no overlapping `PROT_NONE` VMA exists.
/// - Skips local/SMP TLB invalidations on no-op `mprotect` calls (unchanged PTEs).
/// - Skips SMP IPIs when only the current CPU holds `cr3` (`SeqCst` verified against `CPU_VM_ROOTS`).
/// - Uses a strict two-phase `RO+NX` SMP barrier on cross-polarity `RW <-> RX` transitions when
///   remote CPUs share `cr3`, preventing any transient `W+X` window across cores.
pub fn protect_user_segment(
    vaddr: VirtAddr,
    size_bytes: usize,
    readable: bool,
    writable: bool,
    executable: bool,
) -> Result<(), &'static str> {
    if size_bytes == 0 {
        return Err("Segmento de usuario de tamano cero");
    }
    if writable && executable {
        return Err("Violacion W^X: un segmento no puede ser WRITABLE y EXECUTABLE simultaneamente");
    }
    if vaddr < USER_SPACE_LOW_BASE || vaddr >= USER_SPACE_MAX_VADDR {
        return Err("Direccion virtual de segmento fuera de Lower-Half User Space");
    }

    MPROTECT_CALLS.fetch_add(1, Ordering::Relaxed);
    let page_aligned_start = vaddr & !((PAGE_SIZE as u64) - 1);
    let end = vaddr
        .checked_add(size_bytes as u64)
        .filter(|&end| end <= USER_SPACE_MAX_VADDR)
        .ok_or("Rango de segmento fuera del espacio de usuario")?;
    let page_aligned_end = (end + (PAGE_SIZE as u64) - 1) & !((PAGE_SIZE as u64) - 1);
    let total_aligned_bytes = (page_aligned_end - page_aligned_start) as usize;
    let num_pages = total_aligned_bytes / PAGE_SIZE;
    let effective_readable = readable || writable || executable;

    // Single brief VMA lock: detect whether any lazy `PROT_NONE` region overlaps this range.
    let (has_prot_none_vma, lazy_prot_none_ranges) = with_active_vm_space(|space| {
        let has_pn = super::vma_policy::range_has_prot_none(
            &space.regions,
            page_aligned_start,
            page_aligned_end,
        );
        let ranges = if !effective_readable && has_pn {
            space
                .regions
                .iter()
                .filter(|r| !r.readable && !r.writable && !r.executable)
                .map(|r| (r.start_vaddr, r.end_vaddr()))
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        (has_pn, ranges)
    });

    if effective_readable && has_prot_none_vma {
        super::remap::materialize_lazy_prot_none_pages(
            page_aligned_start,
            num_pages,
            writable,
            executable,
        )?;
    }

    let cr3 = active_cr3();
    let self_cpu = crate::arch::current_cpu_index();
    let mut replaced_cow_frames: Vec<PhysAddr> = Vec::new();
    let mut cow_oom = false;
    let mut any_changed = false;
    let mut any_downgrade = false;
    let mut any_two_phase = false;
    let mut deferred_phase2 = false;
    let flush_each = num_pages <= 32;

    let check_res: Result<(), &'static str> = {
        let _pages = COW_PAGE_LOCK.lock();
        let mut res = Ok(());
        let mut addr = page_aligned_start;
        while addr < page_aligned_end {
            match unsafe { cow_fault::lookup_user_leaf_pte_mut(cr3, addr) } {
                Some(ptr) => {
                    let leaf = unsafe { AtomicU64::from_ptr(ptr) }.load(Ordering::Acquire);
                    if (leaf & (PTE_PRESENT | PTE_PROT_NONE)) == 0 {
                        if !effective_readable
                            && is_in_lazy_prot_none(&lazy_prot_none_ranges, addr).is_some()
                        {
                            addr += PAGE_SIZE as u64;
                            continue;
                        }
                        res = Err("PTE hoja no mapeada al aplicar protect_user_segment");
                        break;
                    }
                    match plan_mprotect_leaf(leaf, effective_readable, writable, executable) {
                        Ok(plan) => {
                            any_changed |= plan.changed;
                            any_downgrade |= plan.changed && plan.is_downgrade;
                            any_two_phase |= plan.needs_two_phase;
                        }
                        Err(e) => {
                            res = Err(e);
                            break;
                        }
                    }
                    addr += PAGE_SIZE as u64;
                }
                None => {
                    if !effective_readable {
                        if let Some(r_end) = is_in_lazy_prot_none(&lazy_prot_none_ranges, addr) {
                            const SPAN_PD: u64 = 1u64 << 21;
                            let next_pd = (addr & !(SPAN_PD - 1)) + SPAN_PD;
                            addr = next_pd.min(r_end.min(page_aligned_end));
                            continue;
                        }
                    }
                    res = Err("Tabla de paginas intermedia no mapeada al aplicar protect_user_segment");
                    break;
                }
            }
        }

        if res.is_ok() && any_changed && writable {
            let mut waddr = page_aligned_start;
            while waddr < page_aligned_end {
                match cow_fault::break_private_cow_for_mprotect_locked(cr3, waddr) {
                    Some(cow_fault::CowChange::Replaced(old_frame)) => {
                        if flush_each {
                            tlb::flush_local_page(waddr);
                        }
                        replaced_cow_frames.push(old_frame);
                        any_downgrade = true;
                    }
                    Some(_) => {}
                    None => {
                        cow_oom = true;
                        break;
                    }
                }
                waddr += PAGE_SIZE as u64;
            }
        }

        if res.is_ok() && !cow_oom && any_changed {
            if any_two_phase {
                // Phase 1: Always strip old write/exec polarity to `RO + NX` first.
                apply_range_locked(
                    cr3,
                    page_aligned_start,
                    page_aligned_end,
                    effective_readable,
                    writable,
                    executable,
                    true,
                    flush_each,
                );
                // SeqCst fence paired with `install_cpu_root`'s SeqCst `CPU_VM_ROOTS` store.
                fence(Ordering::SeqCst);
                let remote = super::remote_cpus_for_cr3(cr3, self_cpu);
                if remote == Some(0) && !tlb::has_quarantined_frames() {
                    // Proven single-CPU `CR3`: flush local stale W/X entry, then promote immediately.
                    if !flush_each {
                        tlb::flush_local_range(page_aligned_start, num_pages);
                    }
                    apply_range_locked(
                        cr3,
                        page_aligned_start,
                        page_aligned_end,
                        effective_readable,
                        writable,
                        executable,
                        false,
                        flush_each,
                    );
                    if !flush_each {
                        tlb::flush_local_range(page_aligned_start, num_pages);
                    }
                    MPROTECT_SINGLE_CPU.fetch_add(1, Ordering::Relaxed);
                } else {
                    deferred_phase2 = true;
                }
            } else {
                apply_range_locked(
                    cr3,
                    page_aligned_start,
                    page_aligned_end,
                    effective_readable,
                    writable,
                    executable,
                    false,
                    flush_each,
                );
            }
        }
        res
    };

    if cow_oom {
        let acked = tlb::shootdown_tlb(cr3, page_aligned_start, num_pages);
        for old_frame in replaced_cow_frames {
            cow_fault::retire_cow_frame(old_frame, acked);
        }
        return Err("Sin marcos fisicos al romper CoW en protect_user_segment");
    }
    check_res?;

    if !any_changed {
        MPROTECT_NOOP.fetch_add(1, Ordering::Relaxed);
        with_active_vm_space(|space| {
            space.protect_regions(
                page_aligned_start,
                total_aligned_bytes,
                effective_readable,
                writable,
                executable,
            );
        });
        return Ok(());
    }

    if deferred_phase2 {
        MPROTECT_TWO_PHASE.fetch_add(1, Ordering::Relaxed);
        // Barrier 1: Ensure every remote CPU running `cr3` has invalidated the old W or X TLB entry.
        let ack1 = tlb::shootdown_tlb(cr3, page_aligned_start, num_pages);
        for old_frame in replaced_cow_frames {
            cow_fault::retire_cow_frame(old_frame, ack1);
        }
        if !ack1 {
            with_active_vm_space(|space| {
                space.protect_regions(page_aligned_start, total_aligned_bytes, true, false, false);
            });
            return Err("Sin ACK SMP en fase 1 W^X");
        }
        // Phase 2: Grant final target polarity (`RX` or `RW`) now that old polarity is globally gone.
        // Because Phase 2 strictly widens `RO+NX` -> `RX`/`RW` on identical physical frames, only
        // a local TLB flush is required; any remote core holding a transient `RO+NX` entry self-heals
        // via `#PF` (`AlreadyWritable` / `try_resolve_spurious_nx_fetch`).
        {
            let _pages = COW_PAGE_LOCK.lock();
            apply_range_locked(
                cr3,
                page_aligned_start,
                page_aligned_end,
                effective_readable,
                writable,
                executable,
                false,
                flush_each,
            );
        }
        if !flush_each {
            tlb::flush_local_range(page_aligned_start, num_pages);
        }
        with_active_vm_space(|space| {
            space.protect_regions(
                page_aligned_start,
                total_aligned_bytes,
                effective_readable,
                writable,
                executable,
            );
        });
        return Ok(());
    }

    let acked = if any_two_phase {
        // Single-CPU two-phase path already flushed locally; retire any CoW frames directly.
        true
    } else if any_downgrade || !replaced_cow_frames.is_empty() {
        fence(Ordering::SeqCst);
        if super::remote_cpus_for_cr3(cr3, self_cpu) == Some(0) && !tlb::has_quarantined_frames() {
            if !flush_each {
                tlb::flush_local_range(page_aligned_start, num_pages);
            }
            MPROTECT_SINGLE_CPU.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            tlb::shootdown_tlb(cr3, page_aligned_start, num_pages)
        }
    } else {
        // Pure permission widening (`PROT_NONE -> R/RW/RX` or `RO -> RW/RX` with no frame swap):
        // x86_64 never caches non-present PTEs and remote stale `RO+NX` TLB entries self-heal on `#PF`.
        if !flush_each {
            tlb::flush_local_range(page_aligned_start, num_pages);
        }
        MPROTECT_SINGLE_CPU.fetch_add(1, Ordering::Relaxed);
        true
    };

    for old_frame in replaced_cow_frames {
        cow_fault::retire_cow_frame(old_frame, acked);
    }
    with_active_vm_space(|space| {
        space.protect_regions(
            page_aligned_start,
            total_aligned_bytes,
            effective_readable,
            writable,
            executable,
        );
    });
    if !acked {
        return Err("Sin ACK SMP al proteger el rango");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_range_locked(
    cr3: PhysAddr,
    start: VirtAddr,
    end: VirtAddr,
    readable: bool,
    writable: bool,
    executable: bool,
    phase1_only: bool,
    flush_each: bool,
) {
    const SPAN_PD: u64 = 1u64 << 21;
    let mut paddr = start;
    while paddr < end {
        let Some(ptr) = (unsafe { cow_fault::lookup_user_leaf_pte_mut(cr3, paddr) }) else {
            paddr = ((paddr & !(SPAN_PD - 1)) + SPAN_PD).min(end);
            continue;
        };
        let leaf = unsafe { AtomicU64::from_ptr(ptr) };
        let mut entry = leaf.load(Ordering::Acquire);
        if (entry & (PTE_PRESENT | PTE_PROT_NONE)) == 0 {
            paddr += PAGE_SIZE as u64;
            continue;
        }
        let mut flushed_needed = false;
        loop {
            let plan = plan_mprotect_leaf(entry, readable, writable, executable)
                .expect("La pagina verificada debe admitir la transicion W^X");
            let target = if phase1_only {
                plan.intermediate_leaf
            } else {
                plan.next_leaf
            };
            if target == entry {
                break;
            }
            match leaf.compare_exchange_weak(entry, target, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    flushed_needed = plan.was_present;
                    break;
                }
                Err(actual) => entry = actual,
            }
        }
        if flush_each && flushed_needed {
            tlb::flush_local_page(paddr);
        }
        paddr += PAGE_SIZE as u64;
    }
}
