//! Optimized Strict-W^X `sys_mprotect` Engine with Two-Phase SMP Barrier & Fast Paths
//! (`ostd::mm::vm_space::protect`).

use alloc::vec::Vec;
use core::sync::atomic::{fence, AtomicU64, Ordering};

use super::super::{PhysAddr, VirtAddr, PAGE_SIZE};
use super::wx_policy::{barrier_leaf, can_commit, restored_leaf, validated_leaf, plan_mprotect_leaf, PTE_PRESENT, PTE_PROT_NONE};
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

fn range_covering(ranges: &[(VirtAddr, VirtAddr)], addr: VirtAddr) -> Option<VirtAddr> {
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

    // Single brief VMA lock: detect overlapping `VmaKind::AnonPrivate` ranges that may contain
    // unmaterialized demand-zero or lazy `PROT_NONE` holes.
    let sparse_anon_ranges = with_active_vm_space(|space| {
        space.regions.try_reserve(2).map_err(|_| "Sin memoria para dividir VMA")?;
        let idx = space
            .regions
            .partition_point(|r| r.end_vaddr() <= page_aligned_start);
        let mut ranges = Vec::new();
        for r in &space.regions[idx..] {
            if r.start_vaddr >= page_aligned_end {
                break;
            }
            if r.kind == super::VmaKind::AnonPrivate && !r.executable {
                ranges.try_reserve(1).map_err(|_| "Sin memoria para rangos anonimos")?;
                ranges.push((r.start_vaddr, r.end_vaddr()));
            }
        }
        Ok::<_, &'static str>(ranges)
    })?;
    let sparse_rx = executable && !sparse_anon_ranges.is_empty();
    let mut before_barrier = Vec::new();

    // Only materialize unmapped `AnonPrivate` holes when upgrading to executable (`RX`);
    // `PROT_NONE <-> R/RW` stays sparse and faults frames on first demand access (`v10.14.0`).
    if sparse_rx {
        before_barrier.try_reserve_exact(num_pages).map_err(|_| "Sin memoria para la barrera W^X")?;
        super::remap::materialize_lazy_anon_pages(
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
    let mut any_two_phase = sparse_rx;
    let mut deferred_phase2 = false;
    let mut last_cow = None;
    let flush_each = num_pages <= 32;

    // Faults do not take the syscall VM mutex. Publish permissions and the
    // VMA together, even when every page is a hole and no PTE changes.
    let publish = |space: &mut super::ProcessVmSpace| {
        space.protect_regions(page_aligned_start, total_aligned_bytes,
                              effective_readable, writable, executable);
    };
    let check_res: Result<(), &'static str> = with_active_vm_space(|space| {
        let _pages = COW_PAGE_LOCK.lock();
        let mut res = Ok(());
        let mut addr = page_aligned_start;
        while addr < page_aligned_end {
            match unsafe { cow_fault::lookup_user_leaf_pte_mut(cr3, addr) } {
                Some(ptr) => {
                    let leaf = unsafe { AtomicU64::from_ptr(ptr) }.load(Ordering::Acquire);
                    if (leaf & (PTE_PRESENT | PTE_PROT_NONE)) == 0 {
                        if !executable && range_covering(&sparse_anon_ranges, addr).is_some() {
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
                    if !executable {
                        if let Some(r_end) = range_covering(&sparse_anon_ranges, addr) {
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

        // Reserve before CoW allocation or permission edits. Only cross-polarity
        // ranges need a journal, with one entry per page after CoW splitting.
        if res.is_ok() && any_two_phase && before_barrier.try_reserve_exact(num_pages).is_err() {
            res = Err("Sin memoria para la barrera W^X");
        }
        if res.is_ok() && any_changed && writable {
            let mut waddr = page_aligned_start;
            while waddr < page_aligned_end {
                match cow_fault::break_private_cow_for_mprotect_locked(cr3, waddr) {
                    Some(cow_fault::CowChange::Replaced(old_frame)) => {
                        if flush_each {
                            tlb::flush_local_page(waddr);
                        }
                        if replaced_cow_frames.try_reserve(1).is_err() {
                            last_cow = Some(old_frame);
                            cow_oom = true;
                            break;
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
                // The VM operation guard excludes mmap/munmap/fork across both phases.
                // Preflight above proved every absent leaf is an allowed sparse AnonPrivate hole.
                for i in 0..num_pages {
                    let addr = page_aligned_start + (i * PAGE_SIZE) as u64;
                    let old = match unsafe { cow_fault::lookup_user_leaf_pte_mut(cr3, addr) } {
                        Some(ptr) => {
                            let leaf = unsafe { AtomicU64::from_ptr(ptr) };
                            let prev = leaf.update(Ordering::AcqRel, Ordering::Acquire, barrier_leaf);
                            if flush_each && barrier_leaf(prev) != prev {
                                tlb::flush_local_page(addr);
                            }
                            prev
                        }
                        None => 0,
                    };
                    before_barrier.push(old);
                }
                // SeqCst fence paired with `install_cpu_root`'s SeqCst `CPU_VM_ROOTS` store.
                fence(Ordering::SeqCst);
                let remote = super::remote_cpus_for_cr3(cr3, self_cpu);
                if before_barrier.len() == num_pages && remote == Some(0) && !tlb::has_quarantined_frames() {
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
                    flush_each,
                );
            }
        }
        if res.is_ok() && !cow_oom && !deferred_phase2 { publish(space); }
        res
    });

    if cow_oom {
        let acked = tlb::shootdown_tlb(cr3, page_aligned_start, num_pages);
        for old_frame in replaced_cow_frames.into_iter().chain(last_cow) {
            cow_fault::retire_cow_frame(old_frame, acked);
        }
        return Err("Sin marcos fisicos al romper CoW en protect_user_segment");
    }
    check_res?;

    if !any_changed {
        MPROTECT_NOOP.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }

    if deferred_phase2 {
        MPROTECT_TWO_PHASE.fetch_add(1, Ordering::Relaxed);
        // Barrier 1: Ensure every remote CPU running `cr3` has invalidated the old W or X TLB entry.
        let ack1 = tlb::shootdown_tlb(cr3, page_aligned_start, num_pages);
        for old_frame in replaced_cow_frames {
            cow_fault::retire_cow_frame(old_frame, ack1);
        }
        // Never hold the IRQ-masking page lock across an IPI wait. Revalidate
        // every leaf before promoting any of them, or undo our own edits only.
        let committed = with_active_vm_space(|space| {
            let _pages = COW_PAGE_LOCK.lock();
            let address = |i: usize| page_aligned_start + (i * PAGE_SIZE) as u64;
            let ok = before_barrier.len() == num_pages && can_commit(&before_barrier, ack1, |i| {
                Some(match unsafe { cow_fault::lookup_user_leaf_pte_mut(cr3, address(i)) } {
                    Some(ptr) => unsafe { AtomicU64::from_ptr(ptr) }.load(Ordering::Acquire),
                    None => 0,
                })
            });
            if ok {
                apply_range_locked(cr3, page_aligned_start, page_aligned_end,
                    effective_readable, writable, executable, flush_each);
            } else {
                for (i, &old) in before_barrier.iter().enumerate() {
                    if let Some(ptr) = unsafe { cow_fault::lookup_user_leaf_pte_mut(cr3, address(i)) } {
                        let leaf = unsafe { AtomicU64::from_ptr(ptr) };
                        let _ = leaf.try_update(Ordering::AcqRel, Ordering::Acquire,
                            |entry| restored_leaf(old, entry));
                    }
                }
            }
            if ok { publish(space); }
            ok
        });
        if !committed {
            tlb::flush_local_range(page_aligned_start, num_pages);
            return Err(if ack1 { "Cambio concurrente en fase 2 W^X" } else { "Sin ACK SMP en fase 1 W^X" });
        }
        if !flush_each {
            tlb::flush_local_range(page_aligned_start, num_pages);
        }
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
            // This commit is infallible. Software changes are excluded by the
            // same lock as preflight, and a CAS retry preserves hardware A/D.
            let target = validated_leaf(entry, readable, writable, executable);
            if target == entry {
                break;
            }
            match leaf.compare_exchange_weak(entry, target, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    flushed_needed = entry & PTE_PRESENT != 0;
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
