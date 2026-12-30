//! Local TLB Invalidations, Monotonic SMP IPI Shootdown Engine & Drainable Frame Quarantine (`ostd::mm::vm_space::tlb`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use super::{active_cr3, reload_active_cr3};
use crate::{mm::PhysAddr, mm::VirtAddr, mm::PAGE_SIZE, sync::SpinLock};

#[cfg(target_arch = "x86_64")]
use crate::scheduler::{cpu_control_block, MAX_CPUS};

const QUARANTINE_CAPACITY: usize = 256;

#[derive(Clone, Copy)]
struct QuarantinedEntry {
    frame: PhysAddr,
    min_gen: u64,
}

struct QuarantineQueue {
    entries: [QuarantinedEntry; QUARANTINE_CAPACITY],
    len: usize,
    overflow: Vec<QuarantinedEntry>,
}

impl QuarantineQueue {
    const fn new() -> Self {
        Self {
            entries: [QuarantinedEntry { frame: 0, min_gen: 0 }; QUARANTINE_CAPACITY],
            len: 0,
            overflow: Vec::new(),
        }
    }
}

static REQUEST_BUSY: AtomicBool = AtomicBool::new(false);
static GENERATION: AtomicU64 = AtomicU64::new(0);
static TARGET_CR3: AtomicU64 = AtomicU64::new(0);
static START_VADDR: AtomicU64 = AtomicU64::new(0);
static PAGE_COUNT: AtomicU64 = AtomicU64::new(0);
static ACKS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

static QUARANTINE_QUEUE: SpinLock<QuarantineQueue> = SpinLock::new(QuarantineQueue::new());
static QUARANTINE_PENDING: AtomicUsize = AtomicUsize::new(0);

struct RequestGuard;

impl Drop for RequestGuard {
    fn drop(&mut self) {
        REQUEST_BUSY.store(false, Ordering::Release);
    }
}

static TOTAL_SHOOTDOWNS: AtomicU64 = AtomicU64::new(0);
static SHOOTDOWN_TIMEOUTS: AtomicU64 = AtomicU64::new(0);
static LAST_TIMEOUT_GEN: AtomicU64 = AtomicU64::new(0);

#[inline]
pub fn flush_local_page(vaddr: VirtAddr) {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: Executing `invlpg` on a virtual address in Ring 0.
    unsafe {
        core::arch::asm!("invlpg [{}]", in(reg) vaddr, options(nostack, preserves_flags));
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = vaddr;
}

/// Flushes local CPU TLB entries for `[start_vaddr, start_vaddr + num_pages * PAGE_SIZE)`.
pub fn flush_local_range(start_vaddr: VirtAddr, num_pages: usize) {
    if num_pages == 0 || num_pages > 32 {
        let cur = active_cr3();
        if cur != 0 {
            reload_active_cr3();
        }
        return;
    }
    let aligned = start_vaddr & !((PAGE_SIZE as u64) - 1);
    for i in 0..num_pages {
        flush_local_page(aligned + ((i * PAGE_SIZE) as u64));
    }
}

/// Invalidates `[start_vaddr, start_vaddr + num_pages * PAGE_SIZE)` locally if `target_cr3` matches,
/// unicasts vector `0x45`, and waits using monotonic 64-bit per-CPU generations (`ack_gen[cpu] >= req_gen`).
/// When frames are waiting in quarantine, upgrades to a full all-CPU flush and drains them on ACK.
pub(crate) fn shootdown_tlb(target_cr3: PhysAddr, start_vaddr: VirtAddr, num_pages: usize) -> bool {
    debug_assert_eq!(crate::sync::current_cpu_irq_depth(), 0, "TLB shootdown in IRQ");
    let drain_requested = QUARANTINE_PENDING.load(Ordering::Acquire) != 0;
    let eff_target_cr3 = if drain_requested { 0 } else { target_cr3 };
    let eff_num_pages = if drain_requested { 0 } else { num_pages };

    if eff_target_cr3 == 0 || active_cr3() == eff_target_cr3 {
        flush_local_range(start_vaddr, eff_num_pages);
    }
    if !crate::scheduler::is_boot_complete() {
        if drain_requested {
            drain_quarantined_up_to(u64::MAX);
        }
        return true;
    }
    let cpu = crate::arch::current_cpu_index();
    let all_remote = (0..MAX_CPUS)
        .filter(|&i| i != cpu && cpu_control_block(i).is_some())
        .fold(0u64, |mask, i| mask | (1 << i));
    // Publish PTE changes before sampling roots, paired with install_cpu_root.
    core::sync::atomic::fence(Ordering::SeqCst);
    let mut targets = all_remote;
    let user_targets = if eff_target_cr3 == 0 {
        None
    } else {
        super::remote_cpus_for_cr3(eff_target_cr3, cpu)
    };
    if let Some(mask) = user_targets {
        targets &= mask;
    }
    if targets == 0 {
        if drain_requested && all_remote == 0 {
            drain_quarantined_up_to(u64::MAX);
        }
        return true;
    }
    // Never wait for a remote IPI from a masked context. The caller
    // retains displaced frames in quarantine until a full flush is ACKed.
    if crate::sync::current_cpu_spinlock_depth() != 0
        || !crate::arch::x86_64::interrupts_enabled()
    {
        return shootdown_failed();
    }

    let deadline = crate::time::tsc_deadline_ms(500);
    while REQUEST_BUSY.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        on_tlb_shootdown_ipi();
        if crate::time::tsc_expired(deadline) {
            return shootdown_failed();
        }
        core::hint::spin_loop();
    }
    let generation = {
        let _request = RequestGuard;
        // Never reuse an ACK value. Only REQUEST_BUSY's owner advances the sequence.
        let writing = GENERATION.load(Ordering::SeqCst).checked_add(1)
            .filter(|&g| g < u64::MAX).expect("TLB generation exhausted");
        GENERATION.store(writing, Ordering::SeqCst);
        // A frame may have been queued while waiting for REQUEST_BUSY. The local
        // flush for this generation must happen after publication of the odd value.
        if eff_target_cr3 == 0 && eff_num_pages == 0 {
            flush_local_range(0, 0);
        }
        TARGET_CR3.store(eff_target_cr3, Ordering::SeqCst);
        START_VADDR.store(start_vaddr, Ordering::SeqCst);
        PAGE_COUNT.store(eff_num_pages as u64, Ordering::SeqCst);
        let req_gen = writing + 1;
        GENERATION.store(req_gen, Ordering::SeqCst);
        ACKS[cpu].fetch_max(req_gen, Ordering::Release);

        let vector = crate::arch::x86_64::irq::TLB_SHOOTDOWN_VECTOR as u8;
        // A filtered shootdown must use the same dense CPU mask as ACKS.
        // Never broadcast into parked firmware CPUs outside the online set.
        let sent = crate::arch::x86_64::apic_ids::send_mask(targets, |i| {
            crate::arch::x86_64::smp::send_ipi_to_cpu(i, vector)
        });
        if !sent {
            return shootdown_failed();
        }
        TOTAL_SHOOTDOWNS.fetch_add(1, Ordering::Relaxed);
        let wait_deadline = crate::time::tsc_deadline_ms(500);
        for (remote_cpu, ack) in ACKS.iter().enumerate() {
            if targets & (1 << remote_cpu) == 0 {
                continue;
            }
            while ack.load(Ordering::Acquire) < req_gen {
                if user_targets.is_some() && !super::cpu_has_vm_root(remote_cpu, eff_target_cr3) {
                    break;
                }
                if crate::time::tsc_expired(wait_deadline) {
                    return shootdown_failed();
                }
                core::hint::spin_loop();
            }
        }
        req_gen
    };

    if eff_target_cr3 == 0 && eff_num_pages == 0 && targets == all_remote {
        drain_quarantined_up_to(generation);
    }
    true
}

fn shootdown_failed() -> bool {
    let gen_snap = GENERATION.load(Ordering::SeqCst);
    LAST_TIMEOUT_GEN.fetch_max(gen_snap.saturating_add(2), Ordering::SeqCst);
    SHOOTDOWN_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
    false
}

/// Keep the first 256 references allocation-free. Spill bursts into the same
/// generation protocol, never losing ownership or releasing a frame on timeout.
pub(crate) fn quarantine_frame(frame: PhysAddr) {
    if frame == 0 {
        return;
    }
    let mut q = QUARANTINE_QUEUE.lock();
    let raw = GENERATION.load(Ordering::SeqCst);
    let entry = QuarantinedEntry { frame, min_gen: raw + (raw & 1) };
    let idx = q.len;
    if idx < QUARANTINE_CAPACITY {
        q.entries[idx] = entry;
        q.len += 1;
    } else {
        q.overflow.push(entry);
    }
    QUARANTINE_PENDING.store(q.len + q.overflow.len(), Ordering::Release);
}

/// Lock-free check whether any quarantined frames are awaiting a safe all-CPU shootdown drain.
#[inline]
pub(crate) fn has_quarantined_frames() -> bool {
    QUARANTINE_PENDING.load(Ordering::Acquire) != 0
}

/// Triggers an all-CPU shootdown outside IRQs/spinlocks to drain and free quarantined frames.
pub(crate) fn drain_quarantined_frames() {
    if !has_quarantined_frames()
        || crate::sync::current_cpu_irq_depth() != 0
        || crate::sync::current_cpu_spinlock_depth() != 0
    {
        return;
    }
    let _ = shootdown_tlb(0, 0, 0);
}

fn drain_quarantined_up_to(safe_gen: u64) {
    if QUARANTINE_PENDING.load(Ordering::Acquire) == 0 {
        return;
    }
    loop {
        let mut batch = [0u64; 64];
        let mut count = 0usize;
        {
            let mut q = QUARANTINE_QUEUE.lock();
            let mut write_idx = 0usize;
            for read_idx in 0..q.len {
                let entry = q.entries[read_idx];
                if entry.min_gen < safe_gen && count < batch.len() {
                    batch[count] = entry.frame;
                    count += 1;
                } else {
                    q.entries[write_idx] = entry;
                    write_idx += 1;
                }
            }
            q.len = write_idx;
            // Enqueues sample GENERATION under the queue lock, so the spill
            // is ordered. Retain the suffix belonging to later shootdowns.
            let take = q.overflow.iter().take(batch.len() - count)
                .take_while(|entry| entry.min_gen < safe_gen).count();
            for entry in q.overflow.drain(..take) {
                batch[count] = entry.frame;
                count += 1;
            }
            QUARANTINE_PENDING.store(q.len + q.overflow.len(), Ordering::Release);
        }
        if count == 0 {
            break;
        }
        for &frame in &batch[..count] {
            crate::mm::frame::deallocate_frame(frame);
        }
    }
}

#[inline]
pub fn tlb_quarantine_stats() -> (u64, u64) {
    (
        QUARANTINE_PENDING.load(Ordering::Acquire) as u64,
        SHOOTDOWN_TIMEOUTS.load(Ordering::Relaxed),
    )
}

/// Lock-free remote IPI handler invoked on vector `0x45`.
pub(crate) fn on_tlb_shootdown_ipi() {
    let cpu = crate::arch::current_cpu_index();
    let generation = GENERATION.load(Ordering::SeqCst);
    let last_ack = ACKS[cpu].load(Ordering::Acquire);
    if generation == 0 || (generation & 1) != 0 || last_ack >= generation {
        return;
    }
    let target = TARGET_CR3.load(Ordering::SeqCst);
    let start = START_VADDR.load(Ordering::SeqCst);
    let count = PAGE_COUNT.load(Ordering::SeqCst) as usize;
    if GENERATION.load(Ordering::SeqCst) != generation {
        return;
    }
    if last_ack < LAST_TIMEOUT_GEN.load(Ordering::Acquire) {
        // A prior shootdown timed out before our last ACK: perform a full local TLB flush.
        flush_local_range(0, 0);
    } else if target == 0 || active_cr3() == target {
        flush_local_range(start, count);
    }
    ACKS[cpu].fetch_max(generation, Ordering::Release);
}

#[inline]
pub fn tlb_shootdown_count() -> u64 {
    TOTAL_SHOOTDOWNS.load(Ordering::Relaxed)
}

/// CLONE_VM shares one registration set. Fork snapshots it with the VM and
/// exec creates a fresh set. Release the VM lock before initiating any IPI.
pub fn membarrier_registrations(add: u32) -> u32 {
    super::with_active_vm_space(|vm| {
        vm.membarrier_registrations |= add;
        vm.membarrier_registrations
    })
}

/// Executes a process-wide (`private_cr3 = true`) or global SMP memory and core-serializing barrier
/// for Linux `sys_membarrier(324)` (used by musl `install_new_tls` and Gecko JIT/GC).
#[must_use]
pub fn smp_membarrier(private_cr3: bool) -> bool {
    core::sync::atomic::fence(Ordering::SeqCst);
    let target = if private_cr3 { active_cr3() } else { 0 };
    // A full CR3 reload serializes the instruction stream for SYNC_CORE too.
    let completed = shootdown_tlb(target, 0, 0);
    core::sync::atomic::fence(Ordering::SeqCst);
    completed
}
