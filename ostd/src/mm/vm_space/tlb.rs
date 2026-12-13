//! Local TLB Invalidations & SMP IPI Shootdown Engine (`ostd::mm::vm_space::tlb`).

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use super::{active_cr3, reload_active_cr3};
use crate::{mm::PhysAddr, mm::VirtAddr, mm::PAGE_SIZE};

#[cfg(target_arch = "x86_64")]
use crate::scheduler::{cpu_control_block, MAX_CPUS};

static REQUEST_BUSY: AtomicBool = AtomicBool::new(false);
static GENERATION: AtomicU64 = AtomicU64::new(0);
static TARGET_CR3: AtomicU64 = AtomicU64::new(0);
static START_VADDR: AtomicU64 = AtomicU64::new(0);
static PAGE_COUNT: AtomicU64 = AtomicU64::new(0);
static ACKS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

struct RequestGuard;

impl Drop for RequestGuard {
    fn drop(&mut self) {
        REQUEST_BUSY.store(false, Ordering::Release);
    }
}

static TOTAL_SHOOTDOWNS: AtomicU64 = AtomicU64::new(0);
static QUARANTINED_FRAMES: AtomicU64 = AtomicU64::new(0);
static SHOOTDOWN_TIMEOUTS: AtomicU64 = AtomicU64::new(0);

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
/// Broadcasts vector `0x45` and waits for CPUs that could still hold the affected translations.
/// On timeout, callers keep affected frames quarantined.
pub(crate) fn shootdown_tlb(target_cr3: PhysAddr, start_vaddr: VirtAddr, num_pages: usize) -> bool {
    debug_assert_eq!(crate::sync::current_cpu_irq_depth(), 0, "TLB shootdown in IRQ");
    if target_cr3 == 0 || active_cr3() == target_cr3 {
        flush_local_range(start_vaddr, num_pages);
    }
    if !crate::scheduler::is_boot_complete() {
        return true;
    }
    let cpu = crate::arch::current_cpu_index();
    let mut targets = (0..MAX_CPUS)
        .filter(|&i| i != cpu && cpu_control_block(i).is_some())
        .fold(0u64, |mask, i| mask | (1 << i));
    let user_targets = super::remote_cpus_for_cr3(target_cr3, cpu);
    if let Some(mask) = user_targets {
        targets &= mask;
    }
    if targets == 0 {
        return true;
    }
    if crate::sync::current_cpu_spinlock_depth() != 0 {
        return shootdown_failed();
    }

    // The request reservation does not disable IRQs. A caller already in an
    // IRQ/syscall can also service the published request while contending.
    let deadline = crate::time::tsc_deadline_ms(500);
    while REQUEST_BUSY.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        on_tlb_shootdown_ipi();
        if crate::time::tsc_expired(deadline) {
            return shootdown_failed();
        }
        core::hint::spin_loop();
    }
    let _request = RequestGuard;
    let writing = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    TARGET_CR3.store(target_cr3, Ordering::SeqCst);
    START_VADDR.store(start_vaddr, Ordering::SeqCst);
    PAGE_COUNT.store(num_pages as u64, Ordering::SeqCst);
    let generation = writing + 1;
    GENERATION.store(generation, Ordering::SeqCst);

    if !crate::arch::x86_64::smp::send_ipi_all_excluding_self(
        crate::arch::x86_64::irq::TLB_SHOOTDOWN_VECTOR as u8,
    ) {
        return shootdown_failed();
    }
    TOTAL_SHOOTDOWNS.fetch_add(1, Ordering::Relaxed);
    let deadline = crate::time::tsc_deadline_ms(500);
    for (cpu, ack) in ACKS.iter().enumerate() {
        if targets & (1 << cpu) == 0 {
            continue;
        }
        while ack.load(Ordering::Acquire) != generation {
            if user_targets.is_some() && !super::cpu_has_vm_root(cpu, target_cr3) {
                break;
            }
            if crate::time::tsc_expired(deadline) {
                return shootdown_failed();
            }
            core::hint::spin_loop();
        }
    }
    true
}

fn shootdown_failed() -> bool {
    SHOOTDOWN_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
    false
}

/// Permanently quarantines a physical frame when SMP TLB shootdown failed to ACK,
/// preventing stale remote TLB entries from causing physical Use-After-Free.
#[inline]
pub(crate) fn quarantine_frame(frame: PhysAddr) {
    let q = QUARANTINED_FRAMES.fetch_add(1, Ordering::Relaxed) + 1;
    crate::early_println!("[ostd::tlb] Quarantined frame {:#x} (total={})", frame, q);
}

#[inline]
pub fn tlb_quarantine_stats() -> (u64, u64) {
    (
        QUARANTINED_FRAMES.load(Ordering::Relaxed),
        SHOOTDOWN_TIMEOUTS.load(Ordering::Relaxed),
    )
}

/// Lock-free remote IPI handler invoked on vector `0x45`.
pub(crate) fn on_tlb_shootdown_ipi() {
    let cpu = crate::arch::current_cpu_index();
    let generation = GENERATION.load(Ordering::SeqCst);
    let last_ack = ACKS[cpu].load(Ordering::Relaxed);
    if generation == 0 || generation & 1 != 0 || last_ack >= generation {
        return;
    }
    let target = TARGET_CR3.load(Ordering::SeqCst);
    let start = START_VADDR.load(Ordering::SeqCst);
    let count = PAGE_COUNT.load(Ordering::SeqCst) as usize;
    if GENERATION.load(Ordering::SeqCst) != generation {
        return;
    }
    if last_ack.wrapping_add(2) != generation {
        // A timed-out request may have been replaced before this CPU could service it.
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
