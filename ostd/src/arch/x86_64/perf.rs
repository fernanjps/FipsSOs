//! Lock-Free Per-CPU Performance Event Counters & Safe PMU Probing (`ostd::arch::x86_64::perf`).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::scheduler::MAX_CPUS;

const IA32_FIXED_CTR0: u32 = 0x0000_0309; // Retired instructions (when architectural PMU v2+ exposes fixed ctrs)
const IA32_FIXED_CTR1: u32 = 0x0000_030A; // Unhalted core cycles

static PERCPU_SYSCALLS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static PERCPU_CTX_SWITCHES: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static PERCPU_PAGE_FAULTS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static PERCPU_IRQS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

static PMU_VERSION: AtomicU32 = AtomicU32::new(0);
static PMU_GP_CTRS: AtomicU32 = AtomicU32::new(0);
static PMU_FIXED_CTRS: AtomicU32 = AtomicU32::new(0);
static PMU_FIXED_READ_SAFE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Fixed-layout C-ABI performance snapshot (`120` bytes) shared with `/bin/perf` and GUI Live Monitor.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PerfSnapshot {
    pub syscalls: u64,
    pub context_switches: u64,
    pub page_faults: u64,
    pub cow_faults: u64,
    pub tlb_shootdowns: u64,
    pub irq_total: u64,
    pub block_cache_hits: u64,
    pub block_cache_misses: u64,
    pub page_cache_hits: u64,
    pub page_cache_misses: u64,
    pub tsc_cycles: u64,
    pub hpet_ns: u64,
    pub pmu_version: u32,
    pub pmu_fixed_ctrs: u32,
    pub pmu_inst_retired: u64,
    pub pmu_cpu_cycles: u64,
}

const _: [u8; 120] = [0u8; core::mem::size_of::<PerfSnapshot>()];

#[inline]
pub fn inc_syscall() {
    PERCPU_SYSCALLS[super::current_cpu_index()].fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn inc_context_switch() {
    PERCPU_CTX_SWITCHES[super::current_cpu_index()].fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn inc_page_fault() {
    PERCPU_PAGE_FAULTS[super::current_cpu_index()].fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn inc_irq() {
    PERCPU_IRQS[super::current_cpu_index()].fetch_add(1, Ordering::Relaxed);
}

fn read_cpuid_max_leaf_and_pmu() -> (u32, u32, u32, u32) {
    let max_leaf: u32;
    // SAFETY: `cpuid` with leaf `0` is always valid on x86_64; preserving `rbx` explicitly.
    unsafe {
        core::arch::asm!(
            "push rbx",
            "mov eax, 0",
            "cpuid",
            "pop rbx",
            out("eax") max_leaf,
            out("ecx") _,
            out("edx") _,
            options(nomem, preserves_flags),
        );
    }
    if max_leaf < 0x0A {
        return (0, 0, 0, 0);
    }

    let eax: u32;
    let edx: u32;
    // SAFETY: CPUID leaf `0x0A` (Architectural Performance Monitoring) when `max_leaf >= 0x0A`.
    unsafe {
        core::arch::asm!(
            "push rbx",
            "mov eax, 0x0A",
            "cpuid",
            "pop rbx",
            out("eax") eax,
            out("ecx") _,
            out("edx") edx,
            options(nomem, preserves_flags),
        );
    }
    let version = eax & 0xFF;
    let gp_ctrs = (eax >> 8) & 0xFF;
    let bit_width = (eax >> 16) & 0xFF;
    let fixed_ctrs = if version >= 2 { edx & 0x1F } else { 0 };
    (version, gp_ctrs, fixed_ctrs, bit_width)
}

/// Probes x86_64 Architectural PMU capabilities safely using CPUID `0x0A` and `#GP`-safe MSR probing.
pub fn init() {
    let (ver, gp, fixed, width) = read_cpuid_max_leaf_and_pmu();
    PMU_VERSION.store(ver, Ordering::Release);
    PMU_GP_CTRS.store(gp, Ordering::Release);
    PMU_FIXED_CTRS.store(fixed, Ordering::Release);

    let safe_fixed = if ver >= 2 && fixed >= 2 {
        let _ = super::msr::wrmsr_safe(0x38D, 0x33); // IA32_FIXED_CTR_CTRL: CTR0+CTR1 user+kernel
        let _ = super::msr::wrmsr_safe(0x38F, (1u64 << 32) | (1u64 << 33)); // IA32_PERF_GLOBAL_CTRL
        super::msr::rdmsr_safe(IA32_FIXED_CTR0).is_some()
            && super::msr::rdmsr_safe(IA32_FIXED_CTR1).is_some()
    } else {
        false
    };
    PMU_FIXED_READ_SAFE.store(safe_fixed, Ordering::Release);

    crate::early_println!(
        "[ostd::perf] Contadores per-CPU lock-free activos | PMU CPUID.0Ah v{} (GP={}, Fixed={}, {}-bit, FixedMSR={})",
        ver,
        gp,
        fixed,
        width,
        if safe_fixed { "OK" } else { "TSC/SW" }
    );
}

#[inline]
fn sum_percpu(arr: &[AtomicU64; MAX_CPUS]) -> u64 {
    arr.iter().map(|c| c.load(Ordering::Relaxed)).sum()
}

/// Captures a consolidated kernel-wide performance snapshot combining per-CPU counters,
/// VM CoW stats, TLB shootdowns, block & page cache metrics, TSC/HPET clocks, and PMU MSRs.
pub fn snapshot(page_cache_hits: u64, page_cache_misses: u64) -> PerfSnapshot {
    let vmf = crate::mm::vm_fault_stats();
    let bcache = crate::storage::block_cache_stats();
    let irqs = super::irq::irq_counts();
    let hpet = super::ioapic::hpet_snapshot();

    let percpu_irqs = sum_percpu(&PERCPU_IRQS);
    let irq_table_sum = irqs.timer
        + irqs.keyboard
        + irqs.mouse
        + irqs.e1000_msi
        + irqs.ahci_msi
        + irqs.nvme_msi
        + irqs.xhci_msi
        + irqs.tlb_shootdown
        + irqs.resched_ipi
        + irqs.spurious;

    let hpet_ns = if hpet.active && hpet.period_fs > 0 {
        ((hpet.counter as u128).saturating_mul(hpet.period_fs as u128) / 1_000_000u128) as u64
    } else {
        let hz = crate::time::tsc_hz().max(1) as u128;
        ((crate::time::read_tsc() as u128).saturating_mul(1_000_000_000u128) / hz) as u64
    };

    let (inst_retired, cpu_cycles) = if PMU_FIXED_READ_SAFE.load(Ordering::Acquire) {
        (
            super::msr::rdmsr_safe(IA32_FIXED_CTR0).unwrap_or(0),
            super::msr::rdmsr_safe(IA32_FIXED_CTR1).unwrap_or(0),
        )
    } else {
        (0, 0)
    };

    let ctx_sw = sum_percpu(&PERCPU_CTX_SWITCHES).max(crate::scheduler::smp_sched_stats().smp_switches);

    PerfSnapshot {
        syscalls: sum_percpu(&PERCPU_SYSCALLS),
        context_switches: ctx_sw,
        page_faults: sum_percpu(&PERCPU_PAGE_FAULTS),
        cow_faults: vmf.cow_faults,
        tlb_shootdowns: crate::mm::tlb_shootdown_count(),
        irq_total: percpu_irqs.max(irq_table_sum),
        block_cache_hits: bcache.hits,
        block_cache_misses: bcache.misses,
        page_cache_hits,
        page_cache_misses,
        tsc_cycles: crate::time::read_tsc(),
        hpet_ns,
        pmu_version: PMU_VERSION.load(Ordering::Acquire),
        pmu_fixed_ctrs: PMU_FIXED_CTRS.load(Ordering::Acquire),
        pmu_inst_retired: inst_retired,
        pmu_cpu_cycles: cpu_cycles,
    }
}

/// Returns per-CPU `(syscalls, ctx_switches, page_faults, irqs)` tuples up to `MAX_CPUS`.
pub fn per_cpu_counts() -> [(u64, u64, u64, u64); MAX_CPUS] {
    let mut out = [(0u64, 0u64, 0u64, 0u64); MAX_CPUS];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = (
            PERCPU_SYSCALLS[i].load(Ordering::Relaxed),
            PERCPU_CTX_SWITCHES[i].load(Ordering::Relaxed),
            PERCPU_PAGE_FAULTS[i].load(Ordering::Relaxed),
            PERCPU_IRQS[i].load(Ordering::Relaxed),
        );
    }
    out
}

/// Returns `(version, gp_ctrs, fixed_ctrs)` probed from CPUID leaf `0x0A`.
pub fn pmu_caps() -> (u32, u32, u32) {
    (
        PMU_VERSION.load(Ordering::Acquire),
        PMU_GP_CTRS.load(Ordering::Acquire),
        PMU_FIXED_CTRS.load(Ordering::Acquire),
    )
}
