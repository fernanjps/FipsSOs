//! Application Processor (AP) Worker Loop and Core Telemetry (`ostd::scheduler::smp_idle`).

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use super::slots::{SLOT_SHELL, SLOT_DAEMON, SLOT_BG_DOWNLOADER};
use super::{BG_DOWNLOADER_ACTIVE, BG_DOWNLOADER_TICKS, BG_DOWNLOADER_SWITCHES};

/// Maximum number of supported CPU cores (`L0-19`: scaled to 64 for bare-metal workstations/servers).
pub const MAX_CPUS: usize = 64;

static BOOT_COMPLETE: AtomicBool = AtomicBool::new(false);
pub(crate) static BSP_IDLE_HLT: AtomicBool = AtomicBool::new(false);

pub(super) fn kick_one_idle_cpu() {
    super::idle_mask::kick(crate::arch::current_cpu_index(), |cpu| {
        crate::arch::smp::send_ipi_to_cpu(cpu, crate::arch::idt::RESCHED_IPI_VECTOR as u8)
    });
}

pub(crate) fn on_resched_ipi(cpu: usize) {
    super::idle_mask::acknowledge(cpu);
}

/// Only workers able to dispatch a task advertise idle (never a sleeping syscall).
pub(super) fn scheduler_idle_hlt(cpu: usize) -> bool {
    crate::arch::without_interrupts(|| {
        super::idle_mask::idle_once(cpu, || {
            // A contended queue is a reason to retry, never to sleep or spin with IF=0.
            super::slots::SCHEDULER_LOCK.try_lock().is_none_or(|table| {
                table.iter().any(|e| super::preempt::slot_runnable_on_cpu(e, cpu))
            })
        }, || {
            if cpu == 0 {
                BSP_IDLE_HLT.store(true, Ordering::Release);
            }
            // SAFETY: IF=0 and no locks held. STI defers delivery through HLT.
            // Mask again until idle publication is withdrawn and IF restored.
            unsafe { core::arch::asm!("sti", "hlt", "cli", options(nostack)) };
            if cpu == 0 {
                BSP_IDLE_HLT.store(false, Ordering::Release);
            }
        })
    })
}

/// Suspends Core 0 (BSP) cleanly in `hlt` while marking BSP as idle for live core accounting.
pub fn bsp_idle_hlt() {
    BSP_IDLE_HLT.store(true, Ordering::Release);
    let rflags: u64;
    // SAFETY: Reading RFLAGS in Ring 0.
    unsafe {
        core::arch::asm!("pushfq", "pop {}", out(reg) rflags, options(nomem, preserves_flags));
    }
    let orig_if = (rflags & (1 << 9)) != 0;
    // SAFETY: Brief interrupt window around `hlt` wakes on IRQ0/IRQ1/IRQ12, preserving caller IF.
    unsafe {
        core::arch::asm!("sti", "hlt", options(nomem, nostack));
        if !orig_if {
            core::arch::asm!("cli", options(nomem, nostack));
        }
    }
    BSP_IDLE_HLT.store(false, Ordering::Release);
}

/// Records a hardware LAPIC periodic timer IRQ on an Application Processor (`AP`),
/// resolving `cpu_idx` in O(1) via `CpuLocal` (`GS_BASE`) and driving SMP Ring 3 scheduling.
pub fn on_ap_timer_irq(
    _lapic_id: u32,
    tf: &mut crate::arch::sigframe::IrqTrapFrame,
    fpu: &mut crate::arch::fpu::FpuState,
) -> bool {
    let cpu_idx = crate::arch::current_cpu_index();
    if cpu_idx == 0 || cpu_idx >= MAX_CPUS {
        return false;
    }
    let blk = &CPU_CONTROLS[cpu_idx];
    blk.irq_ticks.fetch_add(1, Ordering::Relaxed);

    if (tf.cs & 0b11) == 3 {
        blk.compute_ticks.fetch_add(1, Ordering::Relaxed);
        super::RING3_TICKS.fetch_add(1, Ordering::Relaxed);
        super::telemetry::bump_slot_tick(blk.active_proc_slot.load(Ordering::Relaxed));
        let (_, needs_user_exit) = super::preempt::on_timer_preempt_ring3(cpu_idx, tf, fpu);
        return needs_user_exit;
    }
    false
}

/// Signals that BSP initialization and VFS mounting are complete so APs can enable interrupts.
pub fn mark_boot_complete() {
    BOOT_COMPLETE.store(true, Ordering::Release);
}

/// Returns whether initial kernel boot and VFS mounting have completed.
pub fn is_boot_complete() -> bool {
    BOOT_COMPLETE.load(Ordering::Acquire)
}

/// Per-core control block (`CpuControlBlock` / `CpuLocal`).
pub struct CpuControlBlock {
    pub cpu_id: u32,
    pub lapic_id: AtomicU64,
    pub is_bsp: AtomicBool,
    pub online: AtomicBool,
    pub active_proc_slot: AtomicU64,
    pub irq_ticks: AtomicU64,
    pub total_switches: AtomicU64,
    pub idle_ticks: AtomicU64,
    pub compute_ticks: AtomicU64,
}

impl CpuControlBlock {
    pub const fn new(cpu_id: u32) -> Self {
        Self {
            cpu_id,
            lapic_id: AtomicU64::new(0),
            is_bsp: AtomicBool::new(false),
            online: AtomicBool::new(false),
            active_proc_slot: AtomicU64::new(SLOT_SHELL),
            irq_ticks: AtomicU64::new(0),
            total_switches: AtomicU64::new(0),
            idle_ticks: AtomicU64::new(0),
            compute_ticks: AtomicU64::new(0),
        }
    }
}

const fn init_cpu_controls() -> [CpuControlBlock; MAX_CPUS] {
    let mut arr = [const { CpuControlBlock::new(0) }; MAX_CPUS];
    let mut i = 0usize;
    while i < MAX_CPUS {
        arr[i] = CpuControlBlock::new(i as u32);
        i += 1;
    }
    arr
}

pub(crate) static CPU_CONTROLS: [CpuControlBlock; MAX_CPUS] = init_cpu_controls();

/// Registers the Bootstrap Processor (BSP) in the CPU control table.
pub fn register_bsp(lapic_id: u32) {
    CPU_CONTROLS[0].lapic_id.store(lapic_id as u64, Ordering::Release);
    CPU_CONTROLS[0].is_bsp.store(true, Ordering::Release);
    CPU_CONTROLS[0].online.store(true, Ordering::Release);
    CPU_CONTROLS[0].active_proc_slot.store(SLOT_SHELL, Ordering::Release);
}

/// Registers an Application Processor (AP) as online in the CPU control table.
pub fn register_ap_online(cpu_id: u32, lapic_id: u32) {
    let idx = cpu_id as usize;
    if idx == 0 || idx >= MAX_CPUS {
        return;
    }
    let block = &CPU_CONTROLS[idx];
    block.lapic_id.store(lapic_id as u64, Ordering::Release);
    block.is_bsp.store(false, Ordering::Release);
    block.active_proc_slot.store(SLOT_DAEMON, Ordering::Release);
    block.online.store(true, Ordering::Release);
}

/// Returns whether the specified CPU is marked online.
pub fn is_ap_online(cpu_id: u32) -> bool {
    let idx = cpu_id as usize;
    if idx < MAX_CPUS {
        CPU_CONTROLS[idx].online.load(Ordering::Acquire)
    } else {
        false
    }
}

/// Returns the total count of online processors.
pub fn online_cpu_count() -> usize {
    let ct = CPU_CONTROLS
        .iter()
        .filter(|c| c.online.load(Ordering::Acquire))
        .count();
    ct.max(1)
}

/// Returns a reference to the `CpuControlBlock` of the requested core.
pub fn cpu_control_block(cpu_id: usize) -> Option<&'static CpuControlBlock> {
    if cpu_id < MAX_CPUS && CPU_CONTROLS[cpu_id].online.load(Ordering::Acquire) {
        Some(&CPU_CONTROLS[cpu_id])
    } else {
        None
    }
}

/// Concurrent distributed execution loop for an Application Processor (`AP`).
///
/// Executes secondary worker threads concurrently on Core 1:
/// - Drains Zero-Syscall shared memory I/O rings (`ostd::ipc`) without context switch overhead.
/// - When `BG_DOWNLOADER_ACTIVE` is true, Core 1 executes background download tasks (`SLOT_BG_DOWNLOADER`).
/// - When `DAEMON_ACTIVE` is true, Core 1 executes `npu-telemetryd` tasks (`SLOT_DAEMON`).
/// - Idle Power Governor: When no work is queued, Core 1 executes `hlt` with interrupts enabled (`sti; hlt`).
pub fn ap_worker_loop(cpu_id: u32) -> ! {
    let idx = cpu_id as usize;
    if idx == 0 || idx >= MAX_CPUS {
        crate::arch::halt_loop();
    }
    let block = &CPU_CONTROLS[idx];

    // Keep interrupts disabled (IF=0) on APs until BSP completes boot & VFS mounting.
    while !BOOT_COMPLETE.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }

    // Service IPIs during deferred work, including disk I/O and VM cleanup.
    // The boot barrier above guarantees the AP IDT and GS are ready.
    unsafe { core::arch::asm!("sti", options(nostack)) };
    crate::sync::check_irq_lock_nesting();
    loop {
        let mut did_work = false;

        // 0. Drain any deferred futex/ext2 reap work and run any Ready SMP Ring 3 task on this AP core
        super::reap::drain_deferred_work();
        if super::preempt::run_ready_task_on_ap(idx) {
            did_work = true;
        }

        // 1. Poll non-blocking network/remote console, Ring 0 async Executor, & Zero-Syscall IPC rings with IF=1
        if idx == 1 {
            crate::net::poll_network_and_remote_console();
            super::daemon::poll_registered_executor();
            crate::bus::usb::xhci::service_hotplug();
        }
        let processed_rings = crate::ipc::poll_active_rings();
        if processed_rings > 0 {
            block.compute_ticks.fetch_add(processed_rings as u64, Ordering::Relaxed);
            did_work = true;
        }

        // 2. Background downloader workload
        if BG_DOWNLOADER_ACTIVE.load(Ordering::Acquire) {
            block.active_proc_slot.store(SLOT_BG_DOWNLOADER, Ordering::Release);
            BG_DOWNLOADER_TICKS.fetch_add(1, Ordering::Relaxed);
            let bsw = BG_DOWNLOADER_SWITCHES.fetch_add(1, Ordering::Relaxed) + 1;
            block.compute_ticks.fetch_add(1, Ordering::Relaxed);
            block.total_switches.store(bsw, Ordering::Relaxed);
            did_work = true;
        }

        if !did_work {
            // Idle Power Governor: AP suspends cleanly with IF=1 (`sti; hlt`) waiting for next IRQ/IPI.
            block.idle_ticks.fetch_add(1, Ordering::Relaxed);
            let pause_iters = crate::arch::x86_64::power_battery::idle_pause_iters();
            let hlt_cycles = crate::arch::x86_64::power_battery::idle_hlt_cycles();
            for _ in 0..pause_iters {
                core::arch::x86_64::_mm_pause();
            }
            for _ in 0..hlt_cycles {
                if !scheduler_idle_hlt(idx) {
                    break;
                }
            }
        } else {
            for _ in 0..32 {
                core::arch::x86_64::_mm_pause();
            }
        }
    }
}

/// Records an idle tick spent in HLT state for the given CPU core.
pub fn record_idle_tick(cpu_id: usize) {
    if cpu_id < MAX_CPUS {
        CPU_CONTROLS[cpu_id].idle_ticks.fetch_add(1, Ordering::Relaxed);
        CPU_CONTROLS[cpu_id].irq_ticks.fetch_add(1, Ordering::Relaxed);
    }
}

/// Records active compute ticks for the given CPU core.
pub fn record_compute_tick(cpu_id: usize, count: u64) {
    if cpu_id < MAX_CPUS {
        CPU_CONTROLS[cpu_id].compute_ticks.fetch_add(count, Ordering::Relaxed);
        CPU_CONTROLS[cpu_id].irq_ticks.fetch_add(count, Ordering::Relaxed);
    }
}

/// Calculates the real-time CPU utilization percentage (0..100%) based on compute vs idle ticks.
pub fn cpu_usage_percent(cpu_id: usize) -> u32 {
    if cpu_id < MAX_CPUS {
        let compute = CPU_CONTROLS[cpu_id].compute_ticks.load(Ordering::Relaxed);
        let idle = CPU_CONTROLS[cpu_id].idle_ticks.load(Ordering::Relaxed);
        let total = compute + idle;
        if total == 0 {
            0
        } else {
            ((compute * 100) / total).min(100) as u32
        }
    } else {
        0
    }
}

/// Returns the process slot currently assigned and running on the requested CPU.
pub fn active_proc_slot_on_cpu(cpu_id: usize) -> u64 {
    if cpu_id < MAX_CPUS {
        CPU_CONTROLS[cpu_id].active_proc_slot.load(Ordering::Acquire)
    } else {
        0
    }
}

