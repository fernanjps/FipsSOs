pub mod acpi_tables;
pub(crate) mod apic_ids;
pub mod audio;
pub mod entropy;
pub mod exec_stack;
mod fp_image;
pub mod fpu;
pub mod gdt;
pub mod idt;
pub mod ioapic;
pub mod input_events;
pub mod irq;
pub mod keyboard;
pub mod mouse;
pub mod msr;
pub mod perf;
pub mod power_battery;
pub mod rtc_power;
pub mod sensors;
pub mod serial;
pub mod sigframe;
pub mod smp;
pub mod syscall;
pub mod topology;
mod user_address;
mod sig_policy;
pub mod user_ctx;

/// Initializes x86_64 architectural tables (FPU/SSE2, GDT, TSS, IDT, PIC/PIT, Syscall MSRs, and SMP).
pub fn init() {
    crate::time::calibrate_tsc_pit();
    acpi_tables::init();
    fpu::init();
    gdt::init();
    idt::init();
    // SAFETY: BSP only, with a loaded IDT, validated ACPI tables and IRQs disabled.
    unsafe {
        let bsp = smp::ensure_bsp_lapic_ready();
        ioapic::init_interrupt_controllers(bsp);
    }
    entropy::init();
    perf::init();
    syscall::init();
    smp::init();
    audio::init();
    power_battery::init();
}

/// Disables interrupts and halts the x86_64 processor in an infinite loop.
pub fn halt_loop() -> ! {
    loop {
        // SAFETY: `cli` and `hlt` are privileged CPU instructions valid in Ring 0
        // when shutting down or idling the core after panic/completion.
        unsafe {
            core::arch::asm!("cli", "hlt", options(nomem, nostack));
        }
    }
}

/// Read IF without changing the caller's interrupt state.
#[inline]
pub(crate) fn interrupts_enabled() -> bool {
    let flags: u64;
    // SAFETY: Balanced stack access reads only the local RFLAGS.
    unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(preserves_flags)); }
    flags & (1 << 9) != 0
}

/// Disables hardware interrupts on the current CPU core while executing closure `f`,
/// restoring the previous interrupt state (IF flag in RFLAGS) upon return.
#[inline]
pub fn without_interrupts<F, R>(f: F) -> R
where
    F: FnOnce() -> R,
{
    let saved_rflags: u64;
    // SAFETY: Ring 0, balanced stack access. CLI only masks interrupts on this CPU.
    unsafe {
        core::arch::asm!(
            "pushfq",
            "pop {}",
            "cli",
            out(reg) saved_rflags,
            options(preserves_flags)
        );
    }
    let res = f();
    if (saved_rflags & (1 << 9)) != 0 {
        // SAFETY: Restore IF only if this invocation disabled it on entry.
        unsafe {
            core::arch::asm!("sti", options(nostack, preserves_flags));
        }
    }
    res
}

/// Returns the initial APIC/CPU ID of the executing CPU core using CPUID leaf 1.
#[inline]
pub fn current_cpu_id() -> usize {
    let ebx: u32;
    // SAFETY: CPUID leaf 1 exists on x86_64. Save RBX and declare the remaining clobbers.
    unsafe {
        core::arch::asm!(
            "push rbx",
            "mov eax, 1",
            "cpuid",
            "mov {0:e}, ebx",
            "pop rbx",
            out(reg) ebx,
            out("eax") _,
            out("ecx") _,
            out("edx") _,
            options(nomem, preserves_flags),
        );
    }
    ((ebx >> 24) & 0xFF) as usize
}

/// Returns the logical per-CPU index (`0..MAX_CPUS`) stored in `CpuLocal.cpu_id` (`gs:[0x20]`).
/// Falls back to `0` during early boot before `syscall::init_core` sets `IA32_GS_BASE`.
#[inline]
pub fn current_cpu_index() -> usize {
    if !syscall::is_percpu_gs_ready() {
        return 0;
    }
    let id: u64;
    // SAFETY: After `syscall::init_core`, `GS.base` points to `CpuLocal` in Ring 0.
    unsafe {
        core::arch::asm!(
            "mov {}, gs:[0x20]",
            out(reg) id,
            options(nostack, readonly, preserves_flags)
        );
    }
    (id as usize).min(crate::scheduler::MAX_CPUS - 1)
}
