//! Symmetric Multi-Processing (SMP), x2APIC/xAPIC & AP Bootstrapping (`ostd::arch::x86_64::smp`).
//!
//! Conforms to the Limine MP / SMP Boot Protocol (`L0-19`):
//! - Supports up to `MAX_CPUS = 64` logical CPUs with dynamically allocated dedicated stacks
//!   (32 KiB kernel, 32 KiB IRQ, 8 KiB IST1 `#DF`, 128 KiB syscall) and safe parking for excess CPUs.
//! - Detects and supports architectural x2APIC (`CPUID.01H:ECX[21]` + `IA32_APIC_BASE[10]`,
//!   MSRs `0x800..0x83F`) with transparent fallback to xAPIC MMIO.
//! - Calibrates the AP Local APIC periodic timer against TSC/PIT on the BSP (~100 Hz).

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::scheduler::MAX_CPUS;

/// Dedicated 32 KiB bootstrap/kernel stack per Application Processor (AP).
pub const AP_STACK_SIZE: usize = 32 * 1024;

static LAPIC_VIRT: AtomicU64 = AtomicU64::new(0);
static X2APIC_ACTIVE: AtomicBool = AtomicBool::new(false);
static LAPIC_TIMER_10MS_TICKS: AtomicU32 = AtomicU32::new(0x0008_0000);

static AP_LAPIC_MAP: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(u32::MAX) }; MAX_CPUS];
static AP_STACK_TOPS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

const IA32_APIC_BASE_MSR: u32 = 0x1B;
const APIC_BASE_X2APIC: u64 = 1 << 10;
const APIC_BASE_ENABLE: u64 = 1 << 11;

const X2APIC_MSR_ID: u32 = 0x802;
const X2APIC_MSR_TPR: u32 = 0x808;
const X2APIC_MSR_EOI: u32 = 0x80B;
const X2APIC_MSR_SVR: u32 = 0x80F;
const X2APIC_MSR_ICR: u32 = 0x830;
const X2APIC_MSR_LVT_TIMER: u32 = 0x832;
const X2APIC_MSR_TIMER_INIT: u32 = 0x838;
const X2APIC_MSR_TIMER_CURR: u32 = 0x839;
const X2APIC_MSR_TIMER_DIV: u32 = 0x83E;

const DEFAULT_LAPIC_PHYS: u64 = 0xFEE0_0000;

/// Returns whether architectural x2APIC MSR mode (`0x800..0x83F`) is active.
#[inline]
pub fn is_x2apic_active() -> bool {
    X2APIC_ACTIVE.load(Ordering::Acquire)
}

#[inline]
fn cpuid_supports_x2apic() -> bool {
    let ecx: u32;
    // SAFETY: CPUID leaf 1 is universally available on x86_64.
    unsafe {
        core::arch::asm!(
            "push rbx",
            "mov eax, 1",
            "cpuid",
            "pop rbx",
            out("eax") _,
            out("ecx") ecx,
            out("edx") _,
            options(nomem, preserves_flags)
        );
    }
    (ecx & (1 << 21)) != 0
}

#[inline]
unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    core::arch::asm!(
        "rdmsr",
        in("ecx") msr,
        out("eax") lo,
        out("edx") hi,
        options(nomem, nostack, preserves_flags)
    );
    ((hi as u64) << 32) | (lo as u64)
}

#[inline]
unsafe fn wrmsr(msr: u32, val: u64) {
    core::arch::asm!(
        "wrmsr",
        in("ecx") msr,
        in("eax") (val as u32),
        in("edx") ((val >> 32) as u32),
        options(nomem, nostack, preserves_flags)
    );
}

fn madt_lapic_phys() -> u64 {
    let acpi = super::acpi_tables::info();
    if acpi.valid && acpi.local_apic_addr != 0 {
        acpi.local_apic_addr
    } else {
        DEFAULT_LAPIC_PHYS
    }
}

/// Configures and enables the Local APIC in x2APIC MSR mode (if firmware enabled it or CPU supports
/// it cleanly without `#GP`) or transparent xAPIC MMIO mode.
pub unsafe fn init_local_apic() {
    let mut apic_base = rdmsr(IA32_APIC_BASE_MSR);
    let already_x2apic = (apic_base & APIC_BASE_X2APIC) != 0;
    let want_x2apic = already_x2apic || X2APIC_ACTIVE.load(Ordering::Acquire);

    let mut use_x2apic = false;
    if want_x2apic && cpuid_supports_x2apic() {
        let target = apic_base | APIC_BASE_ENABLE | APIC_BASE_X2APIC;
        if target != apic_base {
            let _ = super::msr::wrmsr_safe(IA32_APIC_BASE_MSR, target);
            apic_base = rdmsr(IA32_APIC_BASE_MSR);
        }
        if (apic_base & (APIC_BASE_ENABLE | APIC_BASE_X2APIC)) == (APIC_BASE_ENABLE | APIC_BASE_X2APIC)
            && super::msr::rdmsr_safe(X2APIC_MSR_ID).is_some()
        {
            use_x2apic = true;
        }
    } else if !want_x2apic && LAPIC_VIRT.load(Ordering::Acquire) == 0 && cpuid_supports_x2apic() {
        // On BSP first init: probe x2APIC if ACPI MADT advertised Type 9 x2APIC entries.
        let acpi = super::acpi_tables::info();
        if acpi.valid && acpi.has_x2apic_madt {
            let target = apic_base | APIC_BASE_ENABLE | APIC_BASE_X2APIC;
            if super::msr::wrmsr_safe(IA32_APIC_BASE_MSR, target) {
                apic_base = rdmsr(IA32_APIC_BASE_MSR);
                if (apic_base & APIC_BASE_X2APIC) != 0 && super::msr::rdmsr_safe(X2APIC_MSR_ID).is_some() {
                    use_x2apic = true;
                }
            }
        }
    }

    // Never access xAPIC MMIO on a CPU already in x2APIC mode, or
    // start an AP in a mode incompatible with the BSP's IPI/EOI path.
    if (!use_x2apic && (want_x2apic || apic_base & APIC_BASE_X2APIC != 0))
        || (use_x2apic && LAPIC_VIRT.load(Ordering::Acquire) != 0)
    {
        super::halt_loop();
    }
    if use_x2apic {
        X2APIC_ACTIVE.store(true, Ordering::Release);
        wrmsr(X2APIC_MSR_SVR, 0x1FF);
        wrmsr(X2APIC_MSR_TPR, 0);
        wrmsr(X2APIC_MSR_EOI, 0);
        return;
    }

    if (apic_base & APIC_BASE_ENABLE) == 0 {
        apic_base |= APIC_BASE_ENABLE;
        wrmsr(IA32_APIC_BASE_MSR, apic_base);
    }

    let msr_phys = apic_base & 0x000F_FFFF_FFFF_F000;
    let lapic_phys = if msr_phys != 0 { msr_phys } else { madt_lapic_phys() };
    let existing = LAPIC_VIRT.load(Ordering::Acquire);
    let lapic_virt = if existing != 0 {
        existing
    } else {
        let virt = crate::mm::map_kernel_mmio(lapic_phys, 4096);
        LAPIC_VIRT.store(virt, Ordering::Release);
        virt
    };

    core::ptr::write_volatile((lapic_virt + 0x0F0) as *mut u32, 0x1FF); // SVR: Enable + vector 0xFF
    core::ptr::write_volatile((lapic_virt + 0x080) as *mut u32, 0);     // TPR: accept all
    core::ptr::write_volatile((lapic_virt + 0x0B0) as *mut u32, 0);     // EOI: clear pending
}

/// Ensures the BSP Local APIC is enabled and returns its 8-bit LAPIC ID for I/O APIC/MSI routing.
pub unsafe fn ensure_bsp_lapic_ready() -> u8 {
    if !X2APIC_ACTIVE.load(Ordering::Acquire) && LAPIC_VIRT.load(Ordering::Acquire) == 0 {
        init_local_apic();
    }
    u8::try_from(current_lapic_id()).unwrap_or(u8::MAX)
}

/// Calibrates the Local APIC Timer tick count for a 10 ms (~100 Hz) period using the TSC/PIT clock.
unsafe fn calibrate_lapic_timer_10ms() -> u32 {
    if X2APIC_ACTIVE.load(Ordering::Acquire) {
        wrmsr(X2APIC_MSR_TIMER_DIV, 0x3);
        wrmsr(X2APIC_MSR_LVT_TIMER, 0x0001_0000); // Masked one-shot
        wrmsr(X2APIC_MSR_TIMER_INIT, 0xFFFF_FFFF);
        crate::time::tsc_delay_us(10_000);
        let curr = rdmsr(X2APIC_MSR_TIMER_CURR) as u32;
        wrmsr(X2APIC_MSR_TIMER_INIT, 0);
        let elapsed = 0xFFFF_FFFFu32.saturating_sub(curr);
        return if elapsed == 0 { 0x0008_0000 } else { elapsed.clamp(0x0001_0000, 0x1000_0000) };
    }
    let base = LAPIC_VIRT.load(Ordering::Acquire);
    if base == 0 {
        return 0x0008_0000;
    }
    core::ptr::write_volatile((base + 0x3E0) as *mut u32, 0x3);         // Divide by 16
    core::ptr::write_volatile((base + 0x320) as *mut u32, 0x0001_0000); // Masked one-shot
    core::ptr::write_volatile((base + 0x380) as *mut u32, 0xFFFF_FFFF); // Start countdown
    crate::time::tsc_delay_us(10_000);
    let curr = core::ptr::read_volatile((base + 0x390) as *const u32);
    core::ptr::write_volatile((base + 0x380) as *mut u32, 0);           // Stop BSP LAPIC timer
    let elapsed = 0xFFFF_FFFFu32.saturating_sub(curr);
    if elapsed == 0 { 0x0008_0000 } else { elapsed.clamp(0x0001_0000, 0x1000_0000) }
}

fn publish_stack(buf: crate::mm::dma::DmaBuffer) -> u64 {
    let top = buf.vaddr() + buf.size_bytes() as u64;
    core::mem::forget(buf);
    top
}

fn lookup_logical_cpu_by_lapic(lapic_id: u32) -> Option<usize> {
    for idx in 1..MAX_CPUS {
        if AP_LAPIC_MAP[idx].load(Ordering::Acquire) == lapic_id {
            return Some(idx);
        }
    }
    None
}

/// Trampoline entry point invoked directly by Limine on each Application Processor (`AP`).
/// Safely parks any unmapped or excess CPU (`>= MAX_CPUS`) without touching shared stacks or TSS.
#[no_mangle]
pub unsafe extern "C" fn ap_entry(cpu: &limine::mp::Cpu) -> ! {
    let lapic_id = cpu.lapic_id;
    let Some(logical_idx) = lookup_logical_cpu_by_lapic(lapic_id) else {
        super::halt_loop();
    };
    let stack_top = AP_STACK_TOPS[logical_idx].load(Ordering::Acquire);
    if stack_top == 0 {
        super::halt_loop();
    }

    core::arch::asm!(
        "cli",
        "cld",
        "mov rsp, {stack}",
        "xor ebp, ebp",
        "call {entry}",
        stack = in(reg) stack_top,
        entry = sym ap_startup_continue,
        in("rdi") logical_idx,
        in("rsi") lapic_id as u64,
        options(noreturn)
    );
}

/// Second stage AP initialization executing on its dedicated dynamically allocated 32 KiB stack.
unsafe extern "C" fn ap_startup_continue(cpu_id: usize, lapic_id: u64) -> ! {
    if cpu_id == 0 || cpu_id >= MAX_CPUS {
        super::halt_loop();
    }
    crate::mm::vm_space::init_ap_cr3();

    let stack_top = AP_STACK_TOPS[cpu_id].load(Ordering::Acquire);
    super::gdt::init_ap_gdt(cpu_id, stack_top);
    super::idt::load_idtr();

    if !super::fpu::init_core(false) {
        crate::early_println!("[ostd::smp] AP {} sin soporte XCR0 compatible", cpu_id);
        super::halt_loop();
    }

    super::syscall::init_core(cpu_id);
    init_local_apic();
    if current_lapic_id() != lapic_id as u32 { super::halt_loop(); }
    init_ap_lapic_timer();

    crate::scheduler::register_ap_online(cpu_id as u32, lapic_id as u32);
    crate::early_println!(
        "[ostd::smp] AP Core #{} (LAPIC ID {}) online en Ring 0 | GDT/TSS/IDT OK | {} activo",
        cpu_id,
        lapic_id,
        if is_x2apic_active() { "x2APIC" } else { "xAPIC" }
    );

    crate::scheduler::ap_worker_loop(cpu_id as u32);
}

fn prepare_ap_slot(logical_idx: usize, lapic_id: u32) -> bool {
    if logical_idx == 0 || logical_idx >= MAX_CPUS {
        return false;
    }
    // Release earlier allocations on OOM. Only committed stacks live forever.
    use crate::mm::dma::DmaBuffer;
    let Ok(ap) = DmaBuffer::allocate(AP_STACK_SIZE) else { return false; };
    let Ok(irq) = DmaBuffer::allocate(super::gdt::AP_IRQ_STACK_SIZE) else { return false; };
    let Ok(df) = DmaBuffer::allocate(super::gdt::AP_DF_STACK_SIZE) else { return false; };
    let Ok(sys) = DmaBuffer::allocate(super::user_ctx::SYSCALL_KERNEL_STACK_SIZE) else { return false; };
    let (ap_top, irq_top, df_top, sys_top) =
        (publish_stack(ap), publish_stack(irq), publish_stack(df), publish_stack(sys));
    AP_STACK_TOPS[logical_idx].store(ap_top, Ordering::Release);
    super::gdt::register_ap_stacks(logical_idx, irq_top, df_top);
    super::user_ctx::register_ap_syscall_stack(logical_idx, sys_top);
    AP_LAPIC_MAP[logical_idx].store(lapic_id, Ordering::Release);
    true
}

/// Initializes SMP on the BSP, calibrates the AP LAPIC timer, allocates per-AP stacks up to `MAX_CPUS=64`,
/// awakens APs guided by MADT (both Type 0 xAPIC and Type 9 x2APIC), and parks any excess CPUs safely.
pub fn init() {
    let ioa = super::ioapic::snapshot();
    // SAFETY: BSP LAPIC is mapped or enabled in MSR mode before SMP startup.
    let cal_ticks = unsafe {
        let cal = calibrate_lapic_timer_10ms();
        LAPIC_TIMER_10MS_TICKS.store(cal, Ordering::Release);
        cal
    };
    let lapic_phys = madt_lapic_phys();
    let acpi = super::acpi_tables::info();

    let Some(mp_response) = crate::boot::smp_response() else {
        crate::early_println!("[ostd::smp] Protocolo Limine SMP no devolvio respuesta. Modo Uniprocesador (UP).");
        return;
    };

    let bsp_lapic_id = current_lapic_id();
    if mp_response.bsp_lapic_id() != bsp_lapic_id {
        crate::early_println!("[ostd::smp] ID BSP incoherente con Limine, omitiendo APs");
        crate::scheduler::register_bsp(bsp_lapic_id);
        return;
    }
    AP_LAPIC_MAP[0].store(bsp_lapic_id, Ordering::Release);
    crate::scheduler::register_bsp(bsp_lapic_id);

    let cpus = mp_response.cpus();
    crate::early_println!(
        "[ostd::smp] MADT LAPIC={:#x} ({}, cal10ms={:#x}) IOAPIC={:#x} (ID={}, Ver={:#x}, Redirs={}) | BSP LAPIC ID={} | Limine CPUs={} (max={})",
        lapic_phys,
        if is_x2apic_active() { "x2APIC" } else { "xAPIC" },
        cal_ticks,
        ioa.mmio_phys,
        ioa.ioapic_id,
        ioa.ioapic_ver,
        ioa.max_redirs,
        bsp_lapic_id,
        cpus.len(),
        MAX_CPUS
    );

    let mut stalled = false;
    let mut next_logical = 1usize;

    let mut wake_cpu = |cpu: &limine::mp::Cpu, via_madt: bool| {
        if stalled || cpu.lapic_id == bsp_lapic_id {
            return;
        }
        if cpu.lapic_id == u32::MAX || lookup_logical_cpu_by_lapic(cpu.lapic_id).is_some()
            || (!is_x2apic_active() && cpu.lapic_id >= 255)
        {
            return;
        }
        if next_logical >= MAX_CPUS {
            return;
        }
        let logical_id = next_logical;
        if !prepare_ap_slot(logical_id, cpu.lapic_id) {
            stalled = true;
            crate::early_println!(
                "[ostd::smp] Sin memoria de pila para AP #{} (LAPIC {}); aparcado de forma segura.",
                logical_id, cpu.lapic_id
            );
            return;
        }
        next_logical += 1;
        crate::early_println!(
            "[ostd::smp] Despertando AP Core #{} {}(LAPIC ID {})...",
            logical_id,
            if via_madt { "via MADT " } else { "" },
            cpu.lapic_id
        );
        cpu.goto_address.write(ap_entry);
        // Only this AP consumes its startup budget. Prior APs may already
        // have taken seconds on large systems with serialized bring-up.
        let startup_deadline = crate::time::tsc_deadline_ms(2000);
        // Do not publish a higher CPU index across a failed or timed-out AP.
        // A late AP still owns its stack and can occupy only this last slot.
        while !crate::scheduler::is_ap_online(logical_id as u32) {
            if crate::time::tsc_expired(startup_deadline) {
                stalled = true;
                crate::early_println!("[ostd::smp] Timeout AP #{}; fin de arranque SMP", logical_id);
                break;
            }
            core::hint::spin_loop();
        }
    };

    if acpi.valid && acpi.cpu_count > 0 {
        let count = (acpi.cpu_count as usize).min(acpi.local_apic_ids.len());
        for &madt_apic_id in &acpi.local_apic_ids[..count] {
            if madt_apic_id == bsp_lapic_id {
                continue;
            }
            for cpu in cpus {
                if cpu.lapic_id == madt_apic_id {
                    wake_cpu(cpu, true);
                    break;
                }
            }
        }
    }

    for cpu in cpus {
        wake_cpu(cpu, false);
    }

    let parked_excess = cpus.len().saturating_sub(MAX_CPUS);
    if parked_excess > 0 {
        crate::early_println!(
            "[ostd::smp] {} CPUs excedentes sobre MAX_CPUS={} aparcados de forma segura.",
            parked_excess, MAX_CPUS
        );
    }

    let active_cores = crate::scheduler::online_cpu_count();
    crate::early_println!(
        "[ostd::smp] Inicializacion SMP completada: {} nucleos activos (modo {}).",
        active_cores,
        if is_x2apic_active() { "x2APIC" } else { "xAPIC" }
    );
    crate::fb_println!(
        "[ostd::smp] Limine SMP: {} nucleos activos (BSP ID={}, APs={}, {})",
        active_cores,
        bsp_lapic_id,
        active_cores.saturating_sub(1),
        if is_x2apic_active() { "x2APIC" } else { "xAPIC" }
    );
}

/// Returns the hardware LAPIC ID of the calling CPU from x2APIC MSR `0x802` or xAPIC MMIO `0x020`.
#[inline]
pub fn current_lapic_id() -> u32 {
    if X2APIC_ACTIVE.load(Ordering::Acquire) {
        // SAFETY: x2APIC mode is active; MSR 0x802 returns the full 32-bit x2APIC ID.
        return unsafe { rdmsr(X2APIC_MSR_ID) as u32 };
    }
    let base = LAPIC_VIRT.load(Ordering::Acquire);
    if base == 0 {
        return 0;
    }
    // SAFETY: Reading mapped xAPIC ID register (offset 0x020) in Ring 0.
    unsafe { core::ptr::read_volatile((base + 0x020) as *const u32) >> 24 }
}

/// Signals End-Of-Interrupt (EOI) to the calling core's Local APIC (x2APIC MSR or xAPIC MMIO).
#[inline]
pub fn acknowledge_lapic_eoi() {
    super::perf::inc_irq();
    if X2APIC_ACTIVE.load(Ordering::Acquire) {
        // SAFETY: Writing 0 to x2APIC EOI MSR 0x80B.
        unsafe { wrmsr(X2APIC_MSR_EOI, 0) };
        return;
    }
    let base = LAPIC_VIRT.load(Ordering::Acquire);
    if base != 0 {
        // SAFETY: Writing 0 to mapped xAPIC EOI register (offset 0x0B0) in Ring 0.
        unsafe { core::ptr::write_volatile((base + 0x0B0) as *mut u32, 0) };
    }
}

/// Sends a Fixed hardware IPI to all online remote cores (excluding self) via x2APIC or xAPIC.
pub fn send_ipi_all_excluding_self(vector: u8) -> bool {
    send_fixed_ipi(0, (0b11 << 18) | (1 << 14) | u32::from(vector))
}

/// Physical destination, no shorthand. Limine IDs need not equal CPU indices.
pub(crate) fn send_ipi_to_cpu(cpu_idx: usize, vector: u8) -> bool {
    let Some(entry) = AP_LAPIC_MAP.get(cpu_idx) else {
        return false;
    };
    let lapic_id = entry.load(Ordering::Acquire);
    if lapic_id == u32::MAX || !crate::scheduler::is_ap_online(cpu_idx as u32) {
        return false;
    }
    send_fixed_ipi(lapic_id, (1 << 14) | u32::from(vector))
}

fn send_fixed_ipi(lapic_id: u32, cmd: u32) -> bool {
    let x2 = is_x2apic_active();
    let Some(icr) = super::apic_ids::icr(lapic_id, cmd, x2) else { return false; };
    if x2 {
        // SAFETY: x2APIC is enabled. WRMSR to ICR is weakly ordered. Keep
        // both fences and the write together with a compiler memory clobber
        // so remote CPUs observe the published PTEs/request before the IPI.
        unsafe {
            core::arch::asm!(
                "mfence", "lfence", "wrmsr",
                in("ecx") X2APIC_MSR_ICR, in("eax") icr as u32, in("edx") (icr >> 32) as u32,
                options(nostack, preserves_flags)
            );
        }
        return true;
    }
    let base = LAPIC_VIRT.load(Ordering::Acquire);
    if base == 0 {
        return false;
    }
    // Serialize both ICR halves against nested IPIs (including TLB shootdowns).
    // SAFETY: local xAPIC MMIO mapping initialized by the BSP.
    super::without_interrupts(|| unsafe {
        let icr_lo = (base + 0x300) as *mut u32;
        let icr_hi = (base + 0x310) as *mut u32;
        let dl = crate::time::tsc_deadline_ms(1);
        let idle = || super::apic_ids::wait_idle(
            || core::ptr::read_volatile(icr_lo), || crate::time::tsc_expired(dl),
        );
        if !idle() { return false; }
        core::ptr::write_volatile(icr_hi, (icr >> 32) as u32);
        core::ptr::write_volatile(icr_lo, icr as u32);
        idle()
    })
}

/// Enables the AP Local APIC Timer in periodic mode on IDT vector `0x40` using the BSP-calibrated count.
unsafe fn init_ap_lapic_timer() {
    let init_cnt = LAPIC_TIMER_10MS_TICKS.load(Ordering::Acquire);
    if X2APIC_ACTIVE.load(Ordering::Acquire) {
        wrmsr(X2APIC_MSR_TIMER_DIV, 0x3);
        wrmsr(X2APIC_MSR_LVT_TIMER, 0x0002_0040);
        wrmsr(X2APIC_MSR_TIMER_INIT, u64::from(init_cnt));
        return;
    }
    let base = LAPIC_VIRT.load(Ordering::Acquire);
    if base == 0 {
        return;
    }
    core::ptr::write_volatile((base + 0x3E0) as *mut u32, 0x3);
    core::ptr::write_volatile((base + 0x320) as *mut u32, 0x0002_0040);
    core::ptr::write_volatile((base + 0x380) as *mut u32, init_cnt);
}

core::arch::global_asm!(
    ".global __isr_ap_timer_irq",
    "__isr_ap_timer_irq:",
    "    cld",
    "    push r15",
    "    push r14",
    "    push r13",
    "    push r12",
    "    push rbp",
    "    push rbx",
    "    push r11",
    "    push r10",
    "    push r9",
    "    push r8",
    "    push rdi",
    "    push rsi",
    "    push rdx",
    "    push rcx",
    "    push rax",
    "    mov r12, rsp",
    "    test byte ptr [r12 + 128], 3",
    "    jz .Lap_timer_kentry",
    "    swapgs",
    "    mov ax, 0x10",
    "    mov ds, ax",
    "    mov es, ax",
    ".Lap_timer_kentry:",
    "    sub rsp, 832",
    "    and rsp, -64",
    "    cld",
    "    xor eax, eax",
    "    mov ecx, 104",
    "    mov rdi, rsp",
    "    rep stosq",
    "    mov rdi, rsp",
    "    call __fipsos_save_fpu",
    "    mov rdi, r12",
    "    mov rsi, rsp",
    "    call __rust_ap_timer_irq_handler",
    "    test rax, rax",
    "    jz 3f",
    "    test byte ptr [r12 + 128], 3",
    "    jz 3f",
    "    sti",
    "    mov rdi, r12",
    "    mov rsi, rsp",
    "    call __rust_finish_return_to_user",
    "    cli",
    "3:",
    "    mov rdi, rsp",
    "    call __fipsos_restore_fpu",
    "    mov rsp, r12",
    "    test byte ptr [r12 + 128], 3",
    "    jz .Lap_timer_kexit",
    "    mov ax, 0x1b",
    "    mov ds, ax",
    "    mov es, ax",
    "    swapgs",
    ".Lap_timer_kexit:",
    "    pop rax",
    "    pop rcx",
    "    pop rdx",
    "    pop rsi",
    "    pop rdi",
    "    pop r8",
    "    pop r9",
    "    pop r10",
    "    pop r11",
    "    pop rbx",
    "    pop rbp",
    "    pop r12",
    "    pop r13",
    "    pop r14",
    "    pop r15",
    "    iretq",
);

#[no_mangle]
extern "C" fn __rust_ap_timer_irq_handler(
    tf: &mut super::sigframe::IrqTrapFrame,
    fpu: &mut super::fpu::FpuState,
) -> u64 {
    let _irq = crate::sync::IrqDepthGuard::enter();
    let lapic = current_lapic_id();
    acknowledge_lapic_eoi();
    u64::from(crate::scheduler::on_ap_timer_tick(lapic, tf, fpu))
}
