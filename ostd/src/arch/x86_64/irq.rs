//! Hardware Interrupt Stubs, EOI Dispatch & MSI/MSI-X Vector Counters (`ostd::arch::x86_64::irq`).

use core::sync::atomic::{AtomicU64, Ordering};

use super::idt::InterruptStackFrame;
use super::sigframe::IrqTrapFrame;

pub const TIMER_INTERRUPT_VECTOR: usize = 0x20;
pub const KEYBOARD_INTERRUPT_VECTOR: usize = 0x21;
pub const MOUSE_INTERRUPT_VECTOR: usize = 0x2C;
pub const MSI_E1000_VECTOR: usize = 0x41;
pub const MSI_AHCI_VECTOR: usize = 0x42;
pub const MSI_NVME_VECTOR: usize = 0x43;
pub const MSI_XHCI_VECTOR: usize = 0x44;
pub const TLB_SHOOTDOWN_VECTOR: usize = 0x45;
pub const RESCHED_IPI_VECTOR: usize = 0x46;
pub const MSI_HDA_VECTOR: usize = 0x47;
pub const SPURIOUS_APIC_VECTOR: usize = 0xFF;

static TIMER_TICKS: AtomicU64 = AtomicU64::new(0);
static KB_IRQS: AtomicU64 = AtomicU64::new(0);
static MOUSE_IRQS: AtomicU64 = AtomicU64::new(0);
static E1000_MSI_IRQS: AtomicU64 = AtomicU64::new(0);
static AHCI_MSI_IRQS: AtomicU64 = AtomicU64::new(0);
static NVME_MSI_IRQS: AtomicU64 = AtomicU64::new(0);
static XHCI_MSI_IRQS: AtomicU64 = AtomicU64::new(0);
static HDA_MSI_IRQS: AtomicU64 = AtomicU64::new(0);
static TLB_IPI_IRQS: AtomicU64 = AtomicU64::new(0);
static RESCHED_IPI_IRQS: AtomicU64 = AtomicU64::new(0);
static SPURIOUS_IRQS: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Default)]
pub struct IrqCountsSnapshot {
    pub timer: u64,
    pub keyboard: u64,
    pub mouse: u64,
    pub e1000_msi: u64,
    pub ahci_msi: u64,
    pub nvme_msi: u64,
    pub xhci_msi: u64,
    pub tlb_shootdown: u64,
    pub resched_ipi: u64,
    pub spurious: u64,
}

core::arch::global_asm!(
    ".macro IRQ_STUB name, rust_fn",
    ".global \\name",
    "\\name:",
    "    cld",
    "    push rax",
    "    push rcx",
    "    push rdx",
    "    push rsi",
    "    push rdi",
    "    push r8",
    "    push r9",
    "    push r10",
    "    push r11",
    "    push rbp",
    "    mov rbp, rsp",
    "    test byte ptr [rbp + 88], 3",
    "    jz 1f",
    "    swapgs",
    "    mov ax, 0x10",
    "    mov ds, ax",
    "    mov es, ax",
    "1:",
    "    sub rsp, 832",
    "    and rsp, -64",
    "    cld",
    "    xor eax, eax",
    "    mov ecx, 104",
    "    mov rdi, rsp",
    "    rep stosq",
    "    mov rdi, rsp",
    "    call __fipsos_save_fpu",
    "    lea rdi, [rbp + 80]",
    "    call \\rust_fn",
    "    mov rdi, rsp",
    "    call __fipsos_restore_fpu",
    "    mov rsp, rbp",
    "    test byte ptr [rbp + 88], 3",
    "    jz 2f",
    "    mov ax, 0x1b",
    "    mov ds, ax",
    "    mov es, ax",
    "    swapgs",
    "2:",
    "    pop rbp",
    "    pop r11",
    "    pop r10",
    "    pop r9",
    "    pop r8",
    "    pop rdi",
    "    pop rsi",
    "    pop rdx",
    "    pop rcx",
    "    pop rax",
    "    iretq",
    ".endm",

    ".macro TIMER_IRQ_STUB name, rust_fn",
    ".global \\name",
    "\\name:",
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
    "    jz 1f",
    "    swapgs",
    "    mov ax, 0x10",
    "    mov ds, ax",
    "    mov es, ax",
    "1:",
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
    "    call \\rust_fn",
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
    "    jz 2f",
    "    mov ax, 0x1b",
    "    mov ds, ax",
    "    mov es, ax",
    "    swapgs",
    "2:",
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
    ".endm",

    "TIMER_IRQ_STUB __isr_timer_irq, __rust_timer_irq_handler",
    "IRQ_STUB __isr_keyboard_irq, __rust_keyboard_irq_handler",
    "IRQ_STUB __isr_mouse_irq, __rust_mouse_irq_handler",
    "IRQ_STUB __isr_e1000_msi, __rust_e1000_msi_handler",
    "IRQ_STUB __isr_ahci_msi, __rust_ahci_msi_handler",
    "IRQ_STUB __isr_nvme_msi, __rust_nvme_msi_handler",
    "IRQ_STUB __isr_xhci_msi, __rust_xhci_msi_handler",
    "IRQ_STUB __isr_hda_msi, __rust_hda_msi_handler",
    "IRQ_STUB __isr_tlb_shootdown_ipi, __rust_tlb_shootdown_handler",
    "TIMER_IRQ_STUB __isr_resched_ipi, __rust_resched_ipi_handler",
    "IRQ_STUB __isr_spurious_irq, __rust_spurious_irq_handler",
);

extern "C" {
    pub fn __isr_timer_irq();
    pub fn __isr_keyboard_irq();
    pub fn __isr_mouse_irq();
    pub fn __isr_e1000_msi();
    pub fn __isr_ahci_msi();
    pub fn __isr_nvme_msi();
    pub fn __isr_xhci_msi();
    pub fn __isr_hda_msi();
    pub fn __isr_tlb_shootdown_ipi();
    pub fn __isr_resched_ipi();
    pub fn __isr_spurious_irq();
}

#[inline]
unsafe fn outb(port: u16, value: u8) {
    core::arch::asm!(
        "out dx, al",
        in("dx") port,
        in("al") value,
        options(nomem, nostack, preserves_flags)
    );
}

#[inline]
fn send_eoi_isa(is_slave_pic: bool) {
    if super::ioapic::is_active() {
        super::smp::acknowledge_lapic_eoi();
    } else {
        super::perf::inc_irq();
        // SAFETY: Legacy 8259 PIC fallback EOI when IOAPIC is absent.
        unsafe {
            if is_slave_pic {
                outb(0xA0, 0x20);
            }
            outb(0x20, 0x20);
        }
    }
}

#[no_mangle]
extern "C" fn __rust_timer_irq_handler(tf: &mut IrqTrapFrame, fpu: &mut super::fpu::FpuState) -> u64 {
    let _irq = crate::sync::IrqDepthGuard::enter();
    let ticks = TIMER_TICKS.fetch_add(1, Ordering::Relaxed) + 1;
    send_eoi_isa(false);
    crate::bus::intel_hda_pcm::stop_output_if_idle();
    u64::from(crate::scheduler::on_bsp_timer_tick(tf, fpu, ticks))
}

#[no_mangle]
extern "C" fn __rust_keyboard_irq_handler(_frame: &InterruptStackFrame) {
    let _irq = crate::sync::IrqDepthGuard::enter();
    KB_IRQS.fetch_add(1, Ordering::Relaxed);
    super::keyboard::on_irq1();
    send_eoi_isa(false);
}

#[no_mangle]
extern "C" fn __rust_mouse_irq_handler(_frame: &InterruptStackFrame) {
    let _irq = crate::sync::IrqDepthGuard::enter();
    MOUSE_IRQS.fetch_add(1, Ordering::Relaxed);
    super::mouse::on_irq12();
    send_eoi_isa(true);
}

#[no_mangle]
extern "C" fn __rust_e1000_msi_handler(_frame: &InterruptStackFrame) {
    let _irq = crate::sync::IrqDepthGuard::enter();
    E1000_MSI_IRQS.fetch_add(1, Ordering::Relaxed);
    crate::net::e1000::on_msi_irq();
    super::smp::acknowledge_lapic_eoi();
}

#[no_mangle]
extern "C" fn __rust_ahci_msi_handler(_frame: &InterruptStackFrame) {
    let _irq = crate::sync::IrqDepthGuard::enter();
    AHCI_MSI_IRQS.fetch_add(1, Ordering::Relaxed);
    crate::storage::ahci::on_msi_irq();
    super::smp::acknowledge_lapic_eoi();
}

#[no_mangle]
extern "C" fn __rust_nvme_msi_handler(_frame: &InterruptStackFrame) {
    let _irq = crate::sync::IrqDepthGuard::enter();
    NVME_MSI_IRQS.fetch_add(1, Ordering::Relaxed);
    crate::storage::nvme::on_msi_irq();
    super::smp::acknowledge_lapic_eoi();
}

#[no_mangle]
extern "C" fn __rust_xhci_msi_handler(_frame: &InterruptStackFrame) {
    let _irq = crate::sync::IrqDepthGuard::enter();
    XHCI_MSI_IRQS.fetch_add(1, Ordering::Relaxed);
    crate::bus::usb::xhci::on_msi_irq();
    super::smp::acknowledge_lapic_eoi();
}

#[no_mangle]
extern "C" fn __rust_hda_msi_handler(_frame: &InterruptStackFrame) {
    let _irq = crate::sync::IrqDepthGuard::enter();
    HDA_MSI_IRQS.fetch_add(1, Ordering::Relaxed);
    crate::bus::intel_hda::on_msi_irq();
    super::smp::acknowledge_lapic_eoi();
}

#[no_mangle]
extern "C" fn __rust_tlb_shootdown_handler(_frame: &InterruptStackFrame) {
    let _irq = crate::sync::IrqDepthGuard::enter();
    TLB_IPI_IRQS.fetch_add(1, Ordering::Relaxed);
    crate::mm::vm_space::tlb::on_tlb_shootdown_ipi();
    super::smp::acknowledge_lapic_eoi();
}

#[no_mangle]
extern "C" fn __rust_resched_ipi_handler(tf: &mut IrqTrapFrame, _fpu_bytes: *mut u8) -> u64 {
    let _irq = crate::sync::IrqDepthGuard::enter();
    let cpu = super::current_cpu_index();
    crate::scheduler::on_resched_ipi(cpu);
    RESCHED_IPI_IRQS.fetch_add(1, Ordering::Relaxed);
    super::smp::acknowledge_lapic_eoi();
    if (tf.cs & 0b11) == 3 {
        let cur_slot = crate::scheduler::active_slot_on(cpu);
        return u64::from(crate::scheduler::reap::needs_user_exit_work(cur_slot));
    }
    0
}

#[no_mangle]
extern "C" fn __rust_spurious_irq_handler(_frame: &InterruptStackFrame) {
    // Per Intel SDM Vol. 3A Section 10.9: Spurious interrupts MUST NOT send EOI.
    let _irq = crate::sync::IrqDepthGuard::enter();
    SPURIOUS_IRQS.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn timer_ticks() -> u64 {
    TIMER_TICKS.load(Ordering::Relaxed)
}

pub fn sleep_ticks(ticks_to_sleep: u64) {
    if ticks_to_sleep == 0 {
        crate::scheduler::on_sys_sched_yield(0, 0);
        return;
    }
    let start = timer_ticks();
    while timer_ticks().saturating_sub(start) < ticks_to_sleep {
        crate::scheduler::on_sys_sched_yield(0, 0);
        crate::scheduler::bsp_idle_hlt();
    }
}

pub fn irq_counts() -> IrqCountsSnapshot {
    IrqCountsSnapshot {
        timer: TIMER_TICKS.load(Ordering::Relaxed),
        keyboard: KB_IRQS.load(Ordering::Relaxed),
        mouse: MOUSE_IRQS.load(Ordering::Relaxed),
        e1000_msi: E1000_MSI_IRQS.load(Ordering::Relaxed),
        ahci_msi: AHCI_MSI_IRQS.load(Ordering::Relaxed),
        nvme_msi: NVME_MSI_IRQS.load(Ordering::Relaxed),
        xhci_msi: XHCI_MSI_IRQS.load(Ordering::Relaxed),
        tlb_shootdown: TLB_IPI_IRQS.load(Ordering::Relaxed),
        resched_ipi: RESCHED_IPI_IRQS.load(Ordering::Relaxed),
        spurious: SPURIOUS_IRQS.load(Ordering::Relaxed),
    }
}

pub fn count_for_vector(vector: u8) -> u64 {
    match vector as usize {
        TIMER_INTERRUPT_VECTOR => TIMER_TICKS.load(Ordering::Relaxed),
        KEYBOARD_INTERRUPT_VECTOR => KB_IRQS.load(Ordering::Relaxed),
        MOUSE_INTERRUPT_VECTOR => MOUSE_IRQS.load(Ordering::Relaxed),
        MSI_E1000_VECTOR => E1000_MSI_IRQS.load(Ordering::Relaxed),
        MSI_AHCI_VECTOR => AHCI_MSI_IRQS.load(Ordering::Relaxed),
        MSI_NVME_VECTOR => NVME_MSI_IRQS.load(Ordering::Relaxed),
        MSI_XHCI_VECTOR => XHCI_MSI_IRQS.load(Ordering::Relaxed),
        MSI_HDA_VECTOR => HDA_MSI_IRQS.load(Ordering::Relaxed),
        TLB_SHOOTDOWN_VECTOR => TLB_IPI_IRQS.load(Ordering::Relaxed),
        RESCHED_IPI_VECTOR => RESCHED_IPI_IRQS.load(Ordering::Relaxed),
        SPURIOUS_APIC_VECTOR => SPURIOUS_IRQS.load(Ordering::Relaxed),
        _ => 0,
    }
}
