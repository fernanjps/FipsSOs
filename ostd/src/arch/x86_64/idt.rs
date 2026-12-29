use core::fmt::Write;
use core::mem::size_of;

use super::gdt::{DOUBLE_FAULT_IST_INDEX, KERNEL_CODE_SELECTOR};
pub use super::irq::{
    sleep_ticks, timer_ticks, KEYBOARD_INTERRUPT_VECTOR, MOUSE_INTERRUPT_VECTOR,
    MSI_AHCI_VECTOR, MSI_E1000_VECTOR, MSI_NVME_VECTOR, MSI_XHCI_VECTOR,
    RESCHED_IPI_VECTOR, SPURIOUS_APIC_VECTOR, TIMER_INTERRUPT_VECTOR, TLB_SHOOTDOWN_VECTOR,
};

/// Exception vectors handled by FipSOs.
pub const DOUBLE_FAULT_VECTOR: usize = 8;
pub const GENERAL_PROTECTION_FAULT_VECTOR: usize = 13;
pub const PAGE_FAULT_VECTOR: usize = 14;

/// Hardware exception stack frame pushed by the x86_64 CPU on interrupt/exception entry.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct InterruptStackFrame {
    pub instruction_pointer: u64,
    pub code_segment: u64,
    pub cpu_flags: u64,
    pub stack_pointer: u64,
    pub stack_segment: u64,
}

/// 16-byte IDT Gate Descriptor for 64-bit Long Mode.
#[repr(C)]
#[derive(Copy, Clone)]
struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attributes: u8,
    offset_mid: u16,
    offset_high: u32,
    reserved: u32,
}

impl IdtEntry {
    const fn missing() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attributes: 0,
            offset_mid: 0,
            offset_high: 0,
            reserved: 0,
        }
    }

    fn set_handler(&mut self, handler_addr: usize, ist_index: u8) {
        self.offset_low = handler_addr as u16;
        self.selector = KERNEL_CODE_SELECTOR;
        self.ist = ist_index & 0x7;
        // Present=1, DPL=00, Type=0xE (64-bit Interrupt Gate, clears IF on entry)
        self.type_attributes = 0x8E;
        self.offset_mid = (handler_addr >> 16) as u16;
        self.offset_high = (handler_addr >> 32) as u32;
        self.reserved = 0;
    }

    fn set_handler_dpl3(&mut self, handler_addr: usize, ist_index: u8) {
        self.set_handler(handler_addr, ist_index);
        // Present=1, DPL=3, Type=0xE (Allows Ring 3 software traps e.g. INT3)
        self.type_attributes = 0xEE;
    }
}

#[repr(C, align(16))]
struct IdtTable {
    entries: [IdtEntry; 256],
}

#[repr(C, packed)]
struct DescriptorTablePointer {
    limit: u16,
    base: u64,
}

static mut IDT: IdtTable = IdtTable {
    entries: [IdtEntry::missing(); 256],
};

core::arch::global_asm!(
    ".macro ISR_NO_ERR vec",
    ".global __isr_vec_\\vec",
    "__isr_vec_\\vec:",
    "    push 0",
    "    push \\vec",
    "    jmp __isr_common_exception",
    ".endm",

    ".macro ISR_ERR vec",
    ".global __isr_vec_\\vec",
    "__isr_vec_\\vec:",
    "    push \\vec",
    "    jmp __isr_common_exception",
    ".endm",

    "ISR_NO_ERR 0\n ISR_NO_ERR 1\n ISR_NO_ERR 2\n ISR_NO_ERR 3\n ISR_NO_ERR 4\n ISR_NO_ERR 5\n ISR_NO_ERR 6\n ISR_NO_ERR 7",
    "ISR_ERR    8\n ISR_NO_ERR 9\n ISR_ERR 10\n ISR_ERR 11\n ISR_ERR 12\n ISR_ERR 13\n ISR_ERR 14\n ISR_NO_ERR 15",
    "ISR_NO_ERR 16\n ISR_ERR 17\n ISR_NO_ERR 18\n ISR_NO_ERR 19\n ISR_NO_ERR 20\n ISR_ERR 21\n ISR_NO_ERR 22\n ISR_NO_ERR 23",
    "ISR_NO_ERR 24\n ISR_NO_ERR 25\n ISR_NO_ERR 26\n ISR_NO_ERR 27\n ISR_NO_ERR 28\n ISR_ERR 29\n ISR_ERR 30\n ISR_NO_ERR 31",

    ".global __isr_common_exception",
    "__isr_common_exception:",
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

    "    test byte ptr [rsp + 144], 3", /* Check CS RPL (bit 0..1): was it Ring 3? */
    "    jz .Lexc_kentry",
    "    swapgs",
    "    mov ax, 0x10",
    "    mov ds, ax",
    "    mov es, ax",
    ".Lexc_kentry:",
    "    mov rbp, rsp",         /* rbp = &mut SavedGprs */
    "    mov r13, cr2",         /* Capture CR2 immediately before any sti/helper */
    "    sub rsp, 832",
    "    and rsp, -64",         /* 64-byte aligned 832B XSAVE/FXSAVE area (L0-16) */
    "    mov r12, rsp",
    "    xor eax, eax",
    "    mov ecx, 104",
    "    mov rdi, r12",
    "    rep stosq",
    "    mov rdi, r12",
    "    call __fipsos_save_fpu",

    "    lea rdi, [rbp + 136]", /* &mut InterruptStackFrame (rip, cs, rflags, rsp, ss) */
    "    mov rsi, [rbp + 128]", /* error_code */
    "    mov rdx, r13",         /* cr2 */
    "    mov rcx, [rbp + 120]", /* vector */
    "    mov r8, rbp",          /* &mut SavedGprs */
    "    mov r9, r12",          /* &mut FpuState (64B aligned) */

    // CR2 is captured and kernel GS is active. Permit IPIs while resolving
    // user faults, but preserve the interrupt gate semantics for kernel faults.
    "    test byte ptr [rbp + 144], 3",
    "    jz .Lexc_dispatch",
    "    sti",
    ".Lexc_dispatch:",
    "    call __rust_exception_dispatcher",
    "    cli",
    "    mov rdi, r12",
    "    call __fipsos_restore_fpu",
    "    mov rsp, rbp",

    "    test byte ptr [rsp + 144], 3",
    "    jz .Lexc_kexit",
    "    mov ax, 0x1b",
    "    mov ds, ax",
    "    mov es, ax",
    "    swapgs",
    ".Lexc_kexit:",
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
    "    add rsp, 16",          /* vector + error_code */
    "    iretq",
);

extern "C" {
    fn __isr_vec_0(); fn __isr_vec_1(); fn __isr_vec_2(); fn __isr_vec_3();
    fn __isr_vec_4(); fn __isr_vec_5(); fn __isr_vec_6(); fn __isr_vec_7();
    fn __isr_vec_8(); fn __isr_vec_9(); fn __isr_vec_10(); fn __isr_vec_11();
    fn __isr_vec_12(); fn __isr_vec_13(); fn __isr_vec_14(); fn __isr_vec_15();
    fn __isr_vec_16(); fn __isr_vec_17(); fn __isr_vec_18(); fn __isr_vec_19();
    fn __isr_vec_20(); fn __isr_vec_21(); fn __isr_vec_22(); fn __isr_vec_23();
    fn __isr_vec_24(); fn __isr_vec_25(); fn __isr_vec_26(); fn __isr_vec_27();
    fn __isr_vec_28(); fn __isr_vec_29(); fn __isr_vec_30(); fn __isr_vec_31();

    fn __isr_ap_timer_irq();

    fn c_lookup_exception_mnemonic(vector: u64) -> *const core::ffi::c_char;
    fn c_lookup_exception_name(vector: u64) -> *const core::ffi::c_char;
    fn c_lookup_posix_signal(vector: u64) -> i32;
    fn c_format_panic_diagnostic(
        buf: *mut core::ffi::c_char,
        max_len: usize,
        vector: u64,
        error_code: u64,
        cr2: u64,
        rip: u64,
        cs: u64,
        rflags: u64,
        rsp: u64,
    ) -> usize;
}

#[no_mangle]
extern "C" fn __rust_exception_dispatcher(
    frame: &mut InterruptStackFrame,
    error_code: u64,
    fault_addr: u64,
    vector: u64,
    gprs: &mut super::msr::SavedGprs,
    fpu: &mut super::fpu::FpuState,
) {
    if super::msr::try_recover_msr_gp(vector, frame.code_segment, &mut frame.instruction_pointer, gprs) {
        return;
    }

    if vector == PAGE_FAULT_VECTOR as u64 {
        super::perf::inc_page_fault();
        if crate::mm::try_handle_user_page_fault(fault_addr, error_code, frame.stack_pointer) {
            return;
        }
    }

    let is_user_fault = (frame.code_segment & 0b11) == 3;

    if is_user_fault {
        let sig = unsafe { c_lookup_posix_signal(vector) };
        if super::sigframe::deliver_sync_user_fault(
            frame,
            gprs,
            fpu,
            vector,
            error_code,
            fault_addr,
            sig.unsigned_abs() as usize,
        ) {
            return;
        }
        if vector == PAGE_FAULT_VECTOR as u64 {
            use crate::audit::Event;
            // Only terminal user faults reach here. COW, demand paging, and caught handlers returned above.
            let event = match error_code & 0x13 {
                0x11 => Event::UserNx,
                0x03 => Event::UserWrite,
                _ => Event::UserPageFault,
            };
            crate::audit::emit(event, (error_code & 0x1f) as i64);
        }
        let (crash_cause, crash_code) = match vector {
            14 => match error_code & 0x13 {
                0x11 => ("PF_NX", (error_code & 0x1f) as i64),
                0x03 => ("PF_RO_WRITE", (error_code & 0x1f) as i64),
                _ => ("PF_UNMAPPED", (error_code & 0x1f) as i64),
            },
            13 => ("GP_FAULT", (error_code & 0xffff) as i64),
            6 => ("ILL_OPC", 6),
            17 => ("BUS_ALIGN", 17),
            0 | 16 | 19 => ("FPE_FAULT", vector as i64),
            _ => ("CPU_FAULT", vector as i64),
        };
        crate::audit::emit_slot_crash_once(
            crate::scheduler::active_slot(),
            crate::scheduler::try_active_pid().unwrap_or(0),
            sig.unsigned_abs() as u8,
            crash_code,
            crash_cause,
        );
        // Fault occurred in Ring 3 User Space: Kernel GS was already restored conditionally by the ASM stub
        super::syscall::recover_from_user_fault(frame.instruction_pointer, fault_addr, sig);
    }

    // Emergency lock bypass so fatal Ring 0 faults never deadlock on FB_CONSOLE or SERIAL_LOCK.
    crate::fb_console::emergency_force_unlock();

    let mut diag_buf = [0u8; 512];
    let len = unsafe {
        c_format_panic_diagnostic(
            diag_buf.as_mut_ptr() as *mut core::ffi::c_char,
            diag_buf.len(),
            vector,
            error_code,
            fault_addr,
            frame.instruction_pointer,
            frame.code_segment,
            frame.cpu_flags,
            frame.stack_pointer,
        )
    };
    let diag_str = core::str::from_utf8(&diag_buf[..len]).unwrap_or("[KERNEL PANIC: Diagnostic format error]");
    super::serial::write_emergency(format_args!("\n{}\n", diag_str));
    let _ = crate::fb_console::with_console(|c| {
        let _ = c.write_str("\n\x1b[1;31m======================================================================\x1b[0m\n");
        let _ = c.write_str("\x1b[1;41;37m [KERNEL PANIC: UNRECOVERABLE RING 0 EXCEPTION]                      \x1b[0m\n");
        let _ = c.write_str("\x1b[1;31m======================================================================\x1b[0m\n");
        let _ = c.write_str(diag_str);
        let _ = c.write_str("\x1b[1;31m======================================================================\x1b[0m\n");
        let _ = c.write_str("System halted. Please reboot the machine.\n");
    });
    crate::fb_console::flush_console();

    crate::halt_loop()
}

/// Initializes the x86_64 IDT with all 32 hardware exception vectors (`0..31`),
/// IOAPIC/ISA IRQs (`0x20`, `0x21`, `0x2C`), SMP AP timer (`0x40`),
/// PCIe MSI/MSI-X vectors (`0x41..=0x44`), and spurious APIC vector (`0xFF`).
pub fn init() {
    use super::irq::*;
    // SAFETY: Populating static IDT and loading IDTR on the BSP during single-threaded boot.
    unsafe {
        for i in 32..256 {
            IDT.entries[i].set_handler(__isr_spurious_irq as *const () as usize, 0);
        }

        let exception_stubs: [unsafe extern "C" fn(); 32] = [
            __isr_vec_0,  __isr_vec_1,  __isr_vec_2,  __isr_vec_3,
            __isr_vec_4,  __isr_vec_5,  __isr_vec_6,  __isr_vec_7,
            __isr_vec_8,  __isr_vec_9,  __isr_vec_10, __isr_vec_11,
            __isr_vec_12, __isr_vec_13, __isr_vec_14, __isr_vec_15,
            __isr_vec_16, __isr_vec_17, __isr_vec_18, __isr_vec_19,
            __isr_vec_20, __isr_vec_21, __isr_vec_22, __isr_vec_23,
            __isr_vec_24, __isr_vec_25, __isr_vec_26, __isr_vec_27,
            __isr_vec_28, __isr_vec_29, __isr_vec_30, __isr_vec_31,
        ];

        for (vec, stub) in exception_stubs.iter().enumerate() {
            let ist = if vec == DOUBLE_FAULT_VECTOR {
                DOUBLE_FAULT_IST_INDEX as u8
            } else {
                0
            };
            if vec == 3 {
                // Vector 3 (#BP Breakpoint) allows Ring 3 invocation via INT3
                IDT.entries[vec].set_handler_dpl3(*stub as *const () as usize, ist);
            } else {
                IDT.entries[vec].set_handler(*stub as *const () as usize, ist);
            }
        }

        IDT.entries[TIMER_INTERRUPT_VECTOR].set_handler(__isr_timer_irq as *const () as usize, 0);
        IDT.entries[KEYBOARD_INTERRUPT_VECTOR].set_handler(__isr_keyboard_irq as *const () as usize, 0);
        IDT.entries[MOUSE_INTERRUPT_VECTOR].set_handler(__isr_mouse_irq as *const () as usize, 0);
        IDT.entries[0x40].set_handler(__isr_ap_timer_irq as *const () as usize, 0);
        IDT.entries[MSI_E1000_VECTOR].set_handler(__isr_e1000_msi as *const () as usize, 0);
        IDT.entries[MSI_AHCI_VECTOR].set_handler(__isr_ahci_msi as *const () as usize, 0);
        IDT.entries[MSI_NVME_VECTOR].set_handler(__isr_nvme_msi as *const () as usize, 0);
        IDT.entries[MSI_XHCI_VECTOR].set_handler(__isr_xhci_msi as *const () as usize, 0);
        IDT.entries[MSI_HDA_VECTOR].set_handler(__isr_hda_msi as *const () as usize, 0);
        IDT.entries[TLB_SHOOTDOWN_VECTOR].set_handler(__isr_tlb_shootdown_ipi as *const () as usize, 0);
        IDT.entries[RESCHED_IPI_VECTOR].set_handler(__isr_resched_ipi as *const () as usize, 0);
        IDT.entries[SPURIOUS_APIC_VECTOR].set_handler(__isr_spurious_irq as *const () as usize, 0);

        let idtr = DescriptorTablePointer {
            limit: (size_of::<IdtTable>() - 1) as u16,
            base: (&raw const IDT) as u64,
        };

        core::arch::asm!("lidt [{idtr}]", idtr = in(reg) &idtr, options(preserves_flags));

        super::keyboard::init();
        super::mouse::init();
    }

    crate::early_println!(
        "[ostd::arch::idt] IDT cargada: excepciones 0..31 | ISA={:#x},{:#x},{:#x} | MSI={:#x}..{:#x}, HDA={:#x}",
        TIMER_INTERRUPT_VECTOR,
        KEYBOARD_INTERRUPT_VECTOR,
        MOUSE_INTERRUPT_VECTOR,
        MSI_E1000_VECTOR,
        MSI_XHCI_VECTOR,
        MSI_HDA_VECTOR
    );
    crate::fb_println!(
        "[ostd::arch::idt] IDT blindada: 32 excepciones + I/O APIC + MSI/MSI-X ({:#x}..{:#x}, HDA {:#x}) activos",
        MSI_E1000_VECTOR,
        MSI_XHCI_VECTOR,
        MSI_HDA_VECTOR
    );
}

/// Returns the architectural mnemonic string for an x86_64 CPU exception vector (e.g. `"#PF"`).
pub fn exception_mnemonic(vector: u64) -> &'static str {
    let ptr = unsafe { c_lookup_exception_mnemonic(vector) };
    if ptr.is_null() {
        return "#UNK";
    }
    unsafe { core::ffi::CStr::from_ptr(ptr) }.to_str().unwrap_or("#UNK")
}

/// Returns the human-readable name of an architectural x86_64 CPU exception vector (e.g. `"Page Fault"`).
pub fn exception_name(vector: u64) -> &'static str {
    let ptr = unsafe { c_lookup_exception_name(vector) };
    if ptr.is_null() {
        return "Unknown Exception";
    }
    unsafe { core::ffi::CStr::from_ptr(ptr) }.to_str().unwrap_or("Unknown Exception")
}

/// Reloads the IDTR register on an Application Processor (`AP`).
pub fn load_idtr() {
    // SAFETY: Loading IDTR with the initialized kernel IDT in Ring 0.
    unsafe {
        let idtr = DescriptorTablePointer {
            limit: (size_of::<IdtTable>() - 1) as u16,
            base: (&raw const IDT) as u64,
        };
        core::arch::asm!("lidt [{idtr}]", idtr = in(reg) &idtr, options(preserves_flags));
    }
}
