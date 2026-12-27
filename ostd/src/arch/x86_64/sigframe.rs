//! Full CPU Interrupt Context (`IrqTrapFrame`, `UserCpuContext`) & Linux x86_64 ABI Signal Frame
//! (`siginfo_t` + `ucontext_t` + 64-byte aligned `fpstate`) (`ostd::arch::x86_64::sigframe`).

use alloc::boxed::Box;
use core::mem::{offset_of, size_of};

use crate::mm::{read_user_bytes, write_user_bytes};
use crate::scheduler::{SigActionSpec, SignalAltStack};
use super::exec_stack::is_canonical_user_addr;
use super::sig_policy::{signal_return, user_flags};
use super::fpu::{FpuState, XSAVE_AREA_SIZE};
use super::syscall::{get_user_fs_base, get_user_gs_base, read_fs_base_raw, TrapFrame};

pub const SA_NOCLDWAIT: u64 = 0x0000_0002;
pub const SA_SIGINFO: u64 = 0x0000_0004;
pub const SA_RESTORER: u64 = 0x0400_0000;
pub const SA_ONSTACK: u64 = 0x0800_0000;
pub const SA_RESTART: u64 = 0x1000_0000;
pub const SA_NODEFER: u64 = 0x4000_0000;
pub const SA_RESETHAND: u64 = 0x8000_0000;

const SIGFRAME_FS_TAG: u64 = 0xF195_0516_F5BA_5E01;
pub const USER_SIGTRAMP_VADDR: u64 = 0x0000_7000_0000_0000;

/// Machine code for `mov rax, 15; syscall` (`SYS_RT_SIGRETURN`), mapped R+X at `USER_SIGTRAMP_VADDR`.
const SIGRETURN_TRAMPOLINE_CODE: [u8; 9] = [0x48, 0xC7, 0xC0, 0x0F, 0x00, 0x00, 0x00, 0x0F, 0x05];

/// Full x86_64 hardware interrupt frame (`20 * 8 = 160` bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct IrqTrapFrame {
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub rbx: u64,
    pub rbp: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

impl IrqTrapFrame {
    pub const fn empty_ring3(rip: u64, rsp: u64) -> Self {
        Self {
            rax: 0, rcx: 0, rdx: 0, rsi: 0, rdi: 0, r8: 0, r9: 0, r10: 0,
            r11: 0x202, rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
            rip, cs: 0x23, rflags: 0x202, rsp, ss: 0x1b,
        }
    }
}

/// Complete architectural user thread state saved/restored across preemptive switches & signals (`1024` bytes, 64B aligned).
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct UserCpuContext {
    pub fpu: FpuState,
    pub tf: IrqTrapFrame,
    pub fs_base: u64,
    pub gs_base: u64,
    pub _pad: [u64; 2],
}

const _: () = assert!(size_of::<FpuState>() == XSAVE_AREA_SIZE);
const _: () = assert!(offset_of!(UserCpuContext, tf) == 832);
const _: () = assert!(size_of::<UserCpuContext>() == 1024);
const _: () = assert!(core::mem::align_of::<UserCpuContext>() == 64);

impl UserCpuContext {
    pub const fn new_entry(rip: u64, rsp: u64) -> Self {
        Self {
            fpu: FpuState::new(),
            tf: IrqTrapFrame::empty_ring3(rip, rsp),
            fs_base: 0,
            gs_base: 0,
            _pad: [0; 2],
        }
    }

    pub fn from_syscall_trap(tf: &TrapFrame, fpu: &FpuState, fs_base: u64) -> Self {
        let rflags = user_flags(tf.user_rflags);
        Self {
            fpu: *fpu,
            tf: IrqTrapFrame {
                rax: tf.rax, rcx: tf.user_rip, rdx: tf.rdx, rsi: tf.rsi, rdi: tf.rdi,
                r8: tf.r8, r9: tf.r9, r10: tf.r10, r11: rflags, rbx: tf.rbx, rbp: tf.rbp,
                r12: tf.r12, r13: tf.r13, r14: tf.r14, r15: tf.r15,
                rip: tf.user_rip, cs: 0x23, rflags, rsp: tf.user_rsp, ss: 0x1b,
            },
            fs_base,
            gs_base: get_user_gs_base(),
            _pad: [0; 2],
        }
    }

    pub(crate) fn capture_from_irq(tf: &IrqTrapFrame, fpu: &FpuState, fs_base: u64) -> Self {
        Self { fpu: *fpu, tf: *tf, fs_base, gs_base: get_user_gs_base(), _pad: [0; 2] }
    }

    pub(crate) fn write_to_irq(&self, tf: &mut IrqTrapFrame, fpu: &mut FpuState) {
        *tf = self.tf;
        tf.cs = 0x23;
        tf.ss = 0x1b;
        tf.rflags = user_flags(tf.rflags);
        *fpu = self.fpu;
    }
}

/// Linux x86_64 `stack_t` (24 bytes).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LinuxStackT {
    pub ss_sp: u64,
    pub ss_flags: i32,
    pub _pad: u32,
    pub ss_size: u64,
}

/// Linux x86_64 `mcontext_t` (`gregset_t[23]` + `fpregs` ptr + `__reserved1[8]`, 256 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LinuxMContext64 {
    pub gregs: [u64; 23],
    pub fpregs: u64,
    pub reserved1: [u64; 8],
}

impl LinuxMContext64 {
    const fn zeroed() -> Self {
        Self { gregs: [0; 23], fpregs: 0, reserved1: [0; 8] }
    }
}

/// Linux x86_64 `ucontext_t` (`304` bytes including the kernel 8-byte `uc_sigmask`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LinuxUContext64 {
    pub uc_flags: u64,
    pub uc_link: u64,
    pub uc_stack: LinuxStackT,
    pub uc_mcontext: LinuxMContext64,
    pub uc_sigmask: u64,
}

impl LinuxUContext64 {
    const fn zeroed() -> Self {
        Self {
            uc_flags: 0,
            uc_link: 0,
            uc_stack: LinuxStackT { ss_sp: 0, ss_flags: 0, _pad: 0, ss_size: 0 },
            uc_mcontext: LinuxMContext64::zeroed(),
            uc_sigmask: 0,
        }
    }
}

/// Linux x86_64 `rt_sigframe` payload placed immediately above the 8-byte `pretcode` return address
/// (`user_rsp` on `SYS_RT_SIGRETURN` points directly at `uc`).
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct LinuxRtSigFrame {
    pub uc: LinuxUContext64,
    pub _sigmask_ext: [u8; 120],
    pub _pad_info: [u8; 24],
    pub info: [u8; 128],
    pub fpstate: FpuState,
}

// Compile-time Linux x86_64 ABI layout assertions (`uapi/asm/ucontext.h` & `sys/ucontext.h`).
const _: () = assert!(size_of::<LinuxStackT>() == 24);
const _: () = assert!(size_of::<LinuxMContext64>() == 256);
const _: () = assert!(offset_of!(LinuxUContext64, uc_stack) == 16);
const _: () = assert!(offset_of!(LinuxUContext64, uc_mcontext) == 40);
const _: () = assert!(offset_of!(LinuxUContext64, uc_sigmask) == 296);
const _: () = assert!(size_of::<LinuxUContext64>() == 304);
const _: () = assert!(offset_of!(LinuxRtSigFrame, info) == 448);
const _: () = assert!(offset_of!(LinuxRtSigFrame, fpstate) == 576);
const _: () = assert!(offset_of!(LinuxRtSigFrame, fpstate) % 64 == 0);

// Linux x86_64 gregset_t indices (`REG_R8..REG_CR2`).
const REG_R8: usize = 0;
const REG_R9: usize = 1;
const REG_R10: usize = 2;
const REG_R11: usize = 3;
const REG_R12: usize = 4;
const REG_R13: usize = 5;
const REG_R14: usize = 6;
const REG_R15: usize = 7;
const REG_RDI: usize = 8;
const REG_RSI: usize = 9;
const REG_RBP: usize = 10;
const REG_RBX: usize = 11;
const REG_RDX: usize = 12;
const REG_RAX: usize = 13;
const REG_RCX: usize = 14;
const REG_RSP: usize = 15;
const REG_RIP: usize = 16;
const REG_EFL: usize = 17;
const REG_CSGSFS: usize = 18;
const REG_ERR: usize = 19;
const REG_TRAPNO: usize = 20;
const REG_OLDMASK: usize = 21;
const REG_CR2: usize = 22;

fn setup_sigframe(
    spec: SigActionSpec,
    sig: usize,
    old_mask: u64,
    alt_stack: SignalAltStack,
    orig_ctx: &UserCpuContext,
) -> Option<UserCpuContext> {
    let next = setup_sigframe_with_info(spec, sig, old_mask, alt_stack, orig_ctx, None, None);
    if next.is_none() {
        crate::audit::emit(crate::audit::Event::InvalidStack, sig as i64);
    }
    next
}

fn setup_sigframe_with_info(
    spec: SigActionSpec,
    sig: usize,
    old_mask: u64,
    alt_stack: SignalAltStack,
    orig_ctx: &UserCpuContext,
    custom_info: Option<[u8; 128]>,
    fault_meta: Option<(u64, u64, u64)>,
) -> Option<UserCpuContext> {
    if spec.handler <= 1 || !is_canonical_user_addr(spec.handler) || spec.handler < crate::mm::USER_SPACE_LOW_BASE {
        return None;
    }

    let restorer = if (spec.flags & SA_RESTORER) != 0
        && spec.restorer >= crate::mm::USER_SPACE_LOW_BASE
        && is_canonical_user_addr(spec.restorer)
    {
        spec.restorer
    } else {
        crate::mm::ensure_user_exec_trampoline(USER_SIGTRAMP_VADDR, &SIGRETURN_TRAMPOLINE_CODE).ok()?;
        USER_SIGTRAMP_VADDR
    };

    let frame_size = size_of::<LinuxRtSigFrame>();
    let orig_rsp = orig_ctx.tf.rsp;
    let use_alt = (spec.flags & SA_ONSTACK) != 0
        && alt_stack.is_enabled()
        && !alt_stack.contains_sp(orig_rsp);
    let stack_top = if use_alt {
        alt_stack.sp.checked_add(alt_stack.size)?
    } else {
        orig_rsp.checked_sub(128)? // Skip 128-byte SysV AMD64 Red Zone
    };
    if !is_canonical_user_addr(orig_rsp) || !is_canonical_user_addr(stack_top) {
        return None;
    }
    let frame_addr = stack_top.checked_sub(frame_size as u64)? & !0x3Fu64;
    let sig_rsp = frame_addr.checked_sub(8)?;
    if (use_alt || alt_stack.contains_sp(orig_rsp)) && sig_rsp < alt_stack.sp {
        return None;
    }
    if sig_rsp < crate::mm::USER_SPACE_LOW_BASE || !is_canonical_user_addr(frame_addr + frame_size as u64) {
        return None;
    }

    if !use_alt
        && sig_rsp >= crate::mm::vm_space::USER_STACK_MIN_VADDR
        && sig_rsp < crate::mm::vm_space::USER_STACK_DEFAULT_BASE
    {
        let _ = crate::mm::try_handle_user_page_fault(sig_rsp, 0b110, sig_rsp);
        let _ = crate::mm::try_handle_user_page_fault(frame_addr, 0b110, sig_rsp);
        let _ = crate::mm::try_handle_user_page_fault(frame_addr + (frame_size as u64) - 1, 0b110, sig_rsp);
    }

    let mut uc = LinuxUContext64::zeroed();
    uc.uc_stack = LinuxStackT {
        ss_sp: alt_stack.sp,
        ss_flags: if alt_stack.contains_sp(orig_rsp) {
            alt_stack.flags | SignalAltStack::SS_ONSTACK
        } else {
            alt_stack.flags
        },
        _pad: 0,
        ss_size: alt_stack.size,
    };
    let g = &mut uc.uc_mcontext.gregs;
    g[REG_R8] = orig_ctx.tf.r8;
    g[REG_R9] = orig_ctx.tf.r9;
    g[REG_R10] = orig_ctx.tf.r10;
    g[REG_R11] = orig_ctx.tf.r11;
    g[REG_R12] = orig_ctx.tf.r12;
    g[REG_R13] = orig_ctx.tf.r13;
    g[REG_R14] = orig_ctx.tf.r14;
    g[REG_R15] = orig_ctx.tf.r15;
    g[REG_RDI] = orig_ctx.tf.rdi;
    g[REG_RSI] = orig_ctx.tf.rsi;
    g[REG_RBP] = orig_ctx.tf.rbp;
    g[REG_RBX] = orig_ctx.tf.rbx;
    g[REG_RDX] = orig_ctx.tf.rdx;
    g[REG_RAX] = orig_ctx.tf.rax;
    g[REG_RCX] = orig_ctx.tf.rcx;
    g[REG_RSP] = orig_ctx.tf.rsp;
    g[REG_RIP] = orig_ctx.tf.rip;
    g[REG_EFL] = orig_ctx.tf.rflags;
    g[REG_CSGSFS] = (orig_ctx.tf.cs & 0xFFFF) | ((orig_ctx.tf.ss & 0xFFFF) << 48);
    if let Some((err, trapno, cr2)) = fault_meta {
        g[REG_ERR] = err;
        g[REG_TRAPNO] = trapno;
        g[REG_CR2] = cr2;
    }
    g[REG_OLDMASK] = old_mask;
    uc.uc_mcontext.fpregs = frame_addr + (offset_of!(LinuxRtSigFrame, fpstate) as u64);
    uc.uc_mcontext.reserved1[0] = orig_ctx.fs_base;
    uc.uc_mcontext.reserved1[1] = SIGFRAME_FS_TAG;
    uc.uc_mcontext.reserved1[2] = orig_ctx.gs_base;
    uc.uc_sigmask = old_mask;

    let mut info = custom_info.unwrap_or([0u8; 128]);
    if custom_info.is_none() {
        info[0..4].copy_from_slice(&(sig as i32).to_le_bytes());
    }
    let sigframe = LinuxRtSigFrame {
        uc,
        _sigmask_ext: [0u8; 120],
        _pad_info: [0u8; 24],
        info,
        fpstate: orig_ctx.fpu,
    };

    // SAFETY: repr(C), initialized fields including explicit padding, no tail padding.
    const _: () = assert!(size_of::<LinuxRtSigFrame>() == 576 + XSAVE_AREA_SIZE);
    let frame_bytes: &[u8] = unsafe {
        core::slice::from_raw_parts((&sigframe as *const LinuxRtSigFrame) as *const u8, frame_size)
    };
    // Check both pages including pretcode before modifying either. The copies
    // still recheck each PTE under the CoW lock against concurrent unmaps.
    crate::mm::validate_user_buffer(sig_rsp, frame_size + 8, true).ok()?;
    write_user_bytes(frame_addr, frame_bytes).ok()?;
    write_user_bytes(sig_rsp, &restorer.to_le_bytes()).ok()?;

    // Clean FPU/SSE/AVX state for signal handler entry (`FCW=0x037F`, `MXCSR=0x1F80`, XMM/YMM zeroed) (L0-16).
    let mut next = UserCpuContext {
        fpu: FpuState::new(),
        tf: orig_ctx.tf,
        fs_base: orig_ctx.fs_base,
        gs_base: orig_ctx.gs_base,
        _pad: [0; 2],
    };
    next.tf.rip = spec.handler;
    next.tf.rsp = sig_rsp;
    next.tf.rdi = sig as u64;
    next.tf.rsi = frame_addr + (offset_of!(LinuxRtSigFrame, info) as u64);
    next.tf.rdx = frame_addr; // &ucontext_t
    next.tf.rax = 0;
    next.tf.rflags = user_flags(orig_ctx.tf.rflags) & !(1u64 << 10); // Clear DF per SysV AMD64 ABI
    Some(next)
}

pub(crate) fn deliver_signal_to_context(ctx: &mut UserCpuContext) {
    let slot = crate::scheduler::active_slot();
    if let Some((sig, spec, mask, alt_stack)) = crate::scheduler::pop_pending_sigaction_for_slot(slot) {
        if let Some(next) = setup_sigframe(spec, sig, mask, alt_stack, ctx) {
            *ctx = next;
        } else {
            // POSIX / L0-18: failure writing signal frame forces fatal SIGSEGV (11).
            crate::scheduler::force_fatal_signal(slot, 11);
        }
    }
}

/// Builds a `LinuxRtSigFrame` when returning from a syscall with a pending unblocked signal.
pub fn deliver_signal_on_syscall(frame: &TrapFrame) -> Option<UserCpuContext> {
    let slot = crate::scheduler::active_slot();
    let (sig, spec, old_mask, alt_stack) = crate::scheduler::pop_pending_sigaction_for_slot(slot)?;
    let mut fpu = FpuState::new();
    fpu.save();
    let orig_ctx = UserCpuContext::from_syscall_trap(frame, &fpu, get_user_fs_base());
    let next = setup_sigframe(spec, sig, old_mask, alt_stack, &orig_ctx);
    if next.is_none() {
        crate::scheduler::force_fatal_signal(slot, 11);
    }
    next
}

/// Synchronously delivers `SIGSYS (31)` (`SECCOMP_RET_TRAP`) with `SYS_SECCOMP` `siginfo_t`
/// and full `ucontext_t` (preserving `syscall_nr` in `gregs[REG_RAX]` and args in `RDI..R9`).
pub fn deliver_sync_sigsys(
    frame: &TrapFrame,
    si_errno: i32,
    syscall_nr: i32,
    arch: u32,
) -> Option<Box<UserCpuContext>> {
    let slot = crate::scheduler::active_slot();
    let (spec, old_mask, alt_stack) = crate::scheduler::sig_ext::take_sync_sigsys_action(slot)?;
    let mut fpu = FpuState::new();
    fpu.save();
    let orig_ctx = UserCpuContext::from_syscall_trap(frame, &fpu, get_user_fs_base());
    let mut info = [0u8; 128];
    info[0..4].copy_from_slice(&31i32.to_le_bytes());
    info[4..8].copy_from_slice(&si_errno.to_le_bytes());
    info[8..12].copy_from_slice(&1i32.to_le_bytes()); // SYS_SECCOMP
    info[16..24].copy_from_slice(&frame.user_rip.to_le_bytes());
    info[24..28].copy_from_slice(&syscall_nr.to_le_bytes());
    info[28..32].copy_from_slice(&arch.to_le_bytes());
    match setup_sigframe_with_info(spec, 31, old_mask, alt_stack, &orig_ctx, Some(info), None) {
        Some(next) => Some(Box::new(next)),
        None => {
            crate::audit::emit(crate::audit::Event::InvalidStack, 31);
            crate::scheduler::terminate_thread_group_peers(
                crate::scheduler::active_pid(),
                slot,
                11,
            );
            crate::scheduler::force_fatal_signal(slot, 11);
            None
        }
    }
}

/// Synchronously delivers a caught Ring 3 CPU fault (`SIGSEGV`/`SIGILL`/`SIGFPE`/`SIGTRAP`/`SIGBUS`)
/// with Linux x86_64 `siginfo_t` (`si_code`, `si_addr`) and `ucontext_t` (`REG_CR2`/`REG_ERR`/`REG_TRAPNO`).
pub(crate) fn deliver_sync_user_fault(
    frame: &mut super::idt::InterruptStackFrame,
    gprs: &mut super::msr::SavedGprs,
    fpu: &mut FpuState,
    vector: u64,
    error_code: u64,
    fault_addr: u64,
    sig: usize,
) -> bool {
    let slot = crate::scheduler::active_slot();
    let Some((spec, old_mask, alt_stack)) =
        crate::scheduler::sig_ext::take_sync_fault_sigaction(slot, sig)
    else {
        return false;
    };
    let orig_ctx = UserCpuContext {
        fpu: *fpu,
        tf: IrqTrapFrame {
            rax: gprs.rax, rcx: gprs.rcx, rdx: gprs.rdx, rsi: gprs.rsi, rdi: gprs.rdi,
            r8: gprs.r8, r9: gprs.r9, r10: gprs.r10, r11: gprs.r11, rbx: gprs.rbx,
            rbp: gprs.rbp, r12: gprs.r12, r13: gprs.r13, r14: gprs.r14, r15: gprs.r15,
            rip: frame.instruction_pointer, cs: 0x23, rflags: user_flags(frame.cpu_flags),
            rsp: frame.stack_pointer, ss: 0x1b,
        },
        fs_base: read_fs_base_raw(),
        gs_base: get_user_gs_base(),
        _pad: [0; 2],
    };
    let si_code: i32 = match vector {
        14 => {
            if (error_code & 1) != 0 || crate::mm::vm_space::is_addr_in_user_region(fault_addr) {
                2 // SEGV_ACCERR
            } else {
                1 // SEGV_MAPERR
            }
        }
        6 => 1,      // ILL_ILLOPC
        0 => 1,      // FPE_INTDIV
        3 => 1,      // TRAP_BRKPT
        1 => 2,      // TRAP_TRACE
        _ => 0x80,   // SI_KERNEL
    };
    let si_addr = if vector == 14 { fault_addr } else { frame.instruction_pointer };
    let mut info = [0u8; 128];
    info[0..4].copy_from_slice(&(sig as i32).to_le_bytes());
    info[8..12].copy_from_slice(&si_code.to_le_bytes());
    info[16..24].copy_from_slice(&si_addr.to_le_bytes());
    let Some(next) = setup_sigframe_with_info(
        spec, sig, old_mask, alt_stack, &orig_ctx, Some(info),
        Some((error_code, vector, fault_addr)),
    ) else {
        crate::audit::emit(crate::audit::Event::InvalidStack, sig as i64);
        return false;
    };
    gprs.rax = next.tf.rax; gprs.rcx = next.tf.rcx; gprs.rdx = next.tf.rdx;
    gprs.rsi = next.tf.rsi; gprs.rdi = next.tf.rdi; gprs.r8 = next.tf.r8;
    gprs.r9 = next.tf.r9; gprs.r10 = next.tf.r10; gprs.r11 = next.tf.r11;
    gprs.rbx = next.tf.rbx; gprs.rbp = next.tf.rbp; gprs.r12 = next.tf.r12;
    gprs.r13 = next.tf.r13; gprs.r14 = next.tf.r14; gprs.r15 = next.tf.r15;
    frame.instruction_pointer = next.tf.rip;
    frame.code_segment = 0x23;
    frame.cpu_flags = next.tf.rflags;
    frame.stack_pointer = next.tf.rsp;
    frame.stack_segment = 0x1b;
    *fpu = next.fpu;
    true
}

/// Builds a `LinuxRtSigFrame` when returning to Ring 3 outside interrupt context (`IF=1`).
pub(crate) fn deliver_signal_on_user_return(tf: &mut IrqTrapFrame, fpu: &mut FpuState) {
    if (tf.cs & 0b11) != 3 {
        return;
    }
    let slot = crate::scheduler::active_slot();
    let Some((sig, spec, old_mask, alt_stack)) =
        crate::scheduler::pop_pending_sigaction_for_slot(slot)
    else {
        return;
    };
    let cur_fs = read_fs_base_raw();
    let orig_ctx = UserCpuContext::capture_from_irq(tf, fpu, cur_fs);
    if let Some(new_ctx) = setup_sigframe(spec, sig, old_mask, alt_stack, &orig_ctx) {
        new_ctx.write_to_irq(tf, fpu);
    } else {
        crate::scheduler::force_fatal_signal(slot, 11);
    }
}

/// Reads and validates Linux x86_64 `ucontext_t` (+ `fpstate`) at `user_rsp` for `SYS_RT_SIGRETURN (15)`.
pub fn restore_rt_sigframe(user_rsp: u64) -> Result<Box<UserCpuContext>, i64> {
    let mut uc = LinuxUContext64::zeroed();
    // SAFETY: exclusive view of an initialized integer-only ABI record. All bit patterns are valid.
    let uc_bytes: &mut [u8] = unsafe {
        core::slice::from_raw_parts_mut(
            (&mut uc as *mut LinuxUContext64) as *mut u8,
            size_of::<LinuxUContext64>(),
        )
    };
    read_user_bytes(user_rsp, uc_bytes).map_err(|_| -14i64)?;

    let g = &uc.uc_mcontext.gregs;
    let rip = g[REG_RIP];
    let rsp = g[REG_RSP];
    let (cs, ss, rflags) = signal_return(rip, rsp, g[REG_EFL], crate::mm::USER_SPACE_LOW_BASE)
        .ok_or(-14i64)?;

    let mut fpu = FpuState::new();
    let fpregs_ptr = uc.uc_mcontext.fpregs;
    if fpregs_ptr != 0 {
        if fpregs_ptr & 63 != 0 || fpregs_ptr < crate::mm::USER_SPACE_LOW_BASE
            || !is_canonical_user_addr(fpregs_ptr)
        {
            return Err(-14);
        }
        // SAFETY: FpuState is an exclusively borrowed byte array validated before XRSTOR.
        let fpu_raw: &mut [u8] = unsafe {
            core::slice::from_raw_parts_mut((&mut fpu as *mut FpuState) as *mut u8, XSAVE_AREA_SIZE)
        };
        read_user_bytes(fpregs_ptr, fpu_raw).map_err(|_| -14i64)?;
        if !fpu.valid_user_image() {
            return Err(-22); // -EINVAL
        }
    }

    let (fs_base, gs_base) = if uc.uc_mcontext.reserved1[1] == SIGFRAME_FS_TAG {
        let saved_fs = uc.uc_mcontext.reserved1[0];
        let saved_gs = uc.uc_mcontext.reserved1[2];
        if !is_canonical_user_addr(saved_fs) || !is_canonical_user_addr(saved_gs) {
            return Err(-22);
        }
        (saved_fs, saved_gs)
    } else {
        (get_user_fs_base(), get_user_gs_base())
    };

    let tf = IrqTrapFrame {
        rax: g[REG_RAX],
        rcx: g[REG_RCX],
        rdx: g[REG_RDX],
        rsi: g[REG_RSI],
        rdi: g[REG_RDI],
        r8: g[REG_R8],
        r9: g[REG_R9],
        r10: g[REG_R10],
        r11: g[REG_R11],
        rbx: g[REG_RBX],
        rbp: g[REG_RBP],
        r12: g[REG_R12],
        r13: g[REG_R13],
        r14: g[REG_R14],
        r15: g[REG_R15],
        rip,
        cs,
        rflags,
        rsp,
        ss,
    };

    let slot = crate::scheduler::active_slot();
    if g[REG_CSGSFS] != (cs | (ss << 48)) || g[REG_EFL] != rflags {
        crate::audit::emit(crate::audit::Event::SanitizedContext, 15);
    }
    crate::scheduler::restore_sigprocmask_for_slot(slot, uc.uc_sigmask);
    Ok(Box::new(UserCpuContext { fpu, tf, fs_base, gs_base, _pad: [0; 2] }))
}
