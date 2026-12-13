//! Full CPU Interrupt Context (`IrqTrapFrame`, `UserCpuContext`) & Linux x86_64 Signal Frame (`ostd::arch::x86_64::sigframe`).

use alloc::boxed::Box;
use core::mem::size_of;

use crate::mm::{read_user_bytes, write_user_bytes};
use crate::scheduler::SigActionSpec;
use super::exec_stack::is_canonical_user_addr;
use super::fpu::{FpuState, XSAVE_AREA_SIZE};
use super::syscall::{get_user_fs_base, read_fs_base_raw, TrapFrame};

pub const SA_SIGINFO: u64 = 0x4;
pub const SA_RESTORER: u64 = 0x0400_0000;
pub const SA_NODEFER: u64 = 0x4000_0000;

pub const SIGFRAME_MAGIC: u64 = 0xF195_0516_CAFE_0015;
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
    pub _pad: [u64; 3],
}

const _: () = assert!(size_of::<FpuState>() == XSAVE_AREA_SIZE);
const _: () = assert!(core::mem::offset_of!(UserCpuContext, tf) == 832);
const _: () = assert!(size_of::<UserCpuContext>() == 1024);
const _: () = assert!(core::mem::align_of::<UserCpuContext>() == 64);

impl UserCpuContext {
    pub const fn new_entry(rip: u64, rsp: u64) -> Self {
        Self {
            fpu: FpuState::new(),
            tf: IrqTrapFrame::empty_ring3(rip, rsp),
            fs_base: 0,
            _pad: [0; 3],
        }
    }

    pub fn from_syscall_trap(tf: &TrapFrame, fpu: &FpuState, fs_base: u64) -> Self {
        let rflags = (tf.user_rflags & 0x0024_0cd5) | 0x202;
        Self {
            fpu: *fpu,
            tf: IrqTrapFrame {
                rax: tf.rax, rcx: tf.user_rip, rdx: tf.rdx, rsi: tf.rsi, rdi: tf.rdi,
                r8: tf.r8, r9: tf.r9, r10: tf.r10, r11: rflags, rbx: tf.rbx, rbp: tf.rbp,
                r12: tf.r12, r13: tf.r13, r14: tf.r14, r15: tf.r15,
                rip: tf.user_rip, cs: 0x23, rflags, rsp: tf.user_rsp, ss: 0x1b,
            },
            fs_base,
            _pad: [0; 3],
        }
    }

    pub fn capture_from_irq(tf: &IrqTrapFrame, fpu_bytes: *const u8, fs_base: u64) -> Self {
        let mut fpu = FpuState::new();
        if !fpu_bytes.is_null() {
            // SAFETY: `fpu_bytes` points to the 832-byte XSAVE64 area saved on the IRQ stack.
            let dst = (&mut fpu as *mut FpuState) as *mut u8;
            unsafe { core::ptr::copy_nonoverlapping(fpu_bytes, dst, XSAVE_AREA_SIZE); }
        } else {
            fpu.save();
        }
        Self { fpu, tf: *tf, fs_base, _pad: [0; 3] }
    }

    pub fn write_to_irq(&self, tf: &mut IrqTrapFrame, fpu_bytes: *mut u8) {
        *tf = self.tf;
        tf.cs = 0x23;
        tf.ss = 0x1b;
        tf.rflags = (tf.rflags & 0x0024_0cd5) | 0x202;
        if !fpu_bytes.is_null() {
            // SAFETY: `fpu_bytes` points to the 832-byte XRSTOR64 area on the IRQ stack.
            let src = (&self.fpu as *const FpuState) as *const u8;
            unsafe { core::ptr::copy_nonoverlapping(src, fpu_bytes, XSAVE_AREA_SIZE); }
        }
    }
}

/// Real Ring 3 signal frame pushed below the 128-byte x86_64 Red Zone upon signal delivery.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct FipsosRtSigFrame {
    pub magic: u64,
    pub saved_sigmask: u64,
    pub signum: u64,
    pub _pad0: u64,
    pub siginfo: [u8; 128],
    pub _pad_align: [u64; 4],
    pub saved_ctx: UserCpuContext,
}

const _: () = assert!(core::mem::offset_of!(FipsosRtSigFrame, saved_ctx) % 64 == 0);

fn setup_sigframe(
    spec: SigActionSpec,
    sig: usize,
    old_mask: u64,
    orig_ctx: &UserCpuContext,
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

    let frame_size = size_of::<FipsosRtSigFrame>();
    let orig_rsp = orig_ctx.tf.rsp;
    let frame_addr = (orig_rsp.saturating_sub(128).saturating_sub(frame_size as u64)) & !0x3Fu64;
    let sig_rsp = frame_addr.checked_sub(8)?;

    if sig_rsp >= crate::mm::vm_space::USER_STACK_MIN_VADDR
        && sig_rsp < crate::mm::vm_space::USER_STACK_DEFAULT_BASE
    {
        let _ = crate::mm::try_handle_user_page_fault(sig_rsp, 0b110, sig_rsp);
        let _ = crate::mm::try_handle_user_page_fault(frame_addr, 0b110, sig_rsp);
        let _ = crate::mm::try_handle_user_page_fault(frame_addr + (frame_size as u64) - 1, 0b110, sig_rsp);
    }

    let mut sigframe = FipsosRtSigFrame {
        magic: SIGFRAME_MAGIC,
        saved_sigmask: old_mask,
        signum: sig as u64,
        _pad0: 0,
        siginfo: [0u8; 128],
        _pad_align: [0; 4],
        saved_ctx: *orig_ctx,
    };
    sigframe.siginfo[0..4].copy_from_slice(&(sig as i32).to_le_bytes());

    let frame_bytes: &[u8] = unsafe {
        core::slice::from_raw_parts((&sigframe as *const FipsosRtSigFrame) as *const u8, frame_size)
    };
    write_user_bytes(frame_addr, frame_bytes).ok()?;
    write_user_bytes(sig_rsp, &restorer.to_le_bytes()).ok()?;

    let mut next = *orig_ctx;
    next.tf.rip = spec.handler;
    next.tf.rsp = sig_rsp;
    next.tf.rdi = sig as u64;
    next.tf.rsi = frame_addr + 32;
    next.tf.rdx = frame_addr + (core::mem::offset_of!(FipsosRtSigFrame, saved_ctx) as u64);
    next.tf.rax = 0;
    next.tf.rflags = (orig_ctx.tf.rflags | 0x202) & !(1u64 << 10); // Clear DF per SysV AMD64 ABI
    Some(next)
}

pub(crate) fn deliver_signal_to_context(ctx: &mut UserCpuContext) {
    let slot = crate::scheduler::active_slot();
    if let Some((sig, spec, mask)) = crate::scheduler::pop_pending_sigaction_for_slot(slot) {
        if let Some(next) = setup_sigframe(spec, sig, mask, ctx) {
            *ctx = next;
        } else {
            crate::scheduler::restore_sigprocmask_for_slot(slot, mask);
        }
    }
}

/// Builds a `FipsosRtSigFrame` when returning from a syscall with a pending unblocked signal.
pub fn deliver_signal_on_syscall(frame: &TrapFrame) -> Option<UserCpuContext> {
    let slot = crate::scheduler::active_slot();
    let (sig, spec, old_mask) = crate::scheduler::pop_pending_sigaction_for_slot(slot)?;
    let mut fpu = FpuState::new();
    fpu.save();
    let orig_ctx = UserCpuContext::from_syscall_trap(frame, &fpu, get_user_fs_base());
    let next = setup_sigframe(spec, sig, old_mask, &orig_ctx);
    if next.is_none() {
        crate::scheduler::restore_sigprocmask_for_slot(slot, old_mask);
    }
    next
}

/// Builds a `FipsosRtSigFrame` when returning to Ring 3 outside interrupt context (`IF=1`).
pub(crate) fn deliver_signal_on_user_return(tf: &mut IrqTrapFrame, fpu_bytes: *mut u8) {
    if (tf.cs & 0b11) != 3 {
        return;
    }
    let slot = crate::scheduler::active_slot();
    let Some((sig, spec, old_mask)) = crate::scheduler::pop_pending_sigaction_for_slot(slot) else {
        return;
    };
    let cur_fs = read_fs_base_raw();
    let orig_ctx = UserCpuContext::capture_from_irq(tf, fpu_bytes as *const u8, cur_fs);
    if let Some(new_ctx) = setup_sigframe(spec, sig, old_mask, &orig_ctx) {
        new_ctx.write_to_irq(tf, fpu_bytes);
    } else {
        crate::scheduler::restore_sigprocmask_for_slot(slot, old_mask);
    }
}

/// Reads and validates `FipsosRtSigFrame` at `user_rsp` for `SYS_RT_SIGRETURN (15)`.
pub fn restore_rt_sigframe(user_rsp: u64) -> Result<Box<UserCpuContext>, i64> {
    let frame_size = size_of::<FipsosRtSigFrame>();
    let mut sigframe = FipsosRtSigFrame {
        magic: 0,
        saved_sigmask: 0,
        signum: 0,
        _pad0: 0,
        siginfo: [0u8; 128],
        _pad_align: [0; 4],
        saved_ctx: UserCpuContext::new_entry(0, 0),
    };
    let raw: &mut [u8] = unsafe {
        core::slice::from_raw_parts_mut((&mut sigframe as *mut FipsosRtSigFrame) as *mut u8, frame_size)
    };
    read_user_bytes(user_rsp, raw).map_err(|_| -14i64)?;
    if sigframe.magic != SIGFRAME_MAGIC || !sigframe.saved_ctx.fpu.valid_user_image() {
        return Err(-22); // -EINVAL
    }
    if sigframe.saved_ctx.tf.rip < crate::mm::USER_SPACE_LOW_BASE
        || !is_canonical_user_addr(sigframe.saved_ctx.tf.rip)
        || sigframe.saved_ctx.tf.rsp < crate::mm::USER_SPACE_LOW_BASE
        || !is_canonical_user_addr(sigframe.saved_ctx.tf.rsp)
    {
        return Err(-14); // -EFAULT
    }

    if !is_canonical_user_addr(sigframe.saved_ctx.fs_base) {
        return Err(-22);
    }
    sigframe.saved_ctx.tf.rflags = (sigframe.saved_ctx.tf.rflags & 0x0024_0cd5) | 0x202;
    let slot = crate::scheduler::active_slot();
    crate::scheduler::restore_sigprocmask_for_slot(slot, sigframe.saved_sigmask);
    Ok(Box::new(sigframe.saved_ctx))
}
