use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use crate::arch::fpu::FpuState;
use crate::mm::{
    vm_space::{
        map_user_segment, read_user_bytes as vm_read_user_bytes,
        write_user_bytes as vm_write_user_bytes, USER_SPACE_LOW_BASE, USER_STACK_DEFAULT_BASE,
    },
    PAGE_SIZE,
};
use crate::sync::SpinLock;

pub use crate::mm::vm_space::protect_user_segment;
pub use super::exec_stack::{
    setup_sysv_abi_user_stack, setup_sysv_abi_user_stack_args, setup_sysv_abi_user_stack_exec,
    setup_sysv_abi_user_stack_full, ExecStackParams, USER_CHILD_STACK_BASE_VADDR,
    USER_CHILD_STACK_PAGES,
};
pub use super::sigframe::{IrqTrapFrame, UserCpuContext};

/// x86_64 Architectural MSRs for `syscall` / `sysretq`, `swapgs`, and Thread-Local Storage (TLS).
pub const MSR_IA32_EFER: u32 = 0xC000_0080;
pub const MSR_IA32_STAR: u32 = 0xC000_0081;
pub const MSR_IA32_LSTAR: u32 = 0xC000_0082;
pub const MSR_IA32_FMASK: u32 = 0xC000_0084;
pub const MSR_IA32_FS_BASE: u32 = 0xC000_0100;
pub const MSR_IA32_GS_BASE: u32 = 0xC000_0101;
pub const MSR_IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;

const EFER_SCE: u64 = 1 << 0;
const EFER_NXE: u64 = 1 << 11;
const SYSCALL_RFLAGS_MASK: u64 = 0x0004_0300;

/// Canonical Lower-Half User Space virtual addresses used for Ring 3 execution.
pub const USER_CODE_BASE_VADDR: u64 = USER_SPACE_LOW_BASE;
pub const USER_STACK_BASE_VADDR: u64 = USER_STACK_DEFAULT_BASE;
pub const USER_STACK_PAGES: usize = 4;

const SYSCALL_KERNEL_STACK_SIZE: usize = 128 * 1024;

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct SyscallStack([u8; SYSCALL_KERNEL_STACK_SIZE]);

static mut SYSCALL_STACKS: [SyscallStack; crate::scheduler::MAX_CPUS] =
    [const { SyscallStack([0; SYSCALL_KERNEL_STACK_SIZE]) }; crate::scheduler::MAX_CPUS];

static PERCPU_GS_READY: AtomicBool = AtomicBool::new(false);

/// Returns `true` after BSP `CpuLocal` and `GS.base` are configured by `init_core(0)`.
#[inline]
pub fn is_percpu_gs_ready() -> bool {
    PERCPU_GS_READY.load(Ordering::Acquire)
}

/// Per-CPU state structure accessed via `GS` in Ring 0 after `swapgs`.
///
/// Field offsets are ABI-fixed and matched by `ostd/src/arch/x86_64/trap.s`:
/// - `0x00`: `kernel_syscall_rsp`
/// - `0x08`: `user_rsp_scratch`
/// - `0x10`: `saved_kernel_rsp`
/// - `0x18`: `user_exit_code`
/// - `0x20`: `cpu_id`
/// - `0x28`: `next_ctx_ptr`
#[repr(C, align(64))]
pub struct CpuLocal {
    pub kernel_syscall_rsp: u64,
    pub user_rsp_scratch: u64,
    pub saved_kernel_rsp: u64,
    pub user_exit_code: i64,
    pub cpu_id: u64,
    pub next_ctx_ptr: u64,
}

impl CpuLocal {
    pub const fn new() -> Self {
        Self {
            kernel_syscall_rsp: 0,
            user_rsp_scratch: 0,
            saved_kernel_rsp: 0,
            user_exit_code: 0,
            cpu_id: 0,
            next_ctx_ptr: 0,
        }
    }
}

static mut CPU_LOCALS: [CpuLocal; crate::scheduler::MAX_CPUS] =
    [const { CpuLocal::new() }; crate::scheduler::MAX_CPUS];

#[repr(C, align(64))]
#[derive(Clone, Copy)]
struct AlignedNextCtx(UserCpuContext);

static mut NEXT_USER_CTXS: [AlignedNextCtx; crate::scheduler::MAX_CPUS] =
    [const { AlignedNextCtx(UserCpuContext::new_entry(0, 0)) }; crate::scheduler::MAX_CPUS];

#[inline]
unsafe fn current_cpu_local_ptr() -> *mut CpuLocal {
    let idx = super::current_cpu_index().min(crate::scheduler::MAX_CPUS - 1);
    &raw mut CPU_LOCALS[idx]
}

core::arch::global_asm!(include_str!("trap.s"));

extern "C" {
    fn __fipsos_syscall_entry();
    fn __fipsos_enter_ring3(user_rip: u64, user_rsp: u64) -> i32;
    fn __fipsos_enter_ap_ring3(ctx: *const UserCpuContext) -> i32;
    fn __fipsos_iretq_cpu_context() -> !;
    fn __fipsos_resume_from_fault(tf: *const TrapFrame) -> !;
    fn __fipsos_usermode_exit() -> !;
}

pub(crate) fn enter_ap_ring3(ctx: *const UserCpuContext) -> i32 {
    // SAFETY: Caller switched CR3/FS_BASE and initialized 16-byte aligned `UserCpuContext` on AP.
    unsafe { __fipsos_enter_ap_ring3(ctx) }
}

pub(crate) fn exit_ap_usermode() -> ! {
    // SAFETY: Leaves Ring 3 IRQ/syscall state back to `ap_worker_loop` via `CpuLocal.saved_kernel_rsp`.
    unsafe {
        (*current_cpu_local_ptr()).user_exit_code = 0;
        __fipsos_usermode_exit();
    }
}

static USER_FAULTS_RECOVERED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn user_faults_recovered() -> u64 {
    USER_FAULTS_RECOVERED.load(Ordering::Relaxed)
}

pub fn trigger_ring3_fault_test() {
    crate::early_println!("[ostd::syscall] Disparando test de recuperacion de fallo en Anillo 3...");
}

fn handle_clear_child_tid(slot: u64) {
    let ctid = crate::scheduler::take_slot_clear_tid(slot);
    if ctid != 0 {
        let _ = write_user_bytes(ctid, &0i32.to_le_bytes());
        if let Some(phys) = crate::mm::resolve_user_phys_addr(ctid, false) {
            let _ = crate::scheduler::futex::futex_wake(phys, 1, u32::MAX);
        }
    }
}

fn prepare_iretq_context(cpu_idx: usize, cr3_phys: u64, ctx: UserCpuContext) -> u64 {
    if cr3_phys != 0 && cr3_phys != crate::mm::active_cr3() {
        crate::mm::vm_space::switch_cr3(cr3_phys);
    }
    let active_slot = crate::scheduler::active_slot_on(cpu_idx);
    super::exec_stack::record_slot_fs_base(active_slot, ctx.fs_base);
    // SAFETY: Updating MSR_IA32_FS_BASE and per-CPU static `NEXT_USER_CTXS[cpu_idx]`.
    unsafe {
        write_fs_base_raw(ctx.fs_base);
        NEXT_USER_CTXS[cpu_idx].0 = ctx;
        (*current_cpu_local_ptr()).next_ctx_ptr = (&raw const NEXT_USER_CTXS[cpu_idx].0) as u64;
    }
    2
}

/// Safely recovers from a Ring 3 user-space fault (`#PF` or `#GP`) without halting the kernel.
pub fn recover_from_user_fault(fault_rip: u64, fault_addr: u64, signal_exit_code: i32) -> ! {
    let count = USER_FAULTS_RECOVERED.fetch_add(1, Ordering::Relaxed) + 1;
    crate::early_println!(
        "[USER FAULT RECOVERY] Proceso Anillo 3 abortado con senal {} en RIP={:#x}, CR2={:#x} -> Kernel intacto (Total={})",
        signal_exit_code, fault_rip, fault_addr, count
    );
    crate::fb_println!(
        "[USER FAULT RECOVERY] Anillo 3 abortado (Sig={}, RIP={:#x}, CR2={:#x}) -> Kernel intacto",
        signal_exit_code, fault_rip, fault_addr
    );

    let cpu = super::current_cpu_index();
    let cur_slot = crate::scheduler::active_slot_on(cpu);
    let faulted_cr3 = crate::mm::active_cr3();
    handle_clear_child_tid(cur_slot);

    if crate::scheduler::is_slot_smp_task(cur_slot) {
        crate::scheduler::preempt::finish_smp_task_exit(cur_slot, signal_exit_code);
        crate::mm::vm_space::switch_cr3(crate::mm::master_kernel_cr3());
        if faulted_cr3 != crate::mm::master_kernel_cr3() && !crate::scheduler::is_cr3_referenced(faulted_cr3) {
            let _ = crate::mm::destroy_process_vm_space(faulted_cr3);
        }
        if let Some((next_cr3, next_ctx)) = crate::scheduler::preempt::schedule_next_on_exit(cpu) {
            prepare_iretq_context(cpu, next_cr3, next_ctx);
            unsafe { __fipsos_iretq_cpu_context(); }
        }
        if cpu > 0 {
            crate::scheduler::set_active_slot_on(cpu, crate::scheduler::SLOT_DAEMON);
            exit_ap_usermode();
        }
        let (next_cr3, next_ctx) = crate::scheduler::preempt::wait_for_bsp_runnable_context();
        prepare_iretq_context(0, next_cr3, next_ctx);
        unsafe { __fipsos_iretq_cpu_context(); }
    }

    let (faulted_pid, _) = crate::scheduler::active_pid_and_tid();
    crate::scheduler::preempt::terminate_thread_group_peers(faulted_pid, cur_slot);

    let parent_opt = PARENT_CONTEXT_STACKS[cpu].lock().pop();
    if let Some(parent_ctx) = parent_opt {
        crate::mm::vm_space::switch_cr3(parent_ctx.parent_cr3);
        if parent_ctx.is_fork {
            crate::scheduler::mark_slot_exit(cur_slot, faulted_pid, signal_exit_code);
        } else {
            let (prev_slot, _) = crate::scheduler::on_exit_child(fault_rip);
            crate::scheduler::reset_slot_capabilities(prev_slot);
        }
        if faulted_cr3 != parent_ctx.parent_cr3
            && faulted_cr3 != crate::mm::master_kernel_cr3()
            && !crate::scheduler::is_cr3_referenced(faulted_cr3)
        {
            let _ = crate::mm::destroy_process_vm_space(faulted_cr3);
        }
        crate::scheduler::set_active_slot(parent_ctx.parent_slot);
        crate::scheduler::set_slot_blocked(parent_ctx.parent_slot, false);
        parent_ctx.fpu_state.restore();
        set_user_fs_base(parent_ctx.user_fs_base);
        unsafe {
            core::ptr::write_volatile(&raw mut (*current_cpu_local_ptr()).saved_kernel_rsp, parent_ctx.saved_kernel_rsp);
            let mut tf = parent_ctx.trap_frame;
            tf.rax = (signal_exit_code as i64) as u64;
            __fipsos_resume_from_fault(&tf);
        }
    } else {
        crate::scheduler::mark_slot_exit(cur_slot, faulted_pid, signal_exit_code);
        crate::mm::vm_space::switch_cr3(crate::mm::master_kernel_cr3());
        if faulted_cr3 != crate::mm::master_kernel_cr3() && !crate::scheduler::is_cr3_referenced(faulted_cr3) {
            let _ = crate::mm::destroy_process_vm_space(faulted_cr3);
        }
        unsafe {
            (*current_cpu_local_ptr()).user_exit_code = signal_exit_code as i64;
            __fipsos_usermode_exit();
        }
    }
}

/// CPU register context captured by `trap.s` upon a Ring 3 `syscall` instruction.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct TrapFrame {
    pub rax: u64, pub rdi: u64, pub rsi: u64, pub rdx: u64,
    pub r10: u64, pub r8: u64, pub r9: u64, pub rbx: u64,
    pub rbp: u64, pub r12: u64, pub r13: u64, pub r14: u64,
    pub r15: u64, pub user_rip: u64, pub user_rflags: u64, pub user_rsp: u64,
}

impl TrapFrame {
    pub const fn empty(user_rip: u64, user_rsp: u64) -> Self {
        Self {
            rax: 0, rdi: 0, rsi: 0, rdx: 0, r10: 0, r8: 0, r9: 0,
            rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
            user_rip, user_rflags: 0x202, user_rsp,
        }
    }
}

/// Control flow action returned by the high-level syscall dispatcher (`linux_abi`).
pub enum SyscallAction {
    Continue(u64),
    SpawnChild { entry_rip: u64, user_rsp: u64, parent: crate::mm::VmSpaceToken },
    ForkChild { child_pid: u64, child: crate::mm::VmSpaceToken, parent: crate::mm::VmSpaceToken, child_slot: u64, child_rsp: u64 },
    YieldOrBlock { mark_blocked: bool },
    RestoreContext(Box<UserCpuContext>),
    ExitUser(i32),
}

struct SavedParentContext {
    fpu_state: FpuState,
    trap_frame: TrapFrame,
    saved_kernel_rsp: u64,
    parent_cr3: u64,
    user_fs_base: u64,
    is_fork: bool,
    parent_slot: u64,
}

static PARENT_CONTEXT_STACKS: [SpinLock<Vec<Box<SavedParentContext>>>; crate::scheduler::MAX_CPUS] =
    [const { SpinLock::new(Vec::new()) }; crate::scheduler::MAX_CPUS];

pub fn has_parent_context() -> bool {
    !PARENT_CONTEXT_STACKS[super::current_cpu_index()].lock().is_empty()
}

pub fn is_parent_fork() -> bool {
    PARENT_CONTEXT_STACKS[super::current_cpu_index()]
        .lock()
        .last()
        .map(|ctx| ctx.is_fork)
        .unwrap_or(false)
}

pub fn peek_parent_cr3() -> Option<u64> {
    PARENT_CONTEXT_STACKS[super::current_cpu_index()]
        .lock()
        .last()
        .map(|ctx| ctx.parent_cr3)
}

pub fn prepare_child_ring3_stack() -> Result<u64, &'static str> {
    let stack_base = USER_CHILD_STACK_BASE_VADDR;
    let stack_size = USER_CHILD_STACK_PAGES * PAGE_SIZE;
    map_user_segment(stack_base, stack_size, true, false)?;
    Ok(stack_base + (stack_size as u64) - 8)
}

pub type SyscallDispatcherFn = fn(&mut TrapFrame) -> SyscallAction;

static SYSCALL_DISPATCHER: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

pub fn register_dispatcher(dispatcher: SyscallDispatcherFn) {
    SYSCALL_DISPATCHER.store(dispatcher as *mut (), Ordering::Release);
}

#[no_mangle]
extern "C" fn __ostd_syscall_dispatch(frame: &mut TrapFrame) -> u64 {
    super::perf::inc_syscall();
    let ptr = SYSCALL_DISPATCHER.load(Ordering::Acquire);
    if ptr.is_null() {
        frame.rax = (-38i64) as u64;
        return 0;
    }

    // SAFETY: `ptr` was stored from a valid `SyscallDispatcherFn`.
    let dispatcher: SyscallDispatcherFn = unsafe { core::mem::transmute(ptr) };
    let cpu = super::current_cpu_index();
    match dispatcher(frame) {
        SyscallAction::Continue(ret_val) => {
            frame.rax = ret_val;
            if let Some(sig_ctx) = super::sigframe::deliver_signal_on_syscall(frame) {
                return prepare_iretq_context(cpu, crate::mm::active_cr3(), sig_ctx);
            }
            0
        }
        SyscallAction::YieldOrBlock { mark_blocked } => {
            let mut fpu = FpuState::new();
            fpu.save();
            let cur_fs = get_user_fs_base();
            if let Some((next_cr3, next_ctx)) =
                crate::scheduler::preempt::schedule_yield_or_block(cpu, frame, &fpu, cur_fs, mark_blocked)
            {
                return prepare_iretq_context(cpu, next_cr3, next_ctx);
            }
            if !mark_blocked {
                return 0;
            }
            if cpu > 0 {
                crate::mm::vm_space::switch_cr3(crate::mm::master_kernel_cr3());
                crate::scheduler::set_active_slot_on(cpu, crate::scheduler::SLOT_DAEMON);
                unsafe { (*current_cpu_local_ptr()).user_exit_code = 0; }
                return 1;
            }
            let (next_cr3, next_ctx) = crate::scheduler::preempt::wait_for_bsp_runnable_context();
            prepare_iretq_context(0, next_cr3, next_ctx)
        }
        SyscallAction::RestoreContext(ctx) => prepare_iretq_context(cpu, crate::mm::active_cr3(), *ctx),
        SyscallAction::SpawnChild { entry_rip, user_rsp, parent } => {
            let parent_kernel_rsp =
                unsafe { core::ptr::read_volatile(&raw const (*current_cpu_local_ptr()).saved_kernel_rsp) };
            let parent_fs_base = get_user_fs_base();
            let parent_slot = crate::scheduler::stacked_parent_slot();
            let mut parent_ctx = Box::new(SavedParentContext {
                fpu_state: FpuState::new(),
                trap_frame: *frame,
                saved_kernel_rsp: parent_kernel_rsp,
                parent_cr3: parent.phys_addr(),
                user_fs_base: parent_fs_base,
                is_fork: false,
                parent_slot,
            });
            parent_ctx.fpu_state.save();
            PARENT_CONTEXT_STACKS[cpu].lock().push(parent_ctx);
            crate::scheduler::set_slot_blocked(parent_slot, true);
            set_user_fs_base(0);
            super::perf::inc_context_switch();
            *frame = TrapFrame::empty(entry_rip, user_rsp);
            0
        }
        SyscallAction::ForkChild { child_pid, child, parent, child_slot, child_rsp } => {
            let parent_kernel_rsp =
                unsafe { core::ptr::read_volatile(&raw const (*current_cpu_local_ptr()).saved_kernel_rsp) };
            let parent_fs_base = get_user_fs_base();
            let parent_slot = crate::scheduler::active_slot();
            let mut parent_frame = *frame;
            parent_frame.rax = child_pid;
            let mut parent_ctx = Box::new(SavedParentContext {
                fpu_state: FpuState::new(),
                trap_frame: parent_frame,
                saved_kernel_rsp: parent_kernel_rsp,
                parent_cr3: parent.phys_addr(),
                user_fs_base: parent_fs_base,
                is_fork: true,
                parent_slot,
            });
            parent_ctx.fpu_state.save();
            PARENT_CONTEXT_STACKS[cpu].lock().push(parent_ctx);
            crate::scheduler::set_slot_blocked(parent_slot, true);
            crate::scheduler::set_active_slot(child_slot);
            super::exec_stack::record_slot_fs_base(child_slot, parent_fs_base);
            super::perf::inc_context_switch();
            crate::mm::switch_to_vm_space(&child);
            frame.rax = 0;
            if child_rsp != 0 {
                frame.user_rsp = child_rsp;
            }
            0
        }
        SyscallAction::ExitUser(exit_code) => {
            let exiting_cr3 = crate::mm::active_cr3();
            let exiting_slot = crate::scheduler::active_slot_on(cpu);
            handle_clear_child_tid(exiting_slot);

            if crate::scheduler::is_slot_smp_task(exiting_slot) {
                crate::scheduler::preempt::finish_smp_task_exit(exiting_slot, exit_code);
                crate::mm::vm_space::switch_cr3(crate::mm::master_kernel_cr3());
                if exiting_cr3 != crate::mm::master_kernel_cr3() && !crate::scheduler::is_cr3_referenced(exiting_cr3) {
                    let _ = crate::mm::destroy_process_vm_space(exiting_cr3);
                }
                if let Some((next_cr3, next_ctx)) = crate::scheduler::preempt::schedule_next_on_exit(cpu) {
                    return prepare_iretq_context(cpu, next_cr3, next_ctx);
                }
                if cpu > 0 {
                    crate::scheduler::set_active_slot_on(cpu, crate::scheduler::SLOT_DAEMON);
                    unsafe { (*current_cpu_local_ptr()).user_exit_code = 0; }
                    return 1;
                }
                let (next_cr3, next_ctx) = crate::scheduler::preempt::wait_for_bsp_runnable_context();
                return prepare_iretq_context(0, next_cr3, next_ctx);
            }

            let (exited_pid, _) = crate::scheduler::active_pid_and_tid();
            if !crate::scheduler::is_active_slot_thread() {
                crate::scheduler::preempt::terminate_thread_group_peers(exited_pid, exiting_slot);
            }

            let parent_opt = PARENT_CONTEXT_STACKS[cpu].lock().pop();
            if let Some(parent_ctx) = parent_opt {
                if parent_ctx.is_fork {
                    crate::scheduler::mark_slot_exit(exiting_slot, exited_pid, exit_code);
                }
                crate::mm::vm_space::switch_cr3(parent_ctx.parent_cr3);
                if exiting_cr3 != parent_ctx.parent_cr3
                    && exiting_cr3 != crate::mm::master_kernel_cr3()
                    && !crate::scheduler::is_cr3_referenced(exiting_cr3)
                {
                    let _ = crate::mm::destroy_process_vm_space(exiting_cr3);
                }
                crate::scheduler::set_active_slot(parent_ctx.parent_slot);
                crate::scheduler::set_slot_blocked(parent_ctx.parent_slot, false);
                *frame = parent_ctx.trap_frame;
                if !parent_ctx.is_fork {
                    frame.rax = (exit_code as i64) as u64;
                }
                parent_ctx.fpu_state.restore();
                set_user_fs_base(parent_ctx.user_fs_base);
                super::perf::inc_context_switch();
                unsafe {
                    core::ptr::write_volatile(&raw mut (*current_cpu_local_ptr()).saved_kernel_rsp, parent_ctx.saved_kernel_rsp);
                }
                0
            } else {
                crate::scheduler::mark_slot_exit(exiting_slot, exited_pid, exit_code);
                crate::mm::vm_space::switch_cr3(crate::mm::master_kernel_cr3());
                if exiting_cr3 != crate::mm::master_kernel_cr3() && !crate::scheduler::is_cr3_referenced(exiting_cr3) {
                    let _ = crate::mm::destroy_process_vm_space(exiting_cr3);
                }
                unsafe { (*current_cpu_local_ptr()).user_exit_code = exit_code as i64; }
                1
            }
        }
    }
}

/// Initializes `PerCpuData` (`GS.base`/`KERNEL_GS_BASE`) and `syscall`/`sysretq` MSRs on `cpu_id`.
pub unsafe fn init_core(cpu_id: usize) {
    let idx = cpu_id.min(crate::scheduler::MAX_CPUS - 1);
    let stack_top = (&raw const SYSCALL_STACKS[idx])
        .cast::<u8>()
        .add(SYSCALL_KERNEL_STACK_SIZE) as u64;

    let cpu_local = &raw mut CPU_LOCALS[idx];
    (*cpu_local).kernel_syscall_rsp = stack_top;
    (*cpu_local).user_rsp_scratch = 0;
    (*cpu_local).saved_kernel_rsp = 0;
    (*cpu_local).user_exit_code = 0;
    (*cpu_local).cpu_id = idx as u64;
    (*cpu_local).next_ctx_ptr = 0;

    wrmsr(MSR_IA32_GS_BASE, 0);
    wrmsr(MSR_IA32_KERNEL_GS_BASE, cpu_local as u64);
    core::arch::asm!("swapgs", options(nomem, nostack, preserves_flags));

    let efer = rdmsr(MSR_IA32_EFER);
    wrmsr(MSR_IA32_EFER, efer | EFER_SCE | EFER_NXE);
    wrmsr(MSR_IA32_STAR, ((0x0010u64 | 3) << 48) | (0x0008u64 << 32));
    wrmsr(MSR_IA32_LSTAR, __fipsos_syscall_entry as *const () as u64);
    wrmsr(MSR_IA32_FMASK, SYSCALL_RFLAGS_MASK);

    if idx == 0 {
        PERCPU_GS_READY.store(true, Ordering::Release);
    }
}

pub fn init() {
    // SAFETY: Writing architectural x86_64 syscall and GS base MSRs on BSP (CPU 0).
    unsafe {
        init_core(0);
        crate::early_println!(
            "[ostd::arch::syscall] MSRs + swapgs PerCpuCpuLocal@{:#x} + EFER.NXE (W^X) activos (STAR={:#x}, LSTAR={:#x})",
            (&raw const CPU_LOCALS[0]) as u64,
            rdmsr(MSR_IA32_STAR),
            rdmsr(MSR_IA32_LSTAR)
        );
    }
}

pub fn read_user_bytes(user_vaddr: u64, dst: &mut [u8]) -> Result<(), &'static str> {
    vm_read_user_bytes(user_vaddr, dst)
}

pub fn write_user_bytes(user_vaddr: u64, src: &[u8]) -> Result<(), &'static str> {
    vm_write_user_bytes(user_vaddr, src)
}

pub fn enter_ring3_at(entry_rip: u64) -> Result<i32, &'static str> {
    let stack_size = USER_STACK_PAGES * PAGE_SIZE;
    map_user_segment(USER_STACK_BASE_VADDR, stack_size, true, false)?;
    let user_rsp = USER_STACK_BASE_VADDR + (stack_size as u64) - 16;
    let exit_code = unsafe { __fipsos_enter_ring3(entry_rip, user_rsp) };
    Ok(exit_code)
}

pub fn enter_ring3_sysv(entry_rip: u64, user_rsp: u64) -> Result<i32, &'static str> {
    let exit_code = unsafe { __fipsos_enter_ring3(entry_rip, user_rsp) };
    Ok(exit_code)
}

#[inline]
unsafe fn rdmsr(msr: u32) -> u64 {
    let low: u32;
    let high: u32;
    unsafe {
        core::arch::asm!(
            "rdmsr", in("ecx") msr, out("eax") low, out("edx") high,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((high as u64) << 32) | (low as u64)
}

#[inline]
unsafe fn wrmsr(msr: u32, value: u64) {
    let low = value as u32;
    let high = (value >> 32) as u32;
    unsafe {
        core::arch::asm!(
            "wrmsr", in("ecx") msr, in("eax") low, in("edx") high,
            options(nomem, nostack, preserves_flags)
        );
    }
}

#[inline]
pub(crate) fn read_fs_base_raw() -> u64 {
    // SAFETY: Reading MSR_IA32_FS_BASE in Ring 0.
    unsafe { rdmsr(MSR_IA32_FS_BASE) }
}

#[inline]
pub(crate) unsafe fn write_fs_base_raw(addr: u64) {
    wrmsr(MSR_IA32_FS_BASE, addr);
}

pub fn get_user_fs_base() -> u64 {
    read_fs_base_raw()
}

pub fn set_user_fs_base(addr: u64) {
    super::exec_stack::record_slot_fs_base(crate::scheduler::active_slot(), addr);
    // SAFETY: Writing architectural MSR_IA32_FS_BASE in Ring 0.
    unsafe { wrmsr(MSR_IA32_FS_BASE, addr) };
}

pub fn set_user_fs_base_checked(addr: u64) -> bool {
    if !super::exec_stack::is_canonical_user_addr(addr) {
        return false;
    }
    set_user_fs_base(addr);
    true
}
