use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::mm::{
    vm_space::{
        map_user_segment, read_user_bytes as vm_read_user_bytes,
        write_user_bytes as vm_write_user_bytes, USER_SPACE_LOW_BASE, USER_STACK_DEFAULT_BASE,
    },
    PAGE_SIZE,
};
use super::sigframe::UserCpuContext;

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
/// Clears TF (0x100), IF (0x200), DF (0x400), NT (0x4000), and AC (0x40000) on Ring 3 `syscall`.
const SYSCALL_RFLAGS_MASK: u64 = 0x0004_4700;

/// Canonical Lower-Half User Space virtual addresses used for Ring 3 execution.
pub const USER_CODE_BASE_VADDR: u64 = USER_SPACE_LOW_BASE;
pub const USER_STACK_BASE_VADDR: u64 = USER_STACK_DEFAULT_BASE;
pub const USER_STACK_PAGES: usize = 4;

pub(super) const SYSCALL_KERNEL_STACK_SIZE: usize = 128 * 1024;

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct SyscallStack([u8; SYSCALL_KERNEL_STACK_SIZE]);

static mut BSP_SYSCALL_STACK: SyscallStack = SyscallStack([0; SYSCALL_KERNEL_STACK_SIZE]);
static AP_SYSCALL_STACK_TOPS: [AtomicU64; crate::scheduler::MAX_CPUS] =
    [const { AtomicU64::new(0) }; crate::scheduler::MAX_CPUS];

/// Registers the dynamically allocated 128 KiB Ring 0 syscall stack top for AP `cpu_id`.
pub(super) fn register_ap_syscall_stack(cpu_id: usize, stack_top: u64) {
    if cpu_id > 0 && cpu_id < crate::scheduler::MAX_CPUS {
        AP_SYSCALL_STACK_TOPS[cpu_id].store(stack_top, Ordering::Release);
    }
}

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
/// - `0x30`: `spinlock_depth`
/// - `0x38`: `spinlock_saved_if`
#[repr(C, align(64))]
pub struct CpuLocal {
    pub kernel_syscall_rsp: u64,
    pub user_rsp_scratch: u64,
    pub saved_kernel_rsp: u64,
    pub user_exit_code: i64,
    pub cpu_id: u64,
    pub next_ctx_ptr: u64,
    pub spinlock_depth: AtomicU64,
    pub spinlock_saved_if: AtomicU64,
}

const _: () = assert!(core::mem::offset_of!(CpuLocal, kernel_syscall_rsp) == 0x00);
const _: () = assert!(core::mem::offset_of!(CpuLocal, user_rsp_scratch) == 0x08);
const _: () = assert!(core::mem::offset_of!(CpuLocal, saved_kernel_rsp) == 0x10);
const _: () = assert!(core::mem::offset_of!(CpuLocal, user_exit_code) == 0x18);
const _: () = assert!(core::mem::offset_of!(CpuLocal, cpu_id) == 0x20);
const _: () = assert!(core::mem::offset_of!(CpuLocal, next_ctx_ptr) == 0x28);
const _: () = assert!(core::mem::offset_of!(CpuLocal, spinlock_depth) == 0x30);
const _: () = assert!(core::mem::offset_of!(CpuLocal, spinlock_saved_if) == 0x38);

impl CpuLocal {
    pub const fn new() -> Self {
        Self {
            kernel_syscall_rsp: 0,
            user_rsp_scratch: 0,
            saved_kernel_rsp: 0,
            user_exit_code: 0,
            cpu_id: 0,
            next_ctx_ptr: 0,
            spinlock_depth: AtomicU64::new(0),
            spinlock_saved_if: AtomicU64::new(0),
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
pub(super) unsafe fn current_cpu_local_ptr() -> *mut CpuLocal {
    let idx = super::current_cpu_index().min(crate::scheduler::MAX_CPUS - 1);
    &raw mut CPU_LOCALS[idx]
}

#[inline]
pub(crate) fn cpu_spinlock_depth(cpu: usize) -> u32 {
    let idx = cpu.min(crate::scheduler::MAX_CPUS - 1);
    // SAFETY: `CPU_LOCALS[idx]` is statically allocated and `spinlock_depth` is atomic.
    unsafe { (*(&raw const CPU_LOCALS[idx])).spinlock_depth.load(Ordering::Relaxed) as u32 }
}

#[inline]
pub(crate) fn cpu_spinlock_enter(cpu: usize, irq_was_enabled: bool) {
    let idx = cpu.min(crate::scheduler::MAX_CPUS - 1);
    // SAFETY: Only the executing CPU accesses its own `CpuLocal` spinlock depth with IF=0.
    unsafe {
        let local = &*(&raw const CPU_LOCALS[idx]);
        if local.spinlock_depth.fetch_add(1, Ordering::Relaxed) == 0 {
            local.spinlock_saved_if.store(u64::from(irq_was_enabled), Ordering::Relaxed);
        }
    }
}

#[inline]
pub(crate) fn cpu_spinlock_exit(cpu: usize) -> bool {
    let idx = cpu.min(crate::scheduler::MAX_CPUS - 1);
    // SAFETY: Only the executing CPU updates its own `CpuLocal` spinlock state with IF=0.
    unsafe {
        let local = &*(&raw const CPU_LOCALS[idx]);
        let prev = local
            .spinlock_depth
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |d| Some(d.saturating_sub(1)))
            .unwrap_or(0);
        if prev == 1 {
            local.spinlock_saved_if.swap(0, Ordering::Relaxed) != 0
        } else {
            false
        }
    }
}

#[inline]
pub(crate) fn cpu_spinlock_force_dec(cpu: usize) {
    let idx = cpu.min(crate::scheduler::MAX_CPUS - 1);
    // SAFETY: Emergency panic/exception path adjusting per-CPU spinlock depth without enabling IRQs.
    unsafe {
        let local = &*(&raw const CPU_LOCALS[idx]);
        let prev = local
            .spinlock_depth
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |d| Some(d.saturating_sub(1)))
            .unwrap_or(0);
        if prev <= 1 {
            local.spinlock_saved_if.store(0, Ordering::Relaxed);
        }
    }
}

#[inline]
pub(super) fn set_next_user_ctx(cpu_idx: usize, ctx: UserCpuContext) {
    let idx = cpu_idx.min(crate::scheduler::MAX_CPUS - 1);
    // SAFETY: `NEXT_USER_CTXS[idx]` is per-CPU and updated on the owning CPU before `iretq`.
    unsafe {
        NEXT_USER_CTXS[idx].0 = ctx;
        (*current_cpu_local_ptr()).next_ctx_ptr = (&raw const NEXT_USER_CTXS[idx].0) as u64;
    }
}

#[inline]
pub(super) unsafe fn read_saved_kernel_rsp() -> u64 {
    core::ptr::read_volatile(&raw const (*current_cpu_local_ptr()).saved_kernel_rsp)
}

#[inline]
pub(super) unsafe fn write_saved_kernel_rsp(rsp: u64) {
    core::ptr::write_volatile(&raw mut (*current_cpu_local_ptr()).saved_kernel_rsp, rsp);
}

#[inline]
pub(super) unsafe fn set_user_exit_code(code: i64) {
    (*current_cpu_local_ptr()).user_exit_code = code;
}

core::arch::global_asm!(include_str!("trap.s"));

extern "C" {
    fn __fipsos_syscall_entry();
    fn __fipsos_enter_ring3(user_rip: u64, user_rsp: u64) -> i32;
    fn __fipsos_enter_ap_ring3(ctx: *const UserCpuContext) -> i32;
    pub(super) fn __fipsos_iretq_cpu_context() -> !;
    pub(super) fn __fipsos_resume_from_fault(tf: *const super::syscall::TrapFrame) -> !;
    pub(super) fn __fipsos_usermode_exit() -> !;
}

pub(crate) fn enter_ap_ring3(ctx: *const UserCpuContext) -> i32 {
    // SAFETY: Caller switched CR3/FS_BASE and initialized 16-byte aligned `UserCpuContext` on AP.
    unsafe { __fipsos_enter_ap_ring3(ctx) }
}

pub(crate) fn exit_ap_usermode() -> ! {
    // SAFETY: Leaves Ring 3 IRQ/syscall state back to `ap_worker_loop` via `CpuLocal.saved_kernel_rsp`.
    unsafe {
        set_user_exit_code(0);
        __fipsos_usermode_exit();
    }
}

/// Initializes `PerCpuData` (`GS.base`/`KERNEL_GS_BASE`) and `syscall`/`sysretq` MSRs on `cpu_id`.
pub unsafe fn init_core(cpu_id: usize) {
    if cpu_id >= crate::scheduler::MAX_CPUS {
        super::halt_loop();
    }
    let idx = cpu_id;
    let stack_top = if idx == 0 {
        (&raw const BSP_SYSCALL_STACK)
            .cast::<u8>()
            .add(SYSCALL_KERNEL_STACK_SIZE) as u64
    } else {
        let top = AP_SYSCALL_STACK_TOPS[idx].load(Ordering::Acquire);
        if top == 0 {
            super::halt_loop();
        }
        top
    };

    let cpu_local = &raw mut CPU_LOCALS[idx];
    (*cpu_local).kernel_syscall_rsp = stack_top;
    (*cpu_local).user_rsp_scratch = 0;
    (*cpu_local).saved_kernel_rsp = 0;
    (*cpu_local).user_exit_code = 0;
    (*cpu_local).cpu_id = idx as u64;
    (*cpu_local).next_ctx_ptr = 0;
    (*cpu_local).spinlock_depth.store(0, Ordering::Relaxed);
    (*cpu_local).spinlock_saved_if.store(0, Ordering::Relaxed);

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
    if !super::exec_stack::is_canonical_user_addr(entry_rip) {
        return Err("Invalid Ring 3 instruction pointer");
    }
    let stack_size = USER_STACK_PAGES * PAGE_SIZE;
    map_user_segment(USER_STACK_BASE_VADDR, stack_size, true, false)?;
    let user_rsp = USER_STACK_BASE_VADDR + (stack_size as u64) - 16;
    enter_ring3_sysv(entry_rip, user_rsp)
}

pub fn enter_ring3_sysv(entry_rip: u64, user_rsp: u64) -> Result<i32, &'static str> {
    if !super::exec_stack::is_canonical_user_addr(entry_rip)
        || !super::exec_stack::is_canonical_user_addr(user_rsp)
    {
        return Err("Invalid Ring 3 entry frame");
    }
    // SAFETY: Clearing user shadow GS base (MSR_IA32_KERNEL_GS_BASE) before fresh Ring 3 entry.
    unsafe { write_user_gs_base_raw(0) };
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

pub(crate) fn set_user_fs_base(addr: u64) {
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

#[inline]
pub(crate) fn read_user_gs_base_raw() -> u64 {
    // SAFETY: In Ring 0 after `swapgs`, Ring 3's GS base resides in `MSR_IA32_KERNEL_GS_BASE`.
    unsafe { rdmsr(MSR_IA32_KERNEL_GS_BASE) }
}

#[inline]
pub(crate) unsafe fn write_user_gs_base_raw(addr: u64) {
    wrmsr(MSR_IA32_KERNEL_GS_BASE, addr);
}

pub fn get_user_gs_base() -> u64 {
    read_user_gs_base_raw()
}

pub(crate) fn set_user_gs_base(addr: u64) {
    // SAFETY: Updating Ring 3's shadow GS base (`MSR_IA32_KERNEL_GS_BASE`) while in Ring 0.
    unsafe { write_user_gs_base_raw(addr) };
}

pub fn set_user_gs_base_checked(addr: u64) -> bool {
    if !super::exec_stack::is_canonical_user_addr(addr) {
        return false;
    }
    set_user_gs_base(addr);
    true
}
