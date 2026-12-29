//! Deferred Reaping, Safe User-Return Exit/Signal Delivery & SMP Teardown (`ostd::scheduler::reap`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use crate::arch::idt::timer_ticks;
use crate::arch::sigframe::{IrqTrapFrame, UserCpuContext};
use crate::arch::syscall::{read_fs_base_raw, write_fs_base_raw, write_user_gs_base_raw};
use crate::sync::SpinLock;
use super::preempt::{pick_ready_index, AP_RING3_TASKS_RUN, SLOT_CONTEXTS, SMP_RING3_SWITCHES};
use super::slots::{
    mark_slot_exit_wait_status, MAX_PROCESSES, SCHEDULER_LOCK, SLOT_DAEMON, TaskSlotState,
};
use super::smp_idle::MAX_CPUS;

#[repr(C, align(64))]
#[derive(Clone, Copy)]
struct AlignedApCtx(UserCpuContext);

static mut AP_ENTRY_CTXS: [AlignedApCtx; MAX_CPUS] =
    [const { AlignedApCtx(UserCpuContext::new_entry(0, 0)) }; MAX_CPUS];

static DEFERRED_REAP_PENDING: AtomicBool = AtomicBool::new(false);
static DEFERRED_REAP_HOOK: SpinLock<Option<fn()>> = SpinLock::new(None);

/// Registers an optional Layer 1-2 hook drained outside spinlocks/ISRs (e.g. `ext2::drain_deferred_open_inodes`).
pub fn register_deferred_reap_hook(hook: fn()) {
    *DEFERRED_REAP_HOOK.lock() = Some(hook);
}

/// Marks whether external deferred reap work (e.g. unlinked ext2 inodes) awaits draining.
#[inline]
pub fn set_deferred_reap_pending(pending: bool) {
    DEFERRED_REAP_PENDING.store(pending, Ordering::Release);
}

/// Lock-free ISR-safe check for deferred futex, VM teardown, TLB quarantine, or external reap work.
#[inline]
pub(crate) fn has_deferred_work() -> bool {
    crate::arch::keyboard::ps2_pending()
        || crate::net::hal::has_rx_pending()
        || super::futex::has_deferred_futex_frames()
        || crate::mm::vm_space::cloning::has_deferred_vm_destroys()
        || crate::mm::vm_space::tlb::has_quarantined_frames()
        || DEFERRED_REAP_PENDING.load(Ordering::Acquire)
}

/// Lock-safe ISR check for whether `slot` needs user-return teardown, sleep completion, or signal delivery.
#[inline]
pub(crate) fn needs_user_exit_work(slot: u64) -> bool {
    if super::signals::fatal_signal(slot) != 0 || has_deferred_work() {
        return true;
    }
    let Some(table) = SCHEDULER_LOCK.try_lock() else {
        return false;
    };
    table.iter().any(|e| {
        e.slot == slot
            && e.state != TaskSlotState::Free
            && (e.sleep.is_some() || super::signals::caught_signal(e).is_some())
    })
}

/// Drains deferred futex frame releases, retired VM spaces, TLB quarantine, and external reap hooks
/// outside ISRs and spinlocks.
pub fn drain_deferred_work() {
    if crate::sync::current_cpu_irq_depth() != 0 || crate::sync::current_cpu_spinlock_depth() != 0 {
        return;
    }
    crate::arch::keyboard::drain_pending_ps2();
    if crate::net::hal::has_rx_pending() {
        crate::net::rx_dispatch::poll_pending();
    }
    super::futex::drain_deferred_futex_frames();
    crate::mm::vm_space::cloning::drain_deferred_vm_destroys();
    crate::mm::vm_space::tlb::drain_quarantined_frames();
    if DEFERRED_REAP_PENDING.swap(false, Ordering::AcqRel) {
        let hook = *DEFERRED_REAP_HOOK.lock();
        if let Some(f) = hook {
            f();
        } else {
            set_deferred_reap_pending(true);
        }
    }
}

/// Ring 3 return trampoline invoked by IRQ/IPI ASM stubs with `IF=1` after EOI.
/// Performs deferred reaping, fatal signal exit, sleep finalization, and signal frame setup.
/// SAFETY: both stubs reserve, zero and save 832 bytes at a 64-byte aligned
/// RSP below the disjoint trap frame. Neither reference escapes this call.
#[no_mangle]
extern "C" fn __rust_finish_return_to_user(tf: &mut IrqTrapFrame, fpu: &mut crate::arch::fpu::FpuState) {
    if (tf.cs & 0b11) != 3 {
        return;
    }
    drain_deferred_work();
    super::signals::exit_if_fatal(tf.rip);
    if let Some(sleep) = super::sleep::take_active_sleep() {
        let cur_fs = read_fs_base_raw();
        let mut ctx = UserCpuContext::capture_from_irq(tf, fpu, cur_fs);
        super::sleep::finish(Some(sleep), &mut ctx);
        ctx.write_to_irq(tf, fpu);
    } else {
        crate::arch::x86_64::sigframe::deliver_signal_on_user_return(tf, fpu);
    }
    super::signals::exit_if_fatal(tf.rip);
}

/// Picks the next `Ready` runnable task on `cpu_id` after the active slot exits.
pub fn schedule_next_on_exit(cpu_id: usize) -> Option<(u64, UserCpuContext)> {
    loop {
        drain_deferred_work();
        let next = select_ready_after_exit(cpu_id)?;
        if !crate::arch::syscall::finish_pending_smp_signal() {
            return Some(next);
        }
    }
}

fn select_ready_after_exit(cpu_id: usize) -> Option<(u64, UserCpuContext)> {
    let mut table = SCHEDULER_LOCK.lock();
    let ni = pick_ready_index(&table, cpu_id, None)?;
    let ctxs = SLOT_CONTEXTS.lock();
    table[ni].state = TaskSlotState::Running;
    table[ni].is_running = true;
    table[ni].assigned_cpu = cpu_id as u32;
    let next_slot = table[ni].slot;
    let next_cr3 = table[ni].cr3_phys;
    let mut next_ctx = ctxs[ni];
    let sleep = table[ni].sleep.take();
    drop(ctxs);
    if next_cr3 != 0 && next_cr3 != crate::mm::active_cr3() {
        crate::mm::vm_space::switch_cr3_irq_safe(next_cr3);
    }
    super::set_active_slot_on(cpu_id, next_slot);
    drop(table);
    super::sleep::finish(sleep, &mut next_ctx);
    SMP_RING3_SWITCHES.fetch_add(1, Ordering::Relaxed);
    crate::arch::perf::inc_context_switch();
    Some((next_cr3, next_ctx))
}

/// Detaches an SMP task from its address space before publishing its POSIX wait status.
pub(crate) fn finish_smp_task_exit(slot: u64, vm: crate::mm::VmSpaceToken, wait_status: i32) {
    super::futex::remove_waiters_for_slot(slot);
    let pid = detach_exiting_vm(slot, vm);
    let _ = mark_slot_exit_wait_status(slot, pid, wait_status);
    drain_deferred_work();
}

/// Releases exit-owned resources after the CPU has switched to another address space.
pub(crate) fn detach_exiting_vm(slot: u64, vm: crate::mm::VmSpaceToken) -> u64 {
    crate::fb_console::release_vt_graphics_for_slot(slot);
    let (pid, last_user) = {
        let mut table = SCHEDULER_LOCK.lock();
        let root = vm.phys_addr();
        let idx = slot as usize;
        let registered = table[idx].cr3_phys;
        let last = super::exit_state::last_vm_user(root, registered,
            table.iter().filter(|e| e.slot != slot).map(|e| e.cr3_phys));
        if registered == root {
            table[idx].cr3_phys = 0;
        }
        (table[idx].pid, last)
    };
    if last_user {
        super::terminal_exit::cleanup_vm(vm);
        let _ = crate::mm::destroy_process_vm_space_token(vm);
    }
    pid
}

/// Marks the group for exit. Each CPU releases its own task's resources at the Ring 3 boundary.
pub fn terminate_thread_group_peers(tgid: u64, except_slot: u64, wait_status: i32) {
    if tgid == 0 || (except_slot as usize) >= MAX_PROCESSES {
        return;
    }
    let peers = Vec::with_capacity(MAX_PROCESSES);
    let table = SCHEDULER_LOCK.lock();
    let caller = &table[except_slot as usize];
    // The first transaction already signalled every sibling and prevents
    // further clones. Do not fan out another SIGKILL from every victim.
    if caller.pid != tgid || caller.group_exit_status.is_some() { return; }
    terminate_group_locked(table, tgid, Some(except_slot), wait_status, peers);
}

/// Publish the fatal signal to the entire group before any CPU can
/// discard its leader from the ready queue. Wake futex waiters unlocked.
pub(super) fn terminate_group_locked(
    mut table: crate::sync::SpinLockGuard<'_, [super::ProcessSlotDescriptor; MAX_PROCESSES]>,
    tgid: u64,
    except_slot: Option<u64>,
    group_status: i32,
    mut peers: Vec<(u64, u64)>,
) {
    let previous = table.iter().filter(|e| e.pid == tgid).find_map(|e| e.group_exit_status);
    let status = super::exit_state::group_status(previous, group_status);
    for entry in table.iter_mut().filter(|e| {
        e.pid == tgid && !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited)
    }) {
        if entry.state == TaskSlotState::Zombie {
            entry.update_pending_status(status);
            continue;
        }
        entry.group_exit_status = Some(status);
        if Some(entry.slot) == except_slot {
            continue;
        }
        super::signals::set_fatal_signal(entry.slot, 9);
        entry.pending_signals |= 1u64 << 8;
        if let Some(sleep) = entry.sleep.as_mut() {
            sleep.deadline = 0;
        }
        peers.push((entry.slot, entry.tid));
    }
    drop(table);
    for &(slot, tid) in &peers {
        super::futex::cancel_waiters_for_signal(slot, tid);
    }
    if !peers.is_empty() {
        super::kick_one_idle_cpu();
    }
}

/// Terminates sibling threads of `tgid` except `except_slot` for POSIX `execve` `de_thread`
/// and waits cooperatively until no sibling shares `except_slot`'s old thread group.
pub fn de_thread_for_exec(tgid: u64, except_slot: u64) -> bool {
    let idx = except_slot as usize;
    if tgid == 0 || idx >= MAX_PROCESSES { return false; }
    let mut peers = Vec::with_capacity(MAX_PROCESSES);
    let sibling = |e: &super::ProcessSlotDescriptor| {
        e.pid == tgid && e.slot != except_slot
            && !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie)
    };
    let eligible = |caller: &super::ProcessSlotDescriptor| {
        caller.pid == tgid && caller.state == TaskSlotState::Running
            && super::exit_state::can_exec(super::is_slot_de_thread_victim(except_slot),
                super::signals::fatal_signal(except_slot), caller.group_exit_status)
    };
    {
        let mut table = SCHEDULER_LOCK.lock();
        // A concurrent exec loser must never mark the winner as a victim.
        if !eligible(&table[idx]) { return false; }
        for entry in table.iter_mut().filter(|e| sibling(e)) {
            // Keep the original leader waitable only after the last worker.
            // Promotion retires its pending zombie if exec succeeds.
            entry.pending_signals |= 1u64 << 8;
            if let Some(sleep) = entry.sleep.as_mut() {
                sleep.deadline = 0;
            }
            super::exit_state::publish_victim(
                &super::slots::DE_THREAD_VICTIM_FLAGS[entry.slot as usize],
                || super::signals::set_fatal_signal(entry.slot, 9),
            );
            peers.push((entry.slot, entry.tid));
        }
    }
    if peers.is_empty() { return true; }
    for (slot, tid) in peers {
        super::futex::cancel_waiters_for_signal(slot, tid);
    }
    super::kick_one_idle_cpu();
    let start_ns = crate::time::monotonic_ns();
    loop {
        {
            let table = SCHEDULER_LOCK.lock();
            if !eligible(&table[idx]) { return false; }
            if !table.iter().any(sibling) { return true; }
        }
        if crate::time::monotonic_ns().saturating_sub(start_ns) >= 500_000_000 {
            // Siblings have already been signalled. Fail closed without
            // replacing the still-shared address space or its FD table.
            let _ = super::signals::send_signal(tgid, 9);
            return false;
        }
        crate::mm::vm_space::service_pending_tlb_shootdown();
        core::hint::spin_loop();
    }
}

/// Called from `ap_worker_loop` on Application Processors (`cpu_id > 0`) to pick up and execute
/// any `Ready` SMP Ring 3 threads or background processes on that core.
pub fn run_ready_task_on_ap(cpu_id: usize) -> bool {
    let Some((next_cr3, next_ctx)) = schedule_next_on_exit(cpu_id) else {
        return false;
    };

    if next_cr3 != 0 && next_cr3 != crate::mm::active_cr3() {
        crate::mm::vm_space::switch_cr3_irq_safe(next_cr3);
    }
    crate::arch::x86_64::exec_stack::record_slot_fs_base(
        super::active_slot_on(cpu_id),
        next_ctx.fs_base,
    );
    // SAFETY: Setting incoming Ring 3 thread's TLS FS/GS base on this AP core.
    unsafe {
        write_fs_base_raw(next_ctx.fs_base);
        write_user_gs_base_raw(next_ctx.gs_base);
        AP_ENTRY_CTXS[cpu_id.min(MAX_CPUS - 1)].0 = next_ctx;
    }
    AP_RING3_TASKS_RUN.fetch_add(1, Ordering::Relaxed);
    // SAFETY: this AP owns its initialized per-CPU context until Ring 3 returns.
    let _ = crate::arch::x86_64::syscall::enter_ap_ring3(unsafe {
        &raw const AP_ENTRY_CTXS[cpu_id.min(MAX_CPUS - 1)].0
    });

    let master_cr3 = crate::mm::master_kernel_cr3();
    if crate::mm::active_cr3() != master_cr3 {
        crate::mm::vm_space::switch_cr3(master_cr3);
    }
    super::set_active_slot_on(cpu_id, SLOT_DAEMON);
    drain_deferred_work();
    true
}

/// Suspends BSP (`cpu 0`) cleanly with interrupts enabled until another `Ready` task becomes runnable.
pub fn wait_for_bsp_runnable_context() -> (u64, UserCpuContext) {
    loop {
        drain_deferred_work();
        if let Some(next) = schedule_next_on_exit(0) {
            return next;
        }
        super::futex::wake_expired_waiters(timer_ticks());
        drain_deferred_work();
        if let Some(next) = schedule_next_on_exit(0) {
            return next;
        }
        super::smp_idle::scheduler_idle_hlt(0);
    }
}
