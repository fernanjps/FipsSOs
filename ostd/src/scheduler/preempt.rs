//! Preemptive SMP Ring 3 Scheduler Runqueue & Non-Blocking Timer Switch (`ostd::scheduler::preempt`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use crate::arch::fpu::FpuState;
use crate::arch::sigframe::{IrqTrapFrame, UserCpuContext};
use crate::arch::syscall::{read_fs_base_raw, write_fs_base_raw, write_user_gs_base_raw, TrapFrame};
use crate::sync::SpinLock;
use super::slots::{
    free_reaped_cr3s, reap_orphan_and_bg_zombies, DE_THREAD_VICTIM_FLAGS, FD_OWNER_SLOTS,
    IS_THREAD_FLAGS, MAX_PROCESSES, NEXT_DYNAMIC_PID, SCHEDULER_LOCK, SLOT_BG_DOWNLOADER,
    SLOT_CLEAR_TID, SLOT_DAEMON, SMP_TASK_FLAGS, TaskSlotState,
};
use super::smp_idle::{CPU_CONTROLS, MAX_CPUS};
use super::telemetry::free_child_index;

pub use super::reap::*;

/// Preemptive Ring 3 round-robin quantum in timer interrupts (~20 ms).
pub const PREEMPT_QUANTUM_TICKS: u64 = 2;

pub(crate) static SLOT_CONTEXTS: SpinLock<[UserCpuContext; MAX_PROCESSES]> =
    SpinLock::new([const { UserCpuContext::new_entry(0, 0) }; MAX_PROCESSES]);

static CPU_QUANTUM_COUNTER: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static RR_CURSOR: AtomicU64 = AtomicU64::new(0);

pub(crate) static SMP_RING3_SWITCHES: AtomicU64 = AtomicU64::new(0);
pub(crate) static AP_RING3_TASKS_RUN: AtomicU64 = AtomicU64::new(0);

/// Parameters required to enqueue a concurrent `CLONE_VM` thread, `CLONE_VFORK` child,
/// or `CLONE_DETACHED` CoW process.
pub struct CloneTaskParams {
    pub parent_slot: u64,
    pub parent_pid: u64,
    pub vm_space: crate::mm::VmSpaceToken,
    pub is_thread: bool,
    pub share_files: bool,
    pub vfork: bool,
    pub clear_child_tid: u64,
    pub newsp: u64,
    pub tls_opt: Option<u64>,
    pub parent_fs_base: u64,
    pub parent_trap: TrapFrame,
    pub parent_fpu: FpuState,
}

/// Parameters required to enqueue a newly loaded asynchronous ELF64 task on the SMP runqueue.
pub struct SpawnExecParams<'a> {
    pub parent_slot: u64,
    pub parent_pid: u64,
    pub vm_space: crate::mm::VmSpaceToken,
    pub entry_rip: u64,
    pub user_rsp: u64,
    pub auto_reap: bool,
    pub requested_caps: u64,
    pub name: &'a str,
}

#[inline]
pub(super) fn slot_runnable_on_cpu(e: &super::slots::ProcessSlotDescriptor, cpu_id: usize) -> bool {
    if e.state != TaskSlotState::Ready || e.pid == 0 || e.cr3_phys == 0 {
        return false;
    }
    if e.slot == SLOT_DAEMON
        || e.slot == SLOT_BG_DOWNLOADER
        || !super::sleep::due(e)
        || (e.assigned_cpu as usize != cpu_id && super::active_slot_on(e.assigned_cpu as usize) == e.slot)
    {
        return false;
    }
    if cpu_id == 0 {
        e.pinned_cpu == 0 || e.pinned_cpu == 0xFF
    } else {
        e.is_smp_task && e.pinned_cpu == 0xFF
    }
}

pub(super) fn pick_ready_index(
    table: &[super::slots::ProcessSlotDescriptor; MAX_PROCESSES],
    cpu_id: usize,
    exclude_idx: Option<usize>,
) -> Option<usize> {
    let cursor = (RR_CURSOR.fetch_add(1, Ordering::Relaxed) as usize) % MAX_PROCESSES;
    for offset in 0..MAX_PROCESSES {
        let i = (cursor + offset) % MAX_PROCESSES;
        if Some(i) == exclude_idx {
            continue;
        }
        if slot_runnable_on_cpu(&table[i], cpu_id) {
            return Some(i);
        }
    }
    None
}

/// Spawns a new concurrent thread (`CLONE_VM`) or background CoW child (`CLONE_DETACHED`)
/// on the shared SMP runqueue and sends `RESCHED_IPI_VECTOR` to awaken idle APs.
pub fn spawn_smp_clone_task(
    p: CloneTaskParams,
    prepare_child: impl FnOnce(u64, u64),
) -> Option<(u64, u64)> {
    let root = p.vm_space.registered_phys()?;
    let mut freed_cr3s = Vec::new();
    let res = {
        let mut table = SCHEDULER_LOCK.lock();
        reap_orphan_and_bg_zombies(&mut table, &mut freed_cr3s);

        let Some(free_idx) = free_child_index(&table) else {
            drop(table);
            free_reaped_cr3s(freed_cr3s);
            return None;
        };

        let new_tid = NEXT_DYNAMIC_PID.fetch_add(1, Ordering::Relaxed);
        let slot = table[free_idx].slot;

        let (p_leader_slot, p_ppid, p_pgid, p_sid, p_blocked, p_caps, p_sb, p_name, p_len) =
            if let Some(parent) = table.iter().find(|e| {
                e.slot == p.parent_slot
                    && e.pid == p.parent_pid
                    && e.state == TaskSlotState::Running
                    && e.group_exit_status.is_none()
                    && super::signals::fatal_signal(e.slot) == 0
            }) {
                (
                    parent.leader_slot,
                    parent.ppid,
                    if parent.pgid != 0 { parent.pgid } else { parent.pid },
                    if parent.sid != 0 { parent.sid } else { parent.pid },
                    parent.blocked_signals,
                    parent.cap_mask,
                    parent.sandbox_flags,
                    parent.name,
                    parent.name_len,
                )
            } else {
                drop(table);
                free_reaped_cr3s(freed_cr3s);
                return None;
            };

        let (caught_mask, ignored_mask) =
            super::signals::copy_slot_sig_actions(p.parent_slot, slot, false);

        let (pid, ppid, leader_slot) = if p.is_thread {
            (p.parent_pid, p_ppid, if p.share_files { p_leader_slot } else { slot })
        } else {
            (new_tid, p.parent_pid, if p.share_files { p_leader_slot } else { slot })
        };

        FD_OWNER_SLOTS[slot as usize].store(leader_slot, Ordering::Release);
        SMP_TASK_FLAGS[slot as usize].store(true, Ordering::Release);
        IS_THREAD_FLAGS[slot as usize].store(p.is_thread, Ordering::Release);
        DE_THREAD_VICTIM_FLAGS[slot as usize].store(false, Ordering::Release);
        SLOT_CLEAR_TID[slot as usize].store(p.clear_child_tid, Ordering::Release);

        let dst = &mut table[free_idx];
        dst.pid = pid;
        super::DIAGNOSTIC_PIDS[slot as usize].store(pid, Ordering::Release);
        dst.ppid = ppid;
        dst.pgid = p_pgid;
        dst.sid = p_sid;
        dst.tid = new_tid;
        dst.leader_slot = leader_slot;
        dst.assigned_cpu = 0;
        dst.pinned_cpu = 0xFF;
        dst.is_thread = p.is_thread;
        dst.is_smp_task = true;
        dst.state = TaskSlotState::Starting;
        dst.is_running = false;
        dst.exit_code = 0;
        dst.cr3_phys = root;
        dst.rip = p.parent_trap.user_rip;
        dst.rsp = if p.newsp != 0 { p.newsp } else { p.parent_trap.user_rsp };
        dst.ticks = 0;
        dst.switches = 0;
        dst.pending_signals = 0;
        dst.rt_repeats = [0; 33];
        dst.blocked_signals = p_blocked;
        dst.caught_sig_mask = caught_mask;
        dst.ignored_sig_mask = ignored_mask;
        dst.alt_stack = super::slots::SignalAltStack::disabled();
        dst.vfork_parent_slot = if p.vfork { Some(p.parent_slot) } else { None };
        dst.vfork_parent_pid = if p.vfork { p.parent_pid } else { 0 };
        dst.clear_child_tid = p.clear_child_tid;
        dst.cap_mask = p_caps;
        dst.sandbox_flags = p_sb;
        dst.auto_reap = false;
        dst.name = p_name;
        dst.name_len = p_len;

        let fs_base = p.tls_opt.unwrap_or(p.parent_fs_base);
        crate::arch::x86_64::exec_stack::record_slot_fs_base(slot, fs_base);
        let mut ctx = UserCpuContext::from_syscall_trap(&p.parent_trap, &p.parent_fpu, fs_base);
        ctx.tf.rax = 0;
        if p.newsp != 0 {
            ctx.tf.rsp = p.newsp;
        }
        {
            let mut ctxs = SLOT_CONTEXTS.lock();
            ctxs[free_idx] = ctx;
        }

        Some((slot, new_tid))
    };
    free_reaped_cr3s(freed_cr3s);

    let (slot, tid) = res?;
    prepare_child(slot, tid);
    {
        let mut table = SCHEDULER_LOCK.lock();
        let child = table.iter_mut().find(|entry| {
            entry.slot == slot && entry.tid == tid && entry.state == TaskSlotState::Starting
        })?;
        child.state = TaskSlotState::Ready;
    }
    super::kick_one_idle_cpu();
    Some((slot, tid))
}

/// Spawns a newly loaded isolated ELF64 process onto the SMP runqueue without blocking the parent.
pub fn spawn_smp_exec_task(
    p: SpawnExecParams<'_>,
    prepare_child: impl FnOnce(u64, u64),
) -> Option<(u64, u64, u64)> {
    if !crate::arch::x86_64::exec_stack::is_canonical_user_addr(p.entry_rip)
        || !crate::arch::x86_64::exec_stack::is_canonical_user_addr(p.user_rsp)
    {
        return None;
    }
    let root = p.vm_space.registered_phys()?;
    let mut freed_cr3s = Vec::new();
    let res = {
        let mut table = SCHEDULER_LOCK.lock();
        reap_orphan_and_bg_zombies(&mut table, &mut freed_cr3s);
        let Some(free_idx) = free_child_index(&table) else {
            drop(table);
            free_reaped_cr3s(freed_cr3s);
            return None;
        };

        let new_pid = NEXT_DYNAMIC_PID.fetch_add(1, Ordering::Relaxed);
        let slot = table[free_idx].slot;
        let Some(parent) = table.iter().find(|e| {
            e.slot == p.parent_slot && e.pid == p.parent_pid && e.state != TaskSlotState::Free
        }) else {
            drop(table);
            free_reaped_cr3s(freed_cr3s);
            return None;
        };
        let (p_pgid, p_sid, p_blocked, p_caps, p_sb) = (
            if parent.pgid != 0 { parent.pgid } else { parent.pid },
            if parent.sid != 0 { parent.sid } else { parent.pid },
            parent.blocked_signals,
            parent.cap_mask,
            parent.sandbox_flags,
        );
        let (caught_mask, ignored_mask) =
            super::signals::copy_slot_sig_actions(p.parent_slot, slot, true);

        FD_OWNER_SLOTS[slot as usize].store(slot, Ordering::Release);
        SMP_TASK_FLAGS[slot as usize].store(true, Ordering::Release);
        IS_THREAD_FLAGS[slot as usize].store(false, Ordering::Release);
        DE_THREAD_VICTIM_FLAGS[slot as usize].store(false, Ordering::Release);
        SLOT_CLEAR_TID[slot as usize].store(0, Ordering::Release);
        crate::arch::x86_64::exec_stack::record_slot_fs_base(slot, 0);

        let dst = &mut table[free_idx];
        dst.pid = new_pid;
        super::DIAGNOSTIC_PIDS[slot as usize].store(new_pid, Ordering::Release);
        dst.ppid = p.parent_pid;
        dst.pgid = p_pgid;
        dst.sid = p_sid;
        dst.tid = new_pid;
        dst.leader_slot = slot;
        dst.assigned_cpu = 0;
        dst.pinned_cpu = 0xFF;
        dst.is_thread = false;
        dst.is_smp_task = true;
        dst.state = TaskSlotState::Starting;
        dst.is_running = false;
        dst.exit_code = 0;
        dst.cr3_phys = root;
        dst.rip = p.entry_rip;
        dst.rsp = p.user_rsp;
        dst.ticks = 0;
        dst.switches = 0;
        dst.pending_signals = 0;
        dst.rt_repeats = [0; 33];
        dst.blocked_signals = p_blocked;
        dst.caught_sig_mask = caught_mask;
        dst.ignored_sig_mask = ignored_mask;
        dst.alt_stack = super::slots::SignalAltStack::disabled();
        dst.vfork_parent_slot = None;
        dst.vfork_parent_pid = 0;
        dst.clear_child_tid = 0;
        dst.cap_mask = p_caps & p.requested_caps;
        dst.sandbox_flags = p_sb;
        dst.auto_reap = p.auto_reap;
        dst.set_name(p.name);

        let mut ctxs = SLOT_CONTEXTS.lock();
        ctxs[free_idx] = UserCpuContext::new_entry(p.entry_rip, p.user_rsp);
        Some((slot, new_pid, dst.cap_mask))
    };
    free_reaped_cr3s(freed_cr3s);

    let (slot, pid, caps) = res?;
    prepare_child(slot, pid);
    {
        let mut table = SCHEDULER_LOCK.lock();
        let child = table.iter_mut().find(|entry| {
            entry.slot == slot && entry.pid == pid && entry.state == TaskSlotState::Starting
        })?;
        child.state = TaskSlotState::Ready;
    }
    super::kick_one_idle_cpu();
    Some((slot, pid, caps))
}

/// Pure non-blocking preemptive Ring 3 switch inside timer ISRs (`0x20`/`0x40`).
/// Returns `(switched, needs_user_exit_work)`. Never calls blocking `.lock()` or `shootdown_tlb`.
pub(super) fn on_timer_preempt_ring3(
    cpu_id: usize,
    tf: &mut IrqTrapFrame,
    fpu: &mut FpuState,
) -> (bool, bool) {
    let cur_slot = super::active_slot_on(cpu_id);
    if super::signals::fatal_signal(cur_slot) != 0 {
        return (false, true);
    }

    let q = CPU_QUANTUM_COUNTER[cpu_id].fetch_add(1, Ordering::Relaxed) + 1;
    if q < PREEMPT_QUANTUM_TICKS {
        return (false, super::reap::needs_user_exit_work(cur_slot));
    }
    CPU_QUANTUM_COUNTER[cpu_id].store(0, Ordering::Relaxed);

    let Some(mut table) = SCHEDULER_LOCK.try_lock() else {
        return (false, super::reap::has_deferred_work());
    };
    let cur_idx = table.iter().position(|e| e.slot == cur_slot);
    let Some(next_idx) = pick_ready_index(&table, cpu_id, cur_idx) else {
        let cur_needs = cur_idx.is_some_and(|ci| {
            table[ci].sleep.is_some() || super::signals::caught_signal(&table[ci]).is_some()
        }) || super::reap::has_deferred_work();
        return (false, cur_needs);
    };
    let Some(mut ctxs) = SLOT_CONTEXTS.try_lock() else {
        return (false, super::reap::has_deferred_work());
    };

    if let Some(ci) = cur_idx {
        let cur_fs = read_fs_base_raw();
        ctxs[ci] = UserCpuContext::capture_from_irq(tf, fpu, cur_fs);
        table[ci].rip = tf.rip;
        table[ci].rsp = tf.rsp;
        table[ci].switches = table[ci].switches.saturating_add(1);
        if table[ci].cr3_phys == 0 {
            table[ci].cr3_phys = crate::mm::active_cr3();
        }
        if table[ci].state == TaskSlotState::Running {
            table[ci].state = TaskSlotState::Ready;
            table[ci].is_running = false;
        }
    }

    table[next_idx].state = TaskSlotState::Running;
    table[next_idx].is_running = true;
    table[next_idx].assigned_cpu = cpu_id as u32;
    let next_slot = table[next_idx].slot;
    let next_cr3 = table[next_idx].cr3_phys;
    let next_ctx = ctxs[next_idx];
    let next_needs = table[next_idx].sleep.is_some()
        || super::signals::fatal_signal(next_slot) != 0
        || super::signals::caught_signal(&table[next_idx]).is_some()
        || super::reap::has_deferred_work();
    drop(ctxs);
    if next_cr3 != 0 && next_cr3 != crate::mm::active_cr3() {
        crate::mm::vm_space::switch_cr3_irq_safe(next_cr3);
    }
    super::set_active_slot_on(cpu_id, next_slot);
    drop(table);

    crate::arch::x86_64::exec_stack::record_slot_fs_base(next_slot, next_ctx.fs_base);
    // SAFETY: Restoring incoming Ring 3 thread's MSR_IA32_FS_BASE and shadow GS base in Ring 0.
    unsafe {
        write_fs_base_raw(next_ctx.fs_base);
        write_user_gs_base_raw(next_ctx.gs_base);
    }
    next_ctx.write_to_irq(tf, fpu);

    SMP_RING3_SWITCHES.fetch_add(1, Ordering::Relaxed);
    crate::arch::perf::inc_context_switch();
    super::TOTAL_PREEMPTIONS.fetch_add(1, Ordering::Relaxed);
    CPU_CONTROLS[cpu_id].total_switches.fetch_add(1, Ordering::Relaxed);
    super::idle_mask::acknowledge(cpu_id);
    (true, next_needs)
}

/// Switches to the next `Ready` task runnable on `cpu_id` when yielding or blocking on futex.
pub fn schedule_yield_or_block(
    cpu_id: usize,
    frame: &TrapFrame,
    fpu: &FpuState,
    cur_fs: u64,
    already_blocked: bool,
) -> Option<(u64, UserCpuContext)> {
    let cur_slot = super::active_slot_on(cpu_id);
    let mut table = SCHEDULER_LOCK.lock();
    let cur_idx = table.iter().position(|e| e.slot == cur_slot);

    let exclude = if already_blocked { None } else { cur_idx };
    let next_idx = pick_ready_index(&table, cpu_id, exclude);

    let mut ctxs = SLOT_CONTEXTS.lock();
    if !already_blocked {
        if let Some(ci) = cur_idx {
            if next_idx.is_none() {
                return None;
            }
            let mut out_ctx = UserCpuContext::from_syscall_trap(frame, fpu, cur_fs);
            out_ctx.tf.rax = 0;
            ctxs[ci] = out_ctx;
            if table[ci].cr3_phys == 0 {
                table[ci].cr3_phys = crate::mm::active_cr3();
            }
            table[ci].state = TaskSlotState::Ready;
            table[ci].is_running = false;
            table[ci].switches = table[ci].switches.saturating_add(1);
        }
    }

    let ni = next_idx?;
    table[ni].state = TaskSlotState::Running;
    table[ni].is_running = true;
    table[ni].assigned_cpu = cpu_id as u32;
    let next_slot = table[ni].slot;
    let next_cr3 = table[ni].cr3_phys;
    let mut next_ctx = ctxs[ni];
    let sleep = table[ni].sleep.take();
    drop(ctxs);
    if next_cr3 != 0 && next_cr3 != crate::mm::active_cr3() {
        // The Running slot pins this root until publication, as in timer
        // preemption. Never take PROCESS_VM_SPACES under SCHEDULER_LOCK:
        // a page walk takes PROCESS_VM_SPACES -> COW_PAGE_LOCK and futex
        // takes COW_PAGE_LOCK -> SCHEDULER_LOCK. Deferred work runs unlocked.
        crate::mm::vm_space::switch_cr3_irq_safe(next_cr3);
    }
    super::set_active_slot_on(cpu_id, next_slot);
    drop(table);
    super::sleep::finish(sleep, &mut next_ctx);
    SMP_RING3_SWITCHES.fetch_add(1, Ordering::Relaxed);
    crate::arch::perf::inc_context_switch();
    CPU_CONTROLS[cpu_id].total_switches.fetch_add(1, Ordering::Relaxed);
    Some((next_cr3, next_ctx))
}

/// Returns `true` if another `Ready` task is waiting to run on `cpu_id`.
pub fn has_ready_tasks_for_cpu(cpu_id: usize) -> bool {
    let cur_slot = super::active_slot_on(cpu_id);
    let table = SCHEDULER_LOCK.lock();
    let cur_idx = table.iter().position(|e| e.slot == cur_slot);
    pick_ready_index(&table, cpu_id, cur_idx).is_some()
}
