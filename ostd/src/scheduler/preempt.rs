//! Preemptive SMP Ring 3 Scheduler Runqueue & Context Management (`ostd::scheduler::preempt`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use crate::arch::fpu::FpuState;
use crate::arch::idt::{timer_ticks, RESCHED_IPI_VECTOR};
use crate::arch::sigframe::{IrqTrapFrame, UserCpuContext};
use crate::arch::smp::send_ipi_all_excluding_self;
use crate::arch::syscall::{
    exit_ap_usermode, read_fs_base_raw, write_fs_base_raw, TrapFrame,
};
use crate::sync::SpinLock;
use super::slots::{
    free_reaped_cr3s, mark_slot_exit, reap_orphan_and_bg_zombies, reset_slot_to_free,
    FD_OWNER_SLOTS, IS_THREAD_FLAGS, MAX_PROCESSES, NEXT_DYNAMIC_PID, SCHEDULER_LOCK,
    SLOT_BG_DOWNLOADER, SLOT_CLEAR_TID, SLOT_DAEMON, SMP_TASK_FLAGS, TaskSlotState,
};
use super::smp_idle::{CPU_CONTROLS, MAX_CPUS};
use super::telemetry::is_slot_reclaim_pending;

/// Preemptive Ring 3 round-robin quantum in timer interrupts (~20 ms).
pub const PREEMPT_QUANTUM_TICKS: u64 = 2;

pub(crate) static SLOT_CONTEXTS: SpinLock<[UserCpuContext; MAX_PROCESSES]> =
    SpinLock::new([const { UserCpuContext::new_entry(0, 0) }; MAX_PROCESSES]);

#[repr(C, align(64))]
#[derive(Clone, Copy)]
struct AlignedApCtx(UserCpuContext);

static mut AP_ENTRY_CTXS: [AlignedApCtx; MAX_CPUS] =
    [const { AlignedApCtx(UserCpuContext::new_entry(0, 0)) }; MAX_CPUS];

static CPU_QUANTUM_COUNTER: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static RR_CURSOR: AtomicU64 = AtomicU64::new(0);

pub(crate) static SMP_RING3_SWITCHES: AtomicU64 = AtomicU64::new(0);
pub(crate) static AP_RING3_TASKS_RUN: AtomicU64 = AtomicU64::new(0);

/// Parameters required to enqueue a concurrent `CLONE_VM` thread or `CLONE_DETACHED` process.
pub struct CloneTaskParams {
    pub parent_slot: u64,
    pub parent_pid: u64,
    pub vm_space: crate::mm::VmSpaceToken,
    pub is_thread: bool,
    pub share_files: bool,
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
    pub name: &'a str,
}

#[inline]
fn slot_runnable_on_cpu(e: &super::slots::ProcessSlotDescriptor, cpu_id: usize) -> bool {
    if e.state != TaskSlotState::Ready || e.pid == 0 || e.cr3_phys == 0 {
        return false;
    }
    if e.slot == SLOT_DAEMON || e.slot == SLOT_BG_DOWNLOADER {
        return false;
    }
    if cpu_id == 0 {
        e.pinned_cpu == 0 || e.pinned_cpu == 0xFF
    } else {
        e.is_smp_task && e.pinned_cpu == 0xFF
    }
}

fn pick_ready_index(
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

        let free_idx = table
            .iter()
            .position(|e| {
                e.slot >= 6
                    && e.state == TaskSlotState::Free
                    && (p.share_files || !is_slot_reclaim_pending(e.slot))
            })
            .or_else(|| table.iter().position(|e| e.slot >= 6 && e.state == TaskSlotState::Free))
            .or_else(|| table.iter().position(|e| e.slot >= 2 && e.state == TaskSlotState::Free))?;

        let new_tid = NEXT_DYNAMIC_PID.fetch_add(1, Ordering::Relaxed);
        let slot = table[free_idx].slot;

        let (p_leader_slot, p_ppid, p_actions, p_blocked, p_caps, p_sb, p_name, p_len) =
            if let Some(parent) = table.iter().find(|e| e.slot == p.parent_slot) {
                (
                    parent.leader_slot,
                    parent.ppid,
                    parent.sig_actions,
                    parent.blocked_signals,
                    parent.cap_mask,
                    parent.sandbox_flags,
                    parent.name,
                    parent.name_len,
                )
            } else {
                (p.parent_slot, 1, [Default::default(); 32], 0, 0x1F, 0, [0; 32], 0)
            };

        let (pid, ppid, leader_slot) = if p.is_thread {
            (
                p.parent_pid,
                p_ppid,
                if p.share_files { p_leader_slot } else { slot },
            )
        } else {
            (
                new_tid,
                p.parent_pid,
                if p.share_files { p_leader_slot } else { slot },
            )
        };

        FD_OWNER_SLOTS[slot as usize].store(leader_slot, Ordering::Release);
        SMP_TASK_FLAGS[slot as usize].store(true, Ordering::Release);
        IS_THREAD_FLAGS[slot as usize].store(p.is_thread, Ordering::Release);
        SLOT_CLEAR_TID[slot as usize].store(p.clear_child_tid, Ordering::Release);

        let dst = &mut table[free_idx];
        dst.pid = pid;
        dst.ppid = ppid;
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
        dst.blocked_signals = p_blocked;
        dst.sig_actions = p_actions;
        dst.clear_child_tid = p.clear_child_tid;
        dst.cap_mask = p_caps;
        dst.sandbox_flags = p_sb;
        dst.auto_reap = false;
        dst.name = p_name;
        dst.name_len = p_len;

        let fs_base = p.tls_opt.unwrap_or(p.parent_fs_base);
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
        let child = table.iter_mut()
            .find(|entry| entry.slot == slot && entry.tid == tid && entry.state == TaskSlotState::Starting)?;
        child.state = TaskSlotState::Ready;
    }
    let _ = send_ipi_all_excluding_self(RESCHED_IPI_VECTOR as u8);
    Some((slot, tid))
}

/// Spawns a newly loaded isolated ELF64 process onto the SMP runqueue without blocking the parent.
pub fn spawn_smp_exec_task(
    p: SpawnExecParams<'_>,
    prepare_child: impl FnOnce(u64, u64),
) -> Option<(u64, u64)> {
    let root = p.vm_space.registered_phys()?;
    let mut freed_cr3s = Vec::new();
    let res = {
        let mut table = SCHEDULER_LOCK.lock();
        reap_orphan_and_bg_zombies(&mut table, &mut freed_cr3s);
        let free_idx = table
            .iter()
            .position(|e| e.slot >= 6 && e.state == TaskSlotState::Free && !is_slot_reclaim_pending(e.slot))
            .or_else(|| table.iter().position(|e| e.slot >= 6 && e.state == TaskSlotState::Free))
            .or_else(|| table.iter().position(|e| e.slot >= 2 && e.state == TaskSlotState::Free))?;

        let new_pid = NEXT_DYNAMIC_PID.fetch_add(1, Ordering::Relaxed);
        let slot = table[free_idx].slot;
        let (p_actions, p_blocked, p_caps, p_sb) = table
            .iter()
            .find(|e| e.slot == p.parent_slot)
            .map(|parent| (parent.sig_actions, parent.blocked_signals, parent.cap_mask, parent.sandbox_flags))
            .unwrap_or(([Default::default(); 32], 0, 0x1F, 0));

        FD_OWNER_SLOTS[slot as usize].store(slot, Ordering::Release);
        SMP_TASK_FLAGS[slot as usize].store(true, Ordering::Release);
        IS_THREAD_FLAGS[slot as usize].store(false, Ordering::Release);
        SLOT_CLEAR_TID[slot as usize].store(0, Ordering::Release);
        crate::arch::x86_64::exec_stack::record_slot_fs_base(slot, 0);

        let dst = &mut table[free_idx];
        dst.pid = new_pid;
        dst.ppid = p.parent_pid;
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
        dst.blocked_signals = p_blocked;
        dst.sig_actions = p_actions;
        dst.clear_child_tid = 0;
        dst.cap_mask = p_caps;
        dst.sandbox_flags = p_sb;
        dst.auto_reap = p.auto_reap;
        dst.set_name(p.name);

        let mut ctxs = SLOT_CONTEXTS.lock();
        ctxs[free_idx] = UserCpuContext::new_entry(p.entry_rip, p.user_rsp);
        Some((slot, new_pid))
    };
    free_reaped_cr3s(freed_cr3s);

    let (slot, pid) = res?;
    prepare_child(slot, pid);
    {
        let mut table = SCHEDULER_LOCK.lock();
        let child = table.iter_mut()
            .find(|entry| entry.slot == slot && entry.pid == pid && entry.state == TaskSlotState::Starting)?;
        child.state = TaskSlotState::Ready;
    }
    let _ = send_ipi_all_excluding_self(RESCHED_IPI_VECTOR as u8);
    Some((slot, pid))
}

/// Performs non-blocking preemptive Ring 3 context switching inside hardware timer ISRs (`0x20`/`0x40`).
/// Always uses `try_lock()` so an ISR never spins on a cross-core lock holder.
pub fn on_timer_preempt_ring3(cpu_id: usize, tf: &mut IrqTrapFrame, fpu_bytes: *mut u8) {
    let cur_slot = super::active_slot_on(cpu_id);

    if cpu_id > 0 {
        if let Some(table) = SCHEDULER_LOCK.try_lock() {
            if let Some(cur) = table.iter().find(|e| e.slot == cur_slot) {
                if matches!(cur.state, TaskSlotState::Exited | TaskSlotState::Free | TaskSlotState::Zombie) {
                    drop(table);
                    let kcr3 = crate::mm::master_kernel_cr3();
                    if crate::mm::active_cr3() != kcr3 {
                        crate::mm::vm_space::switch_cr3(kcr3);
                    }
                    super::set_active_slot_on(cpu_id, SLOT_DAEMON);
                    exit_ap_usermode();
                }
            }
        }
    }

    let q = CPU_QUANTUM_COUNTER[cpu_id].fetch_add(1, Ordering::Relaxed) + 1;
    if q < PREEMPT_QUANTUM_TICKS {
        return;
    }
    CPU_QUANTUM_COUNTER[cpu_id].store(0, Ordering::Relaxed);

    let Some(mut table) = SCHEDULER_LOCK.try_lock() else {
        return;
    };
    let cur_idx = table.iter().position(|e| e.slot == cur_slot);
    let Some(next_idx) = pick_ready_index(&table, cpu_id, cur_idx) else {
        return;
    };
    let Some(mut ctxs) = SLOT_CONTEXTS.try_lock() else {
        return;
    };

    if let Some(ci) = cur_idx {
        let cur_fs = read_fs_base_raw();
        ctxs[ci] = UserCpuContext::capture_from_irq(tf, fpu_bytes as *const u8, cur_fs);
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
    drop(ctxs);
    if next_cr3 != 0 && next_cr3 != crate::mm::active_cr3() {
        crate::mm::vm_space::switch_cr3(next_cr3);
    }
    super::set_active_slot_on(cpu_id, next_slot);
    drop(table);
    // SAFETY: Restoring incoming Ring 3 thread's MSR_IA32_FS_BASE in Ring 0.
    unsafe { write_fs_base_raw(next_ctx.fs_base) };
    next_ctx.write_to_irq(tf, fpu_bytes);

    SMP_RING3_SWITCHES.fetch_add(1, Ordering::Relaxed);
    crate::arch::perf::inc_context_switch();
    super::TOTAL_PREEMPTIONS.fetch_add(1, Ordering::Relaxed);
    CPU_CONTROLS[cpu_id].total_switches.fetch_add(1, Ordering::Relaxed);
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
    let next_ctx = ctxs[ni];
    drop(ctxs);
    if next_cr3 != 0 && next_cr3 != crate::mm::active_cr3() {
        crate::mm::vm_space::switch_cr3(next_cr3);
    }
    super::set_active_slot_on(cpu_id, next_slot);
    drop(table);
    SMP_RING3_SWITCHES.fetch_add(1, Ordering::Relaxed);
    crate::arch::perf::inc_context_switch();
    CPU_CONTROLS[cpu_id].total_switches.fetch_add(1, Ordering::Relaxed);
    Some((next_cr3, next_ctx))
}

/// Picks the next `Ready` runnable task on `cpu_id` after the active slot exits.
pub fn schedule_next_on_exit(cpu_id: usize) -> Option<(u64, UserCpuContext)> {
    let mut table = SCHEDULER_LOCK.lock();
    let ni = pick_ready_index(&table, cpu_id, None)?;
    let ctxs = SLOT_CONTEXTS.lock();
    table[ni].state = TaskSlotState::Running;
    table[ni].is_running = true;
    table[ni].assigned_cpu = cpu_id as u32;
    let next_slot = table[ni].slot;
    let next_cr3 = table[ni].cr3_phys;
    let next_ctx = ctxs[ni];
    drop(ctxs);
    if next_cr3 != 0 && next_cr3 != crate::mm::active_cr3() {
        crate::mm::vm_space::switch_cr3(next_cr3);
    }
    super::set_active_slot_on(cpu_id, next_slot);
    drop(table);
    SMP_RING3_SWITCHES.fetch_add(1, Ordering::Relaxed);
    crate::arch::perf::inc_context_switch();
    Some((next_cr3, next_ctx))
}

/// Returns `true` if another `Ready` task is waiting to run on `cpu_id`.
pub fn has_ready_tasks_for_cpu(cpu_id: usize) -> bool {
    let cur_slot = super::active_slot_on(cpu_id);
    let table = SCHEDULER_LOCK.lock();
    let cur_idx = table.iter().position(|e| e.slot == cur_slot);
    pick_ready_index(&table, cpu_id, cur_idx).is_some()
}

/// Cleanly marks an exiting SMP task as `Zombie` or `Free` and drops its futex waiters.
pub fn finish_smp_task_exit(slot: u64, exit_code: i32) {
    super::futex::remove_waiters_for_slot(slot);
    let pid = {
        let table = SCHEDULER_LOCK.lock();
        table.iter().find(|e| e.slot == slot).map(|e| e.pid).unwrap_or(0)
    };
    let _ = mark_slot_exit(slot, pid, exit_code);
}

/// Terminates all peer threads sharing process `tgid` before freeing their shared `CR3`.
pub fn terminate_thread_group_peers(tgid: u64, except_slot: u64) {
    if tgid == 0 {
        return;
    }
    let caller_cpu = crate::arch::current_cpu_index();
    let mut peer_slots = [0u64; MAX_PROCESSES];
    let mut peer_count = 0usize;
    let mut need_wait = false;

    {
        let mut table = SCHEDULER_LOCK.lock();
        for entry in table.iter_mut() {
            if entry.pid == tgid && entry.slot != except_slot && entry.state != TaskSlotState::Free {
                if peer_count < peer_slots.len() {
                    peer_slots[peer_count] = entry.slot;
                    peer_count += 1;
                }
                if entry.state == TaskSlotState::Running && entry.assigned_cpu as usize != caller_cpu {
                    entry.state = TaskSlotState::Exited;
                    entry.is_running = false;
                    entry.cr3_phys = 0;
                    need_wait = true;
                } else {
                    reset_slot_to_free(entry);
                }
            }
        }
    }

    for &ps in peer_slots.iter().take(peer_count) {
        super::futex::remove_waiters_for_slot(ps);
    }

    if need_wait {
        let _ = send_ipi_all_excluding_self(RESCHED_IPI_VECTOR as u8);
        let dl = crate::time::tsc_deadline_ms(5);
        while !crate::time::tsc_expired(dl) {
            let mut still_running = false;
            for (c, blk) in CPU_CONTROLS.iter().enumerate() {
                if c != caller_cpu && blk.online.load(Ordering::Acquire) {
                    let s = blk.active_proc_slot.load(Ordering::Acquire);
                    if peer_slots[..peer_count].contains(&s) {
                        still_running = true;
                        break;
                    }
                }
            }
            if !still_running {
                break;
            }
            core::hint::spin_loop();
        }
    }

    let mut table = SCHEDULER_LOCK.lock();
    for entry in table.iter_mut() {
        if peer_slots[..peer_count].contains(&entry.slot) && entry.state != TaskSlotState::Free {
            reset_slot_to_free(entry);
        }
    }
}

/// Called from `ap_worker_loop` on Application Processors (`cpu_id > 0`) to pick up and execute
/// any `Ready` SMP Ring 3 threads or background processes on that core.
pub fn run_ready_task_on_ap(cpu_id: usize) -> bool {
    let Some((next_cr3, next_ctx)) = schedule_next_on_exit(cpu_id) else {
        return false;
    };

    if next_cr3 != 0 && next_cr3 != crate::mm::active_cr3() {
        crate::mm::vm_space::switch_cr3(next_cr3);
    }
    // SAFETY: Setting incoming Ring 3 thread's TLS base on this AP core.
    unsafe {
        write_fs_base_raw(next_ctx.fs_base);
        AP_ENTRY_CTXS[cpu_id.min(MAX_CPUS - 1)].0 = next_ctx;
    }
    AP_RING3_TASKS_RUN.fetch_add(1, Ordering::Relaxed);
    let _ = crate::arch::x86_64::syscall::enter_ap_ring3(unsafe {
        &raw const AP_ENTRY_CTXS[cpu_id.min(MAX_CPUS - 1)].0
    });

    let master_cr3 = crate::mm::master_kernel_cr3();
    if crate::mm::active_cr3() != master_cr3 {
        crate::mm::vm_space::switch_cr3(master_cr3);
    }
    super::set_active_slot_on(cpu_id, SLOT_DAEMON);
    true
}

/// Immediately ejects an AP from a terminated thread-group `CR3` inside `RESCHED_IPI`.
pub fn exit_ap_if_slot_terminated() {
    let cpu_id = crate::arch::current_cpu_index();
    if cpu_id == 0 {
        return;
    }
    let cur_slot = super::active_slot_on(cpu_id);
    if let Some(table) = SCHEDULER_LOCK.try_lock() {
        if let Some(cur) = table.iter().find(|e| e.slot == cur_slot) {
            if matches!(cur.state, TaskSlotState::Exited | TaskSlotState::Free | TaskSlotState::Zombie) {
                drop(table);
                let kcr3 = crate::mm::master_kernel_cr3();
                if crate::mm::active_cr3() != kcr3 {
                    crate::mm::vm_space::switch_cr3(kcr3);
                }
                super::set_active_slot_on(cpu_id, SLOT_DAEMON);
                exit_ap_usermode();
            }
        }
    }
}

/// Suspends BSP (`cpu 0`) cleanly with interrupts enabled until another `Ready` task becomes runnable.
pub fn wait_for_bsp_runnable_context() -> (u64, UserCpuContext) {
    loop {
        if let Some(next) = schedule_next_on_exit(0) {
            return next;
        }
        super::futex::wake_expired_waiters(timer_ticks());
        if let Some(next) = schedule_next_on_exit(0) {
            return next;
        }
        super::smp_idle::bsp_idle_hlt();
    }
}
