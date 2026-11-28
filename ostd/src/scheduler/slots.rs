//! Process & Thread Slot Descriptors and Table Allocation (`ostd::scheduler::slots`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use crate::sync::SpinLock;
use super::telemetry::{is_slot_reclaim_pending, mark_slot_reclaimed_external, reset_slot_ticks};

pub const SLOT_SHELL: u64 = 0;
pub const SLOT_DAEMON: u64 = 1;
pub const SLOT_CHILD_RUST: u64 = 2;
pub const SLOT_CHILD_CPP: u64 = 3;
pub const SLOT_DESKTOP_UI: u64 = 4;
pub const SLOT_BG_DOWNLOADER: u64 = 5;

/// Maximum number of concurrent processes/threads tracked by the dynamic scheduler.
pub const MAX_PROCESSES: usize = 32;

/// Process and task lifecycle state in the scheduler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskSlotState {
    Free,
    Starting,
    Ready,
    Running,
    Blocked,
    Zombie,
    Exited,
}

/// Complete Linux x86_64 `sigaction` disposition stored per signal `1..31`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SigActionSpec {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}

/// Concurrent task/thread descriptor used for SMP preemption and POSIX process semantics.
#[derive(Debug, Clone, Copy)]
pub struct ProcessSlotDescriptor {
    pub slot: u64,
    pub pid: u64,
    pub ppid: u64,
    pub tid: u64,
    pub leader_slot: u64,
    pub assigned_cpu: u32,
    pub pinned_cpu: u8,
    pub is_thread: bool,
    pub is_smp_task: bool,
    pub state: TaskSlotState,
    pub is_running: bool,
    pub exit_code: i32,
    pub cr3_phys: u64,
    pub rip: u64,
    pub rsp: u64,
    pub ticks: u64,
    pub switches: u64,
    pub pending_signals: u64,
    pub blocked_signals: u64,
    pub sig_actions: [SigActionSpec; 32],
    pub clear_child_tid: u64,
    pub cap_mask: u64,
    pub sandbox_flags: u64,
    pub auto_reap: bool,
    pub name: [u8; 32],
    pub name_len: u8,
}

pub type TaskSlotDescriptor = ProcessSlotDescriptor;

impl ProcessSlotDescriptor {
    pub fn name_str(&self) -> &str {
        let len = (self.name_len as usize).min(self.name.len());
        core::str::from_utf8(&self.name[..len]).unwrap_or("unknown")
    }

    pub fn set_name(&mut self, raw_path: &str) {
        self.name = [0u8; 32];
        let trimmed = raw_path.trim();
        let base = trimmed.rsplit('/').next().unwrap_or(trimmed);
        let clean = base.strip_suffix(".elf").unwrap_or(base);
        let bytes = clean.as_bytes();
        let copy_len = bytes.len().min(self.name.len());
        self.name[..copy_len].copy_from_slice(&bytes[..copy_len]);
        self.name_len = copy_len as u8;
    }
}

const EMPTY_SIG_ACTION: SigActionSpec = SigActionSpec { handler: 0, flags: 0, restorer: 0, mask: 0 };

const fn encode_const_name(s: &str) -> ([u8; 32], u8) {
    let mut buf = [0u8; 32];
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && i < 32 {
        buf[i] = bytes[i];
        i += 1;
    }
    (buf, i as u8)
}

const fn make_default_slot(slot: u64) -> ProcessSlotDescriptor {
    ProcessSlotDescriptor {
        slot,
        pid: 0,
        ppid: 0,
        tid: 0,
        leader_slot: slot,
        assigned_cpu: 0,
        pinned_cpu: 0,
        is_thread: false,
        is_smp_task: false,
        state: TaskSlotState::Free,
        is_running: false,
        exit_code: 0,
        cr3_phys: 0,
        rip: 0,
        rsp: 0,
        ticks: 0,
        switches: 0,
        pending_signals: 0,
        blocked_signals: 0,
        sig_actions: [EMPTY_SIG_ACTION; 32],
        clear_child_tid: 0,
        cap_mask: 0x1F,
        sandbox_flags: 0,
        auto_reap: false,
        name: [0; 32],
        name_len: 0,
    }
}

const fn init_scheduler_table() -> [ProcessSlotDescriptor; MAX_PROCESSES] {
    let mut table = [make_default_slot(0); MAX_PROCESSES];
    let mut i = 0usize;
    while i < MAX_PROCESSES {
        table[i] = make_default_slot(i as u64);
        i += 1;
    }
    let (shell_name, shell_name_len) = encode_const_name("fipsos_sh");
    table[0].pid = 1033;
    table[0].ppid = 1;
    table[0].tid = 1034;
    table[0].state = TaskSlotState::Running;
    table[0].is_running = true;
    table[0].rip = 0x0040_0000;
    table[0].rsp = 0x0080_3FF0;
    table[0].ticks = 1;
    table[0].switches = 1;
    table[0].name = shell_name;
    table[0].name_len = shell_name_len;

    let (daemon_name, daemon_name_len) = encode_const_name("npu-telemetryd");
    table[1].pid = 1035;
    table[1].ppid = 1;
    table[1].tid = 1036;
    table[1].assigned_cpu = 1;
    table[1].state = TaskSlotState::Running;
    table[1].is_running = true;
    table[1].ticks = 1;
    table[1].switches = 1;
    table[1].name = daemon_name;
    table[1].name_len = daemon_name_len;

    table[2].pid = 1037;
    table[2].ppid = 1033;
    table[2].tid = 1038;
    table[3].pid = 1039;
    table[3].ppid = 1033;
    table[3].tid = 1040;
    table[4].pid = 1041;
    table[4].ppid = 1033;
    table[4].tid = 1042;
    table[5].pid = 1051;
    table[5].ppid = 1035;
    table[5].tid = 1052;
    table[5].assigned_cpu = 1;
    table
}

const fn init_fd_owner_table() -> [AtomicU64; MAX_PROCESSES] {
    let mut arr = [const { AtomicU64::new(0) }; MAX_PROCESSES];
    let mut i = 0usize;
    while i < MAX_PROCESSES {
        arr[i] = AtomicU64::new(i as u64);
        i += 1;
    }
    arr
}

pub(crate) static SCHEDULER_LOCK: SpinLock<[ProcessSlotDescriptor; MAX_PROCESSES]> =
    SpinLock::new(init_scheduler_table());

pub(crate) static NEXT_DYNAMIC_PID: AtomicU64 = AtomicU64::new(2000);
pub(crate) static FD_OWNER_SLOTS: [AtomicU64; MAX_PROCESSES] = init_fd_owner_table();
pub(crate) static SMP_TASK_FLAGS: [AtomicBool; MAX_PROCESSES] =
    [const { AtomicBool::new(false) }; MAX_PROCESSES];
pub(crate) static IS_THREAD_FLAGS: [AtomicBool; MAX_PROCESSES] =
    [const { AtomicBool::new(false) }; MAX_PROCESSES];
pub(crate) static SLOT_CLEAR_TID: [AtomicU64; MAX_PROCESSES] =
    [const { AtomicU64::new(0) }; MAX_PROCESSES];

pub(crate) fn collect_cr3_for_free(cr3_phys: u64, out: &mut Vec<u64>) {
    if cr3_phys != 0
        && cr3_phys != crate::mm::master_kernel_cr3()
        && cr3_phys != crate::mm::active_cr3()
        && !out.contains(&cr3_phys)
    {
        out.push(cr3_phys);
    }
}

pub(crate) fn free_reaped_cr3s(cr3s: Vec<u64>) {
    for cr3 in cr3s {
        if !is_cr3_referenced(cr3) {
            let _ = crate::mm::destroy_process_vm_space(cr3);
        }
    }
}

pub(crate) fn reset_slot_to_free(entry: &mut ProcessSlotDescriptor) {
    let slot = entry.slot;
    mark_slot_reclaimed_external(slot);
    reset_slot_ticks(slot);
    if (slot as usize) < MAX_PROCESSES {
        FD_OWNER_SLOTS[slot as usize].store(slot, Ordering::Release);
        SMP_TASK_FLAGS[slot as usize].store(false, Ordering::Release);
        IS_THREAD_FLAGS[slot as usize].store(false, Ordering::Release);
        SLOT_CLEAR_TID[slot as usize].store(0, Ordering::Release);
    }
    entry.state = TaskSlotState::Free;
    entry.is_running = false;
    entry.pid = 0;
    entry.ppid = 0;
    entry.tid = 0;
    entry.leader_slot = slot;
    entry.assigned_cpu = 0;
    entry.pinned_cpu = 0;
    entry.is_thread = false;
    entry.is_smp_task = false;
    entry.cr3_phys = 0;
    entry.ticks = 0;
    entry.switches = 0;
    entry.pending_signals = 0;
    entry.blocked_signals = 0;
    entry.sig_actions = [EMPTY_SIG_ACTION; 32];
    entry.clear_child_tid = 0;
    entry.cap_mask = 0x1F;
    entry.sandbox_flags = 0;
    entry.auto_reap = false;
    entry.name = [0; 32];
    entry.name_len = 0;
}

pub(crate) fn reap_orphan_and_bg_zombies(
    table: &mut [ProcessSlotDescriptor; MAX_PROCESSES],
    freed_cr3s: &mut Vec<u64>,
) {
    for i in 2..MAX_PROCESSES {
        if table[i].state == TaskSlotState::Zombie {
            let ppid = table[i].ppid;
            let parent_alive = ppid > 1
                && table.iter().any(|p| {
                    p.pid == ppid
                        && p.state != TaskSlotState::Free
                        && p.state != TaskSlotState::Zombie
                        && p.state != TaskSlotState::Exited
                });
            if table[i].auto_reap || table[i].is_thread || !parent_alive {
                let cr3 = table[i].cr3_phys;
                let still_shared = cr3 != 0
                    && table
                        .iter()
                        .enumerate()
                        .any(|(j, p)| j != i && p.cr3_phys == cr3 && p.state != TaskSlotState::Free);
                if !still_shared {
                    collect_cr3_for_free(cr3, freed_cr3s);
                }
                reset_slot_to_free(&mut table[i]);
            }
        }
    }
}

/// Returns `true` if any active slot in `SCHEDULER_LOCK` still holds a reference to `cr3_phys`.
pub fn is_vm_space_referenced(vm: crate::mm::VmSpaceToken) -> bool {
    vm.registered_phys().is_some_and(is_cr3_referenced)
}

pub(crate) fn is_cr3_referenced(cr3_phys: u64) -> bool {
    if cr3_phys == 0 {
        return false;
    }
    let table = SCHEDULER_LOCK.lock();
    table.iter().any(|e| {
        e.state != TaskSlotState::Free
            && e.state != TaskSlotState::Exited
            && e.cr3_phys == cr3_phys
    })
}

/// Returns the slot that owns the FD/CWD/chroot table for `slot` (supports `CLONE_FILES`).
#[inline]
pub fn slot_fd_owner(slot: u64) -> u64 {
    let idx = slot as usize;
    if idx < MAX_PROCESSES {
        FD_OWNER_SLOTS[idx].load(Ordering::Acquire)
    } else {
        slot
    }
}

#[inline]
pub fn is_slot_smp_task(slot: u64) -> bool {
    let idx = slot as usize;
    idx < MAX_PROCESSES && SMP_TASK_FLAGS[idx].load(Ordering::Acquire)
}

#[inline]
pub fn is_active_slot_thread() -> bool {
    let idx = super::active_slot() as usize;
    idx < MAX_PROCESSES && IS_THREAD_FLAGS[idx].load(Ordering::Acquire)
}

/// Registers `tidptr` (`clear_child_tid`) on the calling thread slot and returns caller TID.
pub fn set_active_clear_tid(tidptr: u64) -> u64 {
    let slot = super::active_slot();
    if (slot as usize) < MAX_PROCESSES {
        SLOT_CLEAR_TID[slot as usize].store(tidptr, Ordering::Release);
    }
    let mut table = SCHEDULER_LOCK.lock();
    if let Some(entry) = table.iter_mut().find(|e| e.slot == slot && e.state != TaskSlotState::Free) {
        entry.clear_child_tid = tidptr;
        return entry.tid;
    }
    drop(table);
    super::active_pid_and_tid().1
}

/// Atomically takes and clears the `clear_child_tid` pointer stored for `slot`.
#[inline]
pub fn take_slot_clear_tid(slot: u64) -> u64 {
    let idx = slot as usize;
    if idx < MAX_PROCESSES {
        SLOT_CLEAR_TID[idx].swap(0, Ordering::AcqRel)
    } else {
        0
    }
}

/// Updates `entry.state` to `Blocked` (or `Running`) while pushing/popping synchronous parents.
pub fn set_slot_blocked(slot: u64, blocked: bool) {
    let mut table = SCHEDULER_LOCK.lock();
    if let Some(entry) = table.iter_mut().find(|e| e.slot == slot) {
        if blocked && entry.state == TaskSlotState::Running {
            entry.state = TaskSlotState::Blocked;
            entry.is_running = false;
        } else if !blocked && (entry.state == TaskSlotState::Blocked || entry.state == TaskSlotState::Ready) {
            entry.state = TaskSlotState::Running;
            entry.is_running = true;
        }
    }
}

/// Allocates a synchronous foreground child slot (for `sys_fork` / default `clone`).
pub fn allocate_child_slot(parent_pid: u64, child: crate::mm::VmSpaceToken) -> Option<(u64, u64)> {
    let child_cr3 = child.registered_phys()?;
    let mut freed_cr3s = Vec::new();
    let res = {
        let mut table = SCHEDULER_LOCK.lock();
        reap_orphan_and_bg_zombies(&mut table, &mut freed_cr3s);
        let free_idx = table
            .iter()
            .position(|e| e.slot >= 6 && e.state == TaskSlotState::Free && !is_slot_reclaim_pending(e.slot))
            .or_else(|| table.iter().position(|e| e.slot >= 2 && e.state == TaskSlotState::Free && !is_slot_reclaim_pending(e.slot)))
            .or_else(|| table.iter().position(|e| e.slot >= 6 && e.state == TaskSlotState::Free))
            .or_else(|| table.iter().position(|e| e.slot >= 2 && e.state == TaskSlotState::Free))?;

        let child_pid = NEXT_DYNAMIC_PID.fetch_add(1, Ordering::Relaxed);
        let slot = table[free_idx].slot;
        let (p_actions, p_blocked, p_caps, p_sb_flags, p_name, p_len) =
            if let Some(parent) = table.iter().find(|e| e.pid == parent_pid) {
                (parent.sig_actions, parent.blocked_signals, parent.cap_mask, parent.sandbox_flags, parent.name, parent.name_len)
            } else {
                ([EMPTY_SIG_ACTION; 32], 0, 0x1F, 0, [0; 32], 0)
            };

        FD_OWNER_SLOTS[slot as usize].store(slot, Ordering::Release);
        SMP_TASK_FLAGS[slot as usize].store(false, Ordering::Release);
        IS_THREAD_FLAGS[slot as usize].store(false, Ordering::Release);
        SLOT_CLEAR_TID[slot as usize].store(0, Ordering::Release);

        let dst = &mut table[free_idx];
        dst.pid = child_pid;
        dst.ppid = parent_pid;
        dst.tid = child_pid;
        dst.leader_slot = slot;
        dst.assigned_cpu = 0;
        dst.pinned_cpu = 0;
        dst.is_thread = false;
        dst.is_smp_task = false;
        dst.state = TaskSlotState::Running;
        dst.is_running = true;
        dst.exit_code = 0;
        dst.cr3_phys = child_cr3;
        dst.rip = 0;
        dst.rsp = 0;
        dst.ticks = 0;
        dst.switches = 0;
        dst.pending_signals = 0;
        dst.blocked_signals = p_blocked;
        dst.sig_actions = p_actions;
        dst.clear_child_tid = 0;
        dst.cap_mask = p_caps;
        dst.sandbox_flags = p_sb_flags;
        dst.auto_reap = false;
        dst.name = p_name;
        dst.name_len = p_len;
        Some((slot, child_pid))
    };
    free_reaped_cr3s(freed_cr3s);
    res
}

/// Marks a terminating process as `Zombie` (or auto-reaps if background/orphaned/thread).
pub fn mark_process_exit(pid: u64, raw_status: i32) -> Option<(u64, u64)> {
    let active = super::active_slot();
    mark_slot_exit(active, pid, raw_status)
}

/// Marks a specific terminating slot (`slot` or `pid` match) as exited/zombie.
pub fn mark_slot_exit(target_slot: u64, pid: u64, raw_status: i32) -> Option<(u64, u64)> {
    let mut freed_cr3s = Vec::new();
    let res = {
        let mut table = SCHEDULER_LOCK.lock();
        let idx = table
            .iter()
            .position(|e| e.slot == target_slot && e.state != TaskSlotState::Free)
            .or_else(|| table.iter().position(|e| e.pid == pid && e.state != TaskSlotState::Free))?;
        let ppid = table[idx].ppid;
        let slot = table[idx].slot;
        if slot < 2 {
            return None;
        }
        let auto_reap = table[idx].auto_reap || table[idx].is_thread || ppid <= 1;
        table[idx].cr3_phys = 0;

        if auto_reap {
            reset_slot_to_free(&mut table[idx]);
        } else {
            table[idx].state = TaskSlotState::Zombie;
            table[idx].is_running = false;
            table[idx].exit_code = (raw_status & 0xff) << 8;
            if ppid > 0 {
                if let Some(parent) = table.iter_mut().find(|e| e.pid == ppid && !e.is_thread) {
                    parent.pending_signals |= 1 << 17; // SIGCHLD
                }
            }
        }
        reap_orphan_and_bg_zombies(&mut table, &mut freed_cr3s);
        Some((ppid, slot))
    };
    free_reaped_cr3s(freed_cr3s);
    res
}

/// Collects an exited non-thread child process in `Zombie` state and returns `Ok((pid, status, slot, cr3))`.
pub fn collect_zombie_child(parent_pid: u64, target_pid: i64) -> Result<(u64, i32, u64, u64), i32> {
    let mut freed_cr3s = Vec::new();
    let result = {
        let mut table = SCHEDULER_LOCK.lock();
        if target_pid <= 0 {
            if let Some(entry) = table
                .iter_mut()
                .find(|e| e.ppid == parent_pid && !e.is_thread && e.state == TaskSlotState::Zombie)
            {
                let (pid, code, slot, cr3) = (entry.pid, entry.exit_code, entry.slot, entry.cr3_phys);
                reset_slot_to_free(entry);
                Ok((pid, code, slot, cr3))
            } else {
                let has_running = table.iter().any(|e| {
                    e.ppid == parent_pid
                        && !e.is_thread
                        && matches!(e.state, TaskSlotState::Ready | TaskSlotState::Running | TaskSlotState::Blocked)
                });
                reap_orphan_and_bg_zombies(&mut table, &mut freed_cr3s);
                if has_running { Err(0) } else { Err(-10) }
            }
        } else {
            let t_pid = target_pid as u64;
            if let Some(entry) = table
                .iter_mut()
                .find(|e| e.pid == t_pid && !e.is_thread && (e.ppid == parent_pid || e.ppid == 0 || parent_pid == 0))
            {
                if entry.state == TaskSlotState::Zombie {
                    let (pid, code, slot, cr3) = (entry.pid, entry.exit_code, entry.slot, entry.cr3_phys);
                    reset_slot_to_free(entry);
                    Ok((pid, code, slot, cr3))
                } else {
                    Err(0)
                }
            } else {
                Err(-10)
            }
        }
    };
    free_reaped_cr3s(freed_cr3s);
    if let Ok((_, _, _, residual_cr3)) = result {
        if residual_cr3 != 0
            && residual_cr3 != crate::mm::active_cr3()
            && residual_cr3 != crate::mm::master_kernel_cr3()
            && !is_cr3_referenced(residual_cr3)
        {
            let _ = crate::mm::destroy_process_vm_space(residual_cr3);
        }
    }
    result
}

pub fn set_slot_name(slot: u64, raw_path: &str) {
    let mut table = SCHEDULER_LOCK.lock();
    if let Some(entry) = table.iter_mut().find(|e| e.slot == slot) {
        entry.set_name(raw_path);
    }
}

pub fn sync_slot_identity(slot: u64, pid: u64, raw_path: &str) {
    let mut table = SCHEDULER_LOCK.lock();
    if let Some(entry) = table.iter_mut().find(|e| e.slot == slot) {
        entry.pid = pid;
        if entry.tid == 0 {
            entry.tid = pid;
        }
        entry.set_name(raw_path);
    }
}

pub fn slot_capabilities(slot: u64) -> (u64, u64) {
    let table = SCHEDULER_LOCK.lock();
    table.iter().find(|e| e.slot == slot).map(|e| (e.cap_mask, e.sandbox_flags)).unwrap_or((0x1F, 0))
}

pub fn narrow_slot_capabilities(slot: u64, mask: u64, flags: u64) -> (u64, u64) {
    let mut table = SCHEDULER_LOCK.lock();
    if let Some(entry) = table.iter_mut().find(|e| e.slot == slot) {
        entry.cap_mask &= mask & 0x1F;
        entry.sandbox_flags |= flags;
        (entry.cap_mask, entry.sandbox_flags)
    } else {
        (0x1F, 0)
    }
}

pub fn set_slot_auto_reap(slot: u64, enabled: bool) {
    let mut table = SCHEDULER_LOCK.lock();
    if let Some(entry) = table.iter_mut().find(|e| e.slot == slot) {
        entry.auto_reap = enabled;
    }
}

pub fn inherit_slot_capabilities(from_slot: u64, to_slot: u64) {
    if from_slot == to_slot {
        return;
    }
    let mut table = SCHEDULER_LOCK.lock();
    let (caps, flags) = table
        .iter()
        .find(|e| e.slot == from_slot)
        .map(|e| (e.cap_mask, e.sandbox_flags))
        .unwrap_or((0x1F, 0));
    if let Some(dst) = table.iter_mut().find(|e| e.slot == to_slot) {
        dst.cap_mask = caps;
        dst.sandbox_flags = flags;
    }
}

pub fn reset_slot_capabilities(slot: u64) {
    let mut table = SCHEDULER_LOCK.lock();
    if let Some(entry) = table.iter_mut().find(|e| e.slot == slot) {
        entry.cap_mask = 0x1F;
        entry.sandbox_flags = 0;
    }
}

pub fn occupied_slots_snapshot() -> Vec<ProcessSlotDescriptor> {
    let table = SCHEDULER_LOCK.lock();
    table
        .iter()
        .copied()
        .filter(|e| e.state != TaskSlotState::Free && e.pid != 0)
        .collect()
}
