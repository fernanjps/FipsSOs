//! Process & Thread Slot Descriptors and Table Allocation (`ostd::scheduler::slots`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use crate::sync::SpinLock;
use super::telemetry::{mark_slot_reclaimed_external, reset_slot_ticks};

pub const SLOT_SHELL: u64 = 0;
pub const SLOT_DAEMON: u64 = 1;
pub const SLOT_CHILD_RUST: u64 = 2;
pub const SLOT_CHILD_CPP: u64 = 3;
pub const SLOT_DESKTOP_UI: u64 = 4;
pub const SLOT_BG_DOWNLOADER: u64 = 5;

pub use super::slot_bits::{SlotBitset, MAX_PROCESSES, MAX_PROCESS_SLOTS, SLOT_BITSET_WORDS};

/// Maximum POSIX + Real-Time signal number (`1..=64`).
pub const MAX_SIGNALS: usize = 64;

/// Host power management for trusted tasks. App spawns only grant app capabilities.
pub const CAP_SYS_BOOT: u64 = 1 << 6;
const INITIAL_CAP_MASK: u64 = 0x3F | CAP_SYS_BOOT;

/// Alternate signal stack (`stack_t`) stored per thread/slot (`sigaltstack (131)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignalAltStack {
    pub sp: u64,
    pub flags: i32,
    pub size: u64,
}

impl SignalAltStack {
    pub const SS_ONSTACK: i32 = 1;
    pub const SS_DISABLE: i32 = 2;
    pub const MINSIGSTKSZ: u64 = 2048;

    pub const fn disabled() -> Self {
        Self { sp: 0, flags: Self::SS_DISABLE, size: 0 }
    }

    #[inline]
    pub const fn is_enabled(&self) -> bool {
        (self.flags & Self::SS_DISABLE) == 0 && self.sp != 0 && self.size >= Self::MINSIGSTKSZ
    }

    #[inline]
    pub const fn contains_sp(&self, rsp: u64) -> bool {
        self.is_enabled() && rsp >= self.sp && rsp < self.sp.saturating_add(self.size)
    }
}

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

/// Complete Linux x86_64 `sigaction` disposition stored per signal `1..=64`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SigActionSpec {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}

impl SigActionSpec {
    pub const fn empty() -> Self {
        Self { handler: 0, flags: 0, restorer: 0, mask: 0 }
    }
}

/// Concurrent task/thread descriptor used for SMP preemption and POSIX process semantics.
#[derive(Debug, Clone, Copy)]
pub struct ProcessSlotDescriptor {
    pub slot: u64,
    pub pid: u64,
    pub ppid: u64,
    pub pgid: u64,
    pub execed: bool,
    pub sid: u64,
    pub tid: u64,
    pub leader_slot: u64,
    pub assigned_cpu: u32,
    pub pinned_cpu: u8,
    pub is_thread: bool,
    pub is_smp_task: bool,
    pub state: TaskSlotState,
    pub is_running: bool,
    pub exit_code: i32,
    pub(super) group_exit_status: Option<i32>,
    pub cr3_phys: u64,
    pub rip: u64,
    pub rsp: u64,
    pub ticks: u64,
    pub switches: u64,
    pub(crate) sleep: Option<super::Sleep>,
    pub pending_signals: u64,
    pub(super) rt_repeats: [u8; 33],
    pub blocked_signals: u64,
    pub caught_sig_mask: u64,
    pub ignored_sig_mask: u64,
    pub(super) saved_poll_mask: Option<u64>,
    pub alt_stack: SignalAltStack,
    pub vfork_parent_slot: Option<u64>,
    pub vfork_parent_pid: u64,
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
        pgid: 0,
        execed: false,
        sid: 0,
        tid: 0,
        leader_slot: slot,
        assigned_cpu: 0,
        pinned_cpu: 0,
        is_thread: false,
        is_smp_task: false,
        state: TaskSlotState::Free,
        is_running: false,
        exit_code: 0,
        group_exit_status: None,
        cr3_phys: 0,
        rip: 0,
        rsp: 0,
        ticks: 0,
        switches: 0,
        sleep: None,
        pending_signals: 0,
        rt_repeats: [0; 33],
        blocked_signals: 0,
        caught_sig_mask: 0,
        ignored_sig_mask: 0,
        saved_poll_mask: None,
        alt_stack: SignalAltStack::disabled(),
        vfork_parent_slot: None,
        vfork_parent_pid: 0,
        clear_child_tid: 0,
        cap_mask: INITIAL_CAP_MASK,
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
    table[0].pgid = 1033;
    table[0].sid = 1033;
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

/// Wakes a parent blocked in `SleepKind::VforkWait` when its `CLONE_VFORK` child execs or exits.
pub(crate) fn wake_vfork_parent_locked(
    table: &mut [ProcessSlotDescriptor; MAX_PROCESSES],
    child_idx: usize,
) -> bool {
    let Some(p_slot) = table[child_idx].vfork_parent_slot.take() else {
        return false;
    };
    let p_pid = table[child_idx].vfork_parent_pid;
    let c_slot = table[child_idx].slot;
    let c_pid = table[child_idx].pid;
    table[child_idx].vfork_parent_pid = 0;
    let pi = p_slot as usize;
    if pi < MAX_PROCESSES && table[pi].pid == p_pid && table[pi].state != TaskSlotState::Free {
        if let Some(sleep) = table[pi].sleep.as_mut() {
            if matches!(
                sleep.kind,
                super::SleepKind::VforkWait { child_slot, child_pid }
                    if child_slot == c_slot && child_pid == c_pid
            ) {
                sleep.deadline = 0;
                return true;
            }
        }
    }
    false
}

/// Releases a `CLONE_VFORK` parent waiting for `child_slot` (invoked once child commits `execve`).
pub fn release_vfork_parent(child_slot: u64) {
    let woke = {
        let idx = child_slot as usize;
        if idx >= MAX_PROCESSES {
            return;
        }
        let mut table = SCHEDULER_LOCK.lock();
        wake_vfork_parent_locked(&mut table, idx)
    };
    if woke {
        super::kick_one_idle_cpu();
    }
}

/// Returns `true` if `slot` is currently a `CLONE_VFORK` child with a suspended parent.
pub fn is_slot_vfork_child(slot: u64) -> bool {
    let idx = slot as usize;
    if idx >= MAX_PROCESSES {
        return false;
    }
    SCHEDULER_LOCK.lock()[idx].vfork_parent_slot.is_some()
}

pub(crate) fn reset_slot_to_free(entry: &mut ProcessSlotDescriptor) {
    let slot = entry.slot;
    mark_slot_reclaimed_external(slot);
    reset_slot_ticks(slot);
    super::sleep::clear_poll_retry(slot);
    super::signals::clear_slot_sig_actions(slot);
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
    entry.pgid = 0;
    entry.execed = false;
    entry.sid = 0;
    entry.tid = 0;
    entry.leader_slot = slot;
    entry.assigned_cpu = 0;
    entry.pinned_cpu = 0;
    entry.is_thread = false;
    entry.is_smp_task = false;
    entry.cr3_phys = 0;
    entry.ticks = 0;
    entry.switches = 0;
    entry.sleep = None;
    super::signals::set_fatal_signal(slot, 0);
    entry.pending_signals = 0;
    entry.rt_repeats = [0; 33];
    entry.blocked_signals = 0;
    entry.caught_sig_mask = 0;
    entry.ignored_sig_mask = 0;
    entry.saved_poll_mask = None;
    entry.alt_stack = SignalAltStack::disabled();
    entry.vfork_parent_slot = None;
    entry.vfork_parent_pid = 0;
    entry.clear_child_tid = 0;
    entry.cap_mask = INITIAL_CAP_MASK;
    entry.sandbox_flags = 0;
    entry.auto_reap = false;
    entry.group_exit_status = None;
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
            let parent_ignores = parent_alive
                && super::sig_ext::parent_auto_reaps_children_locked(table, ppid);
            let child_pid = table[i].pid;
            let has_live_peers = table.iter().any(|peer| {
                peer.is_thread
                    && peer.pid == child_pid
                    && !matches!(
                        peer.state,
                        TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie
                    )
            });
            if !has_live_peers
                && (table[i].auto_reap || table[i].is_thread || !parent_alive || parent_ignores)
            {
                let _ = wake_vfork_parent_locked(table, i);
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

pub(crate) fn group_exit_status(slot: u64) -> Option<i32> {
    let idx = slot as usize;
    if idx >= MAX_PROCESSES {
        return None;
    }
    SCHEDULER_LOCK.lock()[idx].group_exit_status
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
    if let Some(entry) = table.get_mut(slot as usize).filter(|e| e.state != TaskSlotState::Free) {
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
    let idx = slot as usize;
    if idx >= MAX_PROCESSES {
        return;
    }
    let mut table = SCHEDULER_LOCK.lock();
    let entry = &mut table[idx];
    if blocked && entry.state == TaskSlotState::Running {
        entry.state = TaskSlotState::Blocked;
        entry.is_running = false;
    } else if !blocked && (entry.state == TaskSlotState::Blocked || entry.state == TaskSlotState::Ready) {
        entry.state = TaskSlotState::Running;
        entry.is_running = true;
    }
}

/// Marks a terminating process as `Zombie` (or auto-reaps if background/orphaned/thread).
pub fn mark_process_exit(pid: u64, raw_status: i32) -> Option<(u64, u64)> {
    let active = super::active_slot();
    mark_slot_exit(active, pid, raw_status)
}

/// Marks a specific terminating slot (`slot` or `pid` match) as exited with normal exit code `raw_status`.
pub fn mark_slot_exit(target_slot: u64, pid: u64, raw_status: i32) -> Option<(u64, u64)> {
    mark_slot_exit_wait_status(target_slot, pid, (raw_status & 0xff) << 8)
}

/// Marks a specific terminating slot as `Zombie`/`Free` with pre-encoded POSIX `wait_status`
/// (`(code & 0xff) << 8` for `WIFEXITED`, or `sig & 0x7f` for `WIFSIGNALED`) and delivers
/// `SIGCHLD` strictly after the zombie is published and all sibling threads have exited.
pub fn mark_slot_exit_wait_status(target_slot: u64, pid: u64, wait_status: i32) -> Option<(u64, u64)> {
    let mut freed_cr3s = Vec::new();
    let mut wake_waiters = false;
    let mut futex_sig_wake: Option<(u64, u64)> = None;
    let res = {
        let mut table = SCHEDULER_LOCK.lock();
        let idx = if (target_slot as usize) < MAX_PROCESSES
            && table[target_slot as usize].state != TaskSlotState::Free
        {
            target_slot as usize
        } else if target_slot >= MAX_PROCESSES as u64 {
            table.iter().position(|e| e.pid == pid && !e.is_thread && e.state != TaskSlotState::Free)?
        } else {
            return None;
        };
        let ppid = table[idx].ppid;
        let child_pid = table[idx].pid;
        let is_thread = table[idx].is_thread;
        let slot = table[idx].slot;
        if slot < 2 {
            return None;
        }
        wake_waiters |= wake_vfork_parent_locked(&mut table, idx);
        let parent_auto_reap =
            !is_thread && ppid > 1 && super::sig_ext::parent_auto_reaps_children_locked(&table, ppid);
        let auto_reap = table[idx].auto_reap || is_thread || ppid <= 1 || parent_auto_reap;
        let old_cr3 = table[idx].cr3_phys;
        table[idx].cr3_phys = 0;
        if old_cr3 != 0
            && !table
                .iter()
                .enumerate()
                .any(|(j, p)| j != idx && p.cr3_phys == old_cr3 && p.state != TaskSlotState::Free)
        {
            collect_cr3_for_free(old_cr3, &mut freed_cr3s);
        }
        table[idx].exit_code = table[idx].group_exit_status.unwrap_or(wait_status);
        wake_waiters |= super::terminal_exit::close_last_pipe_table(&mut *table, slot);
        mark_slot_reclaimed_external(slot);
        if auto_reap {
            reset_slot_to_free(&mut table[idx]);
            // If this was the last worker thread of an already-Zombie leader, publish SIGCHLD now.
            if is_thread {
                let live_peers = table.iter().any(|peer| {
                    peer.is_thread
                        && peer.pid == child_pid
                        && !matches!(
                            peer.state,
                            TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie
                        )
                });
                if !live_peers {
                    if let Some(li) = table.iter().position(|e| {
                        e.pid == child_pid && !e.is_thread && e.state == TaskSlotState::Zombie
                    }) {
                        let l_ppid = table[li].ppid;
                        if l_ppid > 1
                            && !table[li].auto_reap
                            && !super::sig_ext::parent_auto_reaps_children_locked(&table, l_ppid)
                        {
                            let (fw, wi) = super::sig_ext::notify_parent_sigchld_locked(
                                &mut table,
                                l_ppid,
                                child_pid,
                            );
                            futex_sig_wake = fw;
                            wake_waiters |= wi;
                        }
                    }
                }
            }
        } else {
            table[idx].state = TaskSlotState::Zombie;
            table[idx].is_running = false;
            let live_peers = table.iter().any(|peer| {
                peer.is_thread
                    && peer.pid == child_pid
                    && !matches!(
                        peer.state,
                        TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie
                    )
            });
            if !live_peers {
                let (fw, wi) =
                    super::sig_ext::notify_parent_sigchld_locked(&mut table, ppid, child_pid);
                futex_sig_wake = fw;
                wake_waiters |= wi;
            }
        }
        reap_orphan_and_bg_zombies(&mut table, &mut freed_cr3s);
        Some((ppid, slot))
    };
    super::terminal_exit::deliver_exit_hangups();
    free_reaped_cr3s(freed_cr3s);
    if let Some((p_slot, p_tid)) = futex_sig_wake {
        super::futex::cancel_waiters_for_signal(p_slot, p_tid);
    }
    if wake_waiters {
        super::kick_one_idle_cpu();
    }
    res
}

/// Returns `true` if `parent_pid` has a `Zombie` child whose FD cleanup is currently in progress on another CPU.
pub fn parent_has_cleaning_zombie(parent_pid: u64) -> bool {
    let table = SCHEDULER_LOCK.lock();
    table.iter().any(|e| {
        e.ppid == parent_pid
            && !e.is_thread
            && e.state == TaskSlotState::Zombie
            && super::telemetry::is_slot_reclaim_pending(e.slot)
            && !table.iter().any(|peer| {
                peer.is_thread
                    && peer.pid == e.pid
                    && !matches!(
                        peer.state,
                        TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie
                    )
            })
    })
}

/// Collects an exited non-thread child process in `Zombie` state and returns `Ok((pid, status, slot, cr3))`.
pub fn collect_zombie_child(parent_pid: u64, target_pid: i64) -> Result<(u64, i32, u64, u64), i32> {
    wait_zombie_child(parent_pid, target_pid, None, false)
}

pub fn wait_zombie_child(parent_pid: u64, target_pid: i64, group: Option<u64>, peek: bool)
    -> Result<(u64, i32, u64, u64), i32>
{
    let mut freed_cr3s = Vec::new();
    let result = {
        let mut table = SCHEDULER_LOCK.lock();
        let collectable = |entry: &ProcessSlotDescriptor| {
            entry.state == TaskSlotState::Zombie
                && !super::telemetry::is_slot_reclaim_pending(entry.slot)
                && !table.iter().any(|peer| peer.is_thread && peer.pid == entry.pid
                    && !matches!(peer.state, TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie))
        };
        if target_pid <= 0 {
            if let Some(idx) = table
                .iter()
                .position(|e| e.ppid == parent_pid && !e.is_thread && group.is_none_or(|g| g == e.pgid) && collectable(e))
            {
                let entry = &mut table[idx];
                let (pid, code, slot, cr3) = (entry.pid, entry.exit_code, entry.slot, entry.cr3_phys);
                if peek { return Ok((pid, code, slot, 0)); }
                reset_slot_to_free(entry);
                Ok((pid, code, slot, cr3))
            } else {
                let has_running = table.iter().any(|e| {
                    e.ppid == parent_pid && group.is_none_or(|g| g == e.pgid)
                        && !e.is_thread
                        && matches!(
                            e.state,
                            TaskSlotState::Starting
                                | TaskSlotState::Ready
                                | TaskSlotState::Running
                                | TaskSlotState::Blocked
                                | TaskSlotState::Zombie
                        )
                });
                reap_orphan_and_bg_zombies(&mut table, &mut freed_cr3s);
                if has_running { Err(0) } else { Err(-10) }
            }
        } else {
            let t_pid = target_pid as u64;
            if let Some(idx) = table
                .iter()
                .position(|e| e.pid == t_pid && !e.is_thread && e.ppid == parent_pid)
            {
                if collectable(&table[idx]) {
                    let entry = &mut table[idx];
                    let (pid, code, slot, cr3) = (entry.pid, entry.exit_code, entry.slot, entry.cr3_phys);
                    if peek { return Ok((pid, code, slot, 0)); }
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

/// Check ownership under the same lock as the update to reject reused slots.
pub fn set_thread_comm(slot: u64, pid: u64, name: &str) -> bool {
    let mut table = SCHEDULER_LOCK.lock();
    let Some(entry) = table.get_mut(slot as usize) else { return false };
    if entry.pid != pid || entry.state == TaskSlotState::Free { return false; }
    entry.set_name(name);
    true
}

pub fn set_slot_name(slot: u64, raw_path: &str) {
    let idx = slot as usize;
    if idx < MAX_PROCESSES {
        SCHEDULER_LOCK.lock()[idx].set_name(raw_path);
    }
}

/// Returns the scheduler-stored name of `slot` as a stack buffer + length (unified `PR_GET_NAME`).
pub fn slot_name_bytes(slot: u64) -> ([u8; 32], usize) {
    let idx = slot as usize;
    if idx >= MAX_PROCESSES {
        return ([0u8; 32], 0);
    }
    let table = SCHEDULER_LOCK.lock();
    let entry = &table[idx];
    let len = (entry.name_len as usize).min(entry.name.len());
    (entry.name, len)
}

/// Returns accumulated scheduler CPU ticks for `slot` (used by `getrusage`).
pub fn slot_cpu_ticks(slot: u64) -> u64 {
    let idx = slot as usize;
    if idx >= MAX_PROCESSES {
        return 0;
    }
    SCHEDULER_LOCK.lock()[idx].ticks
}

pub fn sync_slot_identity(slot: u64, pid: u64, raw_path: &str) {
    let idx = slot as usize;
    if idx < MAX_PROCESSES {
        let mut table = SCHEDULER_LOCK.lock();
        let entry = &mut table[idx];
        entry.pid = pid;
        if entry.tid == 0 {
            entry.tid = pid;
        }
        entry.set_name(raw_path);
    }
}

pub fn slot_capabilities(slot: u64) -> (u64, u64) {
    let idx = slot as usize;
    if idx >= MAX_PROCESSES {
        return (0, 0);
    }
    let table = SCHEDULER_LOCK.lock();
    let e = &table[idx];
    if e.state != TaskSlotState::Free { (e.cap_mask, e.sandbox_flags) } else { (0, 0) }
}

pub fn narrow_slot_capabilities(slot: u64, mask: u64, flags: u64) -> (u64, u64) {
    let idx = slot as usize;
    if idx >= MAX_PROCESSES {
        return (0, 0);
    }
    let mut table = SCHEDULER_LOCK.lock();
    if table[idx].state == TaskSlotState::Free {
        return (0, 0);
    }
    let (pid, narrowed, restrictions) =
        (table[idx].pid, table[idx].cap_mask & mask, table[idx].sandbox_flags | flags);
    for entry in table.iter_mut().filter(|e| e.pid == pid && e.state != TaskSlotState::Free) {
        entry.cap_mask &= narrowed;
        entry.sandbox_flags |= flags;
    }
    (narrowed, restrictions)
}

pub fn set_slot_auto_reap(slot: u64, enabled: bool) {
    let idx = slot as usize;
    if idx < MAX_PROCESSES {
        SCHEDULER_LOCK.lock()[idx].auto_reap = enabled;
    }
}

/// Sets `leader_slot` / `FD_OWNER_SLOTS` when a thread calls `de_thread` during `execve`.
pub fn promote_slot_as_process_leader(slot: u64, new_cr3: u64) {
    let idx = slot as usize;
    if idx >= MAX_PROCESSES {
        return;
    }
    FD_OWNER_SLOTS[idx].store(slot, Ordering::Release);
    IS_THREAD_FLAGS[idx].store(false, Ordering::Release);
    let mut table = SCHEDULER_LOCK.lock();
    let entry = &mut table[idx];
    entry.leader_slot = slot;
    entry.is_thread = false;
    entry.tid = entry.pid;
    entry.cr3_phys = new_cr3;
}

pub fn occupied_slots_snapshot() -> Vec<ProcessSlotDescriptor> {
    let mut occupied = Vec::new();
    let table = SCHEDULER_LOCK.lock();
    occupied.extend(table.iter().copied().filter(|e| e.state != TaskSlotState::Free && e.pid != 0));
    occupied
}

/// Returns `(slot, tid)` for every live or starting thread in thread group `pid` (used by seccomp `TSYNC`).
pub fn process_thread_slots(pid: u64) -> Vec<(u64, u64)> {
    let table = SCHEDULER_LOCK.lock();
    let mut out = Vec::new();
    for e in table.iter() {
        if e.pid == pid
            && !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie)
        {
            let tid = if e.tid != 0 { e.tid } else { e.pid };
            out.push((e.slot, tid));
        }
    }
    out
}

/// Returns the number of live threads in thread group `pid` (for `unshare(CLONE_NEWUSER)` checks).
pub fn process_thread_count(pid: u64) -> usize {
    let table = SCHEDULER_LOCK.lock();
    table
        .iter()
        .filter(|e| {
            e.pid == pid
                && !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie)
        })
        .count()
}
