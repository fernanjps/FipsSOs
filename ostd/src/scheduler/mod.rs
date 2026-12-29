//! Lock-Free Preemptive Round-Robin Scheduler & Real ASM Context Switcher (`ostd::scheduler`).
//!
//! Connected directly to `ostd/src/arch/x86_64/switch.s` (`__fipsos_context_switch`),
//! the hardware PIT/APIC Timer Interrupt (`IRQ0`, Vector `0x20`), and `sys_sched_yield` (`24`).
//! `npu-telemetryd` executes on its own dedicated 16 KiB hardware stack (`DAEMON_STACK`),
//! switching CPU context in pure x86_64 assembly against the active thread.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::arch::sigframe::IrqTrapFrame;

core::arch::global_asm!(include_str!("../arch/x86_64/switch.s"));

extern "C" {
    pub(crate) fn __fipsos_context_switch(prev_rsp: *mut u64, next_rsp: u64);
}

pub mod daemon;
mod futex_hash;
pub mod futex;
pub mod preempt;
pub mod reap;
pub(crate) mod sig_ext;
pub mod signals;
mod sleep;
pub(crate) use sleep::{
    bump_io_wake_epoch as bump_io_wake_epoch_irq_safe, park as park_sleep,
};
pub use sleep::{
    enter_temp_sigmask, has_pending_caught_signal, io_wake_epoch, reset_sigactions_for_exec,
    restore_temp_sigmask, take_poll_deadline, wake_io_waiters, write_select_timeval, Sleep,
    SleepKind,
};
pub use slots::occupied_slots_snapshot;
mod slot_bits;
pub mod slots;
pub(crate) mod terminal_exit;
pub use terminal_exit::{register_terminal_exit_hooks, TerminalExitHooks};
pub(crate) use terminal_exit::finish_foreground_exit;
mod idle_mask;
pub mod smp_idle;
pub mod telemetry;

pub use daemon::*;
pub use futex::*;
pub use preempt::*;
pub use signals::*;
pub use slots::*;
pub use smp_idle::*;
pub use telemetry::*;

/// Round-Robin scheduling quantum in `IRQ0` ticks (`10` ticks @ 100 Hz = `100 ms`).
pub const QUANTUM_TICKS: u64 = 10;

pub(crate) static ACTIVE_SLOT: AtomicU64 = AtomicU64::new(SLOT_SHELL);
static PARENT_SLOT_STACK: [AtomicU64; 16] = [const { AtomicU64::new(SLOT_SHELL) }; 16];
static PARENT_SLOT_DEPTH: AtomicU64 = AtomicU64::new(0);

pub(crate) static SHELL_PID: AtomicU64 = AtomicU64::new(1033);
pub(crate) static SHELL_TID: AtomicU64 = AtomicU64::new(1034);
pub(crate) static SHELL_TICKS: AtomicU64 = AtomicU64::new(1);
pub(crate) static SHELL_SWITCHES: AtomicU64 = AtomicU64::new(1);
pub(crate) static SHELL_RIP: AtomicU64 = AtomicU64::new(0x0040_0000);
pub(crate) static SHELL_RSP: AtomicU64 = AtomicU64::new(0x0080_3FF0);
pub(crate) static SHELL_CR3: AtomicU64 = AtomicU64::new(0);

pub(crate) static DAEMON_PID: AtomicU64 = AtomicU64::new(1035);
pub(crate) static DAEMON_TID: AtomicU64 = AtomicU64::new(1036);
pub(crate) static DAEMON_TICKS: AtomicU64 = AtomicU64::new(1);
pub(crate) static DAEMON_SWITCHES: AtomicU64 = AtomicU64::new(1);
pub(crate) static DAEMON_RIP: AtomicU64 = AtomicU64::new(0);
pub(crate) static DAEMON_RSP: AtomicU64 = AtomicU64::new(0);
pub(crate) static DAEMON_CR3: AtomicU64 = AtomicU64::new(0);

pub(crate) static CHILD_RUST_PID: AtomicU64 = AtomicU64::new(1037);
pub(crate) static CHILD_RUST_TID: AtomicU64 = AtomicU64::new(1038);
pub(crate) static CHILD_RUST_TICKS: AtomicU64 = AtomicU64::new(0);
pub(crate) static CHILD_RUST_SWITCHES: AtomicU64 = AtomicU64::new(0);
pub(crate) static CHILD_RUST_RIP: AtomicU64 = AtomicU64::new(0x0040_0000);
pub(crate) static CHILD_RUST_RSP: AtomicU64 = AtomicU64::new(0x0080_3FF8);
pub(crate) static CHILD_RUST_CR3: AtomicU64 = AtomicU64::new(0);

pub(crate) static CHILD_CPP_PID: AtomicU64 = AtomicU64::new(1039);
pub(crate) static CHILD_CPP_TID: AtomicU64 = AtomicU64::new(1040);
pub(crate) static CHILD_CPP_TICKS: AtomicU64 = AtomicU64::new(0);
pub(crate) static CHILD_CPP_SWITCHES: AtomicU64 = AtomicU64::new(0);
pub(crate) static CHILD_CPP_RIP: AtomicU64 = AtomicU64::new(0x0040_0000);
pub(crate) static CHILD_CPP_RSP: AtomicU64 = AtomicU64::new(0x0080_3FF8);
pub(crate) static CHILD_CPP_CR3: AtomicU64 = AtomicU64::new(0);

pub(crate) static DESKTOP_UI_PID: AtomicU64 = AtomicU64::new(1041);
pub(crate) static DESKTOP_UI_TID: AtomicU64 = AtomicU64::new(1042);
pub(crate) static DESKTOP_UI_TICKS: AtomicU64 = AtomicU64::new(0);
pub(crate) static DESKTOP_UI_SWITCHES: AtomicU64 = AtomicU64::new(0);
pub(crate) static DESKTOP_UI_RIP: AtomicU64 = AtomicU64::new(0x0040_0000);
pub(crate) static DESKTOP_UI_RSP: AtomicU64 = AtomicU64::new(0x0080_3FF8);
pub(crate) static DESKTOP_UI_CR3: AtomicU64 = AtomicU64::new(0);

pub(crate) static DAEMON_ACTIVE: AtomicBool = AtomicBool::new(true);
pub(crate) static BG_DOWNLOADER_ACTIVE: AtomicBool = AtomicBool::new(false);
pub(crate) static BG_DOWNLOADER_PID: AtomicU64 = AtomicU64::new(1051);
pub(crate) static BG_DOWNLOADER_TID: AtomicU64 = AtomicU64::new(1052);
pub(crate) static BG_DOWNLOADER_TICKS: AtomicU64 = AtomicU64::new(0);
pub(crate) static BG_DOWNLOADER_SWITCHES: AtomicU64 = AtomicU64::new(0);
pub(crate) static BG_HTTPD_ACTIVE: AtomicBool = AtomicBool::new(false);
pub(crate) static BG_HTTPD_PID: AtomicU64 = AtomicU64::new(0);
pub(crate) static BG_HTTPD_PORT: AtomicU64 = AtomicU64::new(8080);

/// Registers or updates the active background HTTP daemon PID and listening port.
pub fn register_bg_httpd(pid: u64, port: u16) {
    BG_HTTPD_PID.store(pid, Ordering::Release);
    BG_HTTPD_PORT.store(port as u64, Ordering::Release);
    BG_HTTPD_ACTIVE.store(true, Ordering::Release);
}

/// Clears the active background HTTP daemon registration cleanly.
pub fn unregister_bg_httpd() {
    BG_HTTPD_ACTIVE.store(false, Ordering::Release);
    BG_HTTPD_PID.store(0, Ordering::Release);
}

/// Returns `(active, pid, port)` for the background HTTP daemon.
pub fn bg_httpd_status() -> (bool, u64, u16) {
    (
        BG_HTTPD_ACTIVE.load(Ordering::Acquire),
        BG_HTTPD_PID.load(Ordering::Acquire),
        BG_HTTPD_PORT.load(Ordering::Acquire) as u16,
    )
}

pub(crate) static RING3_TICKS: AtomicU64 = AtomicU64::new(0);
pub(crate) static TOTAL_PREEMPTIONS: AtomicU64 = AtomicU64::new(0);
pub(crate) static TOTAL_VOLUNTARY_YIELDS: AtomicU64 = AtomicU64::new(0);


#[derive(Debug, Clone, Copy)]
pub struct SchedulerSnapshot {
    pub total_irq0_ticks: u64,
    pub ring3_ticks: u64,
    pub total_preemptions: u64,
    pub total_voluntary_yields: u64,
    pub active_slot: u64,
    pub active_pid: u64,
    pub active_tid: u64,
    pub active_cr3: u64,
    pub shell_ticks: u64,
    pub shell_switches: u64,
    pub shell_rip: u64,
    pub shell_rsp: u64,
    pub shell_cr3: u64,
    pub daemon_ticks: u64,
    pub daemon_switches: u64,
    pub daemon_rip: u64,
    pub daemon_rsp: u64,
    pub daemon_cr3: u64,
    pub child_rust_ticks: u64,
    pub child_rust_switches: u64,
    pub child_rust_rip: u64,
    pub child_rust_rsp: u64,
    pub child_rust_cr3: u64,
    pub child_cpp_ticks: u64,
    pub child_cpp_switches: u64,
    pub child_cpp_rip: u64,
    pub child_cpp_rsp: u64,
    pub child_cpp_cr3: u64,
    pub desktop_ui_ticks: u64,
    pub desktop_ui_switches: u64,
    pub desktop_ui_rip: u64,
    pub desktop_ui_rsp: u64,
    pub desktop_ui_cr3: u64,
    pub daemon_active: bool,
    pub bg_downloader_active: bool,
    pub bg_downloader_ticks: u64,
    pub bg_downloader_switches: u64,
    pub bg_downloader_pid: u64,
}

/// Checks for peers before committing an exclusive exec.
pub fn exec_resources_shared(slot: u64, vm: crate::mm::VmSpaceToken) -> bool {
    let owner = slot_fd_owner(slot);
    owner != slot || SCHEDULER_LOCK.lock().iter().any(|entry|
        entry.slot != slot && !matches!(entry.state, TaskSlotState::Free | TaskSlotState::Exited)
            && (entry.cr3_phys == vm.phys_addr() || slot_fd_owner(entry.slot) == owner))
}

pub fn set_slot_vm_space(slot: u64, vm: crate::mm::VmSpaceToken) {
    let cr3_phys = if vm == crate::mm::VmSpaceToken::null() {
        0
    } else if let Some(root) = vm.registered_phys() {
        root
    } else {
        return;
    };
    match slot {
        SLOT_SHELL => SHELL_CR3.store(cr3_phys, Ordering::Release),
        SLOT_DAEMON => DAEMON_CR3.store(cr3_phys, Ordering::Release),
        SLOT_CHILD_RUST => CHILD_RUST_CR3.store(cr3_phys, Ordering::Release),
        SLOT_CHILD_CPP => CHILD_CPP_CR3.store(cr3_phys, Ordering::Release),
        SLOT_DESKTOP_UI => DESKTOP_UI_CR3.store(cr3_phys, Ordering::Release),
        _ => {}
    }
    if let Some(entry) = SCHEDULER_LOCK.lock().iter_mut().find(|e| e.slot == slot) {
        entry.cr3_phys = cr3_phys;
    }
}

fn update_legacy_slot_stats(
    slot: u64,
    rip: Option<u64>,
    rsp: Option<u64>,
    tick: bool,
    switch: bool,
) -> (u64, u64) {
    let (tid_a, ticks_a, sw_a, rip_a, rsp_a) = match slot {
        SLOT_DESKTOP_UI => (&DESKTOP_UI_TID, &DESKTOP_UI_TICKS, &DESKTOP_UI_SWITCHES, &DESKTOP_UI_RIP, &DESKTOP_UI_RSP),
        SLOT_CHILD_CPP => (&CHILD_CPP_TID, &CHILD_CPP_TICKS, &CHILD_CPP_SWITCHES, &CHILD_CPP_RIP, &CHILD_CPP_RSP),
        SLOT_CHILD_RUST => (&CHILD_RUST_TID, &CHILD_RUST_TICKS, &CHILD_RUST_SWITCHES, &CHILD_RUST_RIP, &CHILD_RUST_RSP),
        SLOT_SHELL => (&SHELL_TID, &SHELL_TICKS, &SHELL_SWITCHES, &SHELL_RIP, &SHELL_RSP),
        _ => return (0, 0),
    };
    if let Some(r) = rip {
        rip_a.store(r, Ordering::Relaxed);
    }
    if let Some(s) = rsp {
        rsp_a.store(s, Ordering::Relaxed);
    }
    if tick {
        ticks_a.fetch_add(1, Ordering::Relaxed);
    }
    let sw = if switch {
        sw_a.fetch_add(1, Ordering::Relaxed) + 1
    } else {
        sw_a.load(Ordering::Relaxed)
    };
    (tid_a.load(Ordering::Relaxed), sw)
}

/// Invoked on every hardware BSP `IRQ0` Timer Interrupt (`Vector 0x20`).
/// Returns `true` if safe post-ISR user-return handling (`__rust_finish_return_to_user`) is required.
pub(crate) fn on_bsp_timer_tick(tf: &mut IrqTrapFrame, fpu: &mut crate::arch::fpu::FpuState, total_ticks: u64) -> bool {
    CPU_CONTROLS[0].irq_ticks.fetch_add(1, Ordering::Relaxed);
    if BSP_IDLE_HLT.load(Ordering::Relaxed) {
        CPU_CONTROLS[0].idle_ticks.fetch_add(1, Ordering::Relaxed);
    } else {
        CPU_CONTROLS[0].compute_ticks.fetch_add(1, Ordering::Relaxed);
    }
    CPU_CONTROLS[0].total_switches.store(TOTAL_PREEMPTIONS.load(Ordering::Relaxed), Ordering::Relaxed);

    let is_ring3 = (tf.cs & 0b11) == 3;
    let current_slot = active_slot_on(0);
    telemetry::bump_slot_tick(current_slot);

    if is_ring3 {
        RING3_TICKS.fetch_add(1, Ordering::Relaxed);
        update_legacy_slot_stats(current_slot, Some(tf.rip), Some(tf.rsp), true, false);
    } else if (total_ticks & 1) == 0 {
        update_legacy_slot_stats(current_slot, None, None, true, false);
    }

    if BG_DOWNLOADER_ACTIVE.load(Ordering::Relaxed) {
        BG_DOWNLOADER_TICKS.fetch_add(1, Ordering::Relaxed);
    }

    if total_ticks > 0 && (total_ticks % QUANTUM_TICKS) == 0 {
        TOTAL_PREEMPTIONS.fetch_add(1, Ordering::Relaxed);
        let stat_slot = match current_slot {
            SLOT_DESKTOP_UI | SLOT_CHILD_CPP | SLOT_CHILD_RUST => current_slot,
            _ => SLOT_SHELL,
        };
        update_legacy_slot_stats(stat_slot, None, None, false, true);
    }

    futex::wake_expired_waiters(total_ticks);

    if is_ring3 {
        let (_, needs_user_exit) = preempt::on_timer_preempt_ring3(0, tf, fpu);
        needs_user_exit
    } else {
        false
    }
}

/// Dispatches hardware AP LAPIC timer interrupt (`Vector 0x40`) into the SMP preemptive scheduler.
pub(crate) fn on_ap_timer_tick(lapic_id: u32, tf: &mut IrqTrapFrame, fpu: &mut crate::arch::fpu::FpuState) -> bool {
    smp_idle::on_ap_timer_irq(lapic_id, tf, fpu)
}

/// Switches foreground slot upon `sys_execve`, pushing the caller's slot onto `PARENT_SLOT_STACK`.
pub fn on_enter_child(slot: u64, child_pid: u64, child_tid: u64, entry_rip: u64, user_rsp: u64) {
    let parent_slot = active_slot();
    let depth = PARENT_SLOT_DEPTH.fetch_add(1, Ordering::AcqRel) as usize;
    if depth < PARENT_SLOT_STACK.len() {
        PARENT_SLOT_STACK[depth].store(parent_slot, Ordering::Release);
    }

    let (pid_a, tid_a) = match slot {
        SLOT_DESKTOP_UI => (&DESKTOP_UI_PID, &DESKTOP_UI_TID),
        SLOT_CHILD_CPP => (&CHILD_CPP_PID, &CHILD_CPP_TID),
        _ => (&CHILD_RUST_PID, &CHILD_RUST_TID),
    };
    pid_a.store(child_pid, Ordering::Release);
    tid_a.store(child_tid, Ordering::Release);
    update_legacy_slot_stats(
        match slot { SLOT_DESKTOP_UI | SLOT_CHILD_CPP => slot, _ => SLOT_CHILD_RUST },
        Some(entry_rip),
        Some(user_rsp),
        true,
        true,
    );
    update_legacy_slot_stats(
        if parent_slot == SLOT_DESKTOP_UI { SLOT_DESKTOP_UI } else { SLOT_SHELL },
        None,
        None,
        false,
        true,
    );
    TOTAL_PREEMPTIONS.fetch_add(1, Ordering::Relaxed);
    let mut table = SCHEDULER_LOCK.lock();
    let (caps, restrictions) = table.iter().find(|e| e.slot == parent_slot && e.state != TaskSlotState::Free)
        .map_or((0, 0), |e| (e.cap_mask, e.sandbox_flags));
    if parent_slot != slot {
        if let Some(parent) = table.iter_mut().find(|e| e.slot == parent_slot) {
            if parent.state == TaskSlotState::Running {
                parent.state = TaskSlotState::Blocked;
                parent.is_running = false;
            }
        }
    }
    if let Some(entry) = table.get_mut(slot as usize) {
        entry.is_running = true;
        entry.state = TaskSlotState::Running;
        entry.pid = child_pid;
        DIAGNOSTIC_PIDS[slot as usize].store(child_pid, Ordering::Release);
        entry.tid = child_tid;
        entry.leader_slot = slot;
        entry.is_thread = false;
        entry.is_smp_task = false;
        entry.pinned_cpu = 0;
        entry.assigned_cpu = 0;
        entry.pending_signals = 0;
        entry.rt_repeats = [0; 33];
        entry.caught_sig_mask = 0;
        entry.ignored_sig_mask = 0;
        entry.alt_stack = SignalAltStack::disabled();
        signals::clear_slot_sig_actions(slot);
        entry.cap_mask = caps;
        entry.sandbox_flags = restrictions;
    }
    set_active_slot(slot);
}

/// Restores the active foreground slot to the stacked parent when a child calls `sys_exit`.
pub fn on_exit_child(exit_rip: u64, wait_status: i32) -> (u64, u64) {
    let resumed_parent = loop {
        let cur_depth = PARENT_SLOT_DEPTH.load(Ordering::Acquire);
        if cur_depth == 0 {
            break SLOT_SHELL;
        }
        let new_depth = cur_depth - 1;
        if PARENT_SLOT_DEPTH
            .compare_exchange_weak(cur_depth, new_depth, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let idx = (new_depth as usize).min(PARENT_SLOT_STACK.len() - 1);
            break PARENT_SLOT_STACK[idx].load(Ordering::Acquire);
        }
    };

    let prev_slot = active_slot();
    set_active_slot(resumed_parent);
    let legacy_exit = match prev_slot { SLOT_DESKTOP_UI | SLOT_CHILD_CPP => prev_slot, _ => SLOT_CHILD_RUST };
    update_legacy_slot_stats(legacy_exit, (exit_rip != 0).then_some(exit_rip), None, true, true);
    update_legacy_slot_stats(
        if resumed_parent == SLOT_DESKTOP_UI { SLOT_DESKTOP_UI } else { SLOT_SHELL },
        None,
        None,
        false,
        true,
    );

    let mut table = SCHEDULER_LOCK.lock();
    let mut pending_exit = terminal_exit::PendingTerminalExit::default();
    if prev_slot != resumed_parent {
        pending_exit = terminal_exit::plan_terminal_exit(&*table, prev_slot);
        match prev_slot {
            SLOT_DESKTOP_UI => DESKTOP_UI_CR3.store(0, Ordering::Release),
            SLOT_CHILD_CPP => CHILD_CPP_CR3.store(0, Ordering::Release),
            SLOT_CHILD_RUST => CHILD_RUST_CR3.store(0, Ordering::Release),
            _ => {}
        }
        if let Some(entry) = table.iter_mut().find(|e| e.slot == prev_slot) {
            entry.exit_code = entry.group_exit_status.unwrap_or(wait_status);
            reset_slot_to_free(entry);
        }
    }
    if let Some(entry) = table.iter_mut().find(|e| e.slot == resumed_parent) {
        entry.is_running = true;
        entry.state = TaskSlotState::Running;
    }
    drop(table);
    let wake_io = terminal_exit::finish_terminal_exit(pending_exit);
    if wake_io {
        kick_one_idle_cpu();
    }
    (prev_slot, resumed_parent)
}

/// Returns the parent slot most recently saved on `PARENT_SLOT_STACK` (for `SpawnChild`).
pub fn stacked_parent_slot() -> u64 {
    let cur_depth = PARENT_SLOT_DEPTH.load(Ordering::Acquire);
    if cur_depth > 0 {
        let idx = ((cur_depth - 1) as usize).min(PARENT_SLOT_STACK.len() - 1);
        PARENT_SLOT_STACK[idx].load(Ordering::Acquire)
    } else {
        SLOT_SHELL
    }
}

/// Handles a cooperative kernel/Ring 3 yield via `switch_to_daemon_once`.
pub fn on_sys_sched_yield(user_rip: u64, user_rsp: u64) -> (u64, u64) {
    TOTAL_VOLUNTARY_YIELDS.fetch_add(1, Ordering::Relaxed);
    switch_to_daemon_once();
    let current_slot = active_slot();
    let stat_slot = match current_slot {
        SLOT_DESKTOP_UI | SLOT_CHILD_CPP | SLOT_CHILD_RUST => current_slot,
        _ => SLOT_SHELL,
    };
    update_legacy_slot_stats(stat_slot, Some(user_rip), Some(user_rsp), true, true)
}

/// Records the most recent user `RIP` and `RSP` of the calling thread on any syscall entry.
pub fn record_syscall_frame(user_rip: u64, user_rsp: u64) {
    update_legacy_slot_stats(active_slot(), Some(user_rip), Some(user_rsp), false, false);
}

/// Returns `(active_pid_koid, active_tid_koid)` for `sys_getpid` (`39`) and `sys_gettid` (`186`).
pub fn active_pid_and_tid() -> (u64, u64) {
    let slot = active_slot();
    match slot {
        SLOT_SHELL => (
            SHELL_PID.load(Ordering::Relaxed),
            SHELL_TID.load(Ordering::Relaxed),
        ),
        SLOT_DAEMON => (
            DAEMON_PID.load(Ordering::Relaxed),
            DAEMON_TID.load(Ordering::Relaxed),
        ),
        SLOT_BG_DOWNLOADER => (
            BG_DOWNLOADER_PID.load(Ordering::Relaxed),
            BG_DOWNLOADER_TID.load(Ordering::Relaxed),
        ),
        other => {
            let table = SCHEDULER_LOCK.lock();
            if let Some(entry) = table.iter().find(|e| e.slot == other && e.pid != 0) {
                let tid = if entry.tid != 0 { entry.tid } else { entry.pid };
                return (entry.pid, tid);
            }
            drop(table);
            match other {
                SLOT_DESKTOP_UI => (
                    DESKTOP_UI_PID.load(Ordering::Relaxed),
                    DESKTOP_UI_TID.load(Ordering::Relaxed),
                ),
                SLOT_CHILD_CPP => (
                    CHILD_CPP_PID.load(Ordering::Relaxed),
                    CHILD_CPP_TID.load(Ordering::Relaxed),
                ),
                SLOT_CHILD_RUST => (
                    CHILD_RUST_PID.load(Ordering::Relaxed),
                    CHILD_RUST_TID.load(Ordering::Relaxed),
                ),
                _ => (SHELL_PID.load(Ordering::Relaxed), SHELL_TID.load(Ordering::Relaxed)),
            }
        }
    }
}

/// Returns the active scheduler slot assigned to logical CPU `cpu_id`.
#[inline]
pub fn active_slot_on(cpu_id: usize) -> u64 {
    CPU_CONTROLS[cpu_id.min(MAX_CPUS - 1)]
        .active_proc_slot
        .load(Ordering::Acquire)
}

/// Assigns the active scheduler slot for logical CPU `cpu_id`.
#[inline]
pub fn set_active_slot_on(cpu_id: usize, slot: u64) {
    let idx = cpu_id.min(MAX_CPUS - 1);
    CPU_CONTROLS[idx].active_proc_slot.store(slot, Ordering::Release);
    if idx == 0 {
        ACTIVE_SLOT.store(slot, Ordering::Release);
    }
}

/// Returns the scheduler slot currently active on the calling CPU core.
#[inline]
pub fn active_slot() -> u64 {
    active_slot_on(crate::arch::current_cpu_index())
}

/// Updates the scheduler slot currently active on the calling CPU core.
#[inline]
pub fn set_active_slot(slot: u64) {
    set_active_slot_on(crate::arch::current_cpu_index(), slot);
}

// Published under SCHEDULER_LOCK before a dynamic slot can run. An IRQ may
// interrupt that lock's owner, so even a diagnostic lookup must never wait.
static DIAGNOSTIC_PIDS: [AtomicU64; MAX_PROCESS_SLOTS] =
    [const { AtomicU64::new(0) }; MAX_PROCESS_SLOTS];

pub fn try_active_pid() -> Option<u64> {
    let slot = active_slot();
    let pid = match slot {
        SLOT_SHELL => SHELL_PID.load(Ordering::Acquire),
        SLOT_DAEMON => DAEMON_PID.load(Ordering::Acquire),
        SLOT_BG_DOWNLOADER => BG_DOWNLOADER_PID.load(Ordering::Acquire),
        _ => DIAGNOSTIC_PIDS.get(slot as usize)?.load(Ordering::Acquire),
    };
    (pid != 0).then_some(pid)
}

/// Returns the PID of the current process running on the calling CPU.
#[inline]
pub fn active_pid() -> u64 {
    let (pid, _) = active_pid_and_tid();
    pid
}

/// Returns the parent PID (`PPID`) of the active process.
pub fn get_active_ppid() -> u64 {
    let slot = active_slot();
    if slot == SLOT_SHELL {
        return 1;
    }
    let table = SCHEDULER_LOCK.lock();
    if let Some(entry) = table.iter().find(|e| e.slot == slot) {
        return entry.ppid.max(1);
    }
    1
}

/// Captures a consistent snapshot of all Round-Robin scheduler metrics and hardware `CR3` roots.
pub fn snapshot() -> SchedulerSnapshot {
    let (active_pid, active_tid) = active_pid_and_tid();
    SchedulerSnapshot {
        total_irq0_ticks: crate::arch::idt::timer_ticks(),
        ring3_ticks: RING3_TICKS.load(Ordering::Relaxed),
        total_preemptions: TOTAL_PREEMPTIONS.load(Ordering::Relaxed),
        total_voluntary_yields: TOTAL_VOLUNTARY_YIELDS.load(Ordering::Relaxed),
        active_slot: active_slot(),
        active_pid,
        active_tid,
        active_cr3: crate::mm::active_cr3(),
        shell_ticks: SHELL_TICKS.load(Ordering::Relaxed),
        shell_switches: SHELL_SWITCHES.load(Ordering::Relaxed),
        shell_rip: SHELL_RIP.load(Ordering::Relaxed),
        shell_rsp: SHELL_RSP.load(Ordering::Relaxed),
        shell_cr3: SHELL_CR3.load(Ordering::Relaxed),
        daemon_ticks: DAEMON_TICKS.load(Ordering::Relaxed),
        daemon_switches: DAEMON_SWITCHES.load(Ordering::Relaxed),
        daemon_rip: DAEMON_RIP.load(Ordering::Relaxed),
        daemon_rsp: DAEMON_RSP.load(Ordering::Relaxed),
        daemon_cr3: DAEMON_CR3.load(Ordering::Relaxed),
        child_rust_ticks: CHILD_RUST_TICKS.load(Ordering::Relaxed),
        child_rust_switches: CHILD_RUST_SWITCHES.load(Ordering::Relaxed),
        child_rust_rip: CHILD_RUST_RIP.load(Ordering::Relaxed),
        child_rust_rsp: CHILD_RUST_RSP.load(Ordering::Relaxed),
        child_rust_cr3: CHILD_RUST_CR3.load(Ordering::Relaxed),
        child_cpp_ticks: CHILD_CPP_TICKS.load(Ordering::Relaxed),
        child_cpp_switches: CHILD_CPP_SWITCHES.load(Ordering::Relaxed),
        child_cpp_rip: CHILD_CPP_RIP.load(Ordering::Relaxed),
        child_cpp_rsp: CHILD_CPP_RSP.load(Ordering::Relaxed),
        child_cpp_cr3: CHILD_CPP_CR3.load(Ordering::Relaxed),
        desktop_ui_ticks: DESKTOP_UI_TICKS.load(Ordering::Relaxed),
        desktop_ui_switches: DESKTOP_UI_SWITCHES.load(Ordering::Relaxed),
        desktop_ui_rip: DESKTOP_UI_RIP.load(Ordering::Relaxed),
        desktop_ui_rsp: DESKTOP_UI_RSP.load(Ordering::Relaxed),
        desktop_ui_cr3: DESKTOP_UI_CR3.load(Ordering::Relaxed),
        daemon_active: DAEMON_ACTIVE.load(Ordering::Relaxed),
        bg_downloader_active: BG_DOWNLOADER_ACTIVE.load(Ordering::Relaxed),
        bg_downloader_ticks: BG_DOWNLOADER_TICKS.load(Ordering::Relaxed),
        bg_downloader_switches: BG_DOWNLOADER_SWITCHES.load(Ordering::Relaxed),
        bg_downloader_pid: BG_DOWNLOADER_PID.load(Ordering::Relaxed),
    }
}

