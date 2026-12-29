#![forbid(unsafe_code)]

use alloc::string::String;
use alloc::sync::Arc;
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};
use ostd::mm::{
    active_cr3, create_process_vm_space, destroy_process_vm_space_token, master_kernel_cr3,
    master_kernel_vm_token, VmSpaceToken,
};
use ostd::sync::SpinLock;

use crate::capability::{CapabilityFlags, CAP_VALID_MASK};
use crate::handle::{HandleError, HandleId, HandleTable, Rights};
use crate::object::{KernelObject, Koid, ObjectType};
use crate::thread::{Thread, ThreadState};

const UNBOUND_SLOT: u64 = u64::MAX;

/// Execution lifecycle state of a FipSOs user process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessState {
    /// Process object created and ELF segments loaded, not yet entered Ring 3.
    Created,
    /// Actively executing instructions in Ring 3 (`CPL=3`).
    RunningRing3,
    /// Blocked in Ring 0 waiting on a synchronous I/O or IPC syscall.
    BlockedOnSyscall,
    /// Terminated cleanly via `sys_exit(code)`.
    Exited(i32),
}

impl fmt::Display for ProcessState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Created => f.write_str("Created"),
            Self::RunningRing3 => f.write_str("RunningRing3"),
            Self::BlockedOnSyscall => f.write_str("BlockedOnSyscall"),
            Self::Exited(code) => write!(f, "Exited({})", code),
        }
    }
}

/// Zircon-style capability-isolated Process container owning a private `HandleTable`
/// and a verified opaque `VmSpaceToken` (`PML4` root), released automatically on `Drop`.
pub struct Process {
    koid: Koid,
    name: String,
    entry_point: u64,
    slot: AtomicU64,
    vm_token: SpinLock<VmSpaceToken>,
    capabilities: AtomicU64,
    state: SpinLock<ProcessState>,
    handle_table: SpinLock<HandleTable>,
}

impl Process {
    /// Creates a new isolated Ring 3 `Process` kernel object owning a verified `VmSpaceToken`.
    /// Returns `Err` cleanly on OOM instead of panicking.
    pub fn new(name: &str, entry_point: u64) -> Result<Arc<Self>, &'static str> {
        let vm_token = create_process_vm_space()?;
        Ok(Arc::new(Self {
            koid: Koid::allocate(),
            name: String::from(name),
            entry_point,
            slot: AtomicU64::new(UNBOUND_SLOT),
            vm_token: SpinLock::new(vm_token),
            capabilities: AtomicU64::new(CAP_VALID_MASK),
            state: SpinLock::new(ProcessState::Created),
            handle_table: SpinLock::new(HandleTable::new()),
        }))
    }

    /// Creates a Ring 0 kernel daemon `Process` (`npu-telemetryd`) bound to `MASTER_KERNEL_PML4`.
    pub fn new_kernel(name: &str, entry_point: u64) -> Arc<Self> {
        Arc::new(Self {
            koid: Koid::allocate(),
            name: String::from(name),
            entry_point,
            slot: AtomicU64::new(UNBOUND_SLOT),
            vm_token: SpinLock::new(master_kernel_vm_token()),
            capabilities: AtomicU64::new(CAP_VALID_MASK),
            state: SpinLock::new(ProcessState::Created),
            handle_table: SpinLock::new(HandleTable::new()),
        })
    }

    /// Binds this `Process` object to a scheduler slot in `ostd::scheduler`.
    #[inline]
    /// Transfers VM teardown to the scheduler, including after slot reclamation.
    pub fn bind_slot(&self, slot: u64) {
        self.slot.store(slot, Ordering::Release);
    }

    /// Returns the bound `ostd::scheduler` slot, if any.
    #[inline]
    pub fn slot(&self) -> Option<u64> {
        let s = self.slot.load(Ordering::Acquire);
        (s != UNBOUND_SLOT).then_some(s)
    }

    /// Returns the human-readable name of this process.
    #[inline]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the Ring 3 virtual entry point (`RIP`) of this process.
    #[inline]
    pub fn entry_point(&self) -> u64 {
        self.entry_point
    }

    /// Returns the verified opaque `VmSpaceToken` dedicated to this process.
    #[inline]
    pub fn vm_token(&self) -> VmSpaceToken {
        *self.vm_token.lock()
    }

    /// Updates the verified `VmSpaceToken` owned by this process.
    #[inline]
    pub fn set_vm_token(&self, token: VmSpaceToken) {
        *self.vm_token.lock() = token;
    }

    /// Returns a read-only diagnostic view of the process's `PML4` physical address (`CR3`).
    #[inline]
    pub fn cr3_phys(&self) -> u64 {
        self.vm_token.lock().phys_addr()
    }

    /// Returns the current `ProcessState`.
    #[inline]
    pub fn state(&self) -> ProcessState {
        *self.state.lock()
    }

    /// Updates the current `ProcessState`.
    #[inline]
    pub fn set_state(&self, new_state: ProcessState) {
        *self.state.lock() = new_state;
    }

    /// Inserts a capability `KernelObject` with the given `Rights` into this process's `HandleTable`.
    pub fn try_insert_handle(
        &self,
        object: Arc<dyn KernelObject>,
        rights: Rights,
    ) -> Result<HandleId, HandleError> {
        self.handle_table.lock().try_insert(object, rights)
    }

    /// Verifies that `handle` exists in this process's `HandleTable` with `required_rights`
    /// and returns the referenced `Koid`.
    pub fn verify_handle(&self, handle: HandleId, required_rights: Rights) -> Result<Koid, HandleError> {
        let guard = self.handle_table.lock();
        let entry = guard.get(handle, required_rights)?;
        Ok(entry.koid())
    }

    /// Returns the number of capability handles owned by this process.
    pub fn handle_count(&self) -> usize {
        self.handle_table.lock().len()
    }

    /// Returns the current `CapabilityFlags` bitmask (synchronized with `ostd::scheduler` when bound).
    #[inline]
    pub fn capabilities(&self) -> CapabilityFlags {
        if let Some(slot) = self.slot() {
            let (live_mask, _) = ostd::scheduler::slot_capabilities(slot);
            return CapabilityFlags::from_raw(live_mask);
        }
        CapabilityFlags::from_raw(self.capabilities.load(Ordering::Acquire))
    }

    /// Irreversibly narrows the process's `CapabilityFlags` bitmask and synchronizes `ostd::scheduler`.
    pub fn narrow_capabilities(&self, mask: u64) -> CapabilityFlags {
        let clamped = mask & CAP_VALID_MASK;
        let previous = self.capabilities.fetch_and(clamped, Ordering::AcqRel);
        if let Some(slot) = self.slot() {
            let (live, _) = ostd::scheduler::narrow_slot_capabilities(slot, clamped, 0);
            self.capabilities.store(live & CAP_VALID_MASK, Ordering::Release);
            return CapabilityFlags::from_raw(live);
        }
        CapabilityFlags::from_raw(previous).narrow(clamped)
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if self.slot().is_some() {
            return;
        }
        let token = *self.vm_token.lock();
        let phys = token.phys_addr();
        if phys != 0
            && phys != master_kernel_cr3()
            && phys != active_cr3()
            && !ostd::scheduler::is_vm_space_referenced(token)
        {
            let _ = destroy_process_vm_space_token(token);
        }
    }
}

impl fmt::Debug for Process {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Process")
            .field("koid", &self.koid)
            .field("name", &self.name)
            .field("slot", &self.slot())
            .field("entry_point", &self.entry_point)
            .field("cr3_phys", &self.cr3_phys())
            .field("state", &self.state())
            .field("handles", &self.handle_count())
            .finish()
    }
}

impl KernelObject for Process {
    fn koid(&self) -> Koid {
        self.koid
    }

    fn object_type(&self) -> ObjectType {
        ObjectType::Process
    }

    fn as_process(&self) -> Option<&Process> {
        Some(self)
    }
}

/// Unified scheduler facade delegating directly to `ostd::scheduler` (single source of truth,
/// zero duplicate `SCHEDULER_REGISTRY` state).
pub struct SchedulerRegistry;

impl SchedulerRegistry {
    /// Registers the initial primary Ring 3 process (`shell_proc`) and thread (`shell_thread`)
    /// directly in `ostd::scheduler`.
    pub fn register_primary_process(shell_proc: Arc<Process>, shell_thread: Arc<Thread>) {
        shell_proc.bind_slot(ostd::scheduler::SLOT_SHELL);
        shell_thread.bind_slot(ostd::scheduler::SLOT_SHELL);
        shell_proc.set_state(ProcessState::RunningRing3);
        shell_thread.set_state(ThreadState::Running);

        ostd::scheduler::init_slots(
            shell_proc.koid().raw(),
            shell_thread.koid().raw(),
            0, 0, 0, 0, 0, 0, 0, 0,
        );
        ostd::scheduler::set_slot_vm_space(ostd::scheduler::SLOT_SHELL, shell_proc.vm_token());
        ostd::scheduler::set_slot_name(ostd::scheduler::SLOT_SHELL, shell_proc.name());
    }

    fn preferred_exec_slot(path: &str) -> u64 {
        if path.contains("desktop_ui") || path.ends_with("/gui") || path.ends_with("/desktop") {
            ostd::scheduler::SLOT_DESKTOP_UI
        } else {
            ostd::scheduler::SLOT_CHILD_RUST
        }
    }

    /// Allocates a fresh verified `VmSpaceToken` and reserves a dynamic execution slot in `ostd::scheduler`.
    pub fn prepare_child_vm_space(path: &str) -> Result<VmSpaceToken, &'static str> {
        let preferred_slot = Self::preferred_exec_slot(path);
        let token = create_process_vm_space()?;
        let Some(assigned_slot) = ostd::scheduler::acquire_exec_slot(preferred_slot, token) else {
            let _ = destroy_process_vm_space_token(token);
            return Err("No hay slots de ejecucion libres en ostd::scheduler");
        };
        ostd::scheduler::set_slot_vm_space(assigned_slot, token);
        Ok(token)
    }

    /// Releases a reserved execution slot and clears its VM space if `sys_execve` fails after allocation.
    pub fn abort_child_vm_space(path: &str, freed_token: VmSpaceToken) {
        let preferred_slot = Self::preferred_exec_slot(path);
        let slot = ostd::scheduler::slot_for_vm_space(freed_token).unwrap_or(preferred_slot);
        ostd::scheduler::abort_exec_slot(freed_token);
        ostd::scheduler::set_slot_vm_space(slot, VmSpaceToken::null());
    }

    /// Transitions the foreground child execution slot to `Running` directly in `ostd::scheduler`.
    pub fn begin_child_exec(path: &str, entry_rip: u64, user_rsp: u64) -> (Koid, Koid) {
        let preferred_slot = Self::preferred_exec_slot(path);
        let target_slot = ostd::scheduler::slot_for_vm_space(ostd::mm::active_vm_space_token())
            .unwrap_or(preferred_slot);
        let child_pid = Koid::allocate();
        let child_tid = Koid::allocate();
        ostd::scheduler::sync_slot_identity(target_slot, child_pid.raw(), path);
        ostd::scheduler::on_enter_child(
            target_slot,
            child_pid.raw(),
            child_tid.raw(),
            entry_rip,
            user_rsp,
        );
        (child_pid, child_tid)
    }

    /// Finalizes a foreground child execution and restores its stacked parent in `ostd::scheduler`.
    pub fn finish_child_exec(_exit_code: i32, exit_rip: u64, wait_status: i32) {
        // on_exit_child clears the VM under SCHEDULER_LOCK. Its returned index
        // may already belong to a different process by the time we get here.
        ostd::scheduler::on_exit_child(exit_rip, wait_status);
    }

    /// Prints the live `[Scheduler::ps]` table directly from `ostd::scheduler::occupied_slots_snapshot()`.
    pub fn print_ps_table() -> usize {
        let snap = ostd::scheduler::snapshot();
        ostd::early_println!(
            "[Scheduler::ps] Round-Robin IRQ0 + switch.s ASM (Quantum={}t | ActiveCR3={:#x} | IRQ0={} | Preemp={} | Yields={}):",
            ostd::scheduler::QUANTUM_TICKS,
            snap.active_cr3,
            snap.total_irq0_ticks,
            snap.total_preemptions,
            snap.total_voluntary_yields
        );
        ostd::fb_println!(
            "[Scheduler::ps] Round-Robin IRQ0 + switch.s (ActiveCR3={:#x} | IRQ0={} | Preemp={} | Yields={}):",
            snap.active_cr3,
            snap.total_irq0_ticks,
            snap.total_preemptions,
            snap.total_voluntary_yields
        );

        let occupied = ostd::scheduler::occupied_slots_snapshot();
        for s in &occupied {
            let (ticks, switches, rip, rsp, cr3) = match s.slot {
                ostd::scheduler::SLOT_SHELL => (
                    snap.shell_ticks, snap.shell_switches, snap.shell_rip, snap.shell_rsp, snap.shell_cr3,
                ),
                ostd::scheduler::SLOT_DAEMON => (
                    snap.daemon_ticks, snap.daemon_switches, snap.daemon_rip, snap.daemon_rsp, snap.daemon_cr3,
                ),
                ostd::scheduler::SLOT_DESKTOP_UI => (
                    snap.desktop_ui_ticks, snap.desktop_ui_switches, snap.desktop_ui_rip, snap.desktop_ui_rsp, snap.desktop_ui_cr3,
                ),
                ostd::scheduler::SLOT_CHILD_RUST => (
                    snap.child_rust_ticks, snap.child_rust_switches, snap.child_rust_rip, snap.child_rust_rsp, snap.child_rust_cr3,
                ),
                ostd::scheduler::SLOT_CHILD_CPP => (
                    snap.child_cpp_ticks, snap.child_cpp_switches, snap.child_cpp_rip, snap.child_cpp_rsp, snap.child_cpp_cr3,
                ),
                ostd::scheduler::SLOT_BG_DOWNLOADER => (
                    snap.bg_downloader_ticks, snap.bg_downloader_switches, s.rip, s.rsp, s.cr3_phys,
                ),
                _ => (ostd::scheduler::slot_live_ticks(s.slot).max(s.ticks), s.switches, s.rip, s.rsp, s.cr3_phys),
            };
            ostd::early_println!(
                "  SLOT={:<3} | PID={:<6} | PPID={:<6} | {:<18} | {:?} | CR3={:#010x} | RIP={:#018x} | RSP={:#x} | Ticks={:>4} | Sw={:>3}",
                s.slot, s.pid, s.ppid, s.name_str(), s.state, cr3, rip, rsp, ticks, switches
            );
            ostd::fb_println!(
                "  SLOT={:<3} | PID={:<6} | {:<16} | {:?} | CR3={:#x} | Ticks={} | Sw={}",
                s.slot, s.pid, s.name_str(), s.state, cr3, ticks, switches
            );
        }

        occupied.len()
    }

    /// Terminates or signals a process by PID or scheduler slot using `ostd::scheduler::kill_task`.
    pub fn kill_process(pid: u64, sig: u64) -> Result<u64, i64> {
        ostd::scheduler::kill_task(pid, sig)
    }

    /// Spawns or reactivates the background downloader task (`SLOT_BG_DOWNLOADER`) in `ostd::scheduler`.
    pub fn spawn_background_task(_name: &str) -> (u64, u64) {
        ostd::scheduler::spawn_background_downloader()
    }
}
