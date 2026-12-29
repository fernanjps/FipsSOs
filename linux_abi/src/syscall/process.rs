#![forbid(unsafe_code)]

use ostd::arch::syscall::{write_user_bytes, SyscallAction, TrapFrame};
use ostd::mm::{active_vm_space_token, destroy_process_vm_space_token, switch_to_vm_space};

use crate::vfs::clone_process_fds;

const CLONE_VM: u64 = 0x0000_0100;
const CLONE_FS: u64 = 0x0000_0200;
const CLONE_FILES: u64 = 0x0000_0400;
const CLONE_SIGHAND: u64 = 0x0000_0800;
const CLONE_VFORK: u64 = 0x0000_4000;
const CLONE_THREAD: u64 = 0x0001_0000;
const CLONE_SETTLS: u64 = 0x0008_0000;
const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
const CLONE_CHILD_SETTID: u64 = 0x0100_0000;

/// Unsupported Linux namespace clone flags (`CLONE_NEWTIME`) — must explicitly return `-EINVAL`.
const CLONE_UNSUPPORTED_NS_MASK: u64 = 0x0000_0080; // CLONE_NEWTIME

fn spawn_async_cow_child(
    frame: &TrapFrame,
    newsp: u64,
    clear_child_tid: u64,
    parent_tidptr: u64,
    child_tidptr: u64,
    flags: u64,
    tls_opt: Option<u64>,
    vfork: bool,
) -> SyscallAction {
    let parent_cr3 = active_vm_space_token();
    let parent_slot = ostd::scheduler::active_slot();
    let (parent_pid, _) = ostd::scheduler::active_pid_and_tid();
    let vm = crate::vfs::page_cache::lock_vm_operations();
    // Enforce container memory cgroup quota on fork page-table overhead (CoW copies charged on fault).
    if let Err(e) = crate::container::check_and_reserve_cgroup_pages(4) {
        return SyscallAction::Continue(e as u64);
    }

    // Keep the copied MMIO mappings and the inherited capability mask from the same state.
    let usage = crate::container::RefreshVmOnDrop;
    let child_cr3 = match crate::vfs::page_cache::clone_vm_for_fork_locked(parent_cr3) {
        Ok(cr3) => cr3,
        Err(e) => {
            ostd::early_println!("[linux_abi::fork] Error al clonar espacio VM: {}", e);
            return SyscallAction::Continue((-12i64) as u64); // -ENOMEM
        }
    };
    let mut fpu = ostd::arch::fpu::FpuState::new();
    fpu.save();
    let parent_fs_base = ostd::arch::syscall::get_user_fs_base();

    let spawned = ostd::scheduler::spawn_smp_clone_task(
        ostd::scheduler::CloneTaskParams {
            parent_slot,
            parent_pid,
            vm_space: child_cr3,
            is_thread: false,
            share_files: false,
            vfork,
            clear_child_tid,
            newsp,
            tls_opt,
            parent_fs_base,
            parent_trap: *frame,
            parent_fpu: fpu,
        },
        |child_slot, child_tid| {
            let p_owner = ostd::scheduler::slot_fd_owner(parent_slot);
            clone_process_fds(p_owner, child_slot);
            super::musl_compat::clone_slot_umask(p_owner, child_slot);
            super::cap_sys::on_fork_slot(p_owner, child_slot);
            crate::seccomp::on_fork_slot(parent_slot, child_slot, flags, child_tid);
            super::gecko_compat::on_fork_slot_prctl(parent_slot, child_slot);
            crate::container::on_process_fork(crate::vfs::get_process_container_id(child_slot), child_tid);
            if (flags & CLONE_PARENT_SETTID) != 0 && parent_tidptr != 0 {
                let _ = write_user_bytes(parent_tidptr, &(child_tid as i32).to_le_bytes());
            }
            if (flags & CLONE_CHILD_SETTID) != 0 && child_tidptr != 0 {
                switch_to_vm_space(&child_cr3);
                let _ = write_user_bytes(child_tidptr, &(child_tid as i32).to_le_bytes());
                switch_to_vm_space(&parent_cr3);
            }
        },
    );
    drop(usage);
    drop(vm);
    let Some((child_slot, child_pid)) = spawned else {
        crate::vfs::page_cache::cleanup_process_mappings(child_cr3);
        let _ = destroy_process_vm_space_token(child_cr3);
        ostd::early_println!(
            "[linux_abi::fork] Tabla de procesos llena ({} slots)",
            ostd::scheduler::MAX_PROCESS_SLOTS
        );
        return SyscallAction::Continue((-11i64) as u64); // -EAGAIN
    };

    if super::SYSCALL_TRACE_VERBOSE {
        ostd::early_println!(
            "[linux_abi::fork] sys_fork() -> Nuevo proceso hijo PID={} (Slot={}) | CR3: {:#x} -> {:#x} | vfork={}",
            child_pid,
            child_slot,
            parent_cr3.phys_addr(),
            child_cr3.phys_addr(),
            vfork
        );
    }

    if vfork {
        SyscallAction::Sleep(ostd::scheduler::Sleep::vfork_wait(child_slot, child_pid))
    } else {
        SyscallAction::Continue(child_pid)
    }
}

/// Spawns a `CLONE_VM` task: either a thread (`CLONE_THREAD`) or a `musl` `posix_spawn()` /
/// `system()` / `popen()` `CLONE_VM | CLONE_VFORK` child sharing the parent's address space.
#[allow(clippy::too_many_arguments)]
fn spawn_shared_vm_task(
    frame: &TrapFrame,
    is_thread: bool,
    vfork: bool,
    share_files: bool,
    newsp: u64,
    clear_child_tid: u64,
    parent_tidptr: u64,
    child_tidptr: u64,
    flags: u64,
    tls_opt: Option<u64>,
) -> SyscallAction {
    let parent_cr3 = active_vm_space_token();
    let parent_slot = ostd::scheduler::active_slot();
    let (parent_pid, _) = ostd::scheduler::active_pid_and_tid();

    let mut fpu = ostd::arch::fpu::FpuState::new();
    fpu.save();
    let parent_fs_base = ostd::arch::syscall::get_user_fs_base();

    let Some((child_slot, child_tid)) = ostd::scheduler::spawn_smp_clone_task(
        ostd::scheduler::CloneTaskParams {
            parent_slot,
            parent_pid,
            vm_space: parent_cr3,
            is_thread,
            share_files,
            vfork,
            clear_child_tid,
            newsp,
            tls_opt,
            parent_fs_base,
            parent_trap: *frame,
            parent_fpu: fpu,
        },
        |child_slot, child_tid| {
            let p_owner = ostd::scheduler::slot_fd_owner(parent_slot);
            if !share_files {
                clone_process_fds(p_owner, child_slot);
                super::musl_compat::clone_slot_umask(p_owner, child_slot);
                super::cap_sys::on_fork_slot(p_owner, child_slot);
            } else {
                let pcid = crate::vfs::get_process_container_id(p_owner);
                crate::container_cgroup::set_slot_container_id(child_slot, pcid);
            }
            crate::seccomp::on_fork_slot(parent_slot, child_slot, flags, if is_thread { parent_pid } else { child_tid });
            super::gecko_compat::on_fork_slot_prctl(parent_slot, child_slot);
            crate::container::on_process_fork(
                crate::vfs::get_process_container_id(child_slot),
                child_tid,
            );
            if (flags & CLONE_PARENT_SETTID) != 0 && parent_tidptr != 0 {
                let _ = write_user_bytes(parent_tidptr, &(child_tid as i32).to_le_bytes());
            }
            if (flags & CLONE_CHILD_SETTID) != 0 && child_tidptr != 0 {
                let _ = write_user_bytes(child_tidptr, &(child_tid as i32).to_le_bytes());
            }
        },
    ) else {
        use core::sync::atomic::{AtomicU64, Ordering};
        static FULL_LOGS: AtomicU64 = AtomicU64::new(0);
        if FULL_LOGS.fetch_add(1, Ordering::Relaxed) < 16 {
            ostd::early_println!(
                "[linux_abi::clone] Tabla de procesos/hilos llena ({} slots, is_thread={}, pid={}) -> -EAGAIN",
                ostd::scheduler::MAX_PROCESS_SLOTS,
                is_thread,
                parent_pid
            );
        }
        return SyscallAction::Continue((-11i64) as u64); // -EAGAIN
    };

    if vfork {
        SyscallAction::Sleep(ostd::scheduler::Sleep::vfork_wait(child_slot, child_tid))
    } else {
        SyscallAction::Continue(child_tid)
    }
}

/// Linux `sys_fork` (syscall 57): duplicates the calling process via CoW into an asynchronous SMP task.
pub fn sys_fork(frame: &TrapFrame) -> SyscallAction {
    if let Err(e) = super::sandbox::check_spawn_sandbox() {
        return SyscallAction::Continue(e as u64);
    }
    super::fs::reclaim_dead_process_fds();
    spawn_async_cow_child(frame, 0, 0, 0, 0, 0, None, false)
}

/// Linux `sys_vfork` (syscall 58): creates a child process and cooperatively blocks the parent
/// until the child calls `execve` or `_exit`.
pub fn sys_vfork(frame: &TrapFrame) -> SyscallAction {
    if let Err(e) = super::sandbox::check_spawn_sandbox() {
        return SyscallAction::Continue(e as u64);
    }
    super::fs::reclaim_dead_process_fds();
    spawn_async_cow_child(frame, 0, 0, 0, 0, 0, None, true)
}

/// Linux `sys_clone` (syscall 56): supports shared-VM SMP threads (`CLONE_VM | CLONE_THREAD`),
/// `CLONE_VM | CLONE_VFORK` (`musl` `posix_spawn()`/`system()`/`popen()`), and CoW `fork`/`vfork`.
pub fn sys_clone(
    flags: u64,
    newsp: u64,
    parent_tidptr: u64,
    child_tidptr: u64,
    tls: u64,
    frame: &TrapFrame,
) -> SyscallAction {
    let _ = (CLONE_FS, CLONE_SIGHAND);

    if (flags & CLONE_UNSUPPORTED_NS_MASK) != 0 {
        return SyscallAction::Continue((-22i64) as u64); // -EINVAL: unsupported namespace
    }
    let has_newuser = (flags & crate::seccomp::ns::CLONE_NEWUSER) != 0;
    let has_newpid = (flags & crate::seccomp::ns::CLONE_NEWPID) != 0;
    let has_newns = (flags & crate::seccomp::ns::CLONE_NEWNS) != 0;
    if (has_newuser && (flags & (CLONE_THREAD | CLONE_VM | CLONE_SIGHAND | CLONE_FS)) != 0)
        || (has_newpid && (flags & CLONE_THREAD) != 0)
        || (has_newns && (flags & CLONE_FS) != 0)
    {
        return SyscallAction::Continue((-22i64) as u64); // -EINVAL
    }
    const NON_USER_NS: u64 =
        crate::seccomp::ns::CLONE_SUPPORTED_NS_MASK & !crate::seccomp::ns::CLONE_NEWUSER;
    if (flags & NON_USER_NS) != 0
        && !has_newuser
        && !crate::seccomp::ns::has_linux_cap(ostd::scheduler::active_slot(), crate::seccomp::policy::CAP_SYS_ADMIN)
    {
        crate::security_audit::record(crate::security_audit::Category::Isolation, "CLONE_NS", -1);
        return SyscallAction::Continue((-1i64) as u64); // -EPERM
    }
    if let Err(e) = super::sandbox::check_spawn_sandbox() {
        return SyscallAction::Continue(e as u64);
    }
    super::fs::reclaim_dead_process_fds();

    if !ostd::arch::x86_64::exec_stack::is_canonical_user_addr(newsp) {
        return SyscallAction::Continue((-22i64) as u64);
    }
    let tls_opt = if (flags & CLONE_SETTLS) != 0 {
        if !ostd::arch::x86_64::exec_stack::is_canonical_user_addr(tls) {
            return SyscallAction::Continue((-22i64) as u64); // -EINVAL
        }
        Some(tls)
    } else {
        None
    };

    let clear_tid = if (flags & CLONE_CHILD_CLEARTID) != 0 && child_tidptr != 0 {
        if !ostd::arch::x86_64::exec_stack::is_canonical_user_addr(child_tidptr) {
            return SyscallAction::Continue((-14i64) as u64); // -EFAULT
        }
        child_tidptr
    } else {
        0
    };

    let has_vm = (flags & CLONE_VM) != 0;
    let is_thread = has_vm && (flags & CLONE_THREAD) != 0;
    let is_vfork = (flags & CLONE_VFORK) != 0;
    let share_files = (flags & CLONE_FILES) != 0;

    if is_thread || (has_vm && is_vfork) {
        return spawn_shared_vm_task(
            frame,
            is_thread,
            is_vfork && !is_thread,
            share_files,
            newsp,
            clear_tid,
            parent_tidptr,
            child_tidptr,
            flags,
            tls_opt,
        );
    }

    spawn_async_cow_child(
        frame,
        newsp,
        clear_tid,
        parent_tidptr,
        child_tidptr,
        flags,
        tls_opt,
        is_vfork,
    )
}

/// Linux `sys_wait4` (syscall 61): cooperatively waits for child termination without blocking
/// the CPU, supports `WNOHANG`, fills zeroed `struct rusage` (144 B) when non-null, and recycles slots.
pub fn sys_wait4(target_pid: i64, status_addr: u64, options: u64, rusage_addr: u64) -> SyscallAction {
    const WNOHANG: u64 = 1;
    const SIZEOF_LINUX_RUSAGE: usize = 144;
    let parent_pid = ostd::scheduler::active_pid();
    let (sel_pid, sel_group) = if target_pid == -1 {
        (-1, None)
    } else if target_pid == 0 {
        (-1, Some(ostd::scheduler::get_active_pgid()))
    } else if target_pid < -1 {
        (-1, Some(target_pid.unsigned_abs()))
    } else {
        (target_pid, None)
    };

    // A bad output pointer must not consume a waitable child.
    if (status_addr != 0 && ostd::mm::validate_user_buffer(status_addr, 4, true).is_err())
        || (rusage_addr != 0 && ostd::mm::validate_user_buffer(rusage_addr, SIZEOF_LINUX_RUSAGE, true).is_err())
    {
        return SyscallAction::Continue((-14i64) as u64);
    }
    super::fs::reclaim_dead_process_fds();
    let epoch = ostd::scheduler::child_exit_epoch();
    match ostd::scheduler::wait_zombie_child(parent_pid, sel_pid, sel_group, false) {
        Ok((collected_pid, wait_status, _collected_slot, _residual_cr3)) => {
            super::fs::reclaim_dead_process_fds();
            if status_addr != 0 && write_user_bytes(status_addr, &wait_status.to_le_bytes()).is_err() {
                return SyscallAction::Continue((-14i64) as u64); // -EFAULT
            }
            if rusage_addr != 0 {
                let zero_ru = [0u8; SIZEOF_LINUX_RUSAGE];
                if write_user_bytes(rusage_addr, &zero_ru).is_err() {
                    return SyscallAction::Continue((-14i64) as u64); // -EFAULT
                }
            }
            // Keep wait4 exit log enabled: E2E suite test_v74_window_server_ipc.py asserts on this line.
            if (wait_status & 0x7f) == 0 {
                ostd::early_println!(
                    "[linux_abi::wait4] sys_wait4(pid={}) -> Recolectado hijo PID={} con status={:#x} (exit={})",
                    target_pid,
                    collected_pid,
                    wait_status,
                    (wait_status >> 8) & 0xff
                );
            } else {
                ostd::early_println!(
                    "[linux_abi::wait4] sys_wait4(pid={}) -> Recolectado hijo PID={} con status={:#x} (sig={})",
                    target_pid,
                    collected_pid,
                    wait_status,
                    wait_status & 0x7f
                );
            }
            SyscallAction::Continue(collected_pid)
        }
        Err(0) => {
            if (options & WNOHANG) != 0 {
                return SyscallAction::Continue(0);
            }
            // Handle SA_RESTART in the same path for pre-existing and later signals.
            let deadline = ostd::arch::idt::timer_ticks().saturating_add(5);
            SyscallAction::Sleep(ostd::scheduler::Sleep::wait_child(deadline, epoch))
        }
        Err(errno) => SyscallAction::Continue((errno as i64) as u64),
    }
}

/// Linux `sys_waitid` (syscall 247): POSIX/Gecko child process reaping returning `siginfo_t`.
pub fn sys_waitid(
    idtype: u64,
    id: u64,
    infop_addr: u64,
    options: u64,
    rusage_addr: u64,
) -> SyscallAction {
    use super::waitid::{selector, siginfo, WNOHANG, WNOWAIT};
    const SIZEOF_SIGINFO: usize = 128;
    const SIZEOF_LINUX_RUSAGE: usize = 144;
    let (target_pid, group) = match selector(idtype, id, options, ostd::scheduler::get_active_pgid()) {
        Ok(target) => target,
        Err(e) => return SyscallAction::Continue(e as u64),
    };
    if infop_addr != 0
        && ostd::mm::validate_user_buffer(infop_addr, SIZEOF_SIGINFO, true).is_err()
    {
        return SyscallAction::Continue((-14i64) as u64); // -EFAULT
    }
    if rusage_addr != 0
        && ostd::mm::validate_user_buffer(rusage_addr, SIZEOF_LINUX_RUSAGE, true).is_err()
    {
        return SyscallAction::Continue((-14i64) as u64); // -EFAULT
    }

    let parent_pid = ostd::scheduler::active_pid();
    super::fs::reclaim_dead_process_fds();
    let epoch = ostd::scheduler::child_exit_epoch();
    match ostd::scheduler::wait_zombie_child(parent_pid, target_pid, group, options & WNOWAIT != 0) {
        Ok((collected_pid, wait_status, _collected_slot, _residual_cr3)) => {
            super::fs::reclaim_dead_process_fds();
            if infop_addr != 0 {
                let si = siginfo(collected_pid, wait_status);
                if write_user_bytes(infop_addr, &si).is_err() {
                    return SyscallAction::Continue((-14i64) as u64);
                }
            }
            if rusage_addr != 0 {
                let zero_ru = [0u8; SIZEOF_LINUX_RUSAGE];
                if write_user_bytes(rusage_addr, &zero_ru).is_err() {
                    return SyscallAction::Continue((-14i64) as u64);
                }
            }
            SyscallAction::Continue(0)
        }
        Err(0) => {
            if (options & WNOHANG) != 0 {
                if infop_addr != 0 {
                    let zero_si = [0u8; SIZEOF_SIGINFO];
                    if write_user_bytes(infop_addr, &zero_si).is_err() {
                        return SyscallAction::Continue((-14i64) as u64);
                    }
                }
                return SyscallAction::Continue(0);
            }
            let deadline = ostd::arch::idt::timer_ticks().saturating_add(5);
            SyscallAction::Sleep(ostd::scheduler::Sleep::wait_child(deadline, epoch))
        }
        Err(errno) => SyscallAction::Continue((errno as i64) as u64),
    }
}

/// Linux `sys_sched_yield` (syscall 24): voluntarily yields the active thread's CPU quantum
/// to the preemptive Round-Robin scheduler and `simd-worker`.
pub fn sys_sched_yield(user_rip: u64, user_rsp: u64) -> i64 {
    let (tid, switches) = ostd::scheduler::on_sys_sched_yield(user_rip, user_rsp);
    if switches <= 4 {
        ostd::early_println!(
            "[Scheduler::yield] sys_sched_yield() en TID=koid:{} (RIP={:#x}) -> Quantum cedido a simd-worker (Switches={})",
            tid,
            user_rip,
            switches
        );
    }
    0
}

/// Linux `sys_getpid` (syscall 39): returns the `Koid` / `PID` of the calling Ring 3 `Process`.
pub fn sys_getpid(user_rip: u64) -> i64 {
    let (pid, tid) = ostd::scheduler::active_pid_and_tid();
    if super::SYSCALL_TRACE_VERBOSE {
        ostd::early_println!(
            "[linux_abi::syscall] sys_getpid() -> PID=koid:{} (TID=koid:{}, RIP={:#x})",
            pid,
            tid,
            user_rip
        );
    }
    pid as i64
}

/// Linux `sys_sched_getaffinity` (syscall 204): writes a CPU affinity bitmask for the process.
pub fn sys_sched_getaffinity(_pid: i64, cpusetsize: usize, mask_ptr: u64) -> isize {
    if cpusetsize < 8 {
        return -22; // -EINVAL
    }
    let num_cpus = ostd::scheduler::online_cpu_count().min(64);
    let mask: u64 = if num_cpus >= 64 {
        !0u64
    } else {
        (1u64 << num_cpus) - 1
    };
    if write_user_bytes(mask_ptr, &mask.to_le_bytes()).is_err() {
        return -14; // -EFAULT
    }
    8
}

/// Flushes all VFS page caches, `ext2`, FAT32, `/mnt/usb0` block caches, and USB SCSI cache.
pub fn sync_all_filesystems() -> i64 {
    super::fs_dir::sys_sync()
}

/// Linux `sys_reboot` (169) implementation supporting ACPI S5 shutdown and hardware reset.
pub fn sys_reboot(magic1: u64, magic2: u64, cmd: u64, _arg: u64) -> i64 {
    let slot = ostd::scheduler::active_slot();
    if super::sandbox::check_host_admin(ostd::scheduler::CAP_SYS_BOOT).is_err()
        || !crate::seccomp::ns::has_linux_cap(slot, crate::seccomp::policy::CAP_SYS_BOOT)
    {
        crate::security_audit::record(crate::security_audit::Category::Isolation, "REBOOT", -1);
        return -1; // EPERM
    }
    if magic1 as u32 != 0xFEE1_DEAD
        || !matches!(magic2 as u32, 672274793 | 85072278 | 369367448 | 537993216)
    {
        return -22; // EINVAL
    }
    match cmd as u32 {
        0x0123_4567 => PowerAction::Reboot.execute(),
        0x4321_FEDC => PowerAction::PowerOff.execute(),
        _ => -22,
    }
}

#[derive(Clone, Copy)]
pub(super) enum PowerAction {
    PowerOff,
    Reboot,
}

impl PowerAction {
    pub(super) fn execute(self) -> i64 {
        use core::sync::atomic::{AtomicBool, Ordering};
        static POWER_IN_PROGRESS: AtomicBool = AtomicBool::new(false);
        if POWER_IN_PROGRESS.swap(true, Ordering::AcqRel) {
            return -16; // EBUSY
        }
        let sync = sync_all_filesystems();
        if sync != 0 {
            ostd::early_println!("[ACPI::Power] Error al sincronizar los discos ({})", sync);
            POWER_IN_PROGRESS.store(false, Ordering::Release);
            return sync;
        }
        match self {
            Self::PowerOff => {
                ostd::arch::x86_64::rtc_power::system_shutdown();
                POWER_IN_PROGRESS.store(false, Ordering::Release);
                -95 // EOPNOTSUPP
            }
            Self::Reboot => ostd::arch::x86_64::rtc_power::system_reboot(),
        }
    }
}

/// Linux `sys_kill` (62) implementation for signaling or terminating a process, process group, or daemon (`0..=64`).
pub fn sys_kill(pid: u64, sig: u64) -> i64 {
    let spid = i64::from(pid as i32); // Linux pid_t is signed 32-bit.
    if super::SYSCALL_TRACE_VERBOSE {
        ostd::early_println!("[linux_abi::syscall] sys_kill(pid={}, sig={})", spid, sig);
    }
    if sig > ostd::scheduler::MAX_SIGNALS as u64 {
        return -22; // -EINVAL
    }
    let res = if spid == 0 || spid < -1 {
        let pgid = if spid == 0 { ostd::scheduler::get_active_pgid() } else { (-spid) as u64 };
        let sid = ostd::scheduler::get_active_sid();
        ostd::scheduler::send_signal_pgrp(sid, pgid, sig as usize).map_or_else(|e| e, |()| 0)
    } else if spid == -1 {
        -1 // -EPERM (broadcast kill -1 unsupported)
    } else {
        match ostd::scheduler::kill_task(spid as u64, sig) {
            Ok(_) => 0,
            Err(err) => err,
        }
    };
    super::fs::reclaim_dead_process_fds();
    res
}
