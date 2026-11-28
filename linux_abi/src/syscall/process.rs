#![forbid(unsafe_code)]

use kernel_objects::SchedulerRegistry;
use ostd::arch::syscall::{
    read_user_bytes, setup_sysv_abi_user_stack_full, write_user_bytes, ExecStackParams,
    SyscallAction, TrapFrame,
};
use ostd::mm::{
    active_vm_space_token, create_process_vm_space, destroy_process_vm_space_token,
    reset_user_brk, switch_to_vm_space, VmSpaceToken,
};

use crate::elf::{Elf64Loader, DEFAULT_INTERP_BASE, DEFAULT_PIE_BASE};
use crate::vfs::clone_process_fds;
use super::{set_active_program_name, try_resolve_path, GLOBAL_VFS};

/// Linux `sys_fork` (syscall 57): duplicates the calling process by creating a new PML4 with
/// complete Lower-Half memory isolation, registering the child in the scheduler, and returning
/// `child_pid` to the parent and `0` to the child.
pub fn sys_fork(_frame: &TrapFrame) -> SyscallAction {
    if let Err(e) = super::sandbox::check_spawn_sandbox() {
        return SyscallAction::Continue(e as u64);
    }
    super::fs::reclaim_dead_process_fds();
    let parent_cr3 = active_vm_space_token();
    let parent_pid = ostd::scheduler::active_pid();

    let child_cr3 = match ostd::mm::clone_user_vm_space(parent_cr3) {
        Ok(cr3) => cr3,
        Err(e) => {
            ostd::early_println!("[linux_abi::fork] Error al clonar espacio VM: {}", e);
            return SyscallAction::Continue((-12i64) as u64); // -ENOMEM
        }
    };

    let (child_slot, child_pid) = match ostd::scheduler::allocate_child_slot(parent_pid, child_cr3) {
        Some(res) => res,
        None => {
            let _ = destroy_process_vm_space_token(child_cr3);
            ostd::early_println!("[linux_abi::fork] Tabla de procesos llena (32 procesos)");
            return SyscallAction::Continue((-11i64) as u64); // -EAGAIN
        }
    };

    ostd::early_println!(
        "[linux_abi::fork] sys_fork() -> Nuevo proceso hijo PID={} (Slot={}) | CR3: {:#x} -> {:#x} | PML4 duplicado con aislamiento W^X",
        child_pid,
        child_slot,
        parent_cr3.phys_addr(),
        child_cr3.phys_addr()
    );

    let parent_slot = ostd::scheduler::active_slot();
    clone_process_fds(parent_slot, child_slot);
    super::cap_sys::on_fork_slot(ostd::scheduler::slot_fd_owner(parent_slot), child_slot);
    crate::vfs::page_cache::clone_shared_mappings_for_fork(parent_cr3, child_cr3);
    crate::container::on_process_fork(crate::vfs::get_process_container_id(child_slot));

    SyscallAction::ForkChild {
        child_pid,
        child: child_cr3,
        parent: parent_cr3,
        child_slot,
        child_rsp: 0,
    }
}


/// Linux `sys_clone` (syscall 56): supports shared-VM multithreading (`CLONE_VM | CLONE_THREAD`),
/// concurrent background processes (`CLONE_DETACHED`), and synchronous CoW `fork`-like cloning.
pub fn sys_clone(
    flags: u64,
    newsp: u64,
    parent_tidptr: u64,
    child_tidptr: u64,
    tls: u64,
    frame: &TrapFrame,
) -> SyscallAction {
    const CLONE_VM: u64 = 0x0000_0100;
    const CLONE_FILES: u64 = 0x0000_0400;
    const CLONE_THREAD: u64 = 0x0001_0000;
    const CLONE_SETTLS: u64 = 0x0008_0000;
    const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
    const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
    const CLONE_DETACHED: u64 = 0x0040_0000;
    const CLONE_CHILD_SETTID: u64 = 0x0100_0000;

    if let Err(e) = super::sandbox::check_spawn_sandbox() {
        return SyscallAction::Continue(e as u64);
    }
    super::fs::reclaim_dead_process_fds();
    let parent_cr3 = active_vm_space_token();
    let parent_slot = ostd::scheduler::active_slot();
    let (parent_pid, _) = ostd::scheduler::active_pid_and_tid();

    if (flags & (CLONE_VM | CLONE_DETACHED)) != 0 {
        let is_vm = (flags & CLONE_VM) != 0;
        let is_thread = is_vm && (flags & CLONE_THREAD) != 0;
        let share_files = is_vm && (flags & CLONE_FILES) != 0;

        let tls_opt = if (flags & CLONE_SETTLS) != 0 {
            if !ostd::arch::x86_64::exec_stack::is_canonical_user_addr(tls) {
                return SyscallAction::Continue((-22i64) as u64); // -EINVAL
            }
            Some(tls)
        } else {
            None
        };

        let target_cr3 = if is_vm {
            parent_cr3
        } else {
            match ostd::mm::clone_user_vm_space(parent_cr3) {
                Ok(cr3) => {
                    crate::vfs::page_cache::clone_shared_mappings_for_fork(parent_cr3, cr3);
                    cr3
                }
                Err(_) => return SyscallAction::Continue((-12i64) as u64), // -ENOMEM
            }
        };

        let mut fpu = ostd::arch::fpu::FpuState::new();
        fpu.save();
        let parent_fs_base = ostd::arch::syscall::get_user_fs_base();
        let clear_tid = if (flags & CLONE_CHILD_CLEARTID) != 0 {
            child_tidptr
        } else {
            0
        };

        let Some((_, child_tid)) =
            ostd::scheduler::spawn_smp_clone_task(ostd::scheduler::CloneTaskParams {
                parent_slot,
                parent_pid,
                vm_space: target_cr3,
                is_thread,
                share_files,
                clear_child_tid: clear_tid,
                newsp,
                tls_opt,
                parent_fs_base,
                parent_trap: *frame,
                parent_fpu: fpu,
            }, |child_slot, child_tid| {
                if !share_files {
                    let p_owner = ostd::scheduler::slot_fd_owner(parent_slot);
                    clone_process_fds(p_owner, child_slot);
                    if !is_thread {
                        super::cap_sys::on_fork_slot(p_owner, child_slot);
                        crate::container::on_process_fork(crate::vfs::get_process_container_id(child_slot));
                    }
                }
                if (flags & CLONE_PARENT_SETTID) != 0 && parent_tidptr != 0 {
                    let _ = write_user_bytes(parent_tidptr, &(child_tid as i32).to_le_bytes());
                }
                if is_vm && (flags & CLONE_CHILD_SETTID) != 0 && child_tidptr != 0 {
                    let _ = write_user_bytes(child_tidptr, &(child_tid as i32).to_le_bytes());
                }
            })
        else {
            if !is_vm {
                crate::vfs::page_cache::cleanup_process_mappings(target_cr3);
                let _ = destroy_process_vm_space_token(target_cr3);
            }
            return SyscallAction::Continue((-11i64) as u64); // -EAGAIN
        };

        return SyscallAction::Continue(child_tid);
    }

    let child_cr3 = match ostd::mm::clone_user_vm_space(parent_cr3) {
        Ok(cr3) => cr3,
        Err(e) => {
            ostd::early_println!("[linux_abi::clone] Error al clonar espacio VM: {}", e);
            return SyscallAction::Continue((-12i64) as u64); // -ENOMEM
        }
    };

    let (child_slot, child_pid) = match ostd::scheduler::allocate_child_slot(parent_pid, child_cr3) {
        Some(res) => res,
        None => {
            let _ = destroy_process_vm_space_token(child_cr3);
            return SyscallAction::Continue((-11i64) as u64); // -EAGAIN
        }
    };

    let p_owner = ostd::scheduler::slot_fd_owner(parent_slot);
    clone_process_fds(p_owner, child_slot);
    super::cap_sys::on_fork_slot(p_owner, child_slot);
    crate::vfs::page_cache::clone_shared_mappings_for_fork(parent_cr3, child_cr3);
    crate::container::on_process_fork(crate::vfs::get_process_container_id(child_slot));

    SyscallAction::ForkChild {
        child_pid,
        child: child_cr3,
        parent: parent_cr3,
        child_slot,
        child_rsp: newsp,
    }
}


/// Linux `sys_wait4` (syscall 61): waits for child process termination, collects its exit status,
/// and recycles its process slot in the scheduler table.
pub fn sys_wait4(target_pid: i64, status_addr: u64, options: u64, _rusage: u64) -> i64 {
    let parent_pid = ostd::scheduler::active_pid();

    let mut attempts = 0;
    loop {
        super::fs::reclaim_dead_process_fds();
        match ostd::scheduler::collect_zombie_child(parent_pid, target_pid) {
            Ok((collected_pid, exit_status, collected_slot, _residual_cr3)) => {
                if collected_slot >= 2 {
                    super::fs::finish_orphan_nodes(crate::vfs::cleanup_process_fds(collected_slot));
                    let _ = super::cap_sys::on_exit_slot(collected_slot);
                }
                super::fs::reclaim_dead_process_fds();
                if status_addr != 0 {
                    let _ = write_user_bytes(status_addr, &exit_status.to_le_bytes());
                }
                ostd::early_println!(
                    "[linux_abi::wait4] sys_wait4(pid={}) -> Recolectado hijo PID={} con status={:#x} (exit={})",
                    target_pid,
                    collected_pid,
                    exit_status,
                    (exit_status >> 8) & 0xff
                );
                return collected_pid as i64;
            }
            Err(0) => {
                // Child is still running
                if (options & 1) != 0 {
                    // WNOHANG
                    return 0;
                }
                attempts += 1;
                if attempts > 1000 {
                    return -10; // -ECHILD timeout fallback
                }
                if attempts > 2 {
                    ostd::arch::idt::sleep_ticks(1);
                } else {
                    let _ = ostd::scheduler::on_sys_sched_yield(0, 0);
                }
            }
            Err(errno) => {
                return errno as i64;
            }
        }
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
    ostd::early_println!(
        "[linux_abi::syscall] sys_getpid() -> PID=koid:{} (TID=koid:{}, RIP={:#x})",
        pid,
        tid,
        user_rip
    );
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


fn read_user_cstr_array(vec_vaddr: u64, max_items: usize) -> alloc::vec::Vec<alloc::string::String> {
    let mut out = alloc::vec::Vec::new();
    if vec_vaddr == 0 {
        return out;
    }
    for i in 0..max_items {
        let mut ptr_bytes = [0u8; 8];
        if read_user_bytes(vec_vaddr + ((i * 8) as u64), &mut ptr_bytes).is_err() {
            break;
        }
        let str_vaddr = u64::from_le_bytes(ptr_bytes);
        if str_vaddr == 0 {
            break;
        }
        let mut str_buf = [0u8; 256];
        let mut str_len = 0usize;
        while str_len < str_buf.len() {
            let mut b = [0u8; 1];
            if read_user_bytes(str_vaddr + (str_len as u64), &mut b).is_err() || b[0] == 0 {
                break;
            }
            str_buf[str_len] = b[0];
            str_len += 1;
        }
        if let Ok(s) = core::str::from_utf8(&str_buf[..str_len]) {
            out.push(alloc::string::String::from(s));
        }
    }
    out
}

/// Linux `sys_execve` (syscall 59): loads an ELF64 executable from the `TarFs` `Vmo` in `CapabilityVfs`,
/// enforces strict `W^X` on its `PT_LOAD` segments, transitions the child `Process` & `Thread` in
/// `SchedulerRegistry` to `Running`, and enters Ring 3 while stacking the parent process's `TrapFrame`.
pub fn sys_execve(user_path_vaddr: u64, argv_vaddr: u64, envp_vaddr: u64) -> SyscallAction {
    if let Err(e) = super::sandbox::check_spawn_sandbox() {
        return SyscallAction::Continue(e as u64);
    }
    let path_owned = match super::fs_dir::read_user_cstr_path(user_path_vaddr) {
        Ok(p) => p,
        Err(e) => return SyscallAction::Continue(e as u64),
    };
    let path_str = path_owned.as_str();
    if path_str.is_empty() {
        return SyscallAction::Continue((-2i64) as u64); // -ENOENT
    }

    let resolved = match try_resolve_path(path_str) {
        Ok(p) => p,
        Err(e) => return SyscallAction::Continue(e as u64),
    };
    let mut elf_bytes = GLOBAL_VFS.lock().read_all_by_path(&resolved);

    // Fallback for extensionless absolute path (e.g. /bin/sample_tool -> /bin/sample_tool.elf)
    if elf_bytes.is_err() && path_str.starts_with('/') && !resolved.ends_with(".elf") {
        let with_elf = alloc::format!("{}.elf", resolved);
        if let Ok(bytes) = GLOBAL_VFS.lock().read_all_by_path(&with_elf) {
            elf_bytes = Ok(bytes);
        }
    }

    // Sequential executable resolution in /bin and /disk/bin when relative
    if elf_bytes.is_err() && !path_str.starts_with('/') {
        let candidates = [
            try_resolve_path(&alloc::format!("/bin/{}", path_str)).unwrap_or_default(),
            try_resolve_path(&alloc::format!("/disk/bin/{}", path_str)).unwrap_or_default(),
            try_resolve_path(&alloc::format!("/bin/{}.elf", path_str)).unwrap_or_default(),
            try_resolve_path(&alloc::format!("/disk/bin/{}.elf", path_str)).unwrap_or_default(),
        ];
        let vfs = GLOBAL_VFS.lock();
        for cand in &candidates {
            if !cand.is_empty() {
                if let Ok(bytes) = vfs.read_all_by_path(cand) {
                    elf_bytes = Ok(bytes);
                    break;
                }
            }
        }
    }

    let elf_bytes = match elf_bytes {
        Ok(bytes) => bytes,
        Err(errno) => return SyscallAction::Continue(errno as u64),
    };

    // Extract command-line arguments and environment strings from parent user space
    let mut args = read_user_cstr_array(argv_vaddr, 24);
    let envs = read_user_cstr_array(envp_vaddr, 16);
    if args.is_empty() {
        args.push(resolved.clone());
    }
    let arg_refs: alloc::vec::Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let env_refs: alloc::vec::Vec<&str> = envs.iter().map(|s| s.as_str()).collect();

    // 1. Validate ELF header BEFORE touching CR3, allocating memory, or altering active program name
    if let Err(err) = Elf64Loader::validate_header(&elf_bytes) {
        ostd::early_println!(
            "[linux_abi::execve] Cabecera ELF64 invalida para \"{}\": {:?}",
            resolved,
            err
        );
        return SyscallAction::Continue((-8i64) as u64); // -ENOEXEC
    }

    // 2. Reclaim dead children and save the caller's active PML4 for atomic rollback on failure
    super::fs::reclaim_dead_process_fds();
    let parent_token = active_vm_space_token();
    let parent_cr3 = parent_token.phys_addr();
    let pre_exec_slot = ostd::scheduler::active_slot();
    let is_inplace_smp = ostd::scheduler::is_slot_smp_task(pre_exec_slot);

    let child_token: VmSpaceToken = if is_inplace_smp {
        match create_process_vm_space() {
            Ok(tok) => tok,
            Err(_) => return SyscallAction::Continue((-12i64) as u64), // -ENOMEM
        }
    } else {
        match SchedulerRegistry::prepare_child_vm_space(&resolved) {
            Ok(tok) => tok,
            Err(_) => return SyscallAction::Continue((-12i64) as u64), // -ENOMEM
        }
    };
    let child_cr3 = child_token.phys_addr();
    switch_to_vm_space(&child_token);
    reset_user_brk();

    let abort_exec = |p_tok: VmSpaceToken, c_tok: VmSpaceToken, name: &str| {
        switch_to_vm_space(&p_tok);
        if !is_inplace_smp {
            SchedulerRegistry::abort_child_vm_space(name, c_tok);
        }
        let _ = destroy_process_vm_space_token(c_tok);
    };

    let main_elf = match Elf64Loader::load(&elf_bytes, DEFAULT_PIE_BASE) {
        Ok(loaded) => loaded,
        Err(err) => {
            abort_exec(parent_token, child_token, &resolved);
            ostd::early_println!(
                "[linux_abi::execve] Error al cargar ELF64 \"{}\": {:?}",
                resolved,
                err
            );
            return SyscallAction::Continue((-8i64) as u64); // -ENOEXEC
        }
    };

    // 3. Load PT_INTERP dynamic linker (if specified) inside the process's chroot jail
    let (exec_entry, interp_base, total_segs) = if let Some(ref raw_interp) = main_elf.interp_path {
        let resolved_interp = match try_resolve_path(raw_interp) {
            Ok(p) => p,
            Err(e) => {
                abort_exec(parent_token, child_token, &resolved);
                return SyscallAction::Continue(e as u64);
            }
        };
        let interp_bytes = match GLOBAL_VFS.lock().read_all_by_path(&resolved_interp) {
            Ok(b) => b,
            Err(errno) => {
                abort_exec(parent_token, child_token, &resolved);
                ostd::early_println!(
                    "[linux_abi::elf] PT_INTERP \"{}\" (resuelto \"{}\") no encontrado (err={})",
                    raw_interp,
                    resolved_interp,
                    errno
                );
                return SyscallAction::Continue(errno as u64);
            }
        };
        let interp_elf = match Elf64Loader::load(&interp_bytes, DEFAULT_INTERP_BASE) {
            Ok(loaded) => loaded,
            Err(err) => {
                abort_exec(parent_token, child_token, &resolved);
                ostd::early_println!(
                    "[linux_abi::elf] Error cargando PT_INTERP \"{}\": {:?}",
                    resolved_interp,
                    err
                );
                return SyscallAction::Continue((-8i64) as u64);
            }
        };
        ostd::early_println!(
            "[linux_abi::elf] PT_INTERP=\"{}\" Base={:#x} -> Entry={:#x} (MainEntry={:#x})",
            raw_interp,
            interp_elf.load_bias,
            interp_elf.entry_point,
            main_elf.entry_point
        );
        (
            interp_elf.entry_point,
            interp_elf.load_bias,
            main_elf.segments_loaded + interp_elf.segments_loaded,
        )
    } else {
        (main_elf.entry_point, 0, main_elf.segments_loaded)
    };

    let stack_params = ExecStackParams {
        main_entry_rip: main_elf.entry_point,
        phdr_vaddr: main_elf.phdr_vaddr,
        phent: main_elf.phentsize,
        phnum: main_elf.phnum,
        interp_base,
    };
    let child_rsp = match setup_sysv_abi_user_stack_full(&arg_refs, &env_refs, stack_params) {
        Ok(rsp) => rsp,
        Err(_) => {
            abort_exec(parent_token, child_token, &resolved);
            return SyscallAction::Continue((-12i64) as u64); // -ENOMEM
        }
    };

    if is_inplace_smp {
        ostd::scheduler::set_slot_vm_space(pre_exec_slot, child_token);
        ostd::scheduler::set_slot_name(pre_exec_slot, &resolved);
        ostd::arch::syscall::set_user_fs_base(0);
        let _ = ostd::scheduler::set_active_clear_tid(0);
        crate::vfs::page_cache::cleanup_process_mappings(parent_token);
        if parent_cr3 != ostd::mm::master_kernel_cr3() && !ostd::scheduler::is_vm_space_referenced(parent_token) {
            let _ = destroy_process_vm_space_token(parent_token);
        }
        set_active_program_name(resolved.clone());
        let _ = super::cap_sys::on_exec_slot(pre_exec_slot, pre_exec_slot);
        crate::container::refresh_current_container_pages();
        return SyscallAction::RestoreContext(alloc::boxed::Box::new(
            ostd::arch::syscall::UserCpuContext::new_entry(exec_entry, child_rsp),
        ));
    }

    // Inherit the caller's FD table, CWD, and capabilities into the exec'd slot.
    let (child_pid, child_tid) =
        SchedulerRegistry::begin_child_exec(&resolved, exec_entry, child_rsp);
    let exec_slot = ostd::scheduler::active_slot();
    if exec_slot != pre_exec_slot {
        let pre_owner = ostd::scheduler::slot_fd_owner(pre_exec_slot);
        clone_process_fds(pre_owner, exec_slot);
        let _ = super::cap_sys::on_exec_slot(pre_owner, exec_slot);
        crate::vfs::set_process_container_id(pre_exec_slot, 0);
        ostd::scheduler::inherit_slot_capabilities(pre_exec_slot, exec_slot);
    } else {
        let _ = super::cap_sys::on_exec_slot(pre_exec_slot, exec_slot);
    }
    set_active_program_name(resolved.clone());
    crate::container::refresh_current_container_pages();

    ostd::early_println!(
        "[linux_abi::execve] sys_execve(\"{}\", {} B) -> PID {}/{} | CR3: {:#x}->{:#x} | Entry={:#x} RSP={:#x} (Seg={})",
        resolved, elf_bytes.len(), child_pid, child_tid, parent_cr3, child_cr3, exec_entry, child_rsp, total_segs
    );

    SyscallAction::SpawnChild {
        entry_rip: exec_entry,
        user_rsp: child_rsp,
        parent: parent_token,
    }
}


/// Linux `sys_reboot` (169) implementation supporting ACPI S5 shutdown and hardware reset.
pub fn sys_reboot(magic1: u64, magic2: u64, cmd: u64, _arg: u64) -> i64 {
    ostd::early_println!(
        "[linux_abi::syscall] sys_reboot(magic1={:#x}, magic2={:#x}, cmd={:#x})",
        magic1,
        magic2,
        cmd
    );
    ostd::fb_println!(
        "[linux_abi::syscall] sys_reboot(cmd={:#x})",
        cmd
    );

    let _ = ostd::storage::flush_all_caches();
    if cmd == 1 || cmd == 0x0123_4567 || cmd == 0xCDEF_0123 {
        ostd::arch::x86_64::rtc_power::system_reboot();
    } else {
        ostd::arch::x86_64::rtc_power::system_shutdown();
    }
}


/// Linux `sys_kill` (62) implementation for signaling or terminating a process/daemon.
pub fn sys_kill(pid: u64, sig: u64) -> i64 {
    ostd::early_println!("[linux_abi::syscall] sys_kill(pid={}, sig={})", pid, sig);

    if sig >= 32 {
        return -22; // -EINVAL
    }
    let res = match ostd::scheduler::kill_task(pid, sig) {
        Ok(_) => 0,
        Err(err) => err,
    };
    super::fs::reclaim_dead_process_fds();
    res
}

