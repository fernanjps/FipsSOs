#![forbid(unsafe_code)]

//! Ejecución ELF64 `sys_execve` por streaming (`PT_LOAD` en bloques de 64 KiB, `brk` dinámico,
//! `argv`/`envp` POSIX de 128 KiB, `CLONE_VFORK`, `de_thread`, `PT_INTERP`, `PT_GNU_RELRO`).

use alloc::string::String;
use alloc::vec::Vec;
use kernel_objects::SchedulerRegistry;
use ostd::arch::syscall::{setup_sysv_abi_user_stack_bytes, ExecStackParams, SyscallAction};
use ostd::mm::{
    active_vm_space_token, create_process_vm_space, destroy_process_vm_space_token,
    reset_user_brk, switch_to_vm_space, VmSpaceToken,
};

use crate::elf::Elf64Loader;
use crate::vfs::{
    clone_process_fds, close_cloexec_fds, get_process_container_id, get_process_cwd,
    get_process_hostname, get_process_root, set_process_container_id, set_process_cwd,
    set_process_hostname, set_process_root,
};
use super::exec_stream::{
    load_elf_and_interp_streaming, read_user_byte_array, VfsExecFile, MAX_EXEC_ARGS,
    MAX_EXEC_ENVS, MAX_EXEC_TOTAL_BYTES,
};
use super::{set_active_program_name, try_resolve_path};

const MAX_SHEBANG_DEPTH: usize = 4;
const MAX_SHEBANG_LINE: usize = 256;

fn shebang_interpreter(bytes: &[u8]) -> Result<(&str, &str), i64> {
    let end = bytes
        .iter()
        .take(MAX_SHEBANG_LINE)
        .position(|&byte| byte == b'\n' || byte == b'\r')
        .or_else(|| (bytes.len() < MAX_SHEBANG_LINE).then_some(bytes.len()))
        .ok_or(-8i64)?; // ENOEXEC: interpreter line must fit
    let line = core::str::from_utf8(&bytes[2..end]).map_err(|_| -8i64)?.trim();
    let (interp, arg) = line.split_once([' ', '\t']).unwrap_or((line, ""));
    if interp.is_empty() || line.as_bytes().contains(&0) {
        return Err(-8);
    }
    Ok((interp, arg.trim()))
}

fn open_exec_target(path_str: &str, resolved: &str) -> Result<(VfsExecFile, u64, String), i64> {
    match VfsExecFile::open(resolved, true) {
        Ok((file, size)) => Ok((file, size, String::from(resolved))),
        Err(-2) if path_str.starts_with('/') && !resolved.ends_with(".elf") => {
            let with_elf = alloc::format!("{}.elf", resolved);
            let (file, size) = VfsExecFile::open(&with_elf, true)?;
            Ok((file, size, with_elf))
        }
        Err(e) => Err(e),
    }
}

/// Linux `sys_execve` (syscall 59): streams an ELF64 executable (or dynamic `PT_INTERP` image)
/// directly from VFS/`ext2`, honoring `S_ISREG` + `+x`, POSIX `argv`/`envp`, `CLONE_VFORK`,
/// multithreaded `de_thread`, and `SpawnChild` cleanup.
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

    let initial_resolved = match try_resolve_path(path_str) {
        Ok(p) => p,
        Err(e) => return SyscallAction::Continue(e as u64),
    };
    let (mut exec_file, mut exec_size, mut resolved) =
        match open_exec_target(path_str, &initial_resolved) {
            Ok(v) => v,
            Err(errno) => return SyscallAction::Continue(errno as u64),
        };

    // Import POSIX `argv` and `envp` as raw non-UTF-8 byte slices within a 128 KiB combined budget.
    let mut budget = MAX_EXEC_TOTAL_BYTES;
    let mut args = match read_user_byte_array(argv_vaddr, MAX_EXEC_ARGS, &mut budget) {
        Ok(v) => v,
        Err(e) => return SyscallAction::Continue(e as u64),
    };
    let envs = match read_user_byte_array(envp_vaddr, MAX_EXEC_ENVS, &mut budget) {
        Ok(v) => v,
        Err(e) => return SyscallAction::Continue(e as u64),
    };
    if args.is_empty() {
        args.push(path_owned.as_bytes().to_vec());
    }

    // POSIX `#!` shebang script resolution reading only the first 256 bytes (never whole file).
    let mut prefix = [0u8; MAX_SHEBANG_LINE];
    let mut prefix_len = match exec_file.read_prefix(&mut prefix) {
        Ok(n) => n,
        Err(e) => return SyscallAction::Continue(e as u64),
    };
    let mut script_path = path_owned.as_bytes().to_vec();
    let mut depth = 0usize;
    while prefix_len >= 2 && &prefix[..2] == b"#!" {
        if depth == MAX_SHEBANG_DEPTH {
            return SyscallAction::Continue((-40i64) as u64); // -ELOOP
        }
        let (interp, opt_arg) = match shebang_interpreter(&prefix[..prefix_len]) {
            Ok(parts) => parts,
            Err(e) => return SyscallAction::Continue(e as u64),
        };
        let interp_resolved = match try_resolve_path(interp) {
            Ok(p) => p,
            Err(e) => return SyscallAction::Continue(e as u64),
        };
        let mut new_args = Vec::with_capacity(args.len() + 2);
        new_args.push(interp.as_bytes().to_vec());
        if !opt_arg.is_empty() {
            new_args.push(opt_arg.as_bytes().to_vec());
        }
        new_args.push(script_path);
        new_args.extend(args.into_iter().skip(1));
        script_path = interp.as_bytes().to_vec();
        args = new_args;
        let (next_file, next_size) = match VfsExecFile::open(&interp_resolved, true) {
            Ok(pair) => pair,
            Err(e) => return SyscallAction::Continue(e as u64),
        };
        exec_file = next_file;
        exec_size = next_size;
        resolved = interp_resolved;
        prefix_len = match exec_file.read_prefix(&mut prefix) {
            Ok(n) => n,
            Err(e) => return SyscallAction::Continue(e as u64),
        };
        depth += 1;
    }

    if let Err(err) = Elf64Loader::validate_header(&prefix[..prefix_len]) {
        ostd::early_println!(
            "[linux_abi::execve] Cabecera ELF64 invalida para \"{}\": {:?}",
            resolved,
            err
        );
        return SyscallAction::Continue((-8i64) as u64); // -ENOEXEC
    }

    super::fs::reclaim_dead_process_fds();
    let parent_token = active_vm_space_token();
    let parent_cr3 = parent_token.phys_addr();
    let pre_exec_slot = ostd::scheduler::active_slot();
    let is_inplace_exec = ostd::scheduler::is_slot_smp_task(pre_exec_slot);
    let is_vfork_child = ostd::scheduler::is_slot_vfork_child(pre_exec_slot);
    let needs_dethread = is_inplace_exec
        && (ostd::scheduler::is_active_slot_thread()
            || (!is_vfork_child && ostd::scheduler::exec_resources_shared(pre_exec_slot, parent_token)));

    let child_token: VmSpaceToken = if is_inplace_exec {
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
        if !is_inplace_exec {
            SchedulerRegistry::abort_child_vm_space(name, c_tok);
        }
        let _ = destroy_process_vm_space_token(c_tok);
    };

    let image = match load_elf_and_interp_streaming(
        &mut exec_file,
        exec_size,
        &resolved,
        try_resolve_path,
    ) {
        Ok(img) => img,
        Err(errno) => {
            abort_exec(parent_token, child_token, &resolved);
            return SyscallAction::Continue(errno as u64);
        }
    };

    let arg_refs: Vec<&[u8]> = args.iter().map(Vec::as_slice).collect();
    let env_refs: Vec<&[u8]> = envs.iter().map(Vec::as_slice).collect();
    let stack_params = ExecStackParams {
        main_entry_rip: image.main_elf.entry_point,
        phdr_vaddr: image.main_elf.phdr_vaddr,
        phent: image.main_elf.phentsize,
        phnum: image.main_elf.phnum,
        interp_base: image.interp_base,
    };
    let child_rsp = match setup_sysv_abi_user_stack_bytes(
        &arg_refs,
        &env_refs,
        path_str.as_bytes(),
        stack_params,
    ) {
        Ok(rsp) => rsp,
        Err(_) => {
            abort_exec(parent_token, child_token, &resolved);
            return SyscallAction::Continue((-12i64) as u64); // -ENOMEM
        }
    };

    // Point of no return: the new image is fully loaded. Release VT ownership and swap slot state.
    ostd::fb_console::release_vt_graphics_for_slot(pre_exec_slot);
    if is_inplace_exec {
        if needs_dethread || ostd::scheduler::slot_fd_owner(pre_exec_slot) != pre_exec_slot {
            let pre_owner = ostd::scheduler::slot_fd_owner(pre_exec_slot);
            if pre_owner != pre_exec_slot {
                let root = get_process_root(pre_owner);
                let cwd = get_process_cwd(pre_owner);
                let host = get_process_hostname(pre_owner);
                let cid = get_process_container_id(pre_owner);
                clone_process_fds(pre_owner, pre_exec_slot);
                set_process_root(pre_exec_slot, root);
                set_process_cwd(pre_exec_slot, cwd);
                set_process_hostname(pre_exec_slot, host);
                set_process_container_id(pre_exec_slot, cid);
                super::musl_compat::clone_slot_umask(pre_owner, pre_exec_slot);
                super::cap_sys::on_fork_slot(pre_owner, pre_exec_slot);
            }
            if needs_dethread {
                ostd::scheduler::reap::de_thread_for_exec(
                    ostd::scheduler::active_pid(),
                    pre_exec_slot,
                );
            }
            ostd::scheduler::promote_slot_as_process_leader(pre_exec_slot, child_cr3);
        } else {
            ostd::scheduler::set_slot_vm_space(pre_exec_slot, child_token);
        }
        super::fs::finish_orphan_nodes(close_cloexec_fds(pre_exec_slot));
        ostd::scheduler::set_slot_name(pre_exec_slot, path_str);
        ostd::scheduler::reset_sigactions_for_exec(pre_exec_slot);
        let _ = ostd::arch::syscall::set_user_fs_base_checked(0);
        let _ = ostd::arch::syscall::set_user_gs_base_checked(0);
        let _ = ostd::scheduler::set_active_clear_tid(0);
        if parent_cr3 != ostd::mm::master_kernel_cr3()
            && !ostd::scheduler::is_vm_space_referenced(parent_token)
        {
            crate::vfs::page_cache::cleanup_process_mappings(parent_token);
            let _ = destroy_process_vm_space_token(parent_token);
        }
        if is_vfork_child {
            // Wake vfork parent now that this child has switched to its own isolated VM space.
            ostd::scheduler::release_vfork_parent(pre_exec_slot);
        }
        set_active_program_name(resolved);
        crate::vfs::set_process_cmdline_bytes(pre_exec_slot, &args);
        let _ = super::cap_sys::on_exec_slot(pre_exec_slot, pre_exec_slot);
        crate::seccomp::on_exec_slot(pre_exec_slot, pre_exec_slot);
        crate::container::refresh_current_container_pages();
        return SyscallAction::RestoreContext(alloc::boxed::Box::new(
            ostd::arch::syscall::UserCpuContext::new_entry(image.entry_point, child_rsp),
        ));
    }

    let (child_pid, child_tid) =
        SchedulerRegistry::begin_child_exec(&resolved, image.entry_point, child_rsp);
    let exec_slot = ostd::scheduler::active_slot();
    if exec_slot != pre_exec_slot {
        let pre_owner = ostd::scheduler::slot_fd_owner(pre_exec_slot);
        clone_process_fds(pre_owner, exec_slot);
        super::musl_compat::clone_slot_umask(pre_owner, exec_slot);
        let _ = super::cap_sys::on_exec_slot(pre_owner, exec_slot);
        crate::seccomp::on_exec_slot(pre_exec_slot, exec_slot);
    } else {
        let _ = super::cap_sys::on_exec_slot(pre_exec_slot, exec_slot);
        crate::seccomp::on_exec_slot(pre_exec_slot, exec_slot);
    }
    super::fs::finish_orphan_nodes(close_cloexec_fds(exec_slot));
    ostd::scheduler::reset_sigactions_for_exec(exec_slot);
    let _ = ostd::scheduler::set_active_clear_tid(0);
    set_active_program_name(resolved.clone());
    crate::vfs::set_process_cmdline_bytes(exec_slot, &args);
    crate::container::refresh_current_container_pages();

    ostd::early_println!(
        "[linux_abi::execve] sys_execve(\"{}\", {} B) -> PID {}/{} | CR3: {:#x}->{:#x} | Entry={:#x} RSP={:#x} (Seg={})",
        resolved, exec_size, child_pid, child_tid, parent_cr3, child_cr3, image.entry_point, child_rsp, image.total_segs
    );

    SyscallAction::SpawnChild {
        entry_rip: image.entry_point,
        user_rsp: child_rsp,
        parent: parent_token,
    }
}
