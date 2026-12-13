#![forbid(unsafe_code)]

//! Ejecución ELF64 `sys_execve` (PIE/ET_DYN, `PT_INTERP`, `PT_GNU_RELRO`, POSIX in-place fork+execve).

use alloc::string::String;
use alloc::vec::Vec;
use kernel_objects::SchedulerRegistry;
use ostd::arch::syscall::{
    read_user_bytes, setup_sysv_abi_user_stack_exec, ExecStackParams, SyscallAction,
};
use ostd::mm::{
    active_vm_space_token, create_process_vm_space, destroy_process_vm_space_token,
    reset_user_brk, switch_to_vm_space, VmSpaceToken,
};

use crate::elf::{Elf64Loader, DEFAULT_INTERP_BASE};
use crate::vfs::{clone_process_fds, close_cloexec_fds};
use super::{set_active_program_name, try_resolve_path, GLOBAL_VFS};

const MAX_SHEBANG_DEPTH: usize = 4;
const MAX_SHEBANG_LINE: usize = 256;

fn shebang_interpreter(bytes: &[u8]) -> Result<(&str, &str), i64> {
    let end = bytes.iter().take(MAX_SHEBANG_LINE)
        .position(|&byte| byte == b'\n' || byte == b'\r')
        .or_else(|| (bytes.len() < MAX_SHEBANG_LINE).then_some(bytes.len()))
        .ok_or(-8i64)?; // ENOEXEC: the interpreter line must fit
    let line = core::str::from_utf8(&bytes[2..end]).map_err(|_| -8i64)?.trim();
    let (interp, arg) = line.split_once([' ', '\t']).unwrap_or((line, ""));
    if interp.is_empty() || line.as_bytes().contains(&0) {
        return Err(-8);
    }
    Ok((interp, arg.trim()))
}

fn read_user_cstr_array(vec_vaddr: u64, max_items: usize) -> Result<Vec<String>, i64> {
    let mut out = Vec::new();
    if vec_vaddr == 0 {
        return Ok(out);
    }
    for i in 0..=max_items {
        let mut ptr_bytes = [0u8; 8];
        read_user_bytes(vec_vaddr + ((i * 8) as u64), &mut ptr_bytes).map_err(|_| -14i64)?;
        let str_vaddr = u64::from_le_bytes(ptr_bytes);
        if str_vaddr == 0 {
            return Ok(out);
        }
        if i == max_items {
            return Err(-7); // -E2BIG
        }
        let mut str_buf = [0u8; 1024];
        let mut str_len = 0usize;
        let mut nul_found = false;
        while str_len < str_buf.len() {
            let mut b = [0u8; 1];
            read_user_bytes(str_vaddr + (str_len as u64), &mut b).map_err(|_| -14i64)?;
            if b[0] == 0 {
                nul_found = true;
                break;
            }
            str_buf[str_len] = b[0];
            str_len += 1;
        }
        if !nul_found {
            return Err(-7); // -E2BIG
        }
        let s = core::str::from_utf8(&str_buf[..str_len]).map_err(|_| -22i64)?;
        out.push(String::from(s));
    }
    Ok(out)
}

/// Linux `sys_execve` (syscall 59): loads an ELF64 executable (or dynamic `PT_INTERP` image such as
/// Alpine `/lib/ld-musl-x86_64.so.1`) preserving original `argv[0]` across symlinks and supporting
/// both POSIX in-place `fork()+execve()` image replacement and direct `SpawnChild` invocation.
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

    let mut elf_bytes = match elf_bytes {
        Ok(bytes) => bytes,
        Err(errno) => return SyscallAction::Continue(errno as u64),
    };

    // Preserve original `argv[0]` (e.g. `/bin/sh`, `awk`, `ls`) for multi-call binaries like BusyBox.
    let mut args = match read_user_cstr_array(argv_vaddr, 64) {
        Ok(v) => v,
        Err(e) => return SyscallAction::Continue(e as u64),
    };
    let envs = match read_user_cstr_array(envp_vaddr, 32) {
        Ok(v) => v,
        Err(e) => return SyscallAction::Continue(e as u64),
    };
    if args.is_empty() {
        args.push(path_owned.clone());
    }

    // POSIX `#!` shebang script resolution (e.g. `#!/bin/sh` Alpine `apk` trigger scripts).
    let mut resolved = resolved;
    let mut script_path = path_owned.clone();
    let mut depth = 0;
    while elf_bytes.starts_with(b"#!") {
        if depth == MAX_SHEBANG_DEPTH {
            return SyscallAction::Continue((-40i64) as u64); // ELOOP
        }
        let (interp, opt_arg) = match shebang_interpreter(&elf_bytes) {
            Ok(parts) => parts,
            Err(e) => return SyscallAction::Continue(e as u64),
        };
        let interp_resolved = match try_resolve_path(interp) {
            Ok(p) => p,
            Err(e) => return SyscallAction::Continue(e as u64),
        };
        let mut new_args = Vec::with_capacity(args.len() + 2);
        new_args.push(String::from(interp));
        if !opt_arg.is_empty() {
            new_args.push(String::from(opt_arg));
        }
        new_args.push(script_path);
        new_args.extend(args.into_iter().skip(1));
        script_path = String::from(interp);
        args = new_args;
        elf_bytes = match GLOBAL_VFS.lock().read_all_by_path(&interp_resolved) {
            Ok(b) => b,
            Err(e) => return SyscallAction::Continue(e as u64),
        };
        resolved = interp_resolved;
        depth += 1;
    }

    let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let env_refs: Vec<&str> = envs.iter().map(|s| s.as_str()).collect();

    if let Err(err) = Elf64Loader::validate_header(&elf_bytes) {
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
    // Replacing a shared VM/descriptor table needs a thread-group exec barrier.
    // Fail before constructing the new image while another live task owns either.
    let is_inplace_exec = ostd::scheduler::is_slot_smp_task(pre_exec_slot);
    if is_inplace_exec && ostd::scheduler::exec_resources_shared(pre_exec_slot, parent_token) {
        return SyscallAction::Continue((-11i64) as u64);
    }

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

    let pie_base = Elf64Loader::choose_pie_base(&elf_bytes);
    let main_elf = match Elf64Loader::load(&elf_bytes, pie_base) {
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
    let overlaps_stack = main_elf.max_vaddr > ostd::mm::USER_STACK_MIN_VADDR
        && main_elf.min_vaddr < ostd::mm::USER_STACK_TOP_VADDR;
    if overlaps_stack {
        abort_exec(parent_token, child_token, &resolved);
        return SyscallAction::Continue((-8i64) as u64); // -ENOEXEC
    }

    // Load PT_INTERP dynamic linker relative to process chroot without colliding with main PIE range.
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
        let requested_interp_base = if main_elf.max_vaddr.saturating_add(0x0010_0000) >= DEFAULT_INTERP_BASE
            && main_elf.min_vaddr < (DEFAULT_INTERP_BASE + 0x0100_0000)
        {
            (main_elf.max_vaddr.saturating_add(0x0010_0000) + 0xFFF) & !0xFFF
        } else {
            DEFAULT_INTERP_BASE
        };
        let interp_elf = match Elf64Loader::load(&interp_bytes, requested_interp_base) {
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
        let overlaps_main = interp_elf.max_vaddr > main_elf.min_vaddr
            && interp_elf.min_vaddr < main_elf.max_vaddr;
        let interp_hits_stack = interp_elf.max_vaddr > ostd::mm::USER_STACK_MIN_VADDR
            && interp_elf.min_vaddr < ostd::mm::USER_STACK_TOP_VADDR;
        if overlaps_main || interp_hits_stack {
            abort_exec(parent_token, child_token, &resolved);
            return SyscallAction::Continue((-8i64) as u64); // -ENOEXEC
        }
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
    let child_rsp =
        match setup_sysv_abi_user_stack_exec(&arg_refs, &env_refs, path_str, stack_params) {
            Ok(rsp) => rsp,
            Err(_) => {
                abort_exec(parent_token, child_token, &resolved);
                return SyscallAction::Continue((-12i64) as u64); // -ENOMEM
            }
        };

    // The new image is ready. A failed exec must leave the caller's VT ownership intact.
    ostd::fb_console::release_vt_graphics_for_slot(pre_exec_slot);
    if is_inplace_exec {
        super::fs::finish_orphan_nodes(close_cloexec_fds(pre_exec_slot));
        ostd::scheduler::set_slot_vm_space(pre_exec_slot, child_token);
        ostd::scheduler::set_slot_name(pre_exec_slot, path_str);
        ostd::scheduler::reset_sigactions_for_exec(pre_exec_slot);
        let _ = ostd::arch::syscall::set_user_fs_base_checked(0);
        let _ = ostd::scheduler::set_active_clear_tid(0);
        if parent_cr3 != ostd::mm::master_kernel_cr3()
            && !ostd::scheduler::is_vm_space_referenced(parent_token)
        {
            crate::vfs::page_cache::cleanup_process_mappings(parent_token);
            let _ = destroy_process_vm_space_token(parent_token);
        }
        set_active_program_name(resolved);
        let _ = super::cap_sys::on_exec_slot(pre_exec_slot, pre_exec_slot);
        crate::container::refresh_current_container_pages();
        return SyscallAction::RestoreContext(alloc::boxed::Box::new(
            ostd::arch::syscall::UserCpuContext::new_entry(exec_entry, child_rsp),
        ));
    }

    let (child_pid, child_tid) =
        SchedulerRegistry::begin_child_exec(&resolved, exec_entry, child_rsp);
    let exec_slot = ostd::scheduler::active_slot();
    if exec_slot != pre_exec_slot {
        let pre_owner = ostd::scheduler::slot_fd_owner(pre_exec_slot);
        clone_process_fds(pre_owner, exec_slot);
        super::fs::finish_orphan_nodes(close_cloexec_fds(exec_slot));
        let _ = super::cap_sys::on_exec_slot(pre_owner, exec_slot);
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
