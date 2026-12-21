#![forbid(unsafe_code)]

//! Non-blocking asynchronous ELF64 process spawn (`SYS_FIPS_SPAWN = 502`) and kernel-initiated
//! streaming ELF64 spawn (`spawn_kernel_elf`, with unified `PT_INTERP` + dynamic `brk` support).

use alloc::string::String;
use alloc::vec::Vec;
use ostd::arch::syscall::{setup_sysv_abi_user_stack_bytes, ExecStackParams};
use ostd::mm::{
    active_vm_space_token, create_process_vm_space, destroy_process_vm_space_token,
    reset_user_brk, switch_to_vm_space, VmSpaceToken,
};
use ostd::scheduler::{spawn_smp_exec_task, SpawnExecParams};

use crate::elf::Elf64Loader;
use crate::vfs::{
    get_process_container_id, get_process_cwd, get_process_hostname, get_process_root,
    insert_process_fd, set_process_container_id, set_process_cwd, set_process_hostname,
    set_process_program_name, set_process_root, VfsDeviceNode, FD_STDERR, FD_STDIN, FD_STDOUT,
};
use super::exec_stream::{
    load_elf_and_interp_streaming, read_user_byte_array, VfsExecFile, MAX_EXEC_ARGS,
    MAX_EXEC_ENVS, MAX_EXEC_TOTAL_BYTES,
};
use super::try_resolve_path;

pub const SYS_FIPS_SPAWN: u64 = 502;
pub const SPAWN_AUTO_REAP: u64 = 1;
pub const SPAWN_CAP_MASK_PRESENT: u64 = 1 << 1;
pub const SPAWN_CAP_SHIFT: u32 = 8;

fn open_spawn_target(path_str: &str, resolved: &str) -> Result<(VfsExecFile, u64, String), i64> {
    match VfsExecFile::open(resolved, true) {
        Ok((file, size)) => Ok((file, size, String::from(resolved))),
        Err(-2) if path_str.starts_with('/') && !resolved.ends_with(".elf") => {
            let with_elf = alloc::format!("{}.elf", resolved);
            let (file, size) = VfsExecFile::open(&with_elf, true)?;
            Ok((file, size, with_elf))
        }
        Err(-2) if !path_str.starts_with('/') => {
            for cand in [
                try_resolve_path(&alloc::format!("/bin/{}", path_str)).unwrap_or_default(),
                try_resolve_path(&alloc::format!("/bin/{}.elf", path_str)).unwrap_or_default(),
            ] {
                if !cand.is_empty() {
                    if let Ok((file, size)) = VfsExecFile::open(&cand, true) {
                        return Ok((file, size, cand));
                    }
                }
            }
            Err(-2)
        }
        Err(e) => Err(e),
    }
}

/// FipSOs non-blocking process spawn (`SYS_FIPS_SPAWN = 502`): streams an isolated ELF64 image
/// into a fresh `VmSpaceToken`, enqueues it on the SMP scheduler, and returns `child_pid` immediately.
pub fn sys_fips_spawn(path_ptr: u64, argv_ptr: u64, envp_ptr: u64, flags: u64) -> i64 {
    if let Err(e) = super::sandbox::check_spawn_sandbox() {
        return e;
    }
    let path_owned = match super::fs_dir::read_user_cstr_path(path_ptr) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let path_str = path_owned.as_str();
    if path_str.is_empty() {
        return -2; // -ENOENT
    }
    let initial_resolved = match try_resolve_path(path_str) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let (mut exec_file, exec_size, resolved) = match open_spawn_target(path_str, &initial_resolved)
    {
        Ok(v) => v,
        Err(e) => return e,
    };

    let mut budget = MAX_EXEC_TOTAL_BYTES;
    let mut args = match read_user_byte_array(argv_ptr, MAX_EXEC_ARGS, &mut budget) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let envs = match read_user_byte_array(envp_ptr, MAX_EXEC_ENVS, &mut budget) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if args.is_empty() {
        args.push(path_owned.as_bytes().to_vec());
    }

    let mut hdr = [0u8; 64];
    let hdr_len = match exec_file.read_prefix(&mut hdr) {
        Ok(n) => n,
        Err(e) => return e,
    };
    if Elf64Loader::validate_header(&hdr[..hdr_len]).is_err() {
        return -8; // -ENOEXEC
    }

    super::fs::reclaim_dead_process_fds();
    let parent_token = active_vm_space_token();
    let parent_slot = ostd::scheduler::active_slot();
    let parent_pid = ostd::scheduler::active_pid();
    let parent_root = get_process_root(parent_slot);
    let parent_cwd = get_process_cwd(parent_slot);
    let parent_host = get_process_hostname(parent_slot);
    let parent_cid = get_process_container_id(parent_slot);

    let child_token: VmSpaceToken = match create_process_vm_space() {
        Ok(t) => t,
        Err(_) => return -12, // -ENOMEM
    };
    switch_to_vm_space(&child_token);
    reset_user_brk();

    let abort = |p: VmSpaceToken, c: VmSpaceToken| {
        switch_to_vm_space(&p);
        let _ = destroy_process_vm_space_token(c);
    };

    let image = match load_elf_and_interp_streaming(
        &mut exec_file,
        exec_size,
        &resolved,
        try_resolve_path,
    ) {
        Ok(img) => img,
        Err(e) => {
            abort(parent_token, child_token);
            return e;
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
    let Ok(child_rsp) =
        setup_sysv_abi_user_stack_bytes(&arg_refs, &env_refs, path_str.as_bytes(), stack_params)
    else {
        abort(parent_token, child_token);
        return -12;
    };

    switch_to_vm_space(&parent_token);

    let auto_reap = (flags & SPAWN_AUTO_REAP) != 0;
    let requested_caps = if (flags & SPAWN_CAP_MASK_PRESENT) != 0 {
        (flags >> SPAWN_CAP_SHIFT) & kernel_objects::CAP_ALL
    } else {
        kernel_objects::CAP_ALL
    };
    let params = SpawnExecParams {
        parent_slot,
        parent_pid,
        vm_space: child_token,
        entry_rip: image.entry_point,
        user_rsp: child_rsp,
        auto_reap,
        requested_caps,
        name: path_str,
    };
    let Some((child_slot, child_pid, eff_caps)) = spawn_smp_exec_task(params, |slot, pid| {
        let null_in = VfsDeviceNode::new_vmo(
            FD_STDIN,
            String::from("/dev/null"),
            kernel_objects::HandleId::null(),
            0,
            true,
        );
        insert_process_fd(slot, FD_STDIN, null_in);
        insert_process_fd(slot, FD_STDOUT, VfsDeviceNode::new_console(FD_STDOUT, "stdout"));
        insert_process_fd(slot, FD_STDERR, VfsDeviceNode::new_console(FD_STDERR, "stderr"));
        set_process_root(slot, parent_root);
        set_process_cwd(slot, parent_cwd);
        set_process_hostname(slot, parent_host);
        set_process_container_id(slot, parent_cid);
        set_process_program_name(slot, resolved.clone());
        crate::vfs::set_process_cmdline_bytes(slot, &args);
        super::musl_compat::clone_slot_umask(parent_slot, slot);
        crate::seccomp::on_fork_slot(parent_slot, slot, 0, pid);
        super::gecko_compat::on_fork_slot_prctl(parent_slot, slot);
        crate::container::on_process_fork(parent_cid, pid);
    }) else {
        let _ = destroy_process_vm_space_token(child_token);
        return -11; // -EAGAIN
    };

    crate::container::refresh_current_container_pages();
    ostd::early_println!(
        "[linux_abi::spawn] sys_fips_spawn(\"{}\") -> PID={} (Slot={}) | caps={:#x} | CR3={:#x} (ParentCR3={:#x})",
        resolved,
        child_pid,
        child_slot,
        eff_caps,
        child_token.phys_addr(),
        parent_token.phys_addr()
    );
    child_pid as i64
}

/// Spawns a Ring 3 ELF64 binary asynchronously from kernel context (e.g. Web Panel deferred actions),
/// supporting streaming `PT_LOAD` and dynamic `PT_INTERP` via the unified loader.
pub fn spawn_kernel_elf(path_str: &str, args: &[String], envs: &[String]) -> Result<u64, i64> {
    let resolved = crate::vfs::links::resolve_path_follow("/", "/", path_str, true)?;
    let (mut exec_file, exec_size) = VfsExecFile::open(&resolved, true)?;
    let mut hdr = [0u8; 64];
    let hdr_len = exec_file.read_prefix(&mut hdr)?;
    Elf64Loader::validate_header(&hdr[..hdr_len]).map_err(|_| -8i64)?;

    super::fs::reclaim_dead_process_fds();
    let caps = kernel_objects::CAP_SPAWN
        | kernel_objects::CAP_NET
        | kernel_objects::CAP_FS_READ
        | kernel_objects::CAP_FS_WRITE;
    let slots = ostd::scheduler::occupied_slots_snapshot();
    let (parent_slot, parent_pid) = slots
        .iter()
        .filter(|slot| slot.cap_mask & caps == caps)
        .find(|slot| {
            crate::vfs::get_process_container_id(slot.slot) == 0
                && get_process_root(slot.slot) == "/"
        })
        .map(|slot| (slot.slot, slot.pid))
        .ok_or(-11i64)?;

    let child_token = create_process_vm_space().map_err(|_| -12i64)?;
    let parent_token = active_vm_space_token();
    switch_to_vm_space(&child_token);
    reset_user_brk();

    let prepared = (|| -> Result<(u64, u64), i64> {
        let image = load_elf_and_interp_streaming(
            &mut exec_file,
            exec_size,
            &resolved,
            |raw_interp| crate::vfs::links::resolve_path_follow("/", "/", raw_interp, true),
        )?;
        let arg_refs: Vec<&[u8]> = args.iter().map(|s| s.as_bytes()).collect();
        let env_refs: Vec<&[u8]> = envs.iter().map(|s| s.as_bytes()).collect();
        let params = ExecStackParams {
            main_entry_rip: image.main_elf.entry_point,
            phdr_vaddr: image.main_elf.phdr_vaddr,
            phent: image.main_elf.phentsize,
            phnum: image.main_elf.phnum,
            interp_base: image.interp_base,
        };
        let rsp = setup_sysv_abi_user_stack_bytes(
            &arg_refs,
            &env_refs,
            path_str.as_bytes(),
            params,
        )
        .map_err(|_| -12i64)?;
        Ok((image.entry_point, rsp))
    })();
    switch_to_vm_space(&parent_token);

    let (entry_rip, child_rsp) = match prepared {
        Ok(image) => image,
        Err(err) => {
            let _ = destroy_process_vm_space_token(child_token);
            return Err(err);
        }
    };

    let params = SpawnExecParams {
        parent_slot,
        parent_pid,
        vm_space: child_token,
        entry_rip,
        user_rsp: child_rsp,
        auto_reap: true,
        requested_caps: kernel_objects::CAP_ALL,
        name: path_str,
    };
    let Some((child_slot, child_pid, _)) = spawn_smp_exec_task(params, |slot, _pid| {
        let null_in = VfsDeviceNode::new_vmo(
            FD_STDIN,
            String::from("/dev/null"),
            kernel_objects::HandleId::null(),
            0,
            true,
        );
        insert_process_fd(slot, FD_STDIN, null_in);
        insert_process_fd(slot, FD_STDOUT, VfsDeviceNode::new_console(FD_STDOUT, "stdout"));
        insert_process_fd(slot, FD_STDERR, VfsDeviceNode::new_console(FD_STDERR, "stderr"));
        set_process_root(slot, String::from("/"));
        set_process_cwd(slot, String::from("/"));
        set_process_hostname(slot, String::from("fipsos"));
        set_process_container_id(slot, 0);
        set_process_program_name(slot, resolved.clone());
        crate::vfs::set_process_cmdline(slot, args);
    }) else {
        let _ = destroy_process_vm_space_token(child_token);
        return Err(-11);
    };
    ostd::early_println!(
        "[linux_abi::spawn] spawn_kernel_elf(\"{}\") -> PID={} (Slot={}, parent={}/{})",
        path_str,
        child_pid,
        child_slot,
        parent_slot,
        parent_pid
    );
    Ok(child_pid)
}
