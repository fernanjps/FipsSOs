#![forbid(unsafe_code)]

//! Non-blocking asynchronous ELF64 process spawn (`SYS_FIPS_SPAWN = 502`) for SMP multi-process GUI apps.

use alloc::string::String;
use alloc::vec::Vec;
use ostd::arch::syscall::{read_user_bytes, setup_sysv_abi_user_stack_exec, ExecStackParams};
use ostd::mm::{
    active_vm_space_token, create_process_vm_space, destroy_process_vm_space_token,
    reset_user_brk, switch_to_vm_space, VmSpaceToken,
};
use ostd::scheduler::{spawn_smp_exec_task, SpawnExecParams};

use crate::elf::{Elf64Loader, DEFAULT_INTERP_BASE};
use crate::vfs::{
    get_process_container_id, get_process_cwd, get_process_hostname, get_process_root,
    insert_process_fd, set_process_container_id, set_process_cwd, set_process_hostname,
    set_process_program_name, set_process_root, VfsDeviceNode, FD_STDERR, FD_STDIN, FD_STDOUT,
};
use super::{try_resolve_path, GLOBAL_VFS};

pub const SYS_FIPS_SPAWN: u64 = 502;
pub const SPAWN_AUTO_REAP: u64 = 1;
pub const SPAWN_CAP_MASK_PRESENT: u64 = 1 << 1;
pub const SPAWN_CAP_SHIFT: u32 = 8;

fn read_cstr_list(vec_vaddr: u64, max_items: usize) -> Result<Vec<String>, i64> {
    let mut out = Vec::new();
    if vec_vaddr == 0 {
        return Ok(out);
    }
    for i in 0..=max_items {
        let mut ptr_bytes = [0u8; 8];
        read_user_bytes(vec_vaddr.checked_add((i * 8) as u64).ok_or(-14i64)?, &mut ptr_bytes).map_err(|_| -14i64)?;
        let str_vaddr = u64::from_le_bytes(ptr_bytes);
        if str_vaddr == 0 {
            return Ok(out);
        }
        if i == max_items {
            return Err(-7);
        }
        let mut str_buf = [0u8; 512];
        let mut len = 0usize;
        let mut nul = false;
        while len < str_buf.len() {
            let mut b = [0u8; 1];
            read_user_bytes(str_vaddr.checked_add(len as u64).ok_or(-14i64)?, &mut b).map_err(|_| -14i64)?;
            if b[0] == 0 {
                nul = true;
                break;
            }
            str_buf[len] = b[0];
            len += 1;
        }
        if !nul {
            return Err(-7);
        }
        let s = core::str::from_utf8(&str_buf[..len]).map_err(|_| -22i64)?;
        out.push(String::from(s));
    }
    Ok(out)
}

fn load_spawn_elf_bytes(path_str: &str, resolved: &str) -> Result<Vec<u8>, i64> {
    let mut elf = GLOBAL_VFS.lock().read_all_by_path(resolved);
    if elf.is_err() && path_str.starts_with('/') && !resolved.ends_with(".elf") {
        let with_elf = alloc::format!("{}.elf", resolved);
        if let Ok(b) = GLOBAL_VFS.lock().read_all_by_path(&with_elf) {
            elf = Ok(b);
        }
    }
    if elf.is_err() && !path_str.starts_with('/') {
        let cands = [
            try_resolve_path(&alloc::format!("/bin/{}", path_str)).unwrap_or_default(),
            try_resolve_path(&alloc::format!("/bin/{}.elf", path_str)).unwrap_or_default(),
        ];
        let vfs = GLOBAL_VFS.lock();
        for c in &cands {
            if !c.is_empty() {
                if let Ok(b) = vfs.read_all_by_path(c) {
                    return Ok(b);
                }
            }
        }
    }
    elf
}

/// FipSOs non-blocking process spawn (`SYS_FIPS_SPAWN = 502`): loads an isolated ELF64 image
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
    let resolved = match try_resolve_path(path_str) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let elf_bytes = match load_spawn_elf_bytes(path_str, &resolved) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let mut args = match read_cstr_list(argv_ptr, 32) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let envs = match read_cstr_list(envp_ptr, 16) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if args.is_empty() {
        args.push(path_owned.clone());
    }
    if Elf64Loader::validate_header(&elf_bytes).is_err() {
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

    let pie_base = Elf64Loader::choose_pie_base(&elf_bytes);
    let Ok(main_elf) = Elf64Loader::load(&elf_bytes, pie_base) else {
        abort(parent_token, child_token);
        return -8;
    };
    if main_elf.max_vaddr > ostd::mm::USER_STACK_MIN_VADDR
        && main_elf.min_vaddr < ostd::mm::USER_STACK_TOP_VADDR
    {
        abort(parent_token, child_token);
        return -8;
    }

    let (exec_entry, interp_base) = if let Some(ref raw_interp) = main_elf.interp_path {
        let Ok(res_interp) = try_resolve_path(raw_interp) else {
            abort(parent_token, child_token);
            return -2;
        };
        let Ok(ibytes) = GLOBAL_VFS.lock().read_all_by_path(&res_interp) else {
            abort(parent_token, child_token);
            return -2;
        };
        let ibase = if main_elf.max_vaddr.saturating_add(0x0010_0000) >= DEFAULT_INTERP_BASE
            && main_elf.min_vaddr < (DEFAULT_INTERP_BASE + 0x0100_0000)
        {
            (main_elf.max_vaddr.saturating_add(0x0010_0000) + 0xFFF) & !0xFFF
        } else {
            DEFAULT_INTERP_BASE
        };
        let Ok(ielf) = Elf64Loader::load(&ibytes, ibase) else {
            abort(parent_token, child_token);
            return -8;
        };
        if (ielf.max_vaddr > main_elf.min_vaddr && ielf.min_vaddr < main_elf.max_vaddr)
            || (ielf.max_vaddr > ostd::mm::USER_STACK_MIN_VADDR
                && ielf.min_vaddr < ostd::mm::USER_STACK_TOP_VADDR)
        {
            abort(parent_token, child_token);
            return -8;
        }
        (ielf.entry_point, ielf.load_bias)
    } else {
        (main_elf.entry_point, 0)
    };

    let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let env_refs: Vec<&str> = envs.iter().map(|s| s.as_str()).collect();
    let stack_params = ExecStackParams {
        main_entry_rip: main_elf.entry_point,
        phdr_vaddr: main_elf.phdr_vaddr,
        phent: main_elf.phentsize,
        phnum: main_elf.phnum,
        interp_base,
    };
    let Ok(child_rsp) = setup_sysv_abi_user_stack_exec(&arg_refs, &env_refs, path_str, stack_params) else {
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
        entry_rip: exec_entry,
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

/// Spawns a Ring 3 ELF64 binary asynchronously from kernel context (e.g. Web Panel deferred actions).
/// Auto-reaps on exit and never blocks the caller.
pub fn spawn_kernel_elf(path_str: &str, args: &[String], envs: &[String]) -> Result<u64, i64> {
    let elf_bytes = GLOBAL_VFS.lock().read_all_by_path(path_str)?;
    Elf64Loader::validate_header(&elf_bytes).map_err(|_| -8i64)?;
    super::fs::reclaim_dead_process_fds();
    let caps = kernel_objects::CAP_SPAWN | kernel_objects::CAP_NET
        | kernel_objects::CAP_FS_READ | kernel_objects::CAP_FS_WRITE;
    let slots = ostd::scheduler::occupied_slots_snapshot();
    let (parent_slot, parent_pid) = slots.iter()
        .filter(|slot| slot.cap_mask & caps == caps)
        .find(|slot| crate::vfs::get_process_container_id(slot.slot) == 0 && get_process_root(slot.slot) == "/")
        .map(|slot| (slot.slot, slot.pid))
        .ok_or(-11i64)?;
    let child_token = create_process_vm_space().map_err(|_| -12i64)?;
    let prepared = ostd::arch::x86_64::without_interrupts(|| {
        let parent_token = active_vm_space_token();
        switch_to_vm_space(&child_token);
        let result = prepare_kernel_elf(&elf_bytes, path_str, args, envs);
        switch_to_vm_space(&parent_token);
        result
    });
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
    let resolved = String::from(path_str);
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

fn prepare_kernel_elf(elf: &[u8], path: &str, args: &[String], envs: &[String]) -> Result<(u64, u64), i64> {
    reset_user_brk();
    let image = Elf64Loader::load(elf, Elf64Loader::choose_pie_base(elf)).map_err(|_| -8i64)?;
    if image.interp_path.is_some() || (image.max_vaddr > ostd::mm::USER_STACK_MIN_VADDR
        && image.min_vaddr < ostd::mm::USER_STACK_TOP_VADDR)
    {
        return Err(-8);
    }
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    let envs: Vec<_> = envs.iter().map(String::as_str).collect();
    let params = ExecStackParams {
        main_entry_rip: image.entry_point,
        phdr_vaddr: image.phdr_vaddr,
        phent: image.phentsize,
        phnum: image.phnum,
        interp_base: 0,
    };
    let rsp = setup_sysv_abi_user_stack_exec(&args, &envs, path, params).map_err(|_| -12i64)?;
    Ok((image.entry_point, rsp))
}
