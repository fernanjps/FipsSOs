#![forbid(unsafe_code)]

//! Container Runtime IOCTL Control & Zero-Copy Base Image Seeding (`linux_abi::container_ctl`).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use kernel_objects::{KernelObject, Rights, Vmo, VmoUsage};
use ostd::arch::syscall::{read_user_bytes, write_user_bytes};

use crate::container::{
    ContainerSlot, CONTAINERS, CTR_STATUS_CREATED, CTR_STATUS_EXITED, CTR_STATUS_RUNNING,
    CTR_STATUS_STOPPED,
};
use crate::container_cgroup;
use crate::container_config::{checked_absolute_path, read_fixed, valid_name};
use crate::syscall::GLOBAL_VFS;
use crate::vfs::{normalize_path, CapabilityVfs, FIPSOS_IOCTL_CONTAINER_CTL};

pub const CTR_OP_CREATE: u32 = 1;
pub const CTR_OP_ATTACH_SELF: u32 = 2;
pub const CTR_OP_FINISH: u32 = 3;
pub const CTR_OP_LIST: u32 = 4;
pub const CTR_OP_INSPECT: u32 = 5;
pub const CTR_OP_REMOVE: u32 = 6;

const CTL_REQ_BYTES: usize = 184;
const CTR_INFO_BYTES: usize = 208;

fn write_fixed(dst: &mut [u8], s: &str) {
    dst.fill(0);
    let b = s.as_bytes();
    let n = b.len().min(dst.len().saturating_sub(1));
    dst[..n].copy_from_slice(&b[..n]);
}

fn encode_info(c: &ContainerSlot) -> [u8; CTR_INFO_BYTES] {
    let mut out = [0u8; CTR_INFO_BYTES];
    out[0..4].copy_from_slice(&c.id.to_le_bytes());
    out[4..8].copy_from_slice(&c.status.to_le_bytes());
    out[8..12].copy_from_slice(&c.pid_count.to_le_bytes());
    out[12..16].copy_from_slice(&c.last_exit_code.to_le_bytes());
    out[16..24].copy_from_slice(&c.init_pid.to_le_bytes());
    out[24..32].copy_from_slice(&c.mem_limit_pages.to_le_bytes());
    out[32..40].copy_from_slice(&c.used_pages.to_le_bytes());
    out[40..48].copy_from_slice(&c.peak_pages.to_le_bytes());
    write_fixed(&mut out[48..80], &c.name);
    write_fixed(&mut out[80..112], &c.image);
    write_fixed(&mut out[112..176], &c.root_path);
    write_fixed(&mut out[176..208], &c.hostname);
    out
}

/// Picks a free slot or auto-prunes the oldest exited/stopped container when the table is full (`L12-32`).
fn alloc_or_prune_slot(slots: &mut [ContainerSlot]) -> Option<usize> {
    if let Some(pos) = slots.iter().position(|c| !c.active) {
        return Some(pos);
    }
    let prune_pos = slots
        .iter()
        .enumerate()
        .filter(|(_, c)| {
            c.active && matches!(c.status, CTR_STATUS_EXITED | CTR_STATUS_STOPPED)
        })
        .min_by_key(|(_, c)| (c.finished_tick, c.created_tick, c.id))
        .map(|(idx, _)| idx)?;
    let old_cid = slots[prune_pos].id;
    container_cgroup::release_cgroup_slot_by_cid(old_cid);
    slots[prune_pos] = ContainerSlot::empty();
    Some(prune_pos)
}

/// Dispatches `FIPSOS_IOCTL_CONTAINER_CTL` (`0xC010_5307`) for `/bin/docker`.
pub fn dispatch_container_ioctl(arg: u64) -> i64 {
    let mut req = [0u8; CTL_REQ_BYTES];
    if arg == 0 || read_user_bytes(arg, &mut req).is_err() {
        return -14; // -EFAULT
    }
    let op = u32::from_le_bytes(req[0..4].try_into().unwrap());
    let req_caps = if matches!(op, CTR_OP_LIST | CTR_OP_INSPECT | 8 | 13 | 14 | 15) {
        kernel_objects::CAP_FS_READ | kernel_objects::CAP_SPAWN
    } else {
        kernel_objects::CAP_FS_READ | kernel_objects::CAP_SPAWN | kernel_objects::CAP_FS_WRITE
    };
    if let Err(e) = crate::syscall::sandbox::check_host_admin(req_caps) {
        return e;
    }
    let id = u32::from_le_bytes(req[4..8].try_into().unwrap());
    let mem_mb = u32::from_le_bytes(req[8..12].try_into().unwrap());
    let exit_code = i32::from_le_bytes(req[12..16].try_into().unwrap());
    let data_ptr = u64::from_le_bytes(req[16..24].try_into().unwrap());
    let (Ok(name), Ok(image), Ok(root), Ok(hostname)) = (
        read_fixed(&req[24..56]),
        read_fixed(&req[56..88]),
        read_fixed(&req[88..152]),
        read_fixed(&req[152..184]),
    ) else {
        return -22;
    };

    match op {
        CTR_OP_CREATE => {
            if (!name.is_empty() && (!valid_name(name) || name.bytes().all(|b| b.is_ascii_digit())))
                || (!hostname.is_empty() && !valid_name(hostname))
                || image.chars().any(char::is_control)
            {
                return -22;
            }
            let root_path = match checked_absolute_path(root) {
                Ok(path) => path,
                Err(err) => return err,
            };
            if let Err(err) = crate::vfs::links::reject_symlink_ancestors(&root_path) {
                return err;
            }
            if !GLOBAL_VFS.lock().is_directory(&root_path) {
                return -2;
            }
            crate::container_runtime::refresh_all_containers();
            let mut reg = CONTAINERS.lock();
            let active = |slots: &[ContainerSlot], value: &str| {
                slots
                    .iter()
                    .any(|s| s.active && !s.pending_remove && (s.name == value || s.short_id == value))
            };
            if !name.is_empty() && active(&reg.slots, name) {
                return -17;
            }
            let Some(pos) = alloc_or_prune_slot(&mut reg.slots) else {
                return -12;
            };
            let mut cid = reg.next_id;
            let (name, short_id, next_id) = loop {
                let Some(next) = cid.checked_add(1) else {
                    return -28;
                };
                let short_id = crate::container_runtime::make_short_id(cid);
                let candidate = if name.is_empty() {
                    format!("ctr-{}", cid)
                } else {
                    String::from(name)
                };
                if candidate != short_id
                    && !active(&reg.slots, &candidate)
                    && !active(&reg.slots, &short_id)
                {
                    break (candidate, short_id, next);
                }
                cid = next;
            };
            let mem_limit_pages = (mem_mb as u64) * 256;
            reg.next_id = next_id;
            reg.slots[pos] = ContainerSlot {
                active: true,
                id: cid,
                status: CTR_STATUS_CREATED,
                pid_count: 0,
                last_exit_code: 0,
                init_pid: 0,
                pgid: 0,
                created_tick: ostd::arch::x86_64::idt::timer_ticks(),
                finished_tick: 0,
                stopping: false,
                kill_pending: false,
                pending_remove: false,
                detached: false,
                allow_fb_devices: false,
                allow_wayland: false,
                mem_limit_pages,
                used_pages: 0,
                peak_pages: 0,
                short_id,
                name,
                image: if image.is_empty() {
                    String::from("fipsos/base:6.4")
                } else {
                    String::from(image)
                },
                root_path,
                hostname: if hostname.is_empty() {
                    format!("ctr-{}", cid)
                } else {
                    String::from(hostname)
                },
                cmd: String::new(),
                log_path: String::new(),
                env_blob: String::new(),
                binds: alloc::vec::Vec::new(),
            };
            container_cgroup::init_cgroup_slot(pos, cid, mem_limit_pages);
            cid as i64
        }
        CTR_OP_ATTACH_SELF => {
            let slot = ostd::scheduler::active_slot();
            let pid = ostd::scheduler::active_pid();
            let _vm = crate::vfs::page_cache::lock_vm_operations();
            // Validate & transition under CONTAINERS.lock(), then drop BEFORE touching PROCESS_FD_MAP.
            let (root_path, hostname, detached) = {
                let mut reg = CONTAINERS.lock();
                let Some(c) = reg
                    .slots
                    .iter_mut()
                    .find(|c| c.active && !c.pending_remove && c.id == id)
                else {
                    return -2;
                };
                if c.status != CTR_STATUS_CREATED {
                    return -16;
                }
                if let Err(e) = crate::container_runtime::check_attach_resources(slot, c.allow_fb_devices) {
                    return e;
                }
                c.status = CTR_STATUS_RUNNING;
                c.init_pid = pid;
                c.pgid = pid;
                c.pid_count = 1;
                (c.root_path.clone(), c.hostname.clone(), c.detached)
            };
            // Atomically set root, cwd, hostname, container_id; close host FDs > 2; clear CapTable (L12-30).
            let closed_fds = crate::vfs::attach_process_to_container(
                slot,
                id,
                root_path.clone(),
                hostname,
            );
            crate::syscall::cap_sys::clear_slot_caps(slot);
            crate::container::refresh_current_container_pages();
            drop(_vm);
            crate::syscall::finish_orphan_nodes(closed_fds);
            crate::vfs::links::mount_runtime(id);
            if detached {
                ostd::scheduler::set_slot_auto_reap(slot, true);
            }
            if crate::ext2::split_ext2_path(&root_path).is_some() {
                crate::vfs::sync_single_ext2_container_resolv(&root_path);
            }
            0
        }
        CTR_OP_FINISH => {
            crate::syscall::fs::reclaim_dead_process_fds();
            crate::container_runtime::drain_deferred_container_exits();
            // Finish the shared-mapping writeback and metadata barrier without
            // holding the registry lock, before the launcher removes this guest.
            if crate::container_binds::container_id_allows_wayland(id) {
                let rc = crate::syscall::process::sync_all_filesystems();
                if rc < 0 { return rc; }
            }
            let mut reg = CONTAINERS.lock();
            if let Some(c) = reg.slots.iter_mut().find(|c| c.active && c.id == id) {
                if c.status == CTR_STATUS_CREATED {
                    c.status = CTR_STATUS_EXITED;
                    c.last_exit_code = exit_code;
                    c.finished_tick = ostd::arch::x86_64::idt::timer_ticks();
                    container_cgroup::release_cgroup_slot_by_cid(id);
                } else if c.status == CTR_STATUS_RUNNING {
                    return -16;
                }
                0
            } else {
                -2
            }
        }
        CTR_OP_LIST => {
            if data_ptr == 0 {
                return -14;
            }
            let items: alloc::vec::Vec<[u8; CTR_INFO_BYTES]> = {
                let reg = CONTAINERS.lock();
                reg.slots
                    .iter()
                    .filter(|c| c.active && !c.pending_remove)
                    .map(encode_info)
                    .collect()
            };
            for (i, raw) in items.iter().enumerate() {
                let Some(ptr) = data_ptr.checked_add((i * CTR_INFO_BYTES) as u64) else {
                    return -14;
                };
                if write_user_bytes(ptr, raw).is_err() {
                    return -14;
                }
            }
            items.len() as i64
        }
        CTR_OP_INSPECT => {
            if data_ptr == 0 {
                return -14;
            }
            let raw = {
                let reg = CONTAINERS.lock();
                reg.slots
                    .iter()
                    .find(|c| {
                        c.active
                            && !c.pending_remove
                            && (c.id == id || (!name.is_empty() && c.name == name))
                    })
                    .map(encode_info)
            };
            let Some(info) = raw else { return -2 };
            write_user_bytes(data_ptr, &info).map(|_| 0).unwrap_or(-14)
        }
        CTR_OP_REMOVE => match crate::container_runtime::remove_container(id, name, mem_mb != 0) {
            Ok(_) => 0,
            Err(e) => e,
        },
        7..=9 => crate::container_img::dispatch_image_op(op, data_ptr, image, &normalize_path(root)),
        10..=16 => crate::container_runtime::dispatch_runtime_op(op, id, mem_mb, data_ptr, name),
        _ => -22,
    }
}

fn share_vfs_file(vfs: &mut CapabilityVfs, src: &str, dst: &str) {
    if let Some(meta) = vfs.registered_files.get(src).cloned() {
        let handle = if !meta.is_device {
            let Some(readonly) = vfs.duplicate_handle_readonly(meta.handle) else {
                ostd::early_println!("[container] cannot share {} read-only", src);
                return;
            };
            readonly
        } else {
            meta.handle
        };
        vfs.register_file(String::from(dst), handle, meta.file_size, meta.is_device);
    }
}

/// Seeds `/containers/base-rootfs` (`fipsos/base:6.4`) and `/containers/ai-rootfs` (`fipsos/ai-runtime:6.4`)
/// using Zero-Copy VMO capability sharing for existing system binaries and dynamic libraries.
pub fn seed_container_images(vfs: &mut CapabilityVfs) {
    let _ = FIPSOS_IOCTL_CONTAINER_CTL;
    vfs.add_directory("/containers");
    for &(root, is_ai) in &[("/containers/base-rootfs", false), ("/containers/ai-rootfs", true)] {
        for sub in ["", "/bin", "/lib", "/etc", "/dev", "/dev/shm", "/run", "/run/user", "/run/user/0", "/tmp", "/proc"] {
            vfs.add_directory(&format!("{}{}", root, sub));
        }
        let release_text = if is_ai {
            "NAME=\"FipSOs AI Container Runtime\"\nVERSION=\"6.4\"\nIMAGE=\"fipsos/ai-runtime:6.4\"\n"
        } else {
            "NAME=\"FipSOs Base Container\"\nVERSION=\"6.4\"\nIMAGE=\"fipsos/base:6.4\"\n"
        };
        if let Ok(vmo) = Vmo::new(4096, VmoUsage::InitramfsFile) {
            let _ = vmo.write(0, release_text.as_bytes());
            if let Ok(h) = vfs.try_register_raw_vmo_handle(
                Arc::clone(&vmo) as Arc<dyn KernelObject>,
                Rights::READ | Rights::MAP | Rights::TRANSFER,
            ) {
                vfs.register_file(format!("{}/etc/os-release", root), h, release_text.len(), false);
            }
        }
        vfs.register_file(format!("{}/dev/null", root), kernel_objects::HandleId::null(), 0, true);
        for applet in ["busybox", "uname", "ls", "cat", "echo", "pwd", "sh"] {
            share_vfs_file(vfs, "/bin/busybox", &format!("{}/bin/{}", root, applet));
        }
        for lib in ["/lib/ld-fipsos.so", "/lib/libfips_dyn.so"] {
            if let Some(fname) = lib.rsplit('/').next() {
                share_vfs_file(vfs, lib, &format!("{}/lib/{}", root, fname));
            }
        }
        for bin in [
            "/bin/fipsos_sh.elf",
            "/bin/lua",
            "/bin/fips_ai",
            "/bin/c_std_app.elf",
            "/bin/sample_tool.elf",
            "/bin/dyn_hello.elf",
            "/bin/v97_hardening_probe.elf",
            "/bin/v913_abi_closure_probe.elf",
        ] {
            if let Some(fname) = bin.rsplit('/').next() {
                share_vfs_file(vfs, bin, &format!("{}/bin/{}", root, fname));
            }
        }
        if is_ai {
            vfs.add_directory(&format!("{}/models", root));
            share_vfs_file(vfs, "/bin/npu_infer.elf", &format!("{}/bin/npu_infer.elf", root));
            share_vfs_file(vfs, "/bin/benchmark_simd.elf", &format!("{}/bin/benchmark_simd.elf", root));
            share_vfs_file(vfs, "/models/avatar_v1.bin", &format!("{}/models/avatar_v1.bin", root));
        }
    }
    crate::container_img::seed_default_images();
}
