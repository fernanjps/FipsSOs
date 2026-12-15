#![forbid(unsafe_code)]

//! Extended Container Runtime (`linux_abi::container_runtime`) — facade over
//! `container_binds` and `container_lifecycle` plus `dispatch_runtime_op`.

use alloc::string::String;
use alloc::vec::Vec;
use ostd::arch::syscall::{read_user_bytes, write_user_bytes};

use crate::container::{
    BindMount, ContainerSlot, CONTAINERS, CTR_STATUS_CREATED, CTR_STATUS_RUNNING, MAX_CONTAINERS,
    MAX_CTR_BINDS,
};
use crate::container_config::{read_fixed, valid_env_blob};

pub use crate::container_binds::{
    resolve_bind_symlink_confined, validate_bind_pair,
};
pub(crate) use crate::container_binds::{
    container_allows_fb, container_allows_wayland, container_binds, container_id_allows_wayland,
    is_fb_device_path, match_container_bind, remap_container_bind, reverse_map_container_bind,
    PATH_WAYLAND_SOCK,
};
pub use crate::container_lifecycle::{
    container_counts, drain_deferred_container_exits, lookup_log_path, make_short_id,
    refresh_all_containers, remove_container, signal_container, snapshot_containers,
    ContainerSummary,
};
pub(crate) use crate::container_lifecycle::{check_attach_resources, find_target};

pub const CTR_OP_ADD_BIND: u32 = 10;
pub const CTR_OP_SET_META: u32 = 11;
pub const CTR_OP_STOP: u32 = 12;
pub const CTR_OP_LIST_EXT: u32 = 13;
pub const CTR_OP_INSPECT_EXT: u32 = 14;
pub const CTR_OP_GET_ENV: u32 = 15;
pub const CTR_OP_ATTACH_EXEC: u32 = 16;

const BIND_REQ_BYTES: usize = 128;
const META_REQ_BYTES: usize = 480;
const EXT_INFO_BYTES: usize = 384;
const ENV_BLOB_BYTES: usize = 256;

fn write_fixed(dst: &mut [u8], s: &str) {
    dst.fill(0);
    let b = s.as_bytes();
    let n = b.len().min(dst.len().saturating_sub(1));
    dst[..n].copy_from_slice(&b[..n]);
}

fn encode_ext_info(c: &ContainerSlot) -> [u8; EXT_INFO_BYTES] {
    let mut out = [0u8; EXT_INFO_BYTES];
    out[0..4].copy_from_slice(&c.id.to_le_bytes());
    out[4..8].copy_from_slice(&c.status.to_le_bytes());
    out[8..12].copy_from_slice(&c.pid_count.to_le_bytes());
    out[12..16].copy_from_slice(&c.last_exit_code.to_le_bytes());
    out[16..24].copy_from_slice(&c.init_pid.to_le_bytes());
    out[24..32].copy_from_slice(&c.pgid.to_le_bytes());
    out[32..40].copy_from_slice(&c.created_tick.to_le_bytes());
    out[40..48].copy_from_slice(&c.finished_tick.to_le_bytes());
    out[48..56].copy_from_slice(&c.mem_limit_pages.to_le_bytes());
    out[56..64].copy_from_slice(&c.used_pages.to_le_bytes());
    out[64..72].copy_from_slice(&c.peak_pages.to_le_bytes());
    write_fixed(&mut out[72..88], &c.short_id);
    write_fixed(&mut out[88..120], &c.name);
    write_fixed(&mut out[120..152], &c.image);
    write_fixed(&mut out[152..216], &c.root_path);
    write_fixed(&mut out[216..248], &c.hostname);
    write_fixed(&mut out[248..312], &c.cmd);
    write_fixed(&mut out[312..376], &c.log_path);
    out[376..380].copy_from_slice(&u32::from(c.detached).to_le_bytes());
    out
}

/// Dispatches extended container runtime ioctls (`CTR_OP_ADD_BIND`..`CTR_OP_ATTACH_EXEC`).
pub fn dispatch_runtime_op(op: u32, id: u32, param: u32, data_ptr: u64, name: &str) -> i64 {
    match op {
        CTR_OP_ADD_BIND => {
            if data_ptr == 0 {
                return -14;
            }
            let mut buf = [0u8; BIND_REQ_BYTES];
            if read_user_bytes(data_ptr, &mut buf).is_err() {
                return -14;
            }
            let pair = read_fixed(&buf[..64])
                .and_then(|host| validate_bind_pair(host, read_fixed(&buf[64..])?));
            let (host_path, container_path) = match pair {
                Ok(pair) => pair,
                Err(e) => return e,
            };
            let mut reg = CONTAINERS.lock();
            let Some(c) = reg
                .slots
                .iter_mut()
                .find(|s| s.active && !s.pending_remove && s.id == id)
            else {
                return -2;
            };
            if c.status != CTR_STATUS_CREATED {
                return -16;
            }
            if c.binds
                .iter()
                .any(|b| b.container_path == container_path || b.host_path == host_path)
            {
                return -17;
            }
            if c.binds.len() >= MAX_CTR_BINDS {
                return -28;
            }
            c.binds.push(BindMount {
                host_path,
                container_path,
            });
            0
        }
        CTR_OP_SET_META => {
            if data_ptr == 0 {
                return -14;
            }
            let mut buf = [0u8; META_REQ_BYTES];
            if read_user_bytes(data_ptr, &mut buf).is_err() {
                return -14;
            }
            let (Ok(cmd), Ok(log_path), Ok(env_blob)) = (
                read_fixed(&buf[..128]),
                read_fixed(&buf[128..224]),
                read_fixed(&buf[224..]),
            ) else {
                return -22;
            };
            let detached = (param & 1) != 0;
            let allow_fb = (param & 2) != 0;
            let allow_wayland = (param & 4) != 0;
            if !valid_env_blob(env_blob)
                || param > 7
                || (!log_path.is_empty()
                    && crate::vfs::links::reject_symlink_ancestors(log_path).is_err())
            {
                return -22;
            }
            if allow_fb {
                if let Err(e) = crate::syscall::sandbox::check_raw_fb_sandbox() {
                    return e;
                }
            }
            if allow_wayland {
                if let Err(e) = crate::syscall::sandbox::check_gui_sandbox() {
                    return e;
                }
            }
            let mut reg = CONTAINERS.lock();
            let Some(c) = reg
                .slots
                .iter_mut()
                .find(|s| s.active && !s.pending_remove && s.id == id)
            else {
                return -2;
            };
            if c.status != CTR_STATUS_CREATED {
                return -16;
            }
            if (detached && !crate::container_log::matches_id(log_path, &c.short_id))
                || (!detached && !log_path.is_empty())
            {
                return -22;
            }
            c.cmd = String::from(cmd);
            c.log_path = String::from(log_path);
            c.env_blob = String::from(env_blob);
            c.detached = detached;
            c.allow_fb_devices = allow_fb;
            c.allow_wayland = allow_wayland;
            0
        }
        CTR_OP_STOP => {
            let sig = if param == 9 { 9u8 } else { 15u8 };
            match signal_container(id, name, sig) {
                Ok(still_running) => i64::from(still_running),
                Err(e) => e,
            }
        }
        CTR_OP_LIST_EXT => {
            if data_ptr == 0 {
                return -14;
            }
            refresh_all_containers();
            let items: Vec<[u8; EXT_INFO_BYTES]> = {
                let reg = CONTAINERS.lock();
                reg.slots
                    .iter()
                    .filter(|c| c.active && !c.pending_remove)
                    .take(MAX_CONTAINERS)
                    .map(encode_ext_info)
                    .collect()
            };
            for (i, raw) in items.iter().enumerate() {
                let Some(ptr) = data_ptr.checked_add((i * EXT_INFO_BYTES) as u64) else {
                    return -14;
                };
                if write_user_bytes(ptr, raw).is_err() {
                    return -14;
                }
            }
            items.len() as i64
        }
        CTR_OP_INSPECT_EXT => {
            if data_ptr == 0 {
                return -14;
            }
            refresh_all_containers();
            let raw = {
                let reg = CONTAINERS.lock();
                find_target(&reg, id, name).map(|idx| encode_ext_info(&reg.slots[idx]))
            };
            let Some(info) = raw else { return -2 };
            write_user_bytes(data_ptr, &info).map(|_| 0).unwrap_or(-14)
        }
        CTR_OP_GET_ENV => {
            if data_ptr == 0 {
                return -14;
            }
            let env_str = {
                let reg = CONTAINERS.lock();
                find_target(&reg, id, name).map(|idx| reg.slots[idx].env_blob.clone())
            };
            let Some(env_val) = env_str else { return -2 };
            let mut out = [0u8; ENV_BLOB_BYTES];
            write_fixed(&mut out, &env_val);
            write_user_bytes(data_ptr, &out).map(|_| 0).unwrap_or(-14)
        }
        CTR_OP_ATTACH_EXEC => {
            let slot = ostd::scheduler::active_slot();
            let _vm = crate::vfs::page_cache::lock_vm_operations();
            // Extract target metadata under CONTAINERS.lock() and drop BEFORE PROCESS_FD_MAP.
            let (root_path, hostname, allow_fb) = {
                let mut reg = CONTAINERS.lock();
                let Some(c) = reg
                    .slots
                    .iter_mut()
                    .find(|s| s.active && !s.pending_remove && s.id == id)
                else {
                    return -2;
                };
                if c.status != CTR_STATUS_RUNNING || c.stopping {
                    return -19;
                }
                if let Err(e) = check_attach_resources(slot, c.allow_fb_devices) {
                    return e;
                }
                c.pid_count = c.pid_count.saturating_add(1);
                (c.root_path.clone(), c.hostname.clone(), c.allow_fb_devices)
            };
            let _ = allow_fb;
            // Atomically confine root/cwd/hostname, close inherited host FDs (>2), and purge CapTable (L12-30).
            let closed_fds =
                crate::vfs::attach_process_to_container(slot, id, root_path, hostname);
            crate::syscall::cap_sys::clear_slot_caps(slot);
            crate::container::refresh_current_container_pages();
            drop(_vm);
            crate::syscall::finish_orphan_nodes(closed_fds);
            0
        }
        _ => -22,
    }
}
