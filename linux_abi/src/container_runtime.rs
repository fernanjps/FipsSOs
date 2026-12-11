#![forbid(unsafe_code)]

//! Extended Container Runtime (`linux_abi::container_runtime`).
//! Bind mounts (`-v`) with strict anti-traversal confinement, detached lifecycle (`stop`, `logs`, `exec`),
//! and snapshots for CLI `/bin/docker` and Web Panel API.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use ostd::arch::syscall::{read_user_bytes, write_user_bytes};

use crate::container::{
    live_container_usage, BindMount, ContainerSlot, CONTAINERS, CTR_STATUS_EXITED,
    CTR_STATUS_CREATED, CTR_STATUS_RUNNING, CTR_STATUS_STOPPED, MAX_CONTAINERS, MAX_CTR_BINDS,
};
use crate::container_config::{checked_absolute_path, read_fixed, valid_env_blob};
use crate::syscall::GLOBAL_VFS;
use crate::vfs::{collect_container_slots, set_process_container_id};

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

#[derive(Clone)]
pub struct ContainerSummary {
    pub id: u32,
    pub short_id: String,
    pub name: String,
    pub image: String,
    pub status: u32,
    pub init_pid: u64,
    pub pid_count: u32,
    pub last_exit_code: i32,
    pub cmd: String,
    pub log_path: String,
    pub created_tick: u64,
    pub finished_tick: u64,
}

impl ContainerSummary {
    pub const fn status_str(&self) -> &'static str {
        match self.status {
            CTR_STATUS_RUNNING => "RUNNING",
            CTR_STATUS_EXITED => "EXITED",
            CTR_STATUS_STOPPED => "STOPPED",
            _ => "CREATED",
        }
    }
}

pub fn make_short_id(cid: u32) -> String {
    let mixed = 0x8700_0000u32.wrapping_add(cid.wrapping_mul(0x009E_3779));
    format!("{:08x}", mixed)
}

fn write_fixed(dst: &mut [u8], s: &str) {
    dst.fill(0);
    let b = s.as_bytes();
    let n = b.len().min(dst.len().saturating_sub(1));
    dst[..n].copy_from_slice(&b[..n]);
}

fn find_target(reg: &crate::container::ContainerRegistry, id: u32, key: &str) -> Option<usize> {
    let active = reg.slots.iter().enumerate().filter(|(_, c)| c.active);
    if id != 0 {
        if let Some((idx, _)) = active.clone().find(|(_, c)| c.id == id) {
            return Some(idx);
        }
    }
    if let Some((idx, _)) = active.clone().find(|(_, c)| c.name == key || c.short_id == key) {
        return Some(idx);
    }
    if key.len() < 4 {
        return None;
    }
    let mut prefixes = active.filter(|(_, c)| c.short_id.starts_with(key));
    let (idx, _) = prefixes.next()?;
    prefixes.next().is_none().then_some(idx)
}

/// Validates both bind endpoints and rejects symlinked host ancestors.
pub fn validate_bind_pair(host_raw: &str, ctr_raw: &str) -> Result<(String, String), i64> {
    let host = checked_absolute_path(host_raw)?;
    let guest = checked_absolute_path(ctr_raw)?;
    if host == "/dev" || is_fb_device_path(&host) {
        return Err(-13);
    }
    crate::vfs::links::reject_symlink_ancestors(&host)?;
    if !GLOBAL_VFS.lock().is_directory(&host) {
        return Err(-2);
    }
    Ok((host, guest))
}

fn path_suffix<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    path.strip_prefix(prefix).filter(|suffix| suffix.is_empty() || suffix.starts_with('/'))
}

/// Returns the bind namespace for the current container root.
pub(crate) fn container_binds(cid: u32, root: &str) -> Vec<BindMount> {
    if cid == 0 {
        return Vec::new();
    }
    CONTAINERS.lock().slots.iter()
        .find(|c| c.active && c.id == cid && c.root_path == root)
        .map_or_else(Vec::new, |c| c.binds.clone())
}

pub(crate) fn remap_container_bind(binds: &[BindMount], virt: &str) -> Option<String> {
    let mount = binds.iter()
        .filter_map(|b| path_suffix(virt, &b.container_path).map(|tail| (b, tail)))
        .max_by_key(|(b, _)| b.container_path.len())?;
    Some(format!("{}{}", mount.0.host_path, mount.1))
}

/// Returns `true` when the active container `cid` opted into `/dev/fb0` and `/dev/input/*` access (`--fb`).
pub(crate) fn container_allows_fb(cid: u32, root: &str) -> bool {
    if cid == 0 {
        return false;
    }
    CONTAINERS.lock().slots.iter()
        .any(|c| c.active && c.id == cid && c.allow_fb_devices && c.root_path == root)
}

pub(crate) fn is_fb_device_path(path: &str) -> bool {
    path == crate::vfs::fb_dev::PATH_FB0 || path == "/dev/input" || path.starts_with("/dev/input/")
}

/// Called under the VM operations lock before assigning a container namespace.
pub(crate) fn check_attach_resources(slot: u64, allow_fb: bool) -> Result<(), i64> {
    if ostd::scheduler::exec_resources_shared(slot, ostd::mm::active_vm_space_token()) {
        return Err(-16); // A peer could retain its host namespace while sharing this address space.
    }
    if (!allow_fb || crate::syscall::sandbox::check_cap(kernel_objects::CAP_RAW_FB).is_err())
        && ostd::mm::vm_space::active_user_has_mmio()
    {
        return Err(-13);
    }
    Ok(())
}

pub(crate) fn reverse_map_container_bind(binds: &[BindMount], physical: &str) -> Option<String> {
    let mount = binds.iter()
        .filter_map(|b| path_suffix(physical, &b.host_path).map(|tail| (b, tail)))
        .filter(|(b, tail)| {
            let virtual_path = format!("{}{}", b.container_path, tail);
            remap_container_bind(binds, &virtual_path).as_deref() == Some(physical)
        })
        .max_by_key(|(b, _)| b.host_path.len())?;
    Some(format!("{}{}", mount.0.container_path, mount.1))
}

/// Reaps dead/orphan container processes and reconciles registry state so `ps`/`stop`/`rm` stay accurate.
pub fn refresh_all_containers() {
    crate::syscall::fs::reclaim_dead_process_fds();
    let active_ids: Vec<u32> = {
        let reg = CONTAINERS.lock();
        reg.slots
            .iter()
            .filter(|c| c.active && c.status == CTR_STATUS_RUNNING)
            .map(|c| c.id)
            .collect()
    };
    for cid in active_ids {
        let mut reg = CONTAINERS.lock();
        if let Some(c) = reg.slots.iter_mut().find(|s| s.active && s.id == cid && s.status == CTR_STATUS_RUNNING) {
            let (used, pids) = live_container_usage(cid);
            c.peak_pages = c.peak_pages.max(used);
            c.pid_count = pids;
            c.used_pages = used;
        }
    }
}

/// Returns `(total_containers, running_containers)` for `/sys/fipsos/hwmon` and `/api/status`.
pub fn container_counts() -> (usize, usize) {
    let reg = CONTAINERS.lock();
    let mut total = 0usize;
    let mut running = 0usize;
    for c in &reg.slots {
        if c.active {
            total += 1;
            if c.status == CTR_STATUS_RUNNING {
                running += 1;
            }
        }
    }
    (total, running)
}

/// Returns a snapshot of all active/stopped containers for the Web Panel API.
pub fn snapshot_containers() -> Vec<ContainerSummary> {
    refresh_all_containers();
    let reg = CONTAINERS.lock();
    reg.slots
        .iter()
        .filter(|c| c.active)
        .map(|c| ContainerSummary {
            id: c.id,
            short_id: c.short_id.clone(),
            name: c.name.clone(),
            image: c.image.clone(),
            status: c.status,
            init_pid: c.init_pid,
            pid_count: c.pid_count,
            last_exit_code: c.last_exit_code,
            cmd: c.cmd.clone(),
            log_path: c.log_path.clone(),
            created_tick: c.created_tick,
            finished_tick: c.finished_tick,
        })
        .collect()
}

/// Signals member processes using a stable container ID and individual PIDs.
pub fn signal_container(id: u32, key: &str, sig: u8) -> Result<bool, i64> {
    refresh_all_containers();
    let (cid, pids) = {
        let mut reg = CONTAINERS.lock();
        let idx = find_target(&reg, id, key).ok_or(-2i64)?;
        let c = &mut reg.slots[idx];
        if c.status == CTR_STATUS_CREATED {
            c.status = CTR_STATUS_STOPPED;
            c.finished_tick = ostd::arch::x86_64::idt::timer_ticks();
        }
        if c.status != CTR_STATUS_RUNNING {
            return Ok(false);
        }
        c.stopping = true;
        if sig == 9 {
            c.kill_pending = true;
        }
        let slots = collect_container_slots(c.id);
        let pids: Vec<_> = ostd::scheduler::occupied_slots_snapshot().into_iter()
            .filter(|info| slots.contains(&info.slot))
            .map(|info| info.pid)
            .collect();
        (c.id, pids)
    };
    for pid in pids {
        let _ = ostd::scheduler::send_signal(pid, sig as usize);
    }
    refresh_all_containers();
    let reg = CONTAINERS.lock();
    Ok(reg.slots.iter().any(|c| c.active && c.id == cid && c.status == CTR_STATUS_RUNNING))
}

/// Removes a quiescent container. Forced removal first requests termination of all members.
pub fn remove_container(id: u32, key: &str, force: bool) -> Result<String, i64> {
    let cid = {
        let reg = CONTAINERS.lock();
        reg.slots[find_target(&reg, id, key).ok_or(-2i64)?].id
    };
    if force {
        signal_container(cid, "", 9)?;
    }
    refresh_all_containers();
    let mut reg = CONTAINERS.lock();
    let idx = find_target(&reg, cid, "").ok_or(-2i64)?;
    let c = &mut reg.slots[idx];
    if c.status == CTR_STATUS_RUNNING || !collect_container_slots(cid).is_empty() {
        return Err(-16);
    }
    let log_path = core::mem::take(&mut c.log_path);
    *c = ContainerSlot::empty();
    Ok(log_path)
}

pub fn lookup_log_path(id: u32, key: &str) -> Result<(u32, String), i64> {
    let reg = CONTAINERS.lock();
    let c = &reg.slots[find_target(&reg, id, key).ok_or(-2i64)?];
    Ok((c.id, c.log_path.clone()))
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
            let pair = read_fixed(&buf[..64]).and_then(|host| {
                validate_bind_pair(host, read_fixed(&buf[64..])?)
            });
            let (host_path, container_path) = match pair {
                Ok(pair) => pair,
                Err(e) => return e,
            };
            let mut reg = CONTAINERS.lock();
            let Some(c) = reg.slots.iter_mut().find(|s| s.active && s.id == id) else {
                return -2;
            };
            if c.status != CTR_STATUS_CREATED {
                return -16;
            }
            if c.binds.iter().any(|b| b.container_path == container_path || b.host_path == host_path) {
                return -17;
            }
            if c.binds.len() >= MAX_CTR_BINDS {
                return -28;
            }
            c.binds.push(BindMount { host_path, container_path });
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
                read_fixed(&buf[..128]), read_fixed(&buf[128..224]), read_fixed(&buf[224..]),
            ) else {
                return -22;
            };
            let detached = (param & 1) != 0;
            let allow_fb = (param & 2) != 0;
            if !valid_env_blob(env_blob) || param > 3
                || (!log_path.is_empty() && crate::vfs::links::reject_symlink_ancestors(log_path).is_err())
            {
                return -22;
            }
            if allow_fb {
                if let Err(e) = crate::syscall::sandbox::check_raw_fb_sandbox() {
                    return e;
                }
            }
            let mut reg = CONTAINERS.lock();
            let Some(c) = reg.slots.iter_mut().find(|s| s.active && s.id == id) else {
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
                    .filter(|c| c.active)
                    .take(MAX_CONTAINERS)
                    .map(encode_ext_info)
                    .collect()
            };
            for (i, raw) in items.iter().enumerate() {
                if write_user_bytes(match data_ptr.checked_add((i * EXT_INFO_BYTES) as u64) { Some(ptr) => ptr, None => return -14 }, raw).is_err() {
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
            let mut reg = CONTAINERS.lock();
            let Some(c) = reg.slots.iter_mut().find(|s| s.active && s.id == id) else {
                return -2;
            };
            if c.status != CTR_STATUS_RUNNING || c.stopping {
                return -19;
            }
            if let Err(e) = check_attach_resources(slot, c.allow_fb_devices) {
                return e;
            }
            set_process_container_id(slot, id);
            c.pid_count = c.pid_count.saturating_add(1);
            0
        }
        _ => -22,
    }
}
