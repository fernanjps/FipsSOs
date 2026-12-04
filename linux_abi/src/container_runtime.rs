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
    CTR_STATUS_RUNNING, CTR_STATUS_STOPPED, MAX_CONTAINERS, MAX_CTR_BINDS,
};
use crate::syscall::GLOBAL_VFS;
use crate::vfs::{collect_container_slots, normalize_path, set_process_container_id};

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

fn read_cstr(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from(core::str::from_utf8(&buf[..end]).unwrap_or("").trim())
}

fn write_fixed(dst: &mut [u8], s: &str) {
    dst.fill(0);
    let b = s.as_bytes();
    let n = b.len().min(dst.len().saturating_sub(1));
    dst[..n].copy_from_slice(&b[..n]);
}

pub(crate) fn matches_target(c: &ContainerSlot, id: u32, key: &str) -> bool {
    if !c.active {
        return false;
    }
    if id != 0 && c.id == id {
        return true;
    }
    if key.is_empty() {
        return false;
    }
    c.name == key || c.short_id == key || (key.len() >= 4 && c.short_id.starts_with(key))
}

fn has_dotdot_segment(raw: &str) -> bool {
    raw.split('/').any(|seg| seg == "..")
}

/// Strictly validates a bind-mount `<host_path>:<container_path>` pair against path traversal.
pub fn validate_bind_pair(host_raw: &str, ctr_raw: &str) -> Result<(String, String), i64> {
    if host_raw.is_empty() || ctr_raw.is_empty() {
        return Err(-22);
    }
    if !host_raw.starts_with('/') || !ctr_raw.starts_with('/') {
        return Err(-22);
    }
    if has_dotdot_segment(host_raw) || has_dotdot_segment(ctr_raw) {
        return Err(-13); // -EACCES: reject path traversal
    }
    let host = normalize_path(host_raw);
    let ctr = normalize_path(ctr_raw);
    if host == "/" || ctr == "/" {
        return Err(-22);
    }
    if !GLOBAL_VFS.lock().is_directory(&host) {
        return Err(-2); // -ENOENT
    }
    Ok((host, ctr))
}

/// Maps a container-virtual path (e.g. `/data/file.txt`) to its bound host path (e.g. `/mnt/usb0/file.txt`).
pub fn remap_container_bind(cid: u32, virt_path: &str) -> Option<String> {
    if cid == 0 {
        return None;
    }
    let reg = CONTAINERS.lock();
    let c = reg.slots.iter().find(|s| s.active && s.id == cid)?;
    for b in &c.binds {
        if virt_path == b.container_path {
            return Some(b.host_path.clone());
        }
        if let Some(tail) = virt_path.strip_prefix(b.container_path.as_str()) {
            if tail.starts_with('/') {
                return Some(format!("{}{}", b.host_path, tail));
            }
        }
    }
    None
}

/// Reverse-maps a physical host path inside a bind mount back to the container's virtual path.
pub fn reverse_map_container_bind(cid: u32, phys_path: &str) -> Option<String> {
    if cid == 0 {
        return None;
    }
    let reg = CONTAINERS.lock();
    let c = reg.slots.iter().find(|s| s.active && s.id == cid)?;
    for b in &c.binds {
        if phys_path == b.host_path {
            return Some(b.container_path.clone());
        }
        if let Some(tail) = phys_path.strip_prefix(b.host_path.as_str()) {
            if tail.starts_with('/') {
                return Some(format!("{}{}", b.container_path, tail));
            }
        }
    }
    None
}

/// Reaps dead/orphan container processes and reconciles registry state so `ps`/`stop`/`rm` stay accurate.
pub fn refresh_all_containers() {
    ostd::scheduler::reap_orphan_zombies();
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
        let (used, pids) = live_container_usage(cid);
        let mut reg = CONTAINERS.lock();
        if let Some(c) = reg.slots.iter_mut().find(|s| s.active && s.id == cid) {
            c.peak_pages = c.peak_pages.max(used);
            c.pid_count = pids;
            if pids == 0 && c.status == CTR_STATUS_RUNNING {
                c.status = if c.stopping { CTR_STATUS_STOPPED } else { CTR_STATUS_EXITED };
                c.used_pages = 0;
                c.finished_tick = ostd::arch::x86_64::idt::timer_ticks();
            } else {
                c.used_pages = used;
            }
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

/// Sends `sig` (SIGTERM=15 or SIGKILL=9) to a container's process group and all member slots.
/// Returns `Ok(true)` if processes remain alive, `Ok(false)` if already stopped/exited.
pub fn signal_container(id: u32, key: &str, sig: u8) -> Result<bool, i64> {
    refresh_all_containers();
    let (cid, pgid, status) = {
        let mut reg = CONTAINERS.lock();
        let Some(c) = reg.slots.iter_mut().find(|s| matches_target(s, id, key)) else {
            return Err(-2);
        };
        if c.status != CTR_STATUS_RUNNING {
            return Ok(false);
        }
        c.stopping = true;
        (c.id, c.pgid, c.status)
    };
    if status != CTR_STATUS_RUNNING {
        return Ok(false);
    }
    if pgid > 1 {
        let _ = ostd::scheduler::send_signal_pgrp(0, pgid, sig as usize);
    }
    let slots = collect_container_slots(cid);
    for info in ostd::scheduler::occupied_slots_snapshot() {
        if slots.contains(&info.slot) {
            let _ = ostd::scheduler::send_signal(info.pid, sig as usize);
        }
    }
    refresh_all_containers();
    let still_running = {
        let reg = CONTAINERS.lock();
        reg.slots
            .iter()
            .find(|s| s.active && s.id == cid)
            .is_some_and(|s| s.status == CTR_STATUS_RUNNING)
    };
    Ok(still_running)
}

/// Removes a container entry by ID, name, or short ID (optionally forcing SIGKILL first).
/// Returns its `log_path` so caller/API can clean up temporary log files.
pub fn remove_container(id: u32, key: &str, force: bool) -> Result<String, i64> {
    if force {
        let _ = signal_container(id, key, 9);
    }
    refresh_all_containers();
    let mut reg = CONTAINERS.lock();
    let Some(c) = reg.slots.iter_mut().find(|s| matches_target(s, id, key)) else {
        return Err(-2);
    };
    if c.status == CTR_STATUS_RUNNING && c.pid_count > 0 {
        return Err(-16); // -EBUSY
    }
    let log_path = c.log_path.clone();
    *c = ContainerSlot::empty();
    Ok(log_path)
}

pub fn lookup_log_path(id: u32, key: &str) -> Result<(u32, String), i64> {
    let reg = CONTAINERS.lock();
    let Some(c) = reg.slots.iter().find(|s| matches_target(s, id, key)) else {
        return Err(-2);
    };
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
            let host_raw = read_cstr(&buf[0..64]);
            let ctr_raw = read_cstr(&buf[64..128]);
            let (host_path, container_path) = match validate_bind_pair(&host_raw, &ctr_raw) {
                Ok(pair) => pair,
                Err(e) => return e,
            };
            let mut reg = CONTAINERS.lock();
            let Some(c) = reg.slots.iter_mut().find(|s| s.active && s.id == id) else {
                return -2;
            };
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
            let cmd = read_cstr(&buf[0..128]);
            let log_path = read_cstr(&buf[128..224]);
            let env_blob = read_cstr(&buf[224..480]);
            let mut reg = CONTAINERS.lock();
            let Some(c) = reg.slots.iter_mut().find(|s| s.active && s.id == id) else {
                return -2;
            };
            c.cmd = cmd;
            c.log_path = log_path;
            c.env_blob = env_blob;
            c.detached = (param & 1) != 0;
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
                if write_user_bytes(data_ptr + (i * EXT_INFO_BYTES) as u64, raw).is_err() {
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
                reg.slots
                    .iter()
                    .find(|c| matches_target(c, id, name))
                    .map(encode_ext_info)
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
                reg.slots
                    .iter()
                    .find(|c| matches_target(c, id, name))
                    .map(|c| c.env_blob.clone())
            };
            let Some(env_val) = env_str else { return -2 };
            let mut out = [0u8; ENV_BLOB_BYTES];
            write_fixed(&mut out, &env_val);
            write_user_bytes(data_ptr, &out).map(|_| 0).unwrap_or(-14)
        }
        CTR_OP_ATTACH_EXEC => {
            let slot = ostd::scheduler::active_slot();
            let mut reg = CONTAINERS.lock();
            let Some(c) = reg.slots.iter_mut().find(|s| s.active && s.id == id) else {
                return -2;
            };
            if c.status != CTR_STATUS_RUNNING {
                return -19; // -ENODEV (not running)
            }
            c.pid_count = c.pid_count.saturating_add(1);
            drop(reg);
            set_process_container_id(slot, id);
            0
        }
        _ => -22,
    }
}
