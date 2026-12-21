#![forbid(unsafe_code)]

//! Per-Process Namespace Metadata (`root`, `cwd`, `hostname`, `container_id`, `cmdline`),
//! Atomic Container Attachment (`L12-30`), and FD Listing for `/proc/<pid>/fd/*` (`L12-20`).

use alloc::string::String;
use alloc::vec::Vec;

use super::fd_table::{ProcessFdTable, VfsDeviceNode, PROCESS_FD_MAP};

#[inline]
fn owner(slot: u64) -> u64 {
    ostd::scheduler::slot_fd_owner(slot)
}

/// Returns the Mount namespace root directory for process `slot` (defaults to `"/"`).
pub fn get_process_root(slot: u64) -> String {
    let slot = owner(slot);
    PROCESS_FD_MAP
        .lock()
        .get(&slot)
        .map(|t| if t.root_dir.is_empty() { String::from("/") } else { t.root_dir.clone() })
        .unwrap_or_else(|| String::from("/"))
}

/// Commit chroot and cwd together. A losing concurrent chroot must resolve again.
pub(crate) fn confine_root(slot: u64, expected: &str, target: &str) -> Result<(), i64> {
    if !crate::container::inside_root(expected, target) {
        return Err(-13);
    }
    let mut map = PROCESS_FD_MAP.lock();
    let table = map.entry(owner(slot)).or_insert_with(ProcessFdTable::new);
    let current = if table.root_dir.is_empty() { "/" } else { &table.root_dir };
    if current != expected { return Err(-11); }
    table.root_dir = String::from(target);
    table.cwd = String::from(target);
    Ok(())
}

/// Updates the Mount namespace root directory for process `slot`.
pub fn set_process_root(slot: u64, new_root: String) {
    let slot = owner(slot);
    let mut map = PROCESS_FD_MAP.lock();
    let table = map.entry(slot).or_insert_with(ProcessFdTable::new);
    table.root_dir = new_root;
}

/// Returns the UTS namespace hostname for process `slot` (defaults to `"fipsos-pc"`).
pub fn get_process_hostname(slot: u64) -> String {
    let slot = owner(slot);
    PROCESS_FD_MAP
        .lock()
        .get(&slot)
        .map(|t| {
            if t.hostname.is_empty() {
                String::from("fipsos-pc")
            } else {
                t.hostname.clone()
            }
        })
        .unwrap_or_else(|| String::from("fipsos-pc"))
}

/// Updates the UTS namespace hostname for process `slot`.
pub fn set_process_hostname(slot: u64, new_host: String) {
    let slot = owner(slot);
    let mut map = PROCESS_FD_MAP.lock();
    let table = map.entry(slot).or_insert_with(ProcessFdTable::new);
    table.hostname = new_host;
}

/// Returns the container cgroup ID bound to process `slot` (`0` = host).
pub fn get_process_container_id(slot: u64) -> u32 {
    let slot = owner(slot);
    PROCESS_FD_MAP
        .lock()
        .get(&slot)
        .map(|t| t.container_id)
        .unwrap_or(0)
}

/// Updates the container cgroup ID bound to process `slot` and keeps the lock-free mirror in sync.
pub fn set_process_container_id(slot: u64, cid: u32) {
    let own = owner(slot);
    let mut map = PROCESS_FD_MAP.lock();
    let table = map.entry(own).or_insert_with(ProcessFdTable::new);
    table.container_id = cid;
    drop(map);
    crate::container_cgroup::set_slot_container_id(slot, cid);
    crate::container_cgroup::set_slot_container_id(own, cid);
}

/// Atomically confines `slot` into container `cid`: sets `container_id`, `root_dir`, `cwd`,
/// `hostname`, and strips all inherited host descriptors `fd > 2` (returned to be closed outside lock).
pub fn attach_process_to_container(
    slot: u64,
    cid: u32,
    root_path: String,
    hostname: String,
) -> Vec<VfsDeviceNode> {
    let own = owner(slot);
    let mut closed = Vec::new();
    let mut wake_pipe = false;
    {
        let mut map = PROCESS_FD_MAP.lock();
        let table = map.entry(own).or_insert_with(ProcessFdTable::new);
        table.container_id = cid;
        table.root_dir = root_path.clone();
        table.cwd = root_path;
        if !hostname.is_empty() {
            table.hostname = hostname;
        }
        let extra_fds: Vec<u64> = table
            .iter()
            .filter(|&(fd, _)| fd > 2)
            .map(|(fd, _)| fd)
            .collect();
        for fd in extra_fds {
            if let Some(node) = table.remove(fd) {
                if super::fd_table::close_pipe_end_pub(&node) {
                    wake_pipe = true;
                }
                closed.push(node);
            }
        }
        wake_pipe |= super::flock::prune_closed_locks(&map);
    }
    crate::container_cgroup::set_slot_container_id(slot, cid);
    crate::container_cgroup::set_slot_container_id(own, cid);
    if wake_pipe {
        ostd::scheduler::wake_io_waiters();
    }
    closed
}

/// Returns all active process slots belonging to container `cid`.
pub fn collect_container_slots(cid: u32) -> Vec<u64> {
    if cid == 0 {
        return Vec::new();
    }
    PROCESS_FD_MAP
        .lock()
        .iter()
        .filter(|(_, t)| t.container_id == cid)
        .map(|(&slot, _)| slot)
        .collect()
}

/// Returns the isolated working directory for process `slot` (defaults to `"/"`).
pub fn get_process_cwd(slot: u64) -> String {
    let slot = owner(slot);
    PROCESS_FD_MAP
        .lock()
        .get(&slot)
        .map(|t| if t.cwd.is_empty() { String::from("/") } else { t.cwd.clone() })
        .unwrap_or_else(|| String::from("/"))
}

/// Updates the isolated working directory for process `slot`.
pub fn set_process_cwd(slot: u64, new_cwd: String) {
    let slot = owner(slot);
    let mut map = PROCESS_FD_MAP.lock();
    let table = map.entry(slot).or_insert_with(ProcessFdTable::new);
    table.cwd = new_cwd;
}

/// Returns the isolated active program name for process `slot`.
pub fn get_process_program_name(slot: u64) -> String {
    let slot = owner(slot);
    PROCESS_FD_MAP
        .lock()
        .get(&slot)
        .map(|t| t.program_name.clone())
        .unwrap_or_default()
}

/// Updates the isolated active program name for process `slot`.
pub fn set_process_program_name(slot: u64, name: String) {
    let slot = owner(slot);
    let mut map = PROCESS_FD_MAP.lock();
    let table = map.entry(slot).or_insert_with(ProcessFdTable::new);
    table.program_name = name;
}

/// Stores NUL-separated `argv` bytes for `/proc/<pid>/cmdline` from raw byte slices (capped at 4096 B).
pub fn set_process_cmdline_bytes(slot: u64, args: &[Vec<u8>]) {
    let slot = owner(slot);
    let mut blob = Vec::new();
    for arg in args {
        let rem = 4096usize.saturating_sub(blob.len());
        if rem == 0 {
            break;
        }
        let take = arg.len().min(rem.saturating_sub(1));
        blob.extend_from_slice(&arg[..take]);
        blob.push(0);
    }
    let mut map = PROCESS_FD_MAP.lock();
    let table = map.entry(slot).or_insert_with(ProcessFdTable::new);
    table.cmdline = blob;
}

/// Stores NUL-separated `argv` bytes for `/proc/<pid>/cmdline` (capped at 4096 bytes).
pub fn set_process_cmdline(slot: u64, args: &[String]) {
    let slot = owner(slot);
    let mut blob = Vec::new();
    for arg in args {
        let b = arg.as_bytes();
        let rem = 4096usize.saturating_sub(blob.len());
        if rem == 0 {
            break;
        }
        let take = b.len().min(rem.saturating_sub(1));
        blob.extend_from_slice(&b[..take]);
        blob.push(0);
    }
    let mut map = PROCESS_FD_MAP.lock();
    let table = map.entry(slot).or_insert_with(ProcessFdTable::new);
    table.cmdline = blob;
}

/// Returns NUL-separated `argv` bytes for `/proc/<pid>/cmdline`.
pub fn get_process_cmdline(slot: u64) -> Vec<u8> {
    let slot = owner(slot);
    let map = PROCESS_FD_MAP.lock();
    let Some(table) = map.get(&slot) else {
        return Vec::new();
    };
    if !table.cmdline.is_empty() {
        return table.cmdline.clone();
    }
    if !table.program_name.is_empty() {
        let mut v = Vec::from(table.program_name.as_bytes());
        v.push(0);
        return v;
    }
    Vec::new()
}

/// Lists all open FD numbers for `slot` (used by `/proc/<pid>/fd`).
pub fn list_process_fds(slot: u64) -> Vec<u64> {
    let slot = owner(slot);
    PROCESS_FD_MAP
        .lock()
        .get(&slot)
        .map(|t| t.iter().map(|(fd, _)| fd).collect())
        .unwrap_or_default()
}
