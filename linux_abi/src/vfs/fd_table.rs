#![forbid(unsafe_code)]

use alloc::collections::BTreeMap;
use alloc::string::String;
use ostd::sync::SpinLock;

use super::devfs_sysfs::{FD_STDERR, FD_STDIN, FD_STDOUT};

pub use super::node::VfsDeviceNode;

/// Process-level file descriptor table tracking open file descriptions and redirections per process.
#[derive(Clone)]
pub struct ProcessFdTable {
    pub descriptors: BTreeMap<u64, VfsDeviceNode>,
    pub next_fd: u64,
    pub cwd: String,
    pub program_name: String,
    pub root_dir: String,
    pub hostname: String,
    pub container_id: u32,
    pub(super) exited: bool,
}

impl ProcessFdTable {
    pub fn new() -> Self {
        let mut descriptors = BTreeMap::new();
        descriptors.insert(FD_STDIN, VfsDeviceNode::new_console(FD_STDIN, "stdin"));
        descriptors.insert(FD_STDOUT, VfsDeviceNode::new_console(FD_STDOUT, "stdout"));
        descriptors.insert(FD_STDERR, VfsDeviceNode::new_console(FD_STDERR, "stderr"));
        Self {
            descriptors,
            next_fd: 10,
            cwd: String::from("/"),
            program_name: String::new(),
            root_dir: String::from("/"),
            hostname: String::from("fipsos-pc"),
            container_id: 0,
            exited: false,
        }
    }
}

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
        .map(|t| if t.hostname.is_empty() { String::from("fipsos-pc") } else { t.hostname.clone() })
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
    PROCESS_FD_MAP.lock().get(&slot).map(|t| t.container_id).unwrap_or(0)
}

/// Updates the container cgroup ID bound to process `slot`.
pub fn set_process_container_id(slot: u64, cid: u32) {
    let slot = owner(slot);
    let mut map = PROCESS_FD_MAP.lock();
    let table = map.entry(slot).or_insert_with(ProcessFdTable::new);
    table.container_id = cid;
}

/// Returns all active process slots belonging to container `cid`.
pub fn collect_container_slots(cid: u32) -> alloc::vec::Vec<u64> {
    if cid == 0 {
        return alloc::vec::Vec::new();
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

pub static PROCESS_FD_MAP: SpinLock<BTreeMap<u64, ProcessFdTable>> =
    SpinLock::new(BTreeMap::new());

/// First dynamic file descriptor (`0..=9` are reserved for stdio and static `/dev/*` nodes).
pub const FIRST_DYNAMIC_FD: u64 = 10;

static NEXT_UNIFIED_FD: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(FIRST_DYNAMIC_FD);

/// Allocates a unified descriptor number (`>= 10`) shared across `CapabilityVfs` and `ProcessFdTable`.
pub fn alloc_unified_fd() -> u64 {
    NEXT_UNIFIED_FD.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
}

/// Ensures subsequent `alloc_unified_fd()` calls stay strictly above `fd`.
pub fn reserve_unified_fd(fd: u64) {
    let target = fd.saturating_add(1);
    let mut cur = NEXT_UNIFIED_FD.load(core::sync::atomic::Ordering::Relaxed);
    while cur < target {
        match NEXT_UNIFIED_FD.compare_exchange_weak(
            cur,
            target,
            core::sync::atomic::Ordering::Relaxed,
            core::sync::atomic::Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

/// Synchronizes `file_size` and `dirty` on any descriptors in `slot`'s table matching `handle_raw`.
pub fn sync_process_fd_size(slot: u64, handle_raw: u32, new_len: usize) {
    let slot = owner(slot);
    if let Some(table) = PROCESS_FD_MAP.lock().get_mut(&slot) {
        for node in table.descriptors.values_mut() {
            if node.handle.raw() == handle_raw {
                node.file_size = new_len;
                node.dirty = true;
            }
        }
    }
}

/// Retrieves a cloned `VfsDeviceNode` for descriptor `fd` belonging to process `slot`.
pub fn get_process_node(slot: u64, fd: u64) -> Option<VfsDeviceNode> {
    let slot = owner(slot);
    if let Some(table) = PROCESS_FD_MAP.lock().get(&slot) {
        return table.descriptors.get(&fd).cloned();
    }
    if fd == FD_STDIN {
        Some(VfsDeviceNode::new_console(FD_STDIN, "stdin"))
    } else if fd == FD_STDOUT {
        Some(VfsDeviceNode::new_console(FD_STDOUT, "stdout"))
    } else if fd == FD_STDERR {
        Some(VfsDeviceNode::new_console(FD_STDERR, "stderr"))
    } else {
        None
    }
}

/// Inserts or replaces a file descriptor in process `slot`'s table, returning any displaced node.
pub fn insert_process_fd(slot: u64, fd: u64, node: VfsDeviceNode) -> Option<VfsDeviceNode> {
    let slot = owner(slot);
    let mut map = PROCESS_FD_MAP.lock();
    let table = map.entry(slot).or_insert_with(ProcessFdTable::new);
    let displaced = replace_table_fd(table, fd, node);
    let released = displaced.is_some() && super::flock::prune_closed_locks(&map);
    drop(map);
    if released || displaced.as_ref().is_some_and(|node| node.pipe.is_some() || node.pty.is_some() || node.eventfd.is_some()) {
        ostd::scheduler::wake_io_waiters();
    }
    displaced
}

/// Closes one installed pipe or PTY endpoint. Cloned inspection snapshots never change these counts.
fn close_pipe_end(node: &VfsDeviceNode) -> bool {
    if let Some(ep) = node.pty {
        super::pty::dec_ref(ep);
        return true;
    }
    let Some(pipe) = &node.pipe else { return false; };
    let mut pipe = pipe.lock();
    if node.is_pipe_write {
        pipe.writers_count -= 1;
    } else {
        pipe.readers_count -= 1;
    }
    true
}

/// Scheduler exit hook. Return whether waiters should be woken under its runqueue lock.
pub(crate) fn close_process_pipes(owner_slot: u64) -> bool {
    let mut dropped = alloc::vec::Vec::new();
    let wake = {
        let mut map = PROCESS_FD_MAP.lock();
        let Some(table) = map.get_mut(&owner_slot) else { return false; };
        table.exited = true;
        let mut closed = false;
        let pipe_fds: alloc::vec::Vec<u64> = table
            .descriptors
            .iter()
            .filter_map(|(&fd, node)| {
                let is_pipe = close_pipe_end(node);
                closed |= is_pipe || node.eventfd.is_some();
                is_pipe.then_some(fd)
            })
            .collect();
        for fd in pipe_fds {
            if let Some(node) = table.descriptors.remove(&fd) {
                dropped.push(node);
            }
        }
        super::flock::prune_closed_locks(&map) || closed
    };
    drop(dropped);
    wake
}

pub(crate) fn replace_table_fd(table: &mut ProcessFdTable, fd: u64, node: VfsDeviceNode) -> Option<VfsDeviceNode> {
    let displaced = table.descriptors.insert(fd, node);
    if let Some(ref prev) = displaced {
        close_pipe_end(prev);
    }
    if fd >= table.next_fd {
        table.next_fd = fd + 1;
    }
    if fd >= FIRST_DYNAMIC_FD {
        reserve_unified_fd(fd);
    }
    displaced
}

/// Updates an existing descriptor node in `slot`'s table.
pub fn update_process_node(slot: u64, fd: u64, node: VfsDeviceNode) {
    let slot = owner(slot);
    if let Some(current) = PROCESS_FD_MAP.lock().get_mut(&slot).and_then(|t| t.descriptors.get_mut(&fd)) {
        if current.same_description(&node) {
            current.dirty |= node.dirty;
            current.file_size = node.file_size;
        }
    }
}

/// Returns `true` if any active process holds an open FD backed by `handle`.
pub fn any_process_holds_handle(handle: kernel_objects::HandleId) -> bool {
    if handle == kernel_objects::HandleId::null() {
        return false;
    }
    PROCESS_FD_MAP
        .lock()
        .values()
        .any(|t| t.descriptors.values().any(|n| n.handle == handle))
}

/// Returns `true` if any active process holds an open FD backed by TCP `socket_id`.
pub fn any_process_holds_socket(socket_id: u64) -> bool {
    PROCESS_FD_MAP
        .lock()
        .values()
        .any(|t| t.descriptors.values().any(|n| n.socket_id == Some(socket_id)))
}

/// Returns `true` if any active process holds an open FD backed by `epoll_id`.
pub fn any_process_holds_epoll(epoll_id: u64) -> bool {
    PROCESS_FD_MAP
        .lock()
        .values()
        .any(|t| t.descriptors.values().any(|n| n.epoll_id == Some(epoll_id)))
}

/// Returns `true` if any active process holds an open FD backed by `perf_id`.
pub fn any_process_holds_perf_id(perf_id: u64) -> bool {
    PROCESS_FD_MAP
        .lock()
        .values()
        .any(|t| t.descriptors.values().any(|n| n.perf_id == Some(perf_id)))
}

/// Returns `true` if any active process holds an open FD backed by `AF_UNIX` endpoint `unix_id`.
pub fn any_process_holds_unix_socket(unix_id: u64) -> bool {
    PROCESS_FD_MAP
        .lock()
        .values()
        .any(|t| t.descriptors.values().any(|n| n.unix_sock_id == Some(unix_id)))
}

/// Returns `true` if any active process still references descriptor number `fd`.
pub fn any_process_holds_fd(fd: u64) -> bool {
    PROCESS_FD_MAP
        .lock()
        .values()
        .any(|t| t.descriptors.contains_key(&fd))
}

/// Removes and returns a file descriptor from process `slot`'s table.
pub fn remove_process_fd(slot: u64, fd: u64) -> Option<VfsDeviceNode> {
    let slot = owner(slot);
    let (node, wake_pipe) = {
        let mut map = PROCESS_FD_MAP.lock();
        let table = map.get_mut(&slot)?;
        let node = table.descriptors.remove(&fd)?;
        let wake_pipe = close_pipe_end(&node) || node.eventfd.is_some();
        let released = super::flock::prune_closed_locks(&map);
        (node, wake_pipe || released)
    };
    if wake_pipe {
        ostd::scheduler::wake_io_waiters();
    }
    Some(node)
}

/// Clones parent process's file descriptor table to child process on `sys_fork`.
pub fn clone_process_fds(parent_slot: u64, child_slot: u64) {
    let mut map = PROCESS_FD_MAP.lock();
    let parent_table = map.get(&parent_slot).cloned().unwrap_or_else(ProcessFdTable::new);
    for node in parent_table.descriptors.values() {
        if let Some(ep) = node.pty {
            super::pty::inc_ref(ep);
        }
        if let Some(ref p) = node.pipe {
            let mut pipe = p.lock();
            if node.is_pipe_write {
                pipe.writers_count += 1;
            } else {
                pipe.readers_count += 1;
            }
        }
    }
    let replaced = map.insert(child_slot, parent_table);
    let mut wake_pipe = false;
    if let Some(ref table) = replaced {
        for node in table.descriptors.values() {
            wake_pipe |= close_pipe_end(node);
        }
    }
    let released = super::flock::prune_closed_locks(&map);
    drop(map);
    drop(replaced);
    if wake_pipe || released {
        ostd::scheduler::wake_io_waiters();
    }
}

/// Closes all `FD_CLOEXEC` (`0x80000`) descriptors belonging to `slot` on POSIX `execve`.
pub fn close_cloexec_fds(slot: u64) -> alloc::vec::Vec<VfsDeviceNode> {
    let slot = owner(slot);
    let mut closed = alloc::vec::Vec::new();
    let mut dropped_pipes = alloc::vec::Vec::new();
    let mut map = PROCESS_FD_MAP.lock();
    let Some(table) = map.get_mut(&slot) else {
        return closed;
    };
    let fds: alloc::vec::Vec<u64> = table
        .descriptors
        .iter()
        .filter(|(_, n)| (n.flags & 0x80000) != 0)
        .map(|(&fd, _)| fd)
        .collect();
    let mut wake_pipe = false;
    for fd in fds {
        if let Some(node) = table.descriptors.remove(&fd) {
            if close_pipe_end(&node) {
                wake_pipe = true;
                dropped_pipes.push(node);
            } else {
                closed.push(node);
            }
        }
    }
    let released = super::flock::prune_closed_locks(&map);
    drop(map);
    drop(dropped_pipes);
    if wake_pipe || released || closed.iter().any(|node| node.eventfd.is_some()) {
        ostd::scheduler::wake_io_waiters();
    }
    closed
}

/// Cleans up all open file descriptors for process `slot` upon termination,
/// returning closed regular file nodes so their VMO handles/dirty state can be flushed.
pub fn cleanup_process_fds(slot: u64) -> alloc::vec::Vec<VfsDeviceNode> {
    let mut orphans = alloc::vec::Vec::new();
    let mut dropped = alloc::vec::Vec::new();
    let mut wake_pipe = false;
    {
        let mut map = PROCESS_FD_MAP.lock();
        if let Some(mut table) = map.remove(&slot) {
            for (_, node) in core::mem::take(&mut table.descriptors) {
                if close_pipe_end(&node) {
                    wake_pipe = true;
                    dropped.push(node);
                } else if node.socket_id.is_some()
                    || node.unix_sock_id.is_some()
                    || node.epoll_id.is_some()
                    || node.fd >= FIRST_DYNAMIC_FD
                    || (!node.is_device && !node.is_dir)
                {
                    orphans.push(node);
                } else {
                    dropped.push(node);
                }
            }
        }
        wake_pipe |= super::flock::prune_closed_locks(&map);
    }
    drop(dropped);
    crate::ext2::drain_deferred_open_inodes();
    if wake_pipe {
        ostd::scheduler::wake_io_waiters();
    }
    orphans
}

