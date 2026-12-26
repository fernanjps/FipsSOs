#![forbid(unsafe_code)]

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use ostd::sync::SpinLock;

use super::devfs_sysfs::{FD_STDERR, FD_STDIN, FD_STDOUT};

pub use super::node::VfsDeviceNode;
pub use super::proc_meta::*;

/// Per-process descriptor table upper bound (`0..RLIMIT_NOFILE_MAX`), allowing `dup2(0, 1024)`
/// in one process without impacting any other process or global `select()` descriptors (`L12-01`).
pub const RLIMIT_NOFILE_MAX: u64 = 4096;

/// Dense per-process file descriptor table with lowest-free POSIX FD allocation and recycling.
#[derive(Clone)]
pub struct ProcessFdTable {
    slots: Vec<Option<VfsDeviceNode>>,
    pub cwd: String,
    pub program_name: String,
    pub cmdline: Vec<u8>,
    pub root_dir: String,
    pub hostname: String,
    pub container_id: u32,
    pub(super) exited: bool,
}

impl ProcessFdTable {
    pub fn new() -> Self {
        let mut slots = Vec::with_capacity(16);
        slots.push(Some(VfsDeviceNode::new_console(FD_STDIN, "stdin")));
        slots.push(Some(VfsDeviceNode::new_console(FD_STDOUT, "stdout")));
        slots.push(Some(VfsDeviceNode::new_console(FD_STDERR, "stderr")));
        Self {
            slots,
            cwd: String::from("/"),
            program_name: String::new(),
            cmdline: Vec::new(),
            root_dir: String::from("/"),
            hostname: String::from("fipsos-pc"),
            container_id: 0,
            exited: false,
        }
    }

    #[inline]
    pub fn get(&self, fd: u64) -> Option<&VfsDeviceNode> {
        self.slots.get(fd as usize).and_then(Option::as_ref)
    }

    #[inline]
    pub fn get_mut(&mut self, fd: u64) -> Option<&mut VfsDeviceNode> {
        self.slots.get_mut(fd as usize).and_then(Option::as_mut)
    }

    #[inline]
    pub fn contains_fd(&self, fd: u64) -> bool {
        self.get(fd).is_some()
    }

    pub fn values(&self) -> impl Iterator<Item = &VfsDeviceNode> {
        self.slots.iter().filter_map(Option::as_ref)
    }

    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut VfsDeviceNode> {
        self.slots.iter_mut().filter_map(Option::as_mut)
    }

    pub fn iter(&self) -> impl Iterator<Item = (u64, &VfsDeviceNode)> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(idx, slot)| slot.as_ref().map(|node| (idx as u64, node)))
    }

    /// Finds the lowest unused FD index `>= min_fd` strictly within `0..RLIMIT_NOFILE_MAX`.
    pub fn alloc_lowest_fd(&self, min_fd: u64) -> Result<u64, i64> {
        if min_fd >= RLIMIT_NOFILE_MAX {
            return Err(-24); // -EMFILE
        }
        let start = min_fd as usize;
        for idx in start..self.slots.len() {
            if self.slots[idx].is_none() {
                return Ok(idx as u64);
            }
        }
        let next = self.slots.len().max(start) as u64;
        if next >= RLIMIT_NOFILE_MAX {
            return Err(-24); // -EMFILE
        }
        Ok(next)
    }

    pub fn set(&mut self, fd: u64, mut node: VfsDeviceNode) -> Result<Option<VfsDeviceNode>, i64> {
        if fd >= RLIMIT_NOFILE_MAX {
            return Err(-9); // -EBADF
        }
        let idx = fd as usize;
        if idx >= self.slots.len() {
            self.slots.resize(idx + 1, None);
        }
        node.fd = fd;
        Ok(self.slots[idx].replace(node))
    }

    pub fn remove(&mut self, fd: u64) -> Option<VfsDeviceNode> {
        let removed = self.slots.get_mut(fd as usize)?.take();
        while self.slots.last().is_some_and(Option::is_none) {
            self.slots.pop();
        }
        removed
    }

    pub fn take_all(&mut self) -> Vec<VfsDeviceNode> {
        core::mem::take(&mut self.slots).into_iter().flatten().collect()
    }
}

#[inline]
fn owner(slot: u64) -> u64 {
    ostd::scheduler::slot_fd_owner(slot)
}

pub static PROCESS_FD_MAP: SpinLock<BTreeMap<u64, ProcessFdTable>> =
    SpinLock::new(BTreeMap::new());

/// First internal VFS staging ID (`0..=9` are reserved for boot static device entries in `GLOBAL_VFS`).
pub const FIRST_DYNAMIC_FD: u64 = 10;

static NEXT_INTERNAL_VFS_ID: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(FIRST_DYNAMIC_FD);

/// Allocates an internal monotonic ID for temporary VFS staging nodes (never exposed as user FDs).
pub fn alloc_unified_fd() -> u64 {
    NEXT_INTERNAL_VFS_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
}

/// Keeps internal boot-time staging IDs strictly above static mount entries (`mount.rs`).
pub fn reserve_unified_fd(id: u64) {
    let target = id.saturating_add(1);
    let mut cur = NEXT_INTERNAL_VFS_ID.load(core::sync::atomic::Ordering::Relaxed);
    while cur < target {
        match NEXT_INTERNAL_VFS_ID.compare_exchange_weak(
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

/// Checks whether `slot`'s process FD table has at least one unused descriptor `< RLIMIT_NOFILE_MAX`.
pub fn has_free_process_fd(slot: u64) -> bool {
    let slot = owner(slot);
    let map = PROCESS_FD_MAP.lock();
    map.get(&slot).is_none_or(|table| table.alloc_lowest_fd(0).is_ok())
}

/// Installs `node` at the lowest unused virtual FD `0..RLIMIT_NOFILE_MAX` of `slot`'s process table.
pub fn install_lowest_process_fd(slot: u64, node: VfsDeviceNode) -> Result<u64, i64> {
    let slot = owner(slot);
    let mut map = PROCESS_FD_MAP.lock();
    let table = map.entry(slot).or_insert_with(ProcessFdTable::new);
    let fd = table.alloc_lowest_fd(0)?;
    let _ = table.set(fd, node)?;
    Ok(fd)
}

/// Atomically installs a pair of nodes (e.g., `pipe2` or `socketpair`) at the two lowest unused FDs.
pub fn install_lowest_process_fd_pair(
    slot: u64,
    n0: VfsDeviceNode,
    n1: VfsDeviceNode,
) -> Result<(u64, u64), i64> {
    let slot = owner(slot);
    let mut map = PROCESS_FD_MAP.lock();
    let table = map.entry(slot).or_insert_with(ProcessFdTable::new);
    let fd0 = table.alloc_lowest_fd(0)?;
    let fd1 = table.alloc_lowest_fd(fd0 + 1)?;
    let _ = table.set(fd0, n0)?;
    let _ = table.set(fd1, n1)?;
    Ok((fd0, fd1))
}

/// Synchronizes `file_size` and `dirty` on any descriptors in `slot`'s table matching `handle_raw`.
pub fn sync_process_fd_size(slot: u64, handle_raw: u32, new_len: usize) {
    let slot = owner(slot);
    if let Some(table) = PROCESS_FD_MAP.lock().get_mut(&slot) {
        for node in table.values_mut() {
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
        return table.get(fd).cloned();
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
    let displaced = replace_table_fd(table, fd, node).ok().flatten();
    let released = displaced.is_some() && super::flock::prune_closed_locks(&map);
    drop(map);
    if released
        || displaced
            .as_ref()
            .is_some_and(|node| {
                node.pipe.is_some()
                    || node.pty.is_some()
                    || node.eventfd.is_some()
                    || node.timerfd.is_some()
                    || node.signalfd.is_some()
                    || node.inotify.is_some()
            })
    {
        ostd::scheduler::wake_io_waiters();
    }
    displaced
}

/// Increments manual reference counts (`pty`, `pipe`) for a cloned descriptor node.
pub fn retain_node_refs(node: &VfsDeviceNode) {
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

/// Pin every reference before another thread can close the sender's last descriptor.
pub fn stage_rights(slot: u64, sender: u64, fds: &[i32]) -> Result<Vec<u64>, i64> {
    let slot = owner(slot);
    let map = PROCESS_FD_MAP.lock();
    let table = map.get(&slot).ok_or(-9i64)?;
    let mut nodes = Vec::new();
    nodes.try_reserve_exact(fds.len()).map_err(|_| -12i64)?;
    for &fd in fds {
        let mut node = table.get(fd as u64).ok_or(-9i64)?.clone();
        if node.unix_sock_id == Some(sender) { return Err(-22); }
        node.fd = 0;
        node.flags &= !0x80000;
        nodes.push(node);
    }
    super::unix_sock::register_inflight_fds(nodes)
}

/// Predict FD numbers without publishing anything. Copyout runs outside the FD lock.
/// On a concurrent open, retry the syscall instead of overwriting or closing a reused FD.
pub fn install_process_fds_batch(
    slot: u64,
    ids: &[u64],
    cloexec: bool,
    copyout: impl FnOnce(&[i32]) -> Result<(), i64>,
) -> Result<(), i64> {
    if ids.is_empty() { return copyout(&[]); }
    let slot = owner(slot);
    let nodes = super::unix_sock::snapshot_inflight_nodes(ids);
    if nodes.len() != ids.len() { return Err(-9); }
    let mut fds = Vec::new();
    fds.try_reserve_exact(nodes.len()).map_err(|_| -12i64)?;
    let mut next = 0;
    {
        let map = PROCESS_FD_MAP.lock();
        let table = map.get(&slot).ok_or(-9i64)?;
        for _ in ids {
            let fd = table.alloc_lowest_fd(next)?;
            fds.push(fd as i32);
            next = fd + 1;
        }
    }
    copyout(&fds)?;
    let mut map = PROCESS_FD_MAP.lock();
    let table = map.get_mut(&slot).ok_or(-9i64)?;
    if table.exited { return Err(-9); }
    if fds.iter().any(|&fd| table.contains_fd(fd as u64)) { return Err(-11); }
    let extra = (next as usize).saturating_sub(table.slots.len());
    table.slots.try_reserve(extra).map_err(|_| -12i64)?;
    for (fd, mut node) in fds.into_iter().zip(nodes) {
        if cloexec { node.flags |= 0x80000; } else { node.flags &= !0x80000; }
        let _ = table.set(fd as u64, node)?;
    }
    super::unix_sock::detach_inflight_ids(ids);
    Ok(())
}

/// Closes one installed pipe or PTY endpoint. Cloned inspection snapshots never change these counts.
pub(crate) fn close_pipe_end_pub(node: &VfsDeviceNode) -> bool {
    close_pipe_end(node)
}

fn close_pipe_end(node: &VfsDeviceNode) -> bool {
    if let Some(ep) = node.pty {
        super::pty::dec_ref(ep);
        return true;
    }
    let Some(pipe) = &node.pipe else { return false; };
    let mut pipe = pipe.lock();
    pipe.on_end_closed(node.is_pipe_write);
    true
}

/// Scheduler exit hook. Return whether waiters should be woken under its runqueue lock.
pub(crate) fn close_process_pipes(owner_slot: u64) -> bool {
    let mut dropped = Vec::new();
    let wake = {
        let mut map = PROCESS_FD_MAP.lock();
        let Some(table) = map.get_mut(&owner_slot) else { return false; };
        table.exited = true;
        let mut closed = false;
        let pipe_fds: Vec<u64> = table
            .iter()
            .filter_map(|(fd, node)| {
                let is_pipe = close_pipe_end(node);
                closed |= is_pipe
                    || node.eventfd.is_some()
                    || node.timerfd.is_some()
                    || node.signalfd.is_some()
                    || node.inotify.is_some();
                is_pipe.then_some(fd)
            })
            .collect();
        for fd in pipe_fds {
            if let Some(node) = table.remove(fd) {
                dropped.push(node);
            }
        }
        super::flock::prune_closed_locks(&map) || closed
    };
    for node in &dropped {
        crate::syscall::epoll::on_desc_possibly_closed(node.open_desc_id());
    }
    drop(dropped);
    wake
}

pub(crate) fn replace_table_fd(
    table: &mut ProcessFdTable,
    fd: u64,
    node: VfsDeviceNode,
) -> Result<Option<VfsDeviceNode>, i64> {
    let displaced = table.set(fd, node)?;
    if let Some(ref prev) = displaced {
        close_pipe_end(prev);
    }
    Ok(displaced)
}

/// Updates an existing descriptor node in `slot`'s table.
pub fn update_process_node(slot: u64, fd: u64, node: VfsDeviceNode) {
    let slot = owner(slot);
    if let Some(current) = PROCESS_FD_MAP.lock().get_mut(&slot).and_then(|t| t.get_mut(fd)) {
        if current.same_description(&node) {
            current.dirty |= node.dirty;
            current.file_size = node.file_size;
        }
    }
}

/// Returns `true` if any active process or in-flight `SCM_RIGHTS` message holds `handle`.
pub fn any_process_holds_handle(handle: kernel_objects::HandleId) -> bool {
    if handle == kernel_objects::HandleId::null() {
        return false;
    }
    let map = PROCESS_FD_MAP.lock();
    let held = map.values()
        .any(|t| t.values().any(|n| n.handle == handle));
    held || super::unix_sock::any_inflight_fd(|n| n.handle == handle)
}

/// Returns `true` if any active process or in-flight `SCM_RIGHTS` message holds TCP `socket_id`.
pub fn any_process_holds_socket(socket_id: u64) -> bool {
    let map = PROCESS_FD_MAP.lock();
    let held = map.values()
        .any(|t| t.values().any(|n| n.socket_id == Some(socket_id)));
    held || super::unix_sock::any_inflight_fd(|n| n.socket_id == Some(socket_id))
}

/// Returns `true` if any active process or in-flight `SCM_RIGHTS` message holds `epoll_id`.
pub fn any_process_holds_epoll(epoll_id: u64) -> bool {
    let map = PROCESS_FD_MAP.lock();
    let held = map.values()
        .any(|t| t.values().any(|n| n.epoll_id == Some(epoll_id)));
    held || super::unix_sock::any_inflight_fd(|n| n.epoll_id == Some(epoll_id))
}

/// Returns `true` if any active process or in-flight `SCM_RIGHTS` message holds `perf_id`.
pub fn any_process_holds_perf_id(perf_id: u64) -> bool {
    let map = PROCESS_FD_MAP.lock();
    let held = map.values()
        .any(|t| t.values().any(|n| n.perf_id == Some(perf_id)));
    held || super::unix_sock::any_inflight_fd(|n| n.perf_id == Some(perf_id))
}

/// Returns `true` if any active process or in-flight `SCM_RIGHTS` message holds `AF_UNIX` `unix_id`.
pub fn any_process_holds_unix_socket(unix_id: u64) -> bool {
    let map = PROCESS_FD_MAP.lock();
    let held = map.values()
        .any(|t| t.values().any(|n| n.unix_sock_id == Some(unix_id)));
    held || super::unix_sock::any_inflight_fd(|n| n.unix_sock_id == Some(unix_id))
}

/// Returns `true` if any active process or in-flight `SCM_RIGHTS` message holds `desc_id`.
pub fn any_process_holds_desc_id(desc_id: u64) -> bool {
    let map = PROCESS_FD_MAP.lock();
    let held = map.values()
        .any(|t| t.values().any(|n| n.open_desc_id() == desc_id));
    held || super::unix_sock::any_inflight_fd(|n| n.open_desc_id() == desc_id)
}

/// Removes and returns a file descriptor from process `slot`'s table, recycling the FD index.
pub fn remove_process_fd(slot: u64, fd: u64) -> Option<VfsDeviceNode> {
    let slot = owner(slot);
    let (node, wake_pipe) = {
        let mut map = PROCESS_FD_MAP.lock();
        let table = map.entry(slot).or_insert_with(ProcessFdTable::new);
        let node = table.remove(fd)?;
        let wake_pipe = close_pipe_end(&node)
            || node.eventfd.is_some()
            || node.timerfd.is_some()
            || node.signalfd.is_some()
            || node.inotify.is_some();
        let released = super::flock::release_posix_locks_for_node(slot, &node)
            | super::flock::prune_closed_locks(&map);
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
    for node in parent_table.values() {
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
    let child_cid = parent_table.container_id;
    let replaced = map.insert(child_slot, parent_table);
    let mut wake_pipe = false;
    if let Some(ref table) = replaced {
        for node in table.values() {
            wake_pipe |= close_pipe_end(node);
        }
    }
    let released = super::flock::prune_closed_locks(&map);
    drop(map);
    crate::container_cgroup::set_slot_container_id(child_slot, child_cid);
    drop(replaced);
    if wake_pipe || released {
        ostd::scheduler::wake_io_waiters();
    }
}

/// Closes all `FD_CLOEXEC` (`0x80000`) descriptors belonging to `slot` on POSIX `execve`.
pub fn close_cloexec_fds(slot: u64) -> Vec<VfsDeviceNode> {
    let slot = owner(slot);
    let mut closed = Vec::new();
    let mut dropped_pipes = Vec::new();
    let mut map = PROCESS_FD_MAP.lock();
    let Some(table) = map.get_mut(&slot) else {
        return closed;
    };
    let fds: Vec<u64> = table
        .iter()
        .filter(|(_, n)| (n.flags & 0x80000) != 0)
        .map(|(fd, _)| fd)
        .collect();
    let mut wake_pipe = false;
    for fd in fds {
        if let Some(node) = table.remove(fd) {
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
    for node in &dropped_pipes {
        crate::syscall::epoll::on_desc_possibly_closed(node.open_desc_id());
    }
    drop(dropped_pipes);
    if wake_pipe
        || released
        || closed.iter().any(|node| {
            node.eventfd.is_some() || node.timerfd.is_some() || node.signalfd.is_some() || node.inotify.is_some()
        })
    {
        ostd::scheduler::wake_io_waiters();
    }
    closed
}

/// Cleans up all open file descriptors for process `slot` upon termination,
/// returning closed regular file nodes so their VMO handles/dirty state can be flushed.
pub fn cleanup_process_fds(slot: u64) -> Vec<VfsDeviceNode> {
    let mut orphans = Vec::new();
    let mut dropped = Vec::new();
    let mut wake_pipe = false;
    {
        let mut map = PROCESS_FD_MAP.lock();
        if let Some(mut table) = map.remove(&slot) {
            for node in table.take_all() {
                if close_pipe_end(&node) {
                    wake_pipe = true;
                    dropped.push(node);
                } else if node.socket_id.is_some()
                    || node.unix_sock_id.is_some()
                    || node.epoll_id.is_some()
                    || node.perf_id.is_some()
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
    crate::container_cgroup::set_slot_container_id(slot, 0);
    for node in &dropped {
        crate::syscall::epoll::on_desc_possibly_closed(node.open_desc_id());
    }
    drop(dropped);
    crate::ext2::drain_deferred_open_inodes();
    if wake_pipe {
        ostd::scheduler::wake_io_waiters();
    }
    orphans
}
