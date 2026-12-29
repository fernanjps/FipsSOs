#![forbid(unsafe_code)]

//! Descriptor closing, epoll invalidation, and exited-slot resource reclamation (`L12-01`).

use crate::vfs::{remove_process_fd, VfsDeviceNode};
use super::GLOBAL_VFS;

fn close_socket_node(sid: u64) {
    if !crate::vfs::any_process_holds_socket(sid) {
        super::epoll::remove_socket_watches(sid);
        super::sockopt::remove_inet_opts(sid);
        if !super::httpd_bg::owns_listener(sid) {
            let _ = ostd::net::close_any_socket(sid);
        }
    }
}

pub(crate) fn release_closed_fd_node(node: VfsDeviceNode) -> Result<(), i64> {
    let desc_id = node.open_desc_id();
    let res = if let Some(sid) = node.socket_id {
        close_socket_node(sid);
        Ok(())
    } else if let Some(eid) = node.epoll_id {
        super::epoll::close_epoll_node(eid);
        Ok(())
    } else if let Some(uid) = node.unix_sock_id {
        super::sock_ipc::close_unix_socket_node(uid);
        Ok(())
    } else {
        GLOBAL_VFS.lock().finish_closed_fd_node(&node)
    };
    super::epoll::on_desc_possibly_closed(desc_id);
    res
}

/// Linux `sys_close` (syscall 3): closes the calling process's virtual FD, recycles its slot,
/// invalidates stale `epoll` watches, and releases the underlying description if unreferenced.
pub fn sys_close(fd: u64) -> i64 {
    let slot = ostd::scheduler::active_slot();
    if let Some(node) = remove_process_fd(slot, fd) {
        return match release_closed_fd_node(node) {
            Ok(()) => 0,
            Err(e) => e,
        };
    }
    -9 // -EBADF
}

/// Flushes/releases regular-file nodes, dynamic FDs, and sockets dropped from a process FD table.
pub fn finish_orphan_nodes(nodes: alloc::vec::Vec<VfsDeviceNode>) {
    for node in nodes {
        let _ = release_closed_fd_node(node);
    }
}

/// Reclaims residual open file descriptors/VMOs/sockets for any recently freed/killed slots.
pub fn reclaim_dead_process_fds() {
    ostd::scheduler::reap_orphan_zombies();
    let mask = ostd::scheduler::take_reclaimed_slots_mask();
    if ostd::scheduler::slot_bitset_is_empty(&mask) {
        return;
    }
    for slot in 2..(ostd::scheduler::MAX_PROCESS_SLOTS as u64) {
        if ostd::scheduler::slot_bitset_contains(&mask, slot) {
            // A shared FD owner can outlive this worker. Its owner mapping has
            // already been reset, but the per-slot cgroup mirror is still pinned.
            let cid = crate::container_cgroup::get_slot_container_id_fast(slot);
            finish_orphan_nodes(crate::vfs::cleanup_process_fds(slot));
            super::musl_compat::reset_slot_umask(slot);
            let _ = super::cap_sys::on_exit_slot(slot);
            crate::seccomp::on_exit_slot(slot);
            super::gecko_compat::on_exit_slot_prctl(slot);
            if cid != 0 {
                let status = ostd::scheduler::reclaimed_slot_wait_status(slot);
                let signal = status & 0x7f;
                let exit_code = if signal == 0 { status >> 8 } else { 128 + signal };
                crate::container::on_process_exit(cid, exit_code);
            }
        }
    }
    crate::vfs::page_cache::reclaim_orphans();
    ostd::scheduler::finish_reclaimed_slots(mask);
}
