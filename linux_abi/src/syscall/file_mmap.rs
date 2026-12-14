#![forbid(unsafe_code)]

//! Private file mappings across the VFS, with page-cache shared mappings on ext2 and FAT32.

use alloc::vec;
use ostd::arch::syscall::write_user_bytes;
use ostd::mm::{map_anonymous_user_memory_at, protect_user_segment, unmap_user_pages};

use crate::vfs::{VfsDeviceNode, MAP_FIXED, MAP_PRIVATE, MAP_SHARED, PROT_EXEC, PROT_READ, PROT_WRITE};
use super::GLOBAL_VFS;

/// Attempts to map a regular file via `MAP_PRIVATE` or `MAP_SHARED`.
/// Returns `Some(Ok(vaddr))` / `Some(Err(errno))` if handled, or `None` to fall back to VMO/device mmap.
pub fn try_mmap_regular_file(
    node: &VfsDeviceNode,
    addr: u64,
    len: usize,
    prot: u64,
    flags: u64,
    offset: usize,
) -> Option<Result<u64, i64>> {
    if node.is_device || node.pipe.is_some() || node.pty.is_some() || node.socket_id.is_some()
        || node.unix_sock_id.is_some() || node.eventfd.is_some() || node.epoll_id.is_some() {
        return None;
    }
    if node.is_dir {
        return Some(Err(-19)); // -ENODEV
    }
    let is_shared = (flags & MAP_SHARED) != 0;
    let is_private = (flags & MAP_PRIVATE) != 0;
    if is_shared == is_private {
        return Some(Err(-22)); // -EINVAL: must specify exactly one of MAP_SHARED or MAP_PRIVATE
    }

    let access = node.status_flags() & 3;
    if access == 1 {
        return Some(Err(-13));
    }
    let readable = (prot & PROT_READ) != 0;
    let writable = (prot & PROT_WRITE) != 0;
    let executable = (prot & PROT_EXEC) != 0;
    let is_fixed = (flags & MAP_FIXED) != 0;
    let target_vaddr = if is_fixed { addr } else { 0 };

    if is_shared {
        let write_access = if access == 2 { super::sandbox::check_write_fd_sandbox(node) } else { Err(-13) };
        if writable {
            if let Err(e) = write_access {
                return Some(Err(e));
            }
        }
        let mapped = crate::vfs::page_cache::map_file_shared(
            target_vaddr, len, writable, executable, write_access.is_ok(), node, offset,
        )?;
        return Some(match mapped {
            Ok(vaddr) if !readable && !writable && !executable => {
                if protect_user_segment(vaddr, len, false, false, false).is_err() {
                    let _ = crate::vfs::page_cache::unmap_shared_range(
                        ostd::mm::active_vm_space_token(),
                        vaddr,
                        len,
                    );
                    Err(-12)
                } else {
                    Ok(vaddr)
                }
            }
            other => other,
        });
    }

    // MAP_PRIVATE on any regular file (`ext2`, `fat32`, `tarfs`, `diskfs`, RAM VFS):
    // allocate private zeroed pages, copy file bytes from `offset`, apply final W^X protections.
    let add_pages = len.div_ceil(4096);
    if let Err(e) = crate::container::check_and_reserve_cgroup_pages(add_pages) {
        return Some(Err(e));
    }
    if is_fixed {
        if let Err(e) = crate::vfs::page_cache::unmap_shared_range(ostd::mm::active_vm_space_token(), addr, len) {
            return Some(Err(e));
        }
    }
    let mapped_vaddr = match map_anonymous_user_memory_at(target_vaddr, len, true, false) {
        Ok(v) => v,
        Err(_) => return Some(Err(-12)), // -ENOMEM
    };

    let mut reader = node.clone();
    reader.positional_io(offset);
    let mut kbuf = vec![0u8; 4096];
    let mut done = 0usize;
    while done < len {
        let step = (len - done).min(kbuf.len());
        let read_res = GLOBAL_VFS.lock().read_node_vmo(&mut reader, &mut kbuf[..step]);
        match read_res {
            Ok(0) => break, // EOF: remaining bytes stay zero-filled
            Ok(n) => {
                if write_user_bytes(mapped_vaddr + done as u64, &kbuf[..n]).is_err() {
                    let _ = unmap_user_pages(mapped_vaddr, len);
                    return Some(Err(-14));
                }
                done += n;
            }
            Err(e) => {
                let _ = unmap_user_pages(mapped_vaddr, len);
                return Some(Err(e));
            }
        }
    }

    if !readable || !writable || executable {
        if protect_user_segment(mapped_vaddr, len, readable, writable, executable).is_err() {
            let _ = unmap_user_pages(mapped_vaddr, len);
            return Some(Err(-12));
        }
    }
    Some(Ok(mapped_vaddr))
}
