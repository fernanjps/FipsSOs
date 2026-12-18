#![forbid(unsafe_code)]

//! Private file mappings across the VFS, with page-cache shared mappings on ext2 and FAT32,
//! lazy zero-frame `PROT_NONE`, `O_PATH` rejection, and `MAP_FIXED_NOREPLACE` (`L12-07`).

use alloc::vec;
use ostd::arch::syscall::write_user_bytes;
use ostd::mm::{
    has_user_mapping_overlap, map_anonymous_user_memory_at, map_shared_frames_to_user,
    protect_user_segment, reserve_user_prot_none_at, unmap_user_pages, PAGE_SIZE,
};

use crate::vfs::{
    VfsDeviceNode, MAP_FIXED, MAP_FIXED_NOREPLACE, MAP_PRIVATE, MAP_SHARED, PROT_EXEC, PROT_READ,
    PROT_WRITE,
};
use super::GLOBAL_VFS;

const O_PATH: u64 = 0x200000;

fn live_regular_file_size(node: &VfsDeviceNode) -> usize {
    if let Some(inode) = &node.ext2_inode {
        if let Ok(st) = inode.stat() {
            return st.size as usize;
        }
    }
    if crate::fat32::is_fat32_path(&node.path) {
        if let Some((_, sz)) = crate::fat32::stat_path(&node.path) {
            return sz;
        }
    }
    let vfs = GLOBAL_VFS.lock();
    vfs.shared_vmo_state
        .get(&node.handle.raw())
        .map_or(node.file_size, |(sz, _)| *sz)
}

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
    if (node.flags & O_PATH) != 0 || (node.status_flags() & O_PATH) != 0 {
        return Some(Err(-9)); // -EBADF: O_PATH descriptors cannot be mmapped
    }
    if node.is_device
        || node.pipe.is_some()
        || node.pty.is_some()
        || node.socket_id.is_some()
        || node.unix_sock_id.is_some()
        || node.eventfd.is_some()
        || node.timerfd.is_some()
        || node.signalfd.is_some()
        || node.inotify.is_some()
        || node.epoll_id.is_some()
    {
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
        return Some(Err(-13)); // -EACCES: O_WRONLY fd cannot be mmapped
    }
    let readable = (prot & PROT_READ) != 0;
    let writable = (prot & PROT_WRITE) != 0;
    let executable = (prot & PROT_EXEC) != 0;
    let is_fixed_noreplace = (flags & MAP_FIXED_NOREPLACE) != 0;
    let is_fixed = (flags & MAP_FIXED) != 0 || is_fixed_noreplace;
    if is_fixed_noreplace && has_user_mapping_overlap(addr, len) {
        return Some(Err(-17)); // -EEXIST
    }
    let target_vaddr = if is_fixed { addr } else { 0 };

    if let Some(ref mfd) = node.memfd {
        if is_shared && writable && access != 2 {
            return Some(Err(-13)); // -EACCES
        }
        return Some(mfd.mmap(target_vaddr, len, readable, writable, executable, is_shared, access == 2, offset));
    }

    // Lazy `PROT_NONE` reservation: allocate ZERO physical frames and copy ZERO bytes (`L12-07`).
    if !readable && !writable && !executable {
        if is_fixed && !is_fixed_noreplace {
            let cr3 = ostd::mm::active_vm_space_token();
            if let Err(e) = crate::vfs::page_cache::unmap_shared_range(cr3, addr, len) {
                return Some(Err(e));
            }
            if unmap_user_pages(addr, len).is_err() { return Some(Err(-22)); }
            super::cap_ipc::on_munmap_range(cr3, addr, len);
            crate::vfs::memfd::on_munmap_range(cr3, addr, len);
        }
        return Some(reserve_user_prot_none_at(target_vaddr, len).map_err(|_| -12i64));
    }

    if is_shared {
        let write_access = if access == 2 {
            super::sandbox::check_write_fd_sandbox(node)
        } else {
            Err(-13)
        };
        if writable {
            if let Err(e) = write_access {
                return Some(Err(e));
            }
        }
        if let Some(mapped) = crate::vfs::page_cache::map_file_shared(
            target_vaddr,
            len,
            writable,
            executable,
            write_access.is_ok(),
            node,
            offset,
        ) {
            return Some(mapped);
        }
        if node.handle != kernel_objects::HandleId::null() {
            let start_pg = offset / PAGE_SIZE;
            let num_pg = len.div_ceil(PAGE_SIZE);
            let frames_opt = {
                let vfs = GLOBAL_VFS.lock();
                vfs.open_vmo_by_handle(node.handle, kernel_objects::Rights::READ | kernel_objects::Rights::MAP)
                    .ok()
                    .and_then(|obj| obj.as_vmo().and_then(|vmo| vmo.clone_dynamic_frames(start_pg, num_pg)))
            };
            if let Some(frames_res) = frames_opt {
                let frames = match frames_res {
                    Ok(f) => f,
                    Err(_) => return Some(Err(-22)),
                };
                if let Err(e) = crate::container::check_and_reserve_cgroup_pages(num_pg) {
                    return Some(Err(e));
                }
                let cr3 = ostd::mm::active_vm_space_token();
                if target_vaddr != 0 {
                    if let Err(e) = crate::vfs::page_cache::unmap_shared_range(cr3, target_vaddr, len) {
                        return Some(Err(e));
                    }
                    crate::vfs::memfd::on_munmap_range(cr3, target_vaddr, len);
                }
                let mapped = map_shared_frames_to_user(
                    target_vaddr,
                    &frames,
                    writable,
                    executable,
                    write_access.is_ok(),
                )
                .map_err(|_| -12i64);
                if let Ok(va) = mapped {
                    super::cap_ipc::on_munmap_range(cr3, va, len);
                }
                return Some(mapped);
            }
        }
        return None;
    }

    // MAP_PRIVATE on any regular file (`ext2`, `fat32`, `tarfs`, `diskfs`, RAM VFS):
    // allocate private zeroed pages, copy only up to `file_size`, and apply final W^X protections.
    let add_pages = len.div_ceil(4096);
    if let Err(e) = crate::container::check_and_reserve_cgroup_pages(add_pages) {
        return Some(Err(e));
    }
    if is_fixed && !is_fixed_noreplace {
        let cr3 = ostd::mm::active_vm_space_token();
        if let Err(e) = crate::vfs::page_cache::unmap_shared_range(cr3, addr, len) {
            return Some(Err(e));
        }
        if unmap_user_pages(addr, len).is_err() { return Some(Err(-22)); }
        super::cap_ipc::on_munmap_range(cr3, addr, len);
        crate::vfs::memfd::on_munmap_range(cr3, addr, len);
    }
    let mapped_vaddr = match map_anonymous_user_memory_at(target_vaddr, len, true, false) {
        Ok(v) => v,
        Err(_) => return Some(Err(-12)), // -ENOMEM
    };

    let live_size = live_regular_file_size(node);
    let copy_limit = live_size.saturating_sub(offset).min(len);
    if copy_limit > 0 {
        const MMAP_STREAM_CHUNK: usize = crate::ext2::runs::READ_BYTES;
        let mut kbuf = vec![0u8; copy_limit.min(MMAP_STREAM_CHUNK)];
        let mut done = 0usize;
        if let Some(inode) = node.ext2_inode.as_ref() {
            while done < copy_limit {
                let step = (copy_limit - done).min(kbuf.len());
                let file_off = offset + done;
                let read_res = {
                    let _coh = crate::vfs::page_cache::lock_io_coherence(
                        crate::vfs::page_cache::DEV_EXT2,
                        u64::from(inode.number()),
                    );
                    let res = inode.read(file_off, &mut kbuf[..step]);
                    if let Ok(n) = res {
                        if n > 0 {
                            crate::vfs::page_cache::overlay_read_ext2(inode, file_off, &mut kbuf[..n]);
                        }
                    }
                    res
                };
                match read_res {
                    Ok(0) => break,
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
        } else {
            let mut reader = node.clone();
            reader.positional_io(offset);
            while done < copy_limit {
                let step = (copy_limit - done).min(kbuf.len());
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
