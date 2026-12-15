#![forbid(unsafe_code)]

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use kernel_objects::{HandleId, HandleTable, KernelObject, Rights};
use ostd::mm::{
    has_user_mapping_overlap, map_anonymous_user_memory_at, map_shared_anonymous_user_memory_at,
    map_vmo_to_user_at, protect_user_segment, reserve_user_prot_none_at, unmap_user_pages,
    write_user_bytes, USER_SPACE_LOW_BASE,
};

pub mod audio_dev;
pub mod block_dev;
pub mod boot_media;
pub mod dev_consts;
pub mod devfs_sysfs;
pub mod dir;
pub mod ext2_io;
pub mod fat32_io;
pub mod fb_dev;
pub mod fd_table;
pub mod file_nodes;
pub mod flock;
pub mod gamepad_dev;
pub mod input_dev;
pub mod eventfd;
pub mod inotify;
pub mod ioctl;
mod ioctl_host;
mod ioctl_media;
pub mod links;
pub mod memfd;
pub mod mount;
mod mount_pseudo;
mod mount_storage;
mod network_files;
mod node;
pub mod ops_io;
pub mod ops_open;
pub mod page_cache;
pub mod pipe;
pub mod proc_meta;
pub mod procfs_extra;
pub mod procfs_pid;
pub mod procfs_task;
pub mod pty;
pub mod pty_ldisc;
pub mod rename;
pub mod signalfd;
pub mod sysfs_gen;
pub mod telemetry;
pub mod timerfd;
pub mod unix_sock;
mod unix_graph;
mod unix_sock_io;
mod unix_sock_rights;

pub use block_dev::*;
pub use devfs_sysfs::*;
pub use dir::*;
pub use fb_dev::{FBIOGET_FSCREENINFO, FB_IOCTL_MAP_BACKBUF};
pub use fd_table::*;
pub use network_files::{sync_ext2_container_resolv_conf, sync_single_ext2_container_resolv};
pub use pipe::*;
pub use telemetry::*;

#[derive(Clone, Debug)]
pub struct VfsFileMeta {
    pub handle: HandleId,
    pub file_size: usize,
    pub is_device: bool,
    pub mode: u16,
}

/// Capability-oriented Virtual File System unifying hardware device nodes (`/dev/dri/card0`,
/// `/dev/accel/accel0`, `/dev/fb0`) and USTAR `Initramfs` files (`/etc/motd.txt`, `/models/avatar_v1.bin`, etc.)
/// where every node is backed by a `Vmo` in `kernel_objects`.
pub struct CapabilityVfs {
    handle_table: HandleTable,
    devices: BTreeMap<u64, VfsDeviceNode>,
    pub registered_files: BTreeMap<String, VfsFileMeta>,
    pub(crate) shared_vmo_state: BTreeMap<u32, (usize, bool)>,
    pub(crate) directories: BTreeSet<String>,
    pub next_fd: u64,
}


impl CapabilityVfs {
    /// Creates an unmounted `CapabilityVfs`.
    pub const fn new() -> Self {
        Self {
            handle_table: HandleTable::new(),
            devices: BTreeMap::new(),
            registered_files: BTreeMap::new(),
            shared_vmo_state: BTreeMap::new(),
            directories: BTreeSet::new(),
            next_fd: 10,
        }
    }

    pub fn alloc_fd(&mut self) -> u64 {
        let fd = alloc_unified_fd();
        self.next_fd = fd + 1;
        fd
    }

    pub fn register_raw_vmo_handle(
        &mut self,
        obj: alloc::sync::Arc<dyn KernelObject>,
        rights: Rights,
    ) -> HandleId {
        self.handle_table.insert(obj, rights)
    }

    /// Clona una capacidad VMO manteniendo únicamente permisos de lectura/mapeo/transferencia.
    pub fn duplicate_handle_readonly(&mut self, handle: HandleId) -> Option<HandleId> {
        if handle == HandleId::null() {
            return Some(HandleId::null());
        }
        let entry = self.handle_table.get(handle, Rights::READ).ok()?;
        let obj = alloc::sync::Arc::clone(entry.object());
        Some(self.handle_table.insert(obj, Rights::READ | Rights::MAP | Rights::TRANSFER))
    }

    /// Removes and returns a global device/file table entry for orphan reclamation.
    pub fn remove_device_node(&mut self, fd: u64) -> Option<VfsDeviceNode> {
        self.devices.remove(&fd)
    }

    pub fn devices_insert(&mut self, fd: u64, node: VfsDeviceNode) {
        self.devices.insert(fd, node);
    }

    pub fn register_file(&mut self, path: String, handle: HandleId, file_size: usize, is_device: bool) {
        let mode = if is_device { 0o020666 } else { 0o100755 };
        self.register_file_with_mode(path, handle, file_size, is_device, mode);
    }

    pub fn register_file_with_mode(
        &mut self,
        path: String,
        handle: HandleId,
        file_size: usize,
        is_device: bool,
        mode: u16,
    ) {
        let norm = normalize_path(&path);
        self.record_parent_dirs(&norm);
        links::ensure_path_inode(&norm);
        self.registered_files.insert(
            norm,
            VfsFileMeta {
                handle,
                file_size,
                is_device,
                mode,
            },
        );
    }

    pub fn set_file_mode(&mut self, path: &str, perm: u16) -> bool {
        let norm = normalize_path(path);
        if let Some(meta) = self.registered_files.get_mut(&norm) {
            let ftype = meta.mode & 0o170000;
            meta.mode = (if ftype == 0 { 0o100000 } else { ftype }) | (perm & 0o7777);
            true
        } else {
            false
        }
    }

    /// Looks up a `Vmo` by capability handle and rights (used for `/dev/shm` `MAP_SHARED`).
    pub fn open_vmo_by_handle(
        &self,
        handle: HandleId,
        rights: Rights,
    ) -> Result<alloc::sync::Arc<dyn KernelObject>, i64> {
        let entry = self.handle_table.get(handle, rights).map_err(|_| -13i64)?;
        Ok(alloc::sync::Arc::clone(entry.object()))
    }

    pub fn open_vmo_for_read(
        &self,
        path: &str,
    ) -> Result<(alloc::sync::Arc<dyn KernelObject>, usize, u16), i64> {
        let norm = normalize_path(path);
        let meta = self.registered_files.get(&norm).ok_or(-2i64)?;
        if meta.is_device || (meta.mode & 0o170000) != 0o100000 {
            return Err(-13); // -EACCES
        }
        let entry = self
            .handle_table
            .get(meta.handle, Rights::READ)
            .map_err(|_| -13i64)?;
        let size = self
            .shared_vmo_state
            .get(&meta.handle.raw())
            .map_or(meta.file_size, |(sz, _)| *sz);
        Ok((alloc::sync::Arc::clone(entry.object()), size, meta.mode))
    }

    pub fn record_parent_dirs(&mut self, path: &str) {
        let norm = normalize_path(path);
        let mut curr = norm.as_str();
        while let Some(idx) = curr.rfind('/') {
            if idx == 0 {
                self.directories.insert(String::from("/"));
                links::ensure_path_inode("/");
                break;
            }
            let parent = &curr[..idx];
            if self.directories.insert(String::from(parent)) {
                links::ensure_path_inode(parent);
            }
            curr = parent;
        }
    }

    pub fn mmap(
        addr: u64,
        len: usize,
        prot: u64,
        flags: u64,
        fd: u64,
        offset: usize,
    ) -> Result<u64, i64> {
        if len == 0 || (offset & 0xFFF) != 0 {
            return Err(-22i64); // -EINVAL
        }

        let readable = (prot & PROT_READ) != 0;
        let writable = (prot & PROT_WRITE) != 0;
        let executable = (prot & PROT_EXEC) != 0;
        if writable && executable {
            return Err(-13i64); // -EACCES (W^X)
        }
        let is_shared = (flags & MAP_SHARED) != 0;
        let is_private = (flags & MAP_PRIVATE) != 0;
        if is_shared == is_private {
            return Err(-22i64); // -EINVAL: must specify MAP_SHARED xor MAP_PRIVATE
        }
        let is_fixed_noreplace = (flags & MAP_FIXED_NOREPLACE) != 0;
        let is_fixed = (flags & MAP_FIXED) != 0 || is_fixed_noreplace;
        if is_fixed && (addr == 0 || (addr & 0xFFF) != 0 || addr < USER_SPACE_LOW_BASE) {
            return Err(-22i64); // -EINVAL
        }
        if is_fixed_noreplace && has_user_mapping_overlap(addr, len) {
            return Err(-17i64); // -EEXIST
        }
        let target_vaddr = if is_fixed { addr } else { 0 };

        // Support Linux MAP_ANONYMOUS (+ MAP_SHARED, MAP_FIXED/NOREPLACE, and lazy zero-frame PROT_NONE).
        if (flags & MAP_ANONYMOUS) != 0 {
            let mapped_addr = if !readable && !writable && !executable {
                reserve_user_prot_none_at(target_vaddr, len).map_err(|_| -12i64)?
            } else if is_shared {
                map_shared_anonymous_user_memory_at(target_vaddr, len, writable, executable)
                    .map_err(|_| -12i64)?
            } else {
                map_anonymous_user_memory_at(target_vaddr, len, writable, executable)
                    .map_err(|_| -12i64)?
            };
            if crate::syscall::SYSCALL_TRACE_VERBOSE {
                ostd::early_println!(
                    "[linux_abi::vfs] sys_mmap(MAP_ANONYMOUS, addr={:#x}, len={}, prot={:#x}, flags={:#x}) -> UserVirt={:#x}",
                    addr, len, prot, flags, mapped_addr
                );
            }
            return Ok(mapped_addr);
        }
        if fd == u64::MAX || (fd as i64) < 0 {
            return Err(-9i64); // -EBADF when fd == -1 without MAP_ANONYMOUS
        }
        let (node, maybe_obj) = {
            let slot = ostd::scheduler::active_slot();
            let node = fd_table::get_process_node(slot, fd).ok_or(-9i64)?;
            let vfs = crate::syscall::GLOBAL_VFS.lock();
            if node.handle == HandleId::null() {
                (node, None)
            } else {
                let mut rights = Rights::READ | Rights::MAP;
                if writable && (is_shared || node.is_device) {
                    rights |= Rights::WRITE;
                }
                let entry = vfs.handle_table.get(node.handle, rights).map_err(|_| -13i64)?;
                (node, Some(alloc::sync::Arc::clone(entry.object())))
            }
        };
        if maybe_obj.is_none() {
            if !is_shared && !node.is_device && crate::ext2::split_ext2_path(&node.path).is_some() {
                let live_size = crate::ext2::stat_path(&node.path)
                    .map(|s| s.size as usize)
                    .unwrap_or(node.file_size);
                return ext2_io::mmap_ext2_private(
                    &node.path,
                    target_vaddr,
                    len,
                    offset,
                    live_size,
                    readable,
                    writable,
                    executable,
                );
            }
            return Err(-19i64);
        }
        let object = maybe_obj.unwrap();
        let vmo = object.as_vmo().ok_or(-19i64)?;

        if !is_shared && !node.is_device {
            let mapped_vaddr =
                map_anonymous_user_memory_at(target_vaddr, len, true, false).map_err(|_| -12i64)?;
            let avail = node.file_size.saturating_sub(offset).min(len);
            if avail > 0 {
                let mut tmp = alloc::vec![0u8; avail.min(64 * 1024)];
                let mut done = 0usize;
                while done < avail {
                    let step = (avail - done).min(tmp.len());
                    if vmo.read(offset + done, &mut tmp[..step]).is_err() {
                        let _ = unmap_user_pages(mapped_vaddr, len);
                        return Err(-22i64);
                    }
                    if write_user_bytes(mapped_vaddr + done as u64, &tmp[..step]).is_err() {
                        let _ = unmap_user_pages(mapped_vaddr, len);
                        return Err(-14i64);
                    }
                    done += step;
                }
            }
            if !readable || !writable || executable {
                if protect_user_segment(mapped_vaddr, len, readable, writable, executable).is_err() {
                    let _ = unmap_user_pages(mapped_vaddr, len);
                    return Err(-12i64);
                }
            }
            return Ok(mapped_vaddr);
        }

        let buffer = vmo.try_dma_buffer().ok_or(-19i64)?;
        if offset.saturating_add(len) > vmo.size_bytes() {
            return Err(-22i64);
        }
        let target_phys = buffer.paddr() + offset as u64;
        let user_vaddr = map_vmo_to_user_at(target_vaddr, buffer, offset, len, writable, executable)
            .map_err(|_| -12i64)?;

        if crate::syscall::SYSCALL_TRACE_VERBOSE {
            ostd::early_println!(
                "[linux_abi::vfs] sys_mmap(fd={} \"{}\", len={} B, prot={:#x}, flags={:#x}) -> Zero-Copy VMO {} mapeado en Anillo 3 UserVirt={:#x} (Phys={:#x})",
                fd,
                node.path,
                len,
                prot,
                flags,
                vmo.koid(),
                user_vaddr,
                target_phys
            );
        }

        Ok(user_vaddr)
    }

    /// Reads bytes directly from the underlying `Vmo` of a mounted device node (`fd`).
    pub fn read_device_vmo(&self, fd: u64, offset: usize, dst: &mut [u8]) -> Result<(), i64> {
        let node = self.devices.get(&fd).ok_or(-9i64)?;
        let entry = self
            .handle_table
            .get(node.handle, Rights::READ)
            .map_err(|_| -13i64)?;
        let vmo = entry.as_vmo().map_err(|_| -19i64)?;
        vmo.read(offset, dst).map_err(|_| -22i64)
    }
}

impl Default for CapabilityVfs {
    fn default() -> Self {
        Self::new()
    }
}
