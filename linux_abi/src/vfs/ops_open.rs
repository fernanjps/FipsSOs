#![forbid(unsafe_code)]

use alloc::string::String;
use alloc::sync::Arc;
use kernel_objects::{HandleId, KernelObject, Rights, Vmo, VmoUsage};
use ostd::sync::SpinLock;

use super::devfs_sysfs::*;
use super::dir::{normalize_path, path_parent};
use super::fd_table::*;
use super::pipe::KernelPipe;
use super::procfs_extra::dynamic_sysfs_text;
use super::CapabilityVfs;

const INITIAL_RAM_FILE_BYTES: usize = 4096;

impl CapabilityVfs {
    pub fn open(&mut self, raw_path: &str, flags: u64) -> Result<u64, i64> {
        self.open_with_mode(raw_path, flags, 0o644, None)
    }

    pub fn open_with_mode(
        &mut self,
        raw_path: &str,
        flags: u64,
        mode: u64,
        snapshot: Option<String>,
    ) -> Result<u64, i64> {
        let path = normalize_path(raw_path);
        const O_ACCMODE: u64 = 3;
        const O_RDONLY: u64 = 0;
        const O_WRONLY: u64 = 1;
        const O_CREAT: u64 = 0x40;
        const O_EXCL: u64 = 0x80;
        const O_TRUNC: u64 = 0x200;
        const O_APPEND: u64 = 0x400;
        const O_DIRECTORY: u64 = 0x10000;

        if path == PATH_PROC_DMESG && self.registered_files.contains_key(&path) {
            if (flags & O_DIRECTORY) != 0 {
                return Err(-20);
            }
            if (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL) {
                return Err(-17);
            }
            return self.open_dmesg(flags);
        }
        if path == PATH_SYS_NET && self.registered_files.contains_key(&path) {
            if (flags & O_DIRECTORY) != 0 {
                return Err(-20);
            }
            if (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL) {
                return Err(-17);
            }
            return self.open_net_sysfs(flags);
        }
        if path == super::boot_media::PATH_SYS_DISKS && self.registered_files.contains_key(&path) {
            if (flags & O_DIRECTORY) != 0 {
                return Err(-20);
            }
            if (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL) {
                return Err(-17);
            }
            return self.open_disks_sysfs(flags);
        }
        if super::boot_media::is_boot_artifact_path(&path) {
            if (flags & O_DIRECTORY) != 0 {
                return Err(-20);
            }
            if (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL) {
                return Err(-17);
            }
            return super::boot_media::open_boot_media(self, &path, flags);
        }

        if super::ext2_io::is_any_virtual_char_dev(&path) {
            if (flags & O_DIRECTORY) != 0 {
                return Err(-20);
            }
            if (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL) {
                return Err(-17);
            }
            let fd = self.alloc_fd();
            let mut node = VfsDeviceNode::new_vmo(fd, path, HandleId::null(), 0, true);
            node.flags = flags;
            self.devices.insert(fd, node);
            return Ok(fd);
        }

        if super::ext2_io::is_virtual_audio(raw_path) {
            // Existing character device. O_CREAT and O_TRUNC must never
            // create, truncate or dirty the backing mount.
            if (flags & O_DIRECTORY) != 0 {
                return Err(-20);
            }
            if (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL) {
                return Err(-17);
            }
            let slot = ostd::scheduler::active_slot();
            let cid = super::get_process_container_id(slot);
            if cid != 0 {
                let root = super::get_process_root(slot);
                let allow = crate::container_runtime::container_allows_wayland(cid, &root)
                    && crate::syscall::sandbox::check_cap(kernel_objects::CAP_GUI).is_ok();
                if !allow {
                    return Err(-13);
                }
            }
            let fd = self.alloc_fd();
            let mut node = VfsDeviceNode::new_vmo(fd, String::from(PATH_AUDIO), HandleId::null(), 0, true);
            node.flags = flags & !(O_CREAT | O_EXCL | O_TRUNC);
            if node.flags & O_ACCMODE != O_RDONLY {
                node.dsp_session = Some(Arc::new(super::audio_dev::DspSession::try_open()?));
            }
            self.devices.insert(fd, node);
            return Ok(fd);
        }

        if super::procfs_pid::is_proc_dir(&path) {
            if (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL) {
                return Err(-17);
            }
            if (flags & O_ACCMODE) != O_RDONLY || (flags & O_TRUNC) != 0 {
                return Err(-21); // -EISDIR
            }
            let fd = self.alloc_fd();
            let mut node = VfsDeviceNode::new_dir(fd, path);
            node.flags = flags;
            self.devices.insert(fd, node);
            return Ok(fd);
        }
        if let Some(proc_bytes) = super::procfs_pid::dynamic_proc_bytes(&path)? {
            if (flags & O_DIRECTORY) != 0 {
                return Err(-20);
            }
            if (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL) {
                return Err(-17);
            }
            let writable_proc = super::procfs_task::is_writable_proc_file(&path);
            if !writable_proc && ((flags & O_ACCMODE) != O_RDONLY || (flags & O_TRUNC) != 0) {
                return Err(-30); // -EROFS
            }
            let snap_len = proc_bytes.len();
            let vmo = Vmo::new(snap_len.max(1), VmoUsage::InitramfsFile).map_err(|_| -12i64)?;
            if snap_len > 0 {
                vmo.write(0, &proc_bytes).map_err(|_| -5i64)?;
            }
            let rights = if writable_proc {
                Rights::READ | Rights::WRITE | Rights::TRANSFER
            } else {
                Rights::READ | Rights::TRANSFER
            };
            let handle = self
                .handle_table
                .try_insert(vmo as Arc<dyn KernelObject>, rights)
                .map_err(|_| -24i64)?;
            let fd = self.alloc_fd();
            let mut node = VfsDeviceNode::new_vmo(fd, path, handle, snap_len, false);
            node.flags = flags;
            self.devices.insert(fd, node);
            return Ok(fd);
        }

        // Only already-dispatched RAM endpoints can bypass the physical mount guard.
        if super::paths::mutating_open(flags) {
            super::block_dev::reject_live_ro(&path)?;
        }
        if let Some((_, text)) = super::network_files::live_ro_container_net_file(&path) {
            const O_NOFOLLOW: u64 = 0x20000;
            super::network_files::validate_overlay_open(flags, true)?;
            let disk_stat = crate::ext2::stat_path(&path).ok();
            if (flags & O_NOFOLLOW) != 0
                && disk_stat.is_some_and(|st| (st.mode & 0xF000) == 0xA000)
            {
                return Err(-40); // -ELOOP
            }
            let bytes = text.as_bytes();
            let snap_len = bytes.len();
            let vmo = Vmo::new(snap_len.max(1), VmoUsage::InitramfsFile).map_err(|_| -12i64)?;
            if snap_len > 0 {
                vmo.write(0, bytes).map_err(|_| -5i64)?;
            }
            let handle = self
                .handle_table
                .try_insert(
                    vmo.clone() as Arc<dyn KernelObject>,
                    Rights::READ | Rights::MAP | Rights::TRANSFER,
                )
                .map_err(|_| -24i64)?;
            let fd = self.alloc_fd();
            let mut node = VfsDeviceNode::new_vmo(fd, path.clone(), handle, snap_len, false);
            node.flags = flags;
            node.net_snapshot = Some(Arc::new(super::network_files::NetSnapshot { vmo, stat: disk_stat }));
            node.ram_ino = Some(
                disk_stat
                    .map(|st| u64::from(st.ino))
                    .unwrap_or_else(|| super::links::path_inode(&path)),
            );
            self.devices.insert(fd, node);
            return Ok(fd);
        }
        if crate::ext2::split_ext2_path(&path).is_some() && path != "/mnt/ext2" {
            return super::ext2_io::open_ext2_direct(self, &path, flags, mode);
        }

        if self.is_directory(&path) {
            if (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL) {
                return Err(-17); // -EEXIST
            }
            if (flags & O_ACCMODE) != O_RDONLY || (flags & O_TRUNC) != 0 {
                return Err(-21); // -EISDIR
            }
            let fd = self.alloc_fd();
            let mut node = VfsDeviceNode::new_dir(fd, path.clone());
            if path == "/mnt/ext2" && crate::ext2::is_mounted() {
                node.ext2_inode = crate::ext2::OpenInode::open(&path).ok();
            }
            node.flags = flags;
            self.devices.insert(fd, node);
            return Ok(fd);
        }
        if crate::fat32::is_fat32_path(&path)
            && path != "/mnt/fat0"
            && path != "/mnt/nvme0"
            && path != "/mnt/usb0"
        {
            return super::fat32_io::open_fat32_direct(self, &path, flags);
        }

        // Check if file exists in registered_files
        let existing = self.registered_files.get(&path).cloned();

        if let Some(mut meta) = existing {
            if (flags & O_DIRECTORY) != 0 {
                return Err(-20); // -ENOTDIR
            }
            if (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL) {
                return Err(-17); // -EEXIST
            }

            // Dynamic /proc/* and /sys/* nodes: generate isolated per-FD snapshot (no shared 4 KiB VMO).
            let dynamic_text = if snapshot.is_some() {
                snapshot
            } else {
                dynamic_sysfs_text(&path)?
            };
            if let Some(text) = dynamic_text {
                if path == PATH_BAT0_PROFILE && (flags & O_ACCMODE) == O_WRONLY {
                    let fd = self.alloc_fd();
                    let mut node = VfsDeviceNode::new_vmo(fd, path, HandleId::null(), 0, false);
                    node.flags = flags;
                    self.devices.insert(fd, node);
                    return Ok(fd);
                }
                if (flags & O_ACCMODE) != O_RDONLY && path != PATH_BAT0_PROFILE {
                    return Err(-30); // -EROFS
                }
                let snap_len = text.len();
                let vmo = Vmo::new(snap_len.max(1), VmoUsage::InitramfsFile).map_err(|_| -12i64)?;
                if snap_len > 0 {
                    vmo.write(0, text.as_bytes()).map_err(|_| -5i64)?;
                }
                let rights = if path == PATH_BAT0_PROFILE {
                    Rights::READ | Rights::WRITE | Rights::TRANSFER
                } else {
                    Rights::READ | Rights::TRANSFER
                };
                let handle = self
                    .handle_table
                    .try_insert(vmo as Arc<dyn KernelObject>, rights)
                    .map_err(|_| -24i64)?;
                let fd = self.alloc_fd();
                let mut node = VfsDeviceNode::new_vmo(fd, path, handle, snap_len, false);
                node.flags = flags;
                self.devices.insert(fd, node);
                return Ok(fd);
            }

            if (flags & O_TRUNC) != 0 && !meta.is_device {
                if (flags & O_ACCMODE) == O_RDONLY {
                    return Err(-13i64); // -EACCES
                }
                let entry = self.handle_table.get(meta.handle, Rights::WRITE).map_err(|_| -13i64)?;
                if path.starts_with("/disk/") {
                    crate::diskfs::save_file(&path, &[]).map_err(|_| -5i64)?;
                }
                if let Ok(vmo) = entry.as_vmo() {
                    let old_len = self
                        .shared_vmo_state
                        .get(&meta.handle.raw())
                        .map(|(sz, _)| *sz)
                        .unwrap_or(meta.file_size)
                        .min(vmo.size_bytes());
                    let zero_chunk = [0u8; 512];
                    let mut off = 0usize;
                    while off < old_len {
                        let take = (old_len - off).min(zero_chunk.len());
                        let _ = vmo.write(off, &zero_chunk[..take]);
                        off += take;
                    }
                    let keep = if !path.starts_with("/disk/") { 0 } else { INITIAL_RAM_FILE_BYTES };
                    vmo.shrink_paged_len(keep);
                }
                super::page_cache::invalidate_private(0, meta.handle.raw().into());
                meta.file_size = 0;
                if let Some(reg) = self.registered_files.get_mut(&path) {
                    reg.file_size = 0;
                }
                self.shared_vmo_state.insert(meta.handle.raw(), (0, true));
                super::links::sync_shared_handle_size(self, meta.handle, 0);
            }
            if !meta.is_device
                && (flags & O_ACCMODE) != O_RDONLY
                && meta.handle != HandleId::null()
            {
                self.handle_table.get(meta.handle, Rights::WRITE).map_err(|_| -13i64)?;
            }

            let fd = self.alloc_fd();
            let mut node = VfsDeviceNode::new_vmo(fd, path.clone(), meta.handle, meta.file_size, meta.is_device);
            node.flags = flags;
            if (path == super::audio_dev::PATH_DSP || path == PATH_AUDIO)
                && flags & O_ACCMODE != O_RDONLY
            {
                node.dsp_session = Some(Arc::new(super::audio_dev::DspSession::try_open()?));
            }
            if let Some(device) = super::input_dev::device_index(&path) {
                node.input_file = Some(Arc::new(super::input_dev::InputFile::new(device, flags)));
            }
            node.seek_to(if (flags & O_APPEND) != 0 { meta.file_size } else { 0 });

            self.devices.insert(fd, node);
            return Ok(fd);
        }

        // If file does not exist, check O_CREAT (requiring existing parent directory)
        if (flags & O_CREAT) != 0 {
            if (flags & O_DIRECTORY) != 0 {
                return Err(-20); // -ENOTDIR
            }
            let parent = path_parent(&path);
            if parent != "/" && !self.is_directory(parent) {
                return Err(
                    if self.registered_files.contains_key(parent)
                        || super::links::is_symlink(parent)
                    {
                        -20 // -ENOTDIR
                    } else {
                        -2 // -ENOENT
                    },
                );
            }
            let is_ram_file = !path.starts_with("/disk/");
            let file_vmo = if is_ram_file {
                Vmo::new_dynamic_paged(VmoUsage::ProcessMemory)
            } else {
                Vmo::new(INITIAL_RAM_FILE_BYTES, VmoUsage::InitramfsFile).map_err(|_| -12i64)?
            };
            let file_handle = self
                .handle_table
                .try_insert(
                    Arc::clone(&file_vmo) as Arc<dyn KernelObject>,
                    Rights::READ | Rights::WRITE | Rights::MAP | Rights::TRANSFER,
                )
                .map_err(|_| -24i64)?;
            if path.starts_with("/disk/") && crate::diskfs::save_file(&path, &[]).is_err() {
                let _ = self.handle_table.remove(file_handle);
                return Err(-5i64);
            }
            let perm = if (mode & 0o7777) == 0 {
                0o644u16
            } else {
                (mode & 0o7777) as u16
            };
            self.register_file_with_mode(path.clone(), file_handle, 0, false, 0o100000 | perm);

            let fd = self.alloc_fd();
            let mut node = VfsDeviceNode::new_vmo(fd, path.clone(), file_handle, 0, false);
            node.flags = flags;
            self.devices.insert(fd, node);
            if crate::syscall::SYSCALL_TRACE_VERBOSE {
                ostd::early_println!("[linux_abi::vfs] Archivo creado: \"{}\" -> fd={}", path, fd);
            }
            return Ok(fd);
        }

        Err(-2i64) // -ENOENT
    }

    /// Closes an open capability file descriptor (`sys_close`, syscall 3).
    pub fn close(&mut self, fd: u64) -> Result<u64, i64> {
        if fd <= FD_STDERR {
            if let Some(node) = self.devices.get(&fd) {
                if node.pipe.is_some() || !node.is_device {
                    if let Some(n) = self.devices.remove(&fd) {
                        if let Some(ref p) = n.pipe {
                            p.lock().on_end_closed(n.is_pipe_write);
                        }
                    }
                    return Ok(0);
                }
            }
            return Ok(0);
        }
        if let Some(node) = self.devices.remove(&fd) {
            if let Some(eid) = node.epoll_id {
                crate::syscall::epoll::destroy_epoll_instance(eid);
                return Ok(0);
            }
            if let Some(sock_id) = node.socket_id {
                let _ = ostd::net::close_any_socket(sock_id);
                return Ok(0);
            }
            if let Some(uid) = node.unix_sock_id {
                super::unix_sock::close(uid);
                return Ok(0);
            }
            if let Some(ref p) = node.pipe {
                p.lock().on_end_closed(node.is_pipe_write);
                return Ok(0);
            }
            if node.is_dir {
                return Ok(0);
            }
            return self.finish_closed_fd_node(&node).map(|_| 0);
        }
        Err(-9i64) // -EBADF
    }

    /// Creates an anonymous unidirectional pipe.
    pub fn pipe2(&mut self, _flags: u64) -> Result<(u64, u64), i64> {
        let pipe = Arc::new(SpinLock::new(KernelPipe::new()));
        let r_fd = self.alloc_fd();
        let w_fd = self.alloc_fd();

        let r_node = VfsDeviceNode::new_pipe(r_fd, Arc::clone(&pipe), false);
        let w_node = VfsDeviceNode::new_pipe(w_fd, pipe, true);
        self.devices.insert(r_fd, r_node);
        self.devices.insert(w_fd, w_node);
        Ok((r_fd, w_fd))
    }

    /// Duplicates a file descriptor.
    pub fn dup(&mut self, oldfd: u64) -> Result<u64, i64> {
        let newfd = self.alloc_fd();
        self.dup2(oldfd, newfd)
    }

    /// Duplicates a file descriptor to a specific descriptor `newfd`.
    pub fn dup2(&mut self, oldfd: u64, newfd: u64) -> Result<u64, i64> {
        if oldfd == newfd {
            if self.devices.contains_key(&oldfd) {
                return Ok(newfd);
            } else {
                return Err(-9i64);
            }
        }
        let node = self.devices.get(&oldfd).cloned().ok_or(-9i64)?;
        let mut cloned = node;
        cloned.fd = newfd;
        if let Some(ref p) = cloned.pipe {
            p.lock().retain_end(cloned.is_pipe_write);
        }
        if let Some(prev) = self.devices.insert(newfd, cloned) {
            if let Some(ref p) = prev.pipe {
                p.lock().on_end_closed(prev.is_pipe_write);
            }
        }
        Ok(newfd)
    }

    /// Creates a new TCP socket descriptor backed by `ostd::net::tcp`.
    pub fn create_socket_node(&mut self) -> Result<u64, i64> {
        let sock_id = ostd::net::tcp::create_socket()?;
        self.register_socket_id(sock_id)
    }

    /// Binds an existing `ostd::net::tcp` socket ID to a new VFS file descriptor.
    pub fn register_socket_id(&mut self, sock_id: u64) -> Result<u64, i64> {
        let fd = self.alloc_fd();
        let node = VfsDeviceNode::new_socket(fd, sock_id);
        self.devices.insert(fd, node);
        Ok(fd)
    }

    /// Binds an epoll instance ID to a new VFS file descriptor.
    pub fn register_epoll_id(&mut self, epoll_id: u64) -> Result<u64, i64> {
        let fd = self.alloc_fd();
        let node = VfsDeviceNode::new_epoll(fd, epoll_id);
        self.devices.insert(fd, node);
        Ok(fd)
    }

    pub fn register_perf_id(&mut self, perf_id: u64) -> Result<u64, i64> {
        let fd = self.alloc_fd();
        let node = VfsDeviceNode::new_perf(fd, perf_id);
        self.devices.insert(fd, node);
        Ok(fd)
    }

    /// Binds an `AF_UNIX` socket endpoint ID to a new VFS file descriptor.
    pub fn register_unix_socket_id(&mut self, unix_id: u64, flags: u64) -> Result<u64, i64> {
        let fd = self.alloc_fd();
        let node = VfsDeviceNode::new_unix_socket(fd, unix_id, flags);
        self.devices.insert(fd, node);
        Ok(fd)
    }
}
