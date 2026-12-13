#![forbid(unsafe_code)]

use alloc::string::String;
use alloc::sync::Arc;
use kernel_objects::{KernelObject, Rights, Vmo, VmoUsage};
use ostd::sync::SpinLock;

use super::devfs_sysfs::*;
use super::dir::normalize_path;
use super::fd_table::*;
use super::pipe::KernelPipe;
use super::procfs_extra::dynamic_sysfs_text;
use super::CapabilityVfs;

impl CapabilityVfs {
    pub fn open(&mut self, raw_path: &str, flags: u64) -> Result<u64, i64> {
        self.open_with_mode(raw_path, flags, 0o644, None)
    }

    pub fn open_with_mode(&mut self, raw_path: &str, flags: u64, mode: u64, snapshot: Option<String>) -> Result<u64, i64> {
        let path = normalize_path(raw_path);
        const O_CREAT: u64 = 0x40;
        const O_TRUNC: u64 = 0x200;
        const O_APPEND: u64 = 0x400;

        if path == PATH_PROC_DMESG && self.registered_files.contains_key(&path) {
            return self.open_dmesg(flags);
        }
        if path == PATH_SYS_NET && self.registered_files.contains_key(&path) {
            return self.open_net_sysfs(flags);
        }
        if path == super::boot_media::PATH_SYS_DISKS && self.registered_files.contains_key(&path) {
            return self.open_disks_sysfs(flags);
        }
        if super::boot_media::is_boot_artifact_path(&path) {
            return super::boot_media::open_boot_media(self, &path, flags);
        }

        if super::ext2_io::is_any_virtual_char_dev(&path) {
            let fd = self.alloc_fd();
            let mut node = VfsDeviceNode::new_vmo(fd, path, kernel_objects::HandleId::null(), 0, true);
            node.flags = flags;
            self.devices.insert(fd, node);
            return Ok(fd);
        }

        if crate::ext2::split_ext2_path(&path).is_some() && path != "/mnt/ext2" {
            return super::ext2_io::open_ext2_direct(self, &path, flags, mode);
        }

        if self.is_directory(&path) {
            let fd = self.alloc_fd();
            let mut node = VfsDeviceNode::new_dir(fd, path);
            node.flags = flags;
            self.devices.insert(fd, node);
            return Ok(fd);
        }
        if crate::fat32::is_fat32_path(&path) && path != "/mnt/fat0" && path != "/mnt/nvme0" && path != "/mnt/usb0" {
            return self.open_backing_fs(&path, flags, false);
        }

        // Check if file exists in registered_files
        let existing = self.registered_files.get(&path).cloned();

        if let Some(mut meta) = existing {
            if (flags & O_TRUNC) != 0 && !meta.is_device {
                if (flags & 3) == 0 {
                    return Err(-13i64); // -EACCES
                }
                self.handle_table.get(meta.handle, Rights::WRITE).map_err(|_| -13i64)?;
                if path.starts_with("/disk/") {
                    crate::diskfs::save_file(&path, &[]).map_err(|_| -5i64)?;
                }
                meta.file_size = 0;
                if let Some(entry) = self.registered_files.get_mut(&path) {
                    entry.file_size = 0;
                }
                self.shared_vmo_state.insert(meta.handle.raw(), (0, true));
                super::links::sync_shared_handle_size(self, meta.handle, 0);
            }
            if !meta.is_device
                && (flags & 3) != 0
                && meta.handle != kernel_objects::HandleId::null()
            {
                self.handle_table.get(meta.handle, Rights::WRITE).map_err(|_| -13i64)?;
            }

            let fd = self.alloc_fd();
            let mut node = VfsDeviceNode::new_vmo(fd, path.clone(), meta.handle, meta.file_size, meta.is_device);
            node.flags = flags;
            if let Some(device) = super::input_dev::device_index(&path) {
                node.input_file = Some(Arc::new(super::input_dev::InputFile::new(device, flags)));
            }
            node.seek_to(if (flags & O_APPEND) != 0 { meta.file_size } else { 0 });

            let text = if snapshot.is_some() { snapshot } else { dynamic_sysfs_text(&path)? };
            if let Some(text) = text {
                if let Ok(entry) = self.handle_table.get(node.handle, Rights::READ) {
                    if let Ok(vmo) = entry.as_vmo() {
                        vmo.write(0, text.as_bytes()).map_err(|_| -5i64)?;
                        node.file_size = text.len();
                        self.shared_vmo_state.insert(node.handle.raw(), (text.len(), node.is_device));
                        if let Some(entry) = self.registered_files.get_mut(&path) {
                            entry.file_size = text.len();
                        }
                    }
                }
            }

            self.devices.insert(fd, node);
            return Ok(fd);
        }

        // If file does not exist, check O_CREAT
        if (flags & O_CREAT) != 0 {
            let alloc_len = if path.starts_with("/containers/") {
                1536 * 1024
            } else {
                512 * 1024
            };
            let file_vmo = Vmo::new(alloc_len, VmoUsage::InitramfsFile).map_err(|_| -12i64)?;
            if path.starts_with("/disk/") {
                crate::diskfs::save_file(&path, &[]).map_err(|_| -5i64)?;
            }
            let file_handle = self.handle_table.insert(
                Arc::clone(&file_vmo) as Arc<dyn KernelObject>,
                Rights::READ | Rights::WRITE | Rights::MAP | Rights::TRANSFER,
            );
            self.record_parent_dirs(&path);
            self.register_file(path.clone(), file_handle, 0, false);

            let fd = self.alloc_fd();
            let mut node = VfsDeviceNode::new_vmo(fd, path.clone(), file_handle, 0, false);
            node.flags = flags;
            self.devices.insert(fd, node);
            ostd::early_println!("[linux_abi::vfs] Archivo creado: \"{}\" -> fd={}", path, fd);
            return Ok(fd);
        }

        Err(-2i64) // -ENOENT
    }

    /// Closes an open capability file descriptor (`sys_close`, syscall 3) after verifying its
    /// `HandleId` and `Koid` in the capability table.
    pub fn close(&mut self, fd: u64) -> Result<u64, i64> {
        if fd <= FD_STDERR {
            if let Some(node) = self.devices.get(&fd) {
                if node.pipe.is_some() || !node.is_device {
                    if let Some(n) = self.devices.remove(&fd) {
                        if let Some(ref p) = n.pipe {
                            let mut pipe = p.lock();
                            if n.is_pipe_write {
                                pipe.writers_count = pipe.writers_count.saturating_sub(1);
                            } else {
                                pipe.readers_count = pipe.readers_count.saturating_sub(1);
                            }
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
                let mut pipe = p.lock();
                if node.is_pipe_write {
                    pipe.writers_count = pipe.writers_count.saturating_sub(1);
                } else {
                    pipe.readers_count = pipe.readers_count.saturating_sub(1);
                }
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
            let mut pipe = p.lock();
            if cloned.is_pipe_write {
                pipe.writers_count += 1;
            } else {
                pipe.readers_count += 1;
            }
        }
        if let Some(prev) = self.devices.insert(newfd, cloned) {
            if let Some(ref p) = prev.pipe {
                let mut pipe = p.lock();
                if prev.is_pipe_write {
                    pipe.writers_count = pipe.writers_count.saturating_sub(1);
                } else {
                    pipe.readers_count = pipe.readers_count.saturating_sub(1);
                }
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
