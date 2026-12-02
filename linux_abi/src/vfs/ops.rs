#![forbid(unsafe_code)]

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use kernel_objects::{KernelObject, Rights, Vmo, VmoUsage};
use ostd::sync::SpinLock;

use super::devfs_sysfs::*;
use super::dir::normalize_path;
use super::fd_table::*;
use super::pipe::KernelPipe;
use super::CapabilityVfs;

fn dynamic_sysfs_text(path: &str) -> Result<Option<String>, i64> {
    if path == PATH_SYS_HWMON {
        Ok(Some(build_hwmon_text()))
    } else if path == PATH_PROC_MEMINFO {
        Ok(Some(build_meminfo_text()))
    } else if path == PATH_PROC_MOUNTS || path == PATH_PROC_SELF_MOUNTS || path == PATH_ETC_MTAB {
        Ok(Some(build_mounts_text()))
    } else if path == PATH_PROC_UPTIME {
        Ok(Some(build_uptime_text()))
    } else if path == PATH_PROC_VERSION {
        Ok(Some(build_version_text()))
    } else if path == PATH_PROC_INTERRUPTS {
        Ok(Some(build_interrupts_text()))
    } else if path == PATH_PROC_PARTITIONS {
        Ok(Some(super::block_dev::build_partitions_text()))
    } else if path == PATH_PROC_NET_DEV {
        Ok(Some(super::block_dev::build_net_dev_text()))
    } else if path == PATH_PROC_PERF {
        Ok(Some(crate::syscall::perf_sys::build_proc_perf_text()))
    } else if path == PATH_PROC_CPUINFO {
        Ok(Some(build_cpuinfo_text()))
    } else if path == PATH_PROC_STAT {
        Ok(Some(build_stat_text()))
    } else if path == PATH_BAT0_CAPACITY {
        match build_bat0_capacity_text() {
            Some(t) => Ok(Some(t)),
            None => Err(-19i64), // -ENODEV: sin bateria fisica EC
        }
    } else if path == PATH_BAT0_STATUS {
        Ok(Some(build_bat0_status_text()))
    } else if path == PATH_BAT0_PROFILE {
        Ok(Some(build_bat0_profile_text()))
    } else if path == PATH_BAT0_BOOST {
        Ok(Some(build_bat0_boost_text()))
    } else if path == PATH_WLAN0_OPERSTATE {
        Ok(Some(build_wlan0_operstate_text()))
    } else {
        Ok(None)
    }
}

impl CapabilityVfs {
    pub fn open(&mut self, raw_path: &str, flags: u64) -> Result<u64, i64> {
        self.open_with_mode(raw_path, flags, 0o644, None)
    }

    pub fn open_with_mode(&mut self, raw_path: &str, flags: u64, mode: u64, snapshot: Option<String>) -> Result<u64, i64> {
        let path = normalize_path(raw_path);
        const O_CREAT: u64 = 0x40;
        const O_TRUNC: u64 = 0x200;
        const O_APPEND: u64 = 0x400;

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
            let fd = self.alloc_fd();

            if (flags & O_TRUNC) != 0 && !meta.is_device {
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

            let mut node = VfsDeviceNode::new_vmo(fd, path.clone(), meta.handle, meta.file_size, meta.is_device);
            node.flags = flags;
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

    /// Reads up to `dst.len()` bytes from the `Vmo`, socket, block device, or pipe backing `fd`.
    pub fn read_file(&mut self, fd: u64, dst: &mut [u8]) -> Result<usize, i64> {
        let node = self.devices.get_mut(&fd).ok_or(-9i64)?;
        if let Some(pid) = node.perf_id {
            return crate::syscall::perf_sys::read_perf_counter(pid, dst);
        }
        if let Some(sock_id) = node.socket_id {
            return ostd::net::socket_read(sock_id, dst);
        }
        if let Some(uid) = node.unix_sock_id {
            return super::unix_sock::read(uid, dst, false);
        }
        if let Some(ref pipe) = node.pipe {
            if node.is_pipe_write {
                return Err(-9i64);
            }
            let mut p = pipe.lock();
            let count = p.read(dst);
            return Ok(count);
        }

        if node.is_dir {
            return Err(-21i64); // -EISDIR
        }
        if let Some(res) = super::ext2_io::try_read_virtual_char_dev(&node.path, dst) {
            return res;
        }
        if crate::ext2::split_ext2_path(&node.path).is_some() {
            return super::ext2_io::read_ext2_node(node, dst);
        }
        if node.path == PATH_AUDIO {
            return ostd::arch::x86_64::audio::read_audio(dst);
        }
        if let Some(target) = super::block_dev::resolve_block_target(&node.path) {
            let n = super::block_dev::read_block_target_bytes(target, node.position() as u64, dst).map_err(|_| -5i64)?;
            node.advance(n);
            return Ok(n);
        }

        let entry = self
            .handle_table
            .get(node.handle, Rights::READ)
            .map_err(|_| -13i64)?;
        let vmo = entry.as_vmo().map_err(|_| -19i64)?;

        if node.position() >= node.file_size {
            return Ok(0); // EOF
        }
        let available = node.file_size - node.position();
        let start_off = node.position();
        let to_read = dst.len().min(available);
        if to_read > 0 {
            vmo.read(start_off, &mut dst[..to_read]).map_err(|_| -22i64)?;
            super::page_cache::overlay_read(&node.path, start_off, &mut dst[..to_read]);
            node.advance(to_read);
        }
        Ok(to_read)
    }

    /// Writes up to `src.len()` bytes to the `Vmo`, socket, block device, or pipe backing `fd`.
    pub fn write_file(&mut self, fd: u64, src: &[u8]) -> Result<usize, i64> {
        let node = self.devices.get_mut(&fd).ok_or(-9i64)?;
        if node.perf_id.is_some() {
            return Err(-9i64);
        }
        if let Some(sock_id) = node.socket_id {
            return ostd::net::socket_write(sock_id, src);
        }
        if let Some(uid) = node.unix_sock_id {
            return super::unix_sock::write(uid, src, false);
        }
        if let Some(ref pipe) = node.pipe {
            if !node.is_pipe_write {
                return Err(-9i64);
            }
            let mut p = pipe.lock();
            return p.write(src);
        }

        if node.is_dir {
            return Err(-21i64); // -EISDIR
        }
        if super::ext2_io::is_any_virtual_char_dev(&node.path) {
            return Ok(src.len());
        }
        if crate::ext2::split_ext2_path(&node.path).is_some() {
            return super::ext2_io::write_ext2_node(node, src);
        }
        if node.path == PATH_AUDIO {
            return ostd::arch::x86_64::audio::write_audio(src);
        }
        if let Some(target) = super::block_dev::resolve_block_target(&node.path) {
            let n = super::block_dev::write_block_target_bytes(target, node.position() as u64, src).map_err(|_| -5i64)?;
            node.advance(n);
            return Ok(n);
        }
        if node.path == PATH_BAT0_PROFILE {
            let text = core::str::from_utf8(src).map_err(|_| -22i64)?;
            if !text.trim().is_empty() {
                ostd::arch::x86_64::power_battery::set_profile(text).map_err(|_| -22i64)?;
                invalidate_hwmon_cache();
            }
            return Ok(src.len());
        }

        let entry = self
            .handle_table
            .get(node.handle, Rights::WRITE)
            .map_err(|_| -13i64)?;
        let vmo = entry.as_vmo().map_err(|_| -19i64)?;
        let cur_size = self
            .shared_vmo_state
            .get(&node.handle.raw())
            .map(|(sz, _)| *sz)
            .unwrap_or(node.file_size)
            .max(node.file_size);
        if (node.status_flags() & 0x400) != 0 {
            node.seek_to(cur_size);
        }

        let write_end = node.position().saturating_add(src.len());
        let to_write = if write_end > vmo.size_bytes() {
            let avail = vmo.size_bytes().saturating_sub(node.position());
            if avail == 0 {
                return Err(-28i64); // -ENOSPC
            }
            src.len().min(avail)
        } else {
            src.len()
        };

        if node.position() > cur_size {
            let gap = node.position() - cur_size;
            let zeros = alloc::vec![0u8; gap.min(vmo.size_bytes().saturating_sub(cur_size))];
            if !zeros.is_empty() {
                vmo.write(cur_size, &zeros).map_err(|_| -22i64)?;
            }
        }
        let write_start = node.position();
        vmo.write(write_start, &src[..to_write]).map_err(|_| -22i64)?;
        super::page_cache::overlay_write(&node.path, write_start, &src[..to_write]);
        node.advance(to_write);
        node.file_size = cur_size.max(node.position());
        node.dirty = true;
        let shared_handle = node.handle;
        let updated_size = node.file_size;
        let node_path = node.path.clone();
        if let Some(meta) = self.registered_files.get_mut(&node_path) {
            meta.file_size = updated_size;
        }
        self.shared_vmo_state.insert(shared_handle.raw(), (updated_size, true));
        super::links::sync_shared_handle_size(self, shared_handle, updated_size);

        Ok(to_write)
    }

    /// Seeks the file offset of `fd` (supporting regular files and physical block devices).
    pub fn lseek(&mut self, fd: u64, offset: i64, whence: u64) -> Result<u64, i64> {
        let node = self.devices.get_mut(&fd).ok_or(-9i64)?;
        let target_opt = super::block_dev::resolve_block_target(&node.path);
        if (node.is_device && target_opt.is_none()) || node.pipe.is_some() {
            return Err(-29i64); // -ESPIPE
        }
        const SEEK_SET: u64 = 0;
        const SEEK_CUR: u64 = 1;
        const SEEK_END: u64 = 2;
        let end_size = target_opt
            .map(|t| t.size_bytes() as i64)
            .unwrap_or_else(|| {
                if crate::ext2::split_ext2_path(&node.path).is_some() {
                    crate::ext2::stat_path(&node.path).map(|s| s.size as i64).unwrap_or(node.file_size as i64)
                } else {
                    node.file_size as i64
                }
            });

        let new_offset = match whence {
            SEEK_SET => offset,
            SEEK_CUR => (node.position() as i64).saturating_add(offset),
            SEEK_END => end_size.saturating_add(offset),
            _ => return Err(-22i64),
        };
        if new_offset < 0 {
            return Err(-22i64);
        }
        node.seek_to(new_offset as usize);
        Ok(node.position() as u64)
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

    /// Returns the underlying TCP socket ID for `fd`, if it is a socket descriptor.
    pub fn get_socket_id(&self, fd: u64) -> Option<u64> {
        self.devices.get(&fd).and_then(|node| node.socket_id)
    }

    /// Returns an immutable reference to the VFS node for descriptor `fd`.
    pub fn get_node(&self, fd: u64) -> Option<&VfsDeviceNode> {
        self.devices.get(&fd)
    }

    /// Returns a mutable reference to the VFS node for descriptor `fd`.
    pub fn get_node_mut(&mut self, fd: u64) -> Option<&mut VfsDeviceNode> {
        self.devices.get_mut(&fd)
    }

    /// Returns the file size of the mounted device node or file with descriptor `fd`.
    pub fn get_file_size(&self, fd: u64) -> Option<usize> {
        self.devices.get(&fd).map(|node| node.file_size)
    }

    /// Returns the file size of the mounted file with the given `path`.
    pub fn get_file_size_by_path(&self, path: &str) -> Option<usize> {
        let norm = normalize_path(path);
        if super::ext2_io::is_any_virtual_char_dev(&norm) {
            return Some(0);
        }
        if crate::ext2::split_ext2_path(&norm).is_some() {
            return crate::ext2::stat_path(&norm).ok().map(|st| st.size as usize);
        }
        if crate::fat32::is_fat32_path(&norm) {
            return crate::fat32::stat_path(&norm).map(|(_, sz)| sz);
        }
        if let Ok(Some(text)) = dynamic_sysfs_text(&norm) {
            return Some(text.len());
        }
        if norm == PATH_BAT0_CAPACITY {
            return None;
        }
        self.registered_files.get(&norm).map(|meta| meta.file_size)
    }

    /// Reads the entire contents of a mounted `TarFs` file by path (used by `sys_execve` to load ELF64 binaries).
    pub fn read_all_by_path(&self, path: &str) -> Result<alloc::vec::Vec<u8>, i64> {
        let norm = normalize_path(path);
        if crate::ext2::split_ext2_path(&norm).is_some() && norm != "/mnt/ext2" {
            let mut data = crate::ext2::read_file_all(&norm)?;
            super::page_cache::overlay_read(&norm, 0, &mut data);
            return Ok(data);
        }
        if crate::fat32::is_fat32_path(&norm) && norm != "/mnt/fat0" && norm != "/mnt/nvme0" && norm != "/mnt/usb0" {
            let mut data = crate::fat32::read_file(&norm).map_err(|_| -2i64)?;
            super::page_cache::overlay_read(&norm, 0, &mut data);
            return Ok(data);
        }
        if let Some(text) = dynamic_sysfs_text(&norm)? {
            return Ok(text.into_bytes());
        }
        if let Some(meta) = self.registered_files.get(&norm) {
            let entry = self
                .handle_table
                .get(meta.handle, Rights::READ)
                .map_err(|_| -13i64)?; // -EACCES
            let vmo = entry.as_vmo().map_err(|_| -19i64)?; // -ENODEV
            let mut bytes = vec![0u8; meta.file_size];
            if meta.file_size > 0 {
                vmo.read(0, &mut bytes).map_err(|_| -22i64)?;
            }
            return Ok(bytes);
        }
        Err(-2i64) // -ENOENT
    }

    /// Prints all mounted devices and `TarFs` `Initramfs` files with their `fd`, `Koid`, and size.
    pub fn list_nodes(&self) {
        ostd::early_println!("[VFS::ls] Listado de capacidades y archivos montados en /:");
        ostd::fb_println!("[VFS::ls] Listado de capacidades y archivos montados en /:");
        for node in self.devices.values() {
            if let Ok(entry) = self.handle_table.get(node.handle, Rights::READ) {
                let kind = if node.is_device {
                    "DEV"
                } else if node.path.starts_with("/disk/") {
                    "DSK"
                } else if node.path.starts_with("/downloads/") {
                    "NET"
                } else {
                    "TAR"
                };
                ostd::early_println!(
                    "  fd={:<2} | [{}] {:<10} | {:>9} B | {}",
                    node.fd,
                    kind,
                    entry.koid(),
                    node.file_size,
                    node.path
                );
                ostd::fb_println!(
                    "  fd={:<2} | [{}] {:<10} | {:>9} B | {}",
                    node.fd,
                    kind,
                    entry.koid(),
                    node.file_size,
                    node.path
                );
            }
        }
    }

}
