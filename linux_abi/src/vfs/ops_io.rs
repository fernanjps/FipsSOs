#![forbid(unsafe_code)]

use alloc::vec;
use kernel_objects::Rights;

use super::devfs_sysfs::*;
use super::dir::normalize_path;
use super::fd_table::VfsDeviceNode;
use super::procfs_extra::dynamic_sysfs_text;
use super::CapabilityVfs;

impl CapabilityVfs {
    /// Reads up to `dst.len()` bytes from the `Vmo`, socket, block device, or pipe backing `fd`.
    pub fn read_file(&mut self, fd: u64, dst: &mut [u8]) -> Result<usize, i64> {
        let node = self.devices.get_mut(&fd).ok_or(-9i64)?;
        if let Some(pid) = node.perf_id {
            return crate::syscall::perf_sys::read_perf_counter(pid, dst);
        }
        if let Some(sock_id) = node.socket_id {
            node.check_socket_namespace()?;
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
        if !node.is_device && (node.flags & 3) == 1 {
            return Err(-9i64); // -EBADF (O_WRONLY)
        }
        if let Some(res) = super::ext2_io::try_read_virtual_char_dev(&node.path, dst) {
            return res;
        }
        if node.ext2_inode.is_some() {
            return super::ext2_io::read_ext2_node(node, dst);
        }
        if super::fat32_io::is_direct_fat32_node(node) {
            return super::fat32_io::read_fat32_node(node, dst);
        }
        if node.path == PATH_AUDIO || node.path == super::audio_dev::PATH_DSP {
            if node.flags & 3 == 1 { return Err(-9); }
            return super::audio_dev::read_dsp(dst);
        }
        if node.path == super::gamepad_dev::PATH_JS0 {
            return super::gamepad_dev::read_js0(dst);
        }
        if let Some(target) = super::block_dev::resolve_block_target(&node.path) {
            if (node.flags & 3) == 1 {
                return Err(-9i64); // -EBADF (O_WRONLY)
            }
            crate::syscall::sandbox::check_host_admin(kernel_objects::CAP_FS_READ)?;
            let n = super::block_dev::read_block_target_bytes(target, node.position() as u64, dst).map_err(|_| -5i64)?;
            node.advance(n);
            return Ok(n);
        }

        let entry = self
            .handle_table
            .get(node.handle, Rights::READ)
            .map_err(|_| -13i64)?;
        let vmo = entry.as_vmo().map_err(|_| -19i64)?;

        let size = self.shared_vmo_state.get(&node.handle.raw())
            .map_or(node.file_size, |(size, _)| *size);
        if node.position() >= size {
            return Ok(0); // EOF
        }
        let available = size - node.position();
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
            node.check_socket_namespace()?;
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
        if !node.is_device && (node.flags & 3) == 0 {
            return Err(-9i64); // -EBADF (O_RDONLY)
        }
        if let Some(res) = super::procfs_task::try_write_proc_file(&node.path, node.position(), src) {
            return res;
        }
        if super::ext2_io::is_any_virtual_char_dev(&node.path) {
            return Ok(src.len());
        }
        if node.ext2_inode.is_some() {
            return super::ext2_io::write_ext2_node(node, src);
        }
        if super::fat32_io::is_direct_fat32_node(node) {
            return super::fat32_io::write_fat32_node(node, src);
        }
        if node.path == PATH_AUDIO || node.path == super::audio_dev::PATH_DSP {
            return super::audio_dev::write_dsp_session(src, node.dsp_session.as_deref());
        }
        if let Some(target) = super::block_dev::resolve_block_target(&node.path) {
            if (node.flags & 3) == 0 {
                return Err(-9i64); // -EBADF (O_RDONLY)
            }
            crate::syscall::sandbox::check_host_admin(kernel_objects::CAP_FS_WRITE)?;
            let n = super::block_dev::write_block_target_bytes(target, node.position() as u64, src)
                .map_err(|e| {
                    if e == "EROFS" {
                        crate::security_audit::record(
                            crate::security_audit::Category::Isolation,
                            "LIVE_RO",
                            -30,
                        );
                        -30i64
                    } else {
                        -5i64
                    }
                })?;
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
            .unwrap_or(node.file_size);
        if (node.status_flags() & 0x400) != 0 {
            node.seek_to(cur_size);
        }

        let src = &src[..crate::container_log::bounded_write(&node.path, node.position(), src.len())?];
        if src.is_empty() { return Ok(0); }
        let write_end = node.position().checked_add(src.len()).ok_or(-27i64)?;
        if node.path.starts_with("/disk/") && write_end > crate::diskfs::DISKFS_MAX_FILE_BYTES {
            return Err(-27i64); // -EFBIG
        }
        let is_ram = !node.path.starts_with("/disk/") && !crate::fat32::is_fat32_path(&node.path);
        super::file_nodes::grow_ram_vmo_charged(vmo, write_end, is_ram)?;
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
            let gap_end = node.position().min(vmo.size_bytes());
            let mut off = cur_size;
            let zero_chunk = [0u8; 4096];
            while off < gap_end {
                let take = (gap_end - off).min(zero_chunk.len());
                vmo.write(off, &zero_chunk[..take]).map_err(|_| -22i64)?;
                off += take;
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
                if let Some(inode) = &node.ext2_inode {
                    inode.stat().map(|s| s.size as i64).unwrap_or(node.file_size as i64)
                } else if let Some(file) = &node.fat_file {
                    file.size() as i64
                } else {
                    self.shared_vmo_state.get(&node.handle.raw()).map_or(node.file_size, |(size, _)| *size) as i64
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
            if let Some((_, text)) = super::network_files::live_ro_container_net_file(&norm) {
                return Some(text.len);
            }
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
            if let Some((_, text)) = super::network_files::live_ro_container_net_file(&norm) {
                return Ok(text.as_bytes().to_vec());
            }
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
