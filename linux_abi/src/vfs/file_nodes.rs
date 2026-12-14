#![forbid(unsafe_code)]

use alloc::sync::Arc;
use kernel_objects::{KernelObject, Koid, Rights, Vmo, VmoUsage};

use super::dir::normalize_path;
use super::fd_table::VfsDeviceNode;
use super::CapabilityVfs;

impl CapabilityVfs {
    pub(super) fn open_backing_fs(&mut self, path: &str, flags: u64, is_ext2: bool) -> Result<u64, i64> {
        const O_CREAT: u64 = 0x40;
        const O_EXCL: u64 = 0x80;
        const O_TRUNC: u64 = 0x200;
        const O_APPEND: u64 = 0x400;
        const O_DIRECTORY: u64 = 0x10000;

        if (!is_ext2 && crate::fat32::volume_index_for_path(path).is_none())
            || (is_ext2 && !crate::ext2::is_mounted())
        {
            return Err(-2i64);
        }
        if (flags & O_DIRECTORY) != 0 {
            return Err(-20i64); // -ENOTDIR
        }

        let _io = (!is_ext2).then(super::page_cache::lock_fat_io);
        let read_res = if is_ext2 {
            crate::ext2::read_file_all(path)
        } else {
            crate::fat32::read_file(path).map_err(|_| -2i64)
        };
        let mut data = match read_res {
            Ok(bytes) => {
                if (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL) {
                    return Err(-17i64); // -EEXIST
                }
                if (flags & O_TRUNC) != 0 {
                    if (flags & 3) == 0 {
                        return Err(-13i64);
                    }
                    if is_ext2 {
                        crate::ext2::write_file(path, 0, &[], true, true)?;
                    } else {
                        crate::fat32::write_file(path, &[]).map_err(|_| -5i64)?;
                        super::page_cache::invalidate_fat_path(path);
                    }
                    alloc::vec::Vec::new()
                } else {
                    bytes
                }
            }
            Err(_) => {
                if (flags & O_CREAT) != 0 {
                    if is_ext2 {
                        crate::ext2::write_file(path, 0, &[], true, false)?;
                    } else {
                        crate::fat32::write_file(path, &[]).map_err(|_| -2i64)?;
                    }
                    alloc::vec::Vec::new()
                } else {
                    return Err(-2i64);
                }
            }
        };

        if !data.is_empty() {
            super::page_cache::overlay_read(path, 0, &mut data);
        }
        let file_size = data.len();
        let alloc_len = (file_size + 65536).max(65536).div_ceil(4096) * 4096;
        let file_vmo = Vmo::new(alloc_len, VmoUsage::InitramfsFile).map_err(|_| -12i64)?;
        if !data.is_empty() {
            file_vmo.write(0, &data).map_err(|_| -22i64)?;
        }
        let file_handle = self.handle_table.insert(
            Arc::clone(&file_vmo) as Arc<dyn KernelObject>,
            Rights::READ | Rights::WRITE | Rights::MAP | Rights::TRANSFER,
        );
        let fd = self.alloc_fd();
        let mut node = VfsDeviceNode::new_vmo(fd, alloc::string::String::from(path), file_handle, file_size, false);
        node.flags = flags;
        node.fat_generation = super::page_cache::fat_path_generation(path)
            .map(|gen| Arc::new(core::sync::atomic::AtomicU64::new(gen)));
        node.seek_to(if (flags & O_APPEND) != 0 { file_size } else { 0 });
        self.devices.insert(fd, node);
        Ok(fd)
    }

    pub(super) fn release_handle_if_unused(&mut self, handle: kernel_objects::HandleId) {
        if handle == kernel_objects::HandleId::null() {
            return;
        }
        let still_used = self.devices.values().any(|n| n.handle == handle)
            || self.registered_files.values().any(|m| m.handle == handle)
            || super::fd_table::any_process_holds_handle(handle);
        if !still_used {
            self.shared_vmo_state.remove(&handle.raw());
            let _ = self.handle_table.remove(handle);
        }
    }

    /// Creates or atomically replaces a regular VMO-backed file node and releases stale handles.
    fn upsert_vmo_file(
        &mut self,
        path: &str,
        payload: &[u8],
        rights: Rights,
    ) -> Result<(u64, Koid), i64> {
        let norm = normalize_path(path);
        let alloc_len = payload.len().max(4096);
        let file_vmo = Vmo::new(alloc_len, VmoUsage::InitramfsFile).map_err(|_| -12i64)?;
        if !payload.is_empty() {
            file_vmo.write(0, payload).map_err(|_| -22i64)?;
        }
        let koid = file_vmo.koid();
        let file_handle = self
            .handle_table
            .insert(Arc::clone(&file_vmo) as Arc<dyn KernelObject>, rights);

        let old_handle = self.registered_files.get(&norm).map(|m| m.handle);
        let existing_fd = self
            .devices
            .values()
            .find(|n| n.path == norm)
            .map(|n| n.fd);
        let fd = match existing_fd {
            Some(reuse_fd) => reuse_fd,
            None => self.alloc_fd(),
        };

        self.record_parent_dirs(&norm);
        self.register_file(norm.clone(), file_handle, payload.len(), false);
        self.devices.insert(
            fd,
            VfsDeviceNode::new_vmo(fd, norm.clone(), file_handle, payload.len(), false),
        );

        if let Some(stale) = old_handle {
            self.release_handle_if_unused(stale);
        }

        Ok((fd, koid))
    }

    /// Dynamically creates a brand-new `Vmo` containing `payload` and mounts or updates `path`
    /// inside `CapabilityVfs` so downloaded files (e.g. `/downloads/fipsos_pkg.txt`) are readable.
    pub fn create_or_update_downloaded_file(
        &mut self,
        path: &'static str,
        payload: &[u8],
    ) -> Result<(u64, Koid), i64> {
        self.upsert_vmo_file(path, payload, Rights::READ | Rights::MAP | Rights::TRANSFER)
    }

    /// Dynamically creates or updates a persistent `Vmo` backed file on the SATA disk
    /// (e.g. `/disk/persistent_note.txt`).
    pub fn create_or_update_disk_file(
        &mut self,
        path: &str,
        payload: &[u8],
    ) -> Result<(u64, Koid), i64> {
        self.upsert_vmo_file(
            path,
            payload,
            Rights::READ | Rights::WRITE | Rights::MAP | Rights::TRANSFER,
        )
    }

    /// Removes a file node by path from the VFS device directory and releases its capability handle.
    pub fn remove_node(&mut self, path: &str) -> bool {
        let norm = normalize_path(path);
        let removed_meta = self.registered_files.remove(&norm);
        let mut dev_handles = alloc::vec::Vec::new();
        self.devices.retain(|_, n| {
            if n.path == norm {
                dev_handles.push(n.handle);
                false
            } else {
                true
            }
        });
        let removed = removed_meta.is_some() || !dev_handles.is_empty();
        if let Some(meta) = removed_meta {
            self.release_handle_if_unused(meta.handle);
        }
        for handle in dev_handles {
            self.release_handle_if_unused(handle);
        }
        removed
    }

    pub(super) fn flush_backing_node(&self, node: &VfsDeviceNode) -> Result<(), i64> {
        let is_disk = node.path.starts_with("/disk/");
        let is_fat = crate::fat32::is_fat32_path(&node.path);
        let is_ext2 = crate::ext2::split_ext2_path(&node.path).is_some();
        if node.is_device || (!is_disk && !is_fat && !is_ext2) {
            return Ok(());
        }
        let entry = self.handle_table.get(node.handle, Rights::READ).map_err(|_| -13i64)?;
        let vmo = entry.as_vmo().map_err(|_| -19i64)?;
        let _io = is_fat.then(super::page_cache::lock_fat_io);
        if node.stale_fat_path() {
            return Ok(());
        }
        let mut buf = alloc::vec![0u8; node.file_size];
        if node.file_size > 0 {
            vmo.read(0, &mut buf).map_err(|_| -22i64)?;
        }
        super::page_cache::overlay_read(&node.path, 0, &mut buf);
        if is_disk {
            if !self.registered_files.get(&node.path).is_some_and(|m| m.handle == node.handle) {
                return Ok(());
            }
            crate::diskfs::save_file(&node.path, &buf).map_err(|_| -5i64)?;
        } else if is_fat {
            crate::fat32::write_file(&node.path, &buf).map_err(|_| -5i64)?;
        } else if is_ext2 {
            crate::ext2::write_file(&node.path, 0, &buf, true, true)?;
        }
        Ok(())
    }

    /// Flushes dirty persistent backing state for an arbitrary VFS regular-file node.
    pub fn fsync_node_vmo(&mut self, node: &mut VfsDeviceNode) -> Result<(), i64> {
        if node.pipe.is_some() || node.socket_id.is_some() || node.unix_sock_id.is_some() || node.is_device {
            return Err(-22i64); // -EINVAL
        }
        let (shared_sz, shared_dirty) = self
            .shared_vmo_state
            .get(&node.handle.raw())
            .copied()
            .unwrap_or((node.file_size, node.dirty));
        if node.dirty || shared_dirty {
            let mut eff = node.clone();
            eff.file_size = shared_sz;
            self.flush_backing_node(&eff)?;
            self.shared_vmo_state.insert(node.handle.raw(), (eff.file_size, false));
            node.file_size = eff.file_size;
            node.dirty = false;
            for n in self.devices.values_mut() {
                if n.handle.raw() == node.handle.raw() {
                    n.file_size = eff.file_size;
                    n.dirty = false;
                }
            }
        }
        Ok(())
    }

    /// Flushes dirty persistent backing state for an open descriptor (`fsync` / `fdatasync`).
    pub fn fsync_fd(&mut self, fd: u64) -> Result<(), i64> {
        let mut node = self.devices.get(&fd).ok_or(-9i64)?.clone();
        self.fsync_node_vmo(&mut node)
    }

    /// Truncates or zero-extends an open file node directly (`ftruncate` over per-process FDs).
    pub fn truncate_node(&mut self, node: &VfsDeviceNode, new_len: usize) -> Result<(), i64> {
        if node.is_dir
            || node.is_device
            || node.pipe.is_some()
            || node.socket_id.is_some()
            || node.unix_sock_id.is_some()
        {
            return Err(-22i64);
        }
        let handle_raw = node.handle;
        let old_len = self
            .shared_vmo_state
            .get(&handle_raw.raw())
            .map(|(sz, _)| *sz)
            .unwrap_or(node.file_size);
        let node_path = node.path.clone();
        crate::container_log::check_size(&node_path, new_len)?;
        let entry = self
            .handle_table
            .get(handle_raw, Rights::WRITE)
            .map_err(|_| -13i64)?;
        let vmo = entry.as_vmo().map_err(|_| -19i64)?;
        if new_len > vmo.size_bytes() {
            vmo.ensure_paged_len(new_len).map_err(|_| -27i64)?;
        }
        let _io = node.fat_generation.as_ref().map(|_| super::page_cache::lock_fat_io());
        if node.stale_fat_path() {
            return Err(-116);
        }
        if node.fat_generation.is_some() {
            let mut data = alloc::vec![0u8; new_len];
            let keep = new_len.min(old_len);
            vmo.read(0, &mut data[..keep]).map_err(|_| -22i64)?;
            super::page_cache::overlay_read(&node_path, 0, &mut data[..keep]);
            crate::fat32::write_file(&node_path, &data).map_err(|_| -5i64)?;
            vmo.write(0, &data).map_err(|_| -22i64)?;
        }
        if new_len > old_len {
            let mut off = old_len;
            let zero_chunk = [0u8; 512];
            while off < new_len {
                let take = (new_len - off).min(zero_chunk.len());
                vmo.write(off, &zero_chunk[..take]).map_err(|_| -22i64)?;
                off += take;
            }
        } else if new_len < old_len {
            let mut off = new_len;
            let zero_chunk = [0u8; 512];
            while off < old_len {
                let take = (old_len - off).min(zero_chunk.len());
                vmo.write(off, &zero_chunk[..take]).map_err(|_| -22i64)?;
                off += take;
            }
            vmo.shrink_paged_len(new_len);
        }
        self.shared_vmo_state
            .insert(handle_raw.raw(), (new_len, true));
        for other in self.devices.values_mut() {
            if other.handle.raw() == handle_raw.raw() {
                other.file_size = new_len;
                other.dirty = true;
            }
        }
        super::links::sync_shared_handle_size(self, handle_raw, new_len);
        if crate::fat32::is_fat32_path(&node_path) {
            super::page_cache::invalidate_fat_path(&node_path);
            if let (Some(gen), Some(current)) = (&node.fat_generation, super::page_cache::fat_path_generation(&node_path)) {
                gen.store(current, core::sync::atomic::Ordering::Release);
            }
        }
        Ok(())
    }

    /// Truncates or zero-extends an open file descriptor (`ftruncate`).
    pub fn truncate_fd(&mut self, fd: u64, new_len: usize) -> Result<(), i64> {
        let node = self.devices.get(&fd).ok_or(-9i64)?.clone();
        self.truncate_node(&node, new_len)
    }

    /// Checks whether `path` refers to an existing node on FAT32, ext2, symlinks or VFS (for `chmod`/`truncate`).
    pub fn path_exists(&self, raw_path: &str) -> bool {
        let norm = normalize_path(raw_path);
        if norm == "/"
            || super::pty::is_ptmx_path(&norm)
            || super::pty::is_pts_dir_path(&norm)
            || super::pty::is_active_pts_path(&norm)
            || super::links::is_symlink(&norm)
            || (crate::fat32::is_fat32_path(&norm) && crate::fat32::stat_path(&norm).is_some())
            || (crate::ext2::split_ext2_path(&norm).is_some() && crate::ext2::stat_path(&norm).is_ok())
        {
            return true;
        }
        self.registered_files.contains_key(&norm) || self.is_directory(&norm)
    }

    /// Truncates an arbitrary path (`truncate`).
    pub fn truncate_path(&mut self, raw_path: &str, new_len: usize) -> Result<(), i64> {
        let norm = normalize_path(raw_path);
        crate::container_log::check_size(&norm, new_len)?;
        let is_fat = crate::fat32::is_fat32_path(&norm) && norm != "/mnt/fat0" && norm != "/mnt/nvme0" && norm != "/mnt/usb0";
        let is_ext2 = crate::ext2::split_ext2_path(&norm).is_some() && norm != "/mnt/ext2";
        if is_ext2 {
            let inode = crate::ext2::OpenInode::open(&norm)?;
            return super::ext2_io::truncate_ext2_inode(&norm, &inode, new_len);
        }
        if is_fat {
            let _io = super::page_cache::lock_fat_io();
            let mut data = crate::fat32::read_file(&norm).map_err(|_| -2i64)?;
            super::page_cache::overlay_read(&norm, 0, &mut data);
            data.resize(new_len, 0);
            crate::fat32::write_file(&norm, &data).map_err(|_| -5i64)?;
            super::page_cache::invalidate_fat_path(&norm);
            for node in self.devices.values_mut() {
                if node.path == norm {
                    if let Ok(entry) = self.handle_table.get(node.handle, Rights::WRITE) {
                        if let Ok(vmo) = entry.as_vmo() {
                            if new_len <= vmo.size_bytes() {
                                let _ = vmo.write(0, &data);
                            }
                        }
                    }
                    node.file_size = new_len;
                    node.dirty = false;
                }
            }
            return Ok(());
        }
        let fd_match = self.devices.values().find(|n| n.path == norm).map(|n| n.fd);
        if let Some(fd) = fd_match {
            self.truncate_fd(fd, new_len)?;
            return self.fsync_fd(fd);
        }
        if let Some(meta) = self.registered_files.get_mut(&norm) {
            let meta_handle = meta.handle;
            let entry = self.handle_table.get(meta_handle, Rights::WRITE).map_err(|_| -13i64)?;
            let vmo = entry.as_vmo().map_err(|_| -19i64)?;
            if new_len > vmo.size_bytes() {
                vmo.ensure_paged_len(new_len).map_err(|_| -27i64)?;
            }
            let zero_chunk = [0u8; 512];
            if new_len > meta.file_size {
                let mut off = meta.file_size;
                while off < new_len {
                    let take = (new_len - off).min(zero_chunk.len());
                    vmo.write(off, &zero_chunk[..take]).map_err(|_| -22i64)?;
                    off += take;
                }
            } else if new_len < meta.file_size {
                let mut off = new_len;
                while off < meta.file_size {
                    let take = (meta.file_size - off).min(zero_chunk.len());
                    vmo.write(off, &zero_chunk[..take]).map_err(|_| -22i64)?;
                    off += take;
                }
                vmo.shrink_paged_len(new_len);
            }
            meta.file_size = new_len;
            if norm.starts_with("/disk/") {
                let mut buf = alloc::vec![0u8; new_len];
                if new_len > 0 {
                    vmo.read(0, &mut buf).map_err(|_| -22i64)?;
                }
                crate::diskfs::save_file(&norm, &buf).map_err(|_| -5i64)?;
            }
            self.shared_vmo_state.insert(meta_handle.raw(), (new_len, true));
            super::links::sync_shared_handle_size(self, meta_handle, new_len);
            return Ok(());
        }
        Err(-2i64)
    }

    /// Writes `src` into a regular VMO, audio device, or direct `ext2` node.
    pub fn write_node_vmo(&mut self, node: &mut VfsDeviceNode, src: &[u8]) -> Result<usize, i64> {
        if node.is_dir {
            return Err(-21i64); // -EISDIR
        }
        if !node.is_device && (node.flags & 3) == 0 {
            return Err(-9i64); // -EBADF (O_RDONLY)
        }
        if node.perf_id.is_some() {
            return Err(-9i64);
        }
        if node.path == super::devfs_sysfs::PATH_AUDIO {
            return ostd::arch::x86_64::audio::write_audio(src);
        }
        if super::ext2_io::is_any_virtual_char_dev(&node.path) || crate::ext2::split_ext2_path(&node.path).is_some() {
            return super::ext2_io::write_ext2_node(node, src);
        }
        if node.path == super::devfs_sysfs::PATH_BAT0_PROFILE {
            let text = core::str::from_utf8(src).map_err(|_| -22i64)?;
            if !text.trim().is_empty() {
                ostd::arch::x86_64::power_battery::set_profile(text).map_err(|_| -22i64)?;
                super::devfs_sysfs::invalidate_hwmon_cache();
            }
            return Ok(src.len());
        }
        let entry = self.handle_table.get(node.handle, Rights::WRITE).map_err(|_| -13i64)?;
        let vmo = entry.as_vmo().map_err(|_| -19i64)?;
        let base_size = self
            .shared_vmo_state
            .get(&node.handle.raw())
            .map(|(sz, _)| *sz)
            .unwrap_or(node.file_size);
        if (node.status_flags() & 0x400) != 0 {
            node.seek_to(base_size);
        }
        let src = &src[..crate::container_log::bounded_write(&node.path, node.position(), src.len())?];
        if src.is_empty() { return Ok(0); }
        let write_end = node.position().checked_add(src.len()).ok_or(-27i64)?;
        if write_end > vmo.size_bytes() {
            let _ = vmo.ensure_paged_len(write_end);
        }
        let to_write = if write_end > vmo.size_bytes() {
            let avail = vmo.size_bytes().saturating_sub(node.position());
            if avail == 0 {
                return Err(-28i64);
            }
            src.len().min(avail)
        } else {
            src.len()
        };
        if node.position() > base_size {
            let gap_end = node.position().min(vmo.size_bytes());
            let mut off = base_size;
            let zero_chunk = [0u8; 512];
            while off < gap_end {
                let take = (gap_end - off).min(zero_chunk.len());
                vmo.write(off, &zero_chunk[..take]).map_err(|_| -22i64)?;
                off += take;
            }
        }
        let write_start = node.position();
        vmo.write(write_start, &src[..to_write]).map_err(|_| -22i64)?;
        let _io = node.fat_generation.as_ref().map(|_| super::page_cache::lock_fat_io());
        if !node.stale_fat_path() {
            super::page_cache::overlay_write(&node.path, write_start, &src[..to_write]);
        }
        node.advance(to_write);
        node.file_size = base_size.max(node.position());
        node.dirty = true;
        super::links::sync_shared_handle_size(self, node.handle, node.file_size);
        self.shared_vmo_state.insert(node.handle.raw(), (node.file_size, true));
        Ok(to_write)
    }

    /// Reads a bounded tail directly from a registered VMO.
    pub(crate) fn read_registered_tail(&self, path: &str, dst: &mut [u8]) -> Result<usize, i64> {
        let meta = self.registered_files.get(path).ok_or(-2i64)?;
        let entry = self.handle_table.get(meta.handle, Rights::READ).map_err(|_| -13i64)?;
        let vmo = entry.as_vmo().map_err(|_| -19i64)?;
        let len = meta.file_size.min(dst.len());
        if len != 0 {
            vmo.read(meta.file_size - len, &mut dst[..len]).map_err(|_| -22i64)?;
        }
        Ok(len)
    }

    /// Reads into `dst` from a regular VMO, audio device, perf counter, or direct `ext2` node.
    pub fn read_node_vmo(&self, node: &mut VfsDeviceNode, dst: &mut [u8]) -> Result<usize, i64> {
        if node.is_dir {
            return Err(-21i64); // -EISDIR
        }
        if !node.is_device && (node.flags & 3) == 1 {
            return Err(-9i64); // -EBADF (O_WRONLY)
        }
        if node.path == super::devfs_sysfs::PATH_AUDIO {
            return ostd::arch::x86_64::audio::read_audio(dst);
        }
        if super::ext2_io::is_any_virtual_char_dev(&node.path) || crate::ext2::split_ext2_path(&node.path).is_some() {
            return super::ext2_io::read_ext2_node(node, dst);
        }
        if let Some(pid) = node.perf_id {
            return crate::syscall::perf_sys::read_perf_counter(pid, dst);
        }
        let entry = self.handle_table.get(node.handle, Rights::READ).map_err(|_| -13i64)?;
        let vmo = entry.as_vmo().map_err(|_| -19i64)?;
        let total_sz = self.network_file_size(node).unwrap_or_else(|| {
            self.shared_vmo_state
                .get(&node.handle.raw())
                .map_or(node.file_size, |(size, _)| *size)
        });
        if node.position() >= total_sz {
            return Ok(0);
        }
        let start_off = node.position();
        let to_read = dst.len().min(total_sz - start_off);
        if to_read > 0 {
            vmo.read(start_off, &mut dst[..to_read]).map_err(|_| -22i64)?;
            let _io = node.fat_generation.as_ref().map(|_| super::page_cache::lock_fat_io());
            if !node.stale_fat_path() {
                super::page_cache::overlay_read(&node.path, start_off, &mut dst[..to_read]);
            }
            node.advance(to_read);
        }
        Ok(to_read)
    }

    /// Flushes and releases a closed file node only when no device or process FD still holds its handle.
    pub fn finish_closed_fd_node(&mut self, node: &VfsDeviceNode) -> Result<(), i64> {
        if let Some(pid) = node.perf_id {
            let any_open = self.devices.values().any(|n| n.perf_id == Some(pid))
                || super::fd_table::any_process_holds_perf_id(pid);
            if !any_open {
                crate::syscall::perf_sys::close_perf_event(pid);
            }
            return Ok(());
        }
        if node.is_device || node.is_dir || node.pipe.is_some() || node.socket_id.is_some() || node.unix_sock_id.is_some() {
            return Ok(());
        }
        if node.handle == kernel_objects::HandleId::null() {
            return Ok(());
        }
        let any_open = self.devices.values().any(|n| n.handle == node.handle)
            || super::fd_table::any_process_holds_handle(node.handle);
        if any_open {
            return Ok(());
        }
        let (shared_sz, shared_dirty) = self
            .shared_vmo_state
            .remove(&node.handle.raw())
            .unwrap_or((node.file_size, node.dirty));
        let mut effective = node.clone();
        effective.file_size = shared_sz;
        effective.dirty = node.dirty || shared_dirty;
        let flush_res = if effective.dirty {
            self.flush_backing_node(&effective)
        } else {
            Ok(())
        };
        let still_in_reg = self.registered_files.values().any(|m| m.handle == node.handle);
        if !still_in_reg && node.handle != kernel_objects::HandleId::null() {
            let _ = self.handle_table.remove(node.handle);
        }
        flush_res
    }
}
