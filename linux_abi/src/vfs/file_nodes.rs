#![forbid(unsafe_code)]

use alloc::sync::Arc;
use kernel_objects::{KernelObject, Koid, Rights, Vmo, VmoUsage};

use super::dir::normalize_path;
use super::fd_table::VfsDeviceNode;
use super::CapabilityVfs;

fn map_diskfs_err(err: &'static str) -> i64 {
    if err.contains("limite maximo") {
        -27 // -EFBIG
    } else if err.contains("lleno") {
        -28 // -ENOSPC
    } else {
        -5 // -EIO
    }
}

/// Grows a RAM/tmpfs `Vmo` charging the REAL allocated capacity delta against container cgroup quota (`L12-29`).
pub(crate) fn grow_ram_vmo_charged(vmo: &Vmo, write_end: usize, is_ram: bool) -> Result<(), i64> {
    if write_end <= vmo.size_bytes() {
        return Ok(());
    }
    if !is_ram {
        return vmo.ensure_paged_len(write_end).map_err(|_| -12i64);
    }
    let old_pages = vmo.size_bytes().div_ceil(4096);
    let planned_pages = vmo.planned_paged_len(write_end).div_ceil(4096);
    let exact_pages = write_end.div_ceil(4096);
    let planned_delta = planned_pages.saturating_sub(old_pages);
    let exact_delta = exact_pages.saturating_sub(old_pages);

    if planned_delta > 0 && crate::container::charge_extra_cgroup_pages(planned_delta).is_ok() {
        let mut ok = vmo.ensure_paged_len(write_end).is_ok();
        if !ok {
            super::page_cache::reclaim_private();
            super::page_cache::reclaim_orphans();
            ok = vmo.ensure_paged_len(write_end).is_ok();
        }
        if ok {
            crate::container::record_vmo_charge(vmo, old_pages);
            let actual_delta = vmo.size_bytes().div_ceil(4096).saturating_sub(old_pages);
            if planned_delta > actual_delta {
                crate::container::uncharge_extra_cgroup_pages(planned_delta - actual_delta);
            }
            return Ok(());
        }
        crate::container::uncharge_extra_cgroup_pages(planned_delta);
        crate::security_audit::record(crate::security_audit::Category::MemoryAbi, "OOM_LIMIT", -12);
        return Err(-12i64);
    }
    if exact_delta > 0 {
        crate::container::charge_extra_cgroup_pages(exact_delta)?;
    }
    if vmo.ensure_paged_len_exact(write_end).is_err() {
        super::page_cache::reclaim_private();
        super::page_cache::reclaim_orphans();
        if vmo.ensure_paged_len_exact(write_end).is_err() {
            if exact_delta > 0 {
                crate::container::uncharge_extra_cgroup_pages(exact_delta);
            }
            crate::security_audit::record(crate::security_audit::Category::MemoryAbi, "OOM_LIMIT", -12);
            return Err(-12i64);
        }
    }
    crate::container::record_vmo_charge(vmo, old_pages);
    Ok(())
}

impl CapabilityVfs {
    pub(super) fn release_handle_if_unused(&mut self, handle: kernel_objects::HandleId) -> usize {
        if handle == kernel_objects::HandleId::null() {
            return 0;
        }
        let still_used = self.devices.values().any(|n| n.handle == handle)
            || self.registered_files.values().any(|m| m.handle == handle)
            || super::fd_table::any_process_holds_handle(handle);
        if !still_used {
            self.shared_vmo_state.remove(&handle.raw());
            super::page_cache::invalidate_private(0, handle.raw().into());
            if let Ok(entry) = self.handle_table.remove(handle) {
                if let Ok(vmo) = entry.as_vmo() {
                    return vmo.size_bytes().div_ceil(4096);
                }
            }
        }
        0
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
            .try_insert(Arc::clone(&file_vmo) as Arc<dyn KernelObject>, rights)
            .map_err(|_| -24i64)?;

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
        if node.is_device || !is_disk || node.handle == kernel_objects::HandleId::null() {
            return Ok(());
        }
        if !self.registered_files.get(&node.path).is_some_and(|m| m.handle == node.handle) {
            return Ok(());
        }
        let entry = self.handle_table.get(node.handle, Rights::READ).map_err(|_| -13i64)?;
        let vmo = entry.as_vmo().map_err(|_| -19i64)?;
        let mut buf = alloc::vec![0u8; node.file_size];
        if node.file_size > 0 {
            vmo.read(0, &mut buf).map_err(|_| -22i64)?;
        }
        crate::diskfs::save_file(&node.path, &buf).map_err(map_diskfs_err)
    }

    /// Flushes dirty persistent backing state for an arbitrary VFS regular-file node.
    pub fn fsync_node_vmo(&mut self, node: &mut VfsDeviceNode) -> Result<(), i64> {
        if node.memfd.is_some() {
            return Ok(());
        }
        if node.pipe.is_some()
            || node.socket_id.is_some()
            || node.unix_sock_id.is_some()
            || node.timerfd.is_some()
            || node.signalfd.is_some()
            || node.is_device
        {
            return Err(-22i64); // -EINVAL
        }
        if node.ext2_inode.is_some() || super::fat32_io::is_direct_fat32_node(node) {
            return Ok(());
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
        if let Some(ref mfd) = node.memfd {
            return mfd.truncate(new_len);
        }
        if node.is_dir
            || node.is_device
            || node.pipe.is_some()
            || node.socket_id.is_some()
            || node.unix_sock_id.is_some()
            || node.timerfd.is_some()
            || node.signalfd.is_some()
        {
            return Err(-22i64);
        }
        if super::fat32_io::is_direct_fat32_node(node) {
            return super::fat32_io::truncate_fat32_node(node, new_len);
        }
        let handle_raw = node.handle;
        let old_len = self
            .shared_vmo_state
            .get(&handle_raw.raw())
            .map(|(sz, _)| *sz)
            .unwrap_or(node.file_size);
        let node_path = node.path.clone();
        crate::container_log::check_size(&node_path, new_len)?;
        if node_path.starts_with("/disk/") && new_len > crate::diskfs::DISKFS_MAX_FILE_BYTES {
            return Err(-27i64); // -EFBIG
        }
        let entry = self
            .handle_table
            .get(handle_raw, Rights::WRITE)
            .map_err(|_| -13i64)?;
        let vmo = entry.as_vmo().map_err(|_| -19i64)?;
        let is_ram = !node_path.starts_with("/disk/");
        grow_ram_vmo_charged(vmo, new_len, is_ram)?;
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
        super::page_cache::invalidate_private(0, handle_raw.raw().into());
        self.shared_vmo_state
            .insert(handle_raw.raw(), (new_len, true));
        for other in self.devices.values_mut() {
            if other.handle.raw() == handle_raw.raw() {
                other.file_size = new_len;
                other.dirty = true;
            }
        }
        super::links::sync_shared_handle_size(self, handle_raw, new_len);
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
            return super::fat32_io::truncate_fat32_path(&norm, new_len);
        }
        if norm.starts_with("/disk/") && new_len > crate::diskfs::DISKFS_MAX_FILE_BYTES {
            return Err(-27i64); // -EFBIG
        }
        let fd_match = self.devices.values().find(|n| n.path == norm).map(|n| n.fd);
        if let Some(fd) = fd_match {
            self.truncate_fd(fd, new_len)?;
            return self.fsync_fd(fd);
        }
        if let Some(meta) = self.registered_files.get_mut(&norm) {
            let meta_handle = meta.handle;
            let old_len = self
                .shared_vmo_state
                .get(&meta_handle.raw())
                .map(|(sz, _)| *sz)
                .unwrap_or(meta.file_size);
            let entry = self.handle_table.get(meta_handle, Rights::WRITE).map_err(|_| -13i64)?;
            let vmo = entry.as_vmo().map_err(|_| -19i64)?;
            let is_ram = !norm.starts_with("/disk/");
            grow_ram_vmo_charged(vmo, new_len, is_ram)?;
            let zero_chunk = [0u8; 512];
            if new_len > old_len {
                let mut off = old_len;
                while off < new_len {
                    let take = (new_len - off).min(zero_chunk.len());
                    vmo.write(off, &zero_chunk[..take]).map_err(|_| -22i64)?;
                    off += take;
                }
            } else if new_len < old_len {
                let mut off = new_len;
                let clear_end = old_len.min(vmo.size_bytes());
                while off < clear_end {
                    let take = (clear_end - off).min(zero_chunk.len());
                    vmo.write(off, &zero_chunk[..take]).map_err(|_| -22i64)?;
                    off += take;
                }
                vmo.shrink_paged_len(new_len);
            }
            super::page_cache::invalidate_private(0, meta_handle.raw().into());
            meta.file_size = new_len;
            if norm.starts_with("/disk/") {
                let mut buf = alloc::vec![0u8; new_len];
                if new_len > 0 {
                    vmo.read(0, &mut buf).map_err(|_| -22i64)?;
                }
                crate::diskfs::save_file(&norm, &buf).map_err(map_diskfs_err)?;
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
        if let Some(ref mfd) = node.memfd {
            if (node.status_flags() & 0x400) != 0 {
                node.seek_to(mfd.size());
            }
            let w = mfd.write_at(node.position(), src)?;
            node.advance(w);
            node.file_size = mfd.size();
            return Ok(w);
        }
        if node.perf_id.is_some() {
            return Err(-9i64);
        }
        if let Some(res) = super::procfs_task::try_write_proc_file(&node.path, node.position(), src) {
            return res;
        }
        if node.path == super::devfs_sysfs::PATH_AUDIO {
            return ostd::arch::x86_64::audio::write_audio(src);
        }
        if super::ext2_io::is_any_virtual_char_dev(&node.path) || node.ext2_inode.is_some() {
            return super::ext2_io::write_ext2_node(node, src);
        }
        if super::fat32_io::is_direct_fat32_node(node) {
            return super::fat32_io::write_fat32_node(node, src);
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
        if node.path.starts_with("/disk/") && write_end > crate::diskfs::DISKFS_MAX_FILE_BYTES {
            return Err(-27i64); // -EFBIG (alineado con el límite de montaje DiskFS)
        }
        grow_ram_vmo_charged(vmo, write_end, !node.path.starts_with("/disk/"))?;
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
        if super::ext2_io::is_any_virtual_char_dev(&node.path) || node.ext2_inode.is_some() {
            return super::ext2_io::read_ext2_node(node, dst);
        }
        if super::fat32_io::is_direct_fat32_node(node) {
            return super::fat32_io::read_fat32_node(node, dst);
        }
        if let Some(ref mfd) = node.memfd {
            let n = mfd.read_at(node.position(), dst)?;
            node.advance(n);
            return Ok(n);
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
            super::page_cache::invalidate_private(0, node.handle.raw().into());
            let _ = self.handle_table.remove(node.handle);
        }
        flush_res
    }
}
