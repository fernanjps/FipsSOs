#![forbid(unsafe_code)]

//! Renombrado atómico/seguro de archivos, symlinks y directorios en VFS, DiskFS, FAT32 y `ext2`
//! (`linux_abi::vfs::rename`). Valida origen antes de tocar destino, aplica `-EXDEV` entre FS
//! distintos y reubica subárboles completos al renombrar directorios RAM.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::dir::{normalize_path, path_parent};
use super::links::RAM_LINKS;
use super::CapabilityVfs;

fn is_ram_dir_empty(vfs: &CapabilityVfs, dir_p: &str) -> bool {
    let prefix = format!("{}/", dir_p.trim_end_matches('/'));
    let has_file = vfs.registered_files.keys().any(|k| k.starts_with(&prefix));
    let has_dir = vfs.directories.iter().any(|d| d.starts_with(&prefix));
    let has_sym = RAM_LINKS.lock().symlinks.keys().any(|k| k.starts_with(&prefix));
    !has_file && !has_dir && !has_sym
}

fn relocate_prefix(path: &str, old_p: &str, new_p: &str) -> Option<String> {
    if path == old_p {
        return Some(String::from(new_p));
    }
    path.strip_prefix(old_p).filter(|rest| rest.starts_with('/'))
        .map(|rest| format!("{}{}", new_p, rest))
}

/// Renames a regular file, symlink, or directory on `ext2`, `FAT32`, `DiskFS`, or RAM VFS.
pub fn vfs_rename(vfs: &mut CapabilityVfs, old_phys: &str, new_phys: &str) -> Result<(), i64> {
    let old = normalize_path(old_phys);
    let new = normalize_path(new_phys);
    if old == "/" || new == "/" { return Err(-16); }
    if crate::syscall::stat_sys::dev_id_for_path(&old) != crate::syscall::stat_sys::dev_id_for_path(&new) {
        return Err(-18);
    }
    if let (Some(a), Some(b)) = (vfs.registered_files.get(&old), vfs.registered_files.get(&new)) {
        if a.handle == b.handle && !a.is_device { return Ok(()); }
    }
    let is_ram = crate::ext2::split_ext2_path(&old).is_none() && !crate::fat32::is_fat32_path(&old);
    if is_ram && new.len() > old.len() && vfs.directories.contains(&old) {
        let prefix = format!("{}/", old);
        let links = RAM_LINKS.lock();
        if vfs.directories.iter().chain(vfs.registered_files.keys()).chain(links.symlinks.keys())
            .any(|p| p.starts_with(&prefix) && p.len() - old.len() + new.len() >= crate::syscall::fs_entries::PATH_MAX) {
            return Err(-36);
        }
    }
    rename_entry(vfs, &old, &new)?;
    if is_ram && old != new {
        let mut tables = super::fd_table::PROCESS_FD_MAP.lock();
        for table in tables.values_mut() {
            if let Some(path) = relocate_prefix(&table.cwd, &old, &new) { table.cwd = path; }
            for node in table.values_mut() {
                if let Some(path) = relocate_prefix(&node.path, &old, &new) {
                    node.path = path;
                }
            }
        }
    }
    Ok(())
}

fn rename_entry(vfs: &mut CapabilityVfs, old_phys: &str, new_phys: &str) -> Result<(), i64> {
    let old_p = normalize_path(old_phys);
    let new_p = normalize_path(new_phys);

    super::block_dev::reject_live_ro(&old_p)?;
    super::block_dev::reject_live_ro(&new_p)?;
    let old_ext2 = crate::ext2::split_ext2_path(&old_p).is_some();
    let new_ext2 = crate::ext2::split_ext2_path(&new_p).is_some();
    if old_ext2 && new_ext2 {
        return crate::ext2::rename(&old_p, &new_p);
    }
    if old_ext2 != new_ext2 {
        return Err(-18); // -EXDEV
    }

    if crate::fat32::read_only(&old_p) || crate::fat32::read_only(&new_p) { return Err(-30); }
    let old_fat_vol = crate::fat32::volume_index_for_path(&old_p);
    let new_fat_vol = crate::fat32::volume_index_for_path(&new_p);
    if old_fat_vol.is_some() || new_fat_vol.is_some() {
        if old_fat_vol != new_fat_vol {
            return Err(-18); // -EXDEV across different FAT32 mounts or RAM
        }
        let _io = super::page_cache::lock_fat_io();
        if old_p.eq_ignore_ascii_case(&new_p) {
            return if crate::fat32::stat_path(&old_p).is_some() { Ok(()) } else { Err(-2) };
        }
        let Some((is_dir, total_sz, _, _)) = crate::fat32::stat_entry(&old_p) else {
            return Err(-2);
        };
        if is_dir {
            return Err(-21);
        }
        if let Some((dst_dir, _, _, _)) = crate::fat32::stat_entry(&new_p) {
            if dst_dir {
                return Err(-21); // -EISDIR
            }
            crate::fat32::truncate_file(&new_p, 0).map_err(|_| -5i64)?;
        } else {
            crate::fat32::create_empty_file(&new_p).map_err(|e| {
                if e.contains("no encontrado") { -2i64 } else { -5i64 }
            })?;
        }
        let mut chunk = alloc::vec![0u8; 16384];
        let mut off = 0usize;
        while off < total_sz {
            let step = (total_sz - off).min(chunk.len());
            let (n, _, _) = crate::fat32::read_range(&old_p, off, &mut chunk[..step]).map_err(|_| -5i64)?;
            if n == 0 {
                break;
            }
            super::page_cache::overlay_read(&old_p, off, &mut chunk[..n]);
            crate::fat32::write_range(&new_p, off, &chunk[..n]).map_err(|_| -5i64)?;
            off += n;
        }
        super::page_cache::invalidate_fat_path(&new_p);
        crate::fat32::unlink(&old_p).map_err(|_| -5i64)?;
        super::page_cache::invalidate_fat_path(&old_p);
        return Ok(());
    }

    let old_disk = old_p.starts_with("/disk/");
    let new_disk = new_p.starts_with("/disk/");
    if old_disk != new_disk {
        return Err(-18); // -EXDEV between DiskFS and RAM
    }

    if old_p == new_p {
        return if vfs.path_exists(&old_p) { Ok(()) } else { Err(-2) };
    }

    // 1. Validate source exists BEFORE touching destination.
    let src_is_sym = RAM_LINKS.lock().symlinks.contains_key(&old_p);
    let src_is_file = !src_is_sym && vfs.registered_files.contains_key(&old_p);
    let src_is_dir = !src_is_sym && !src_is_file && vfs.directories.contains(&old_p);
    if !src_is_sym && !src_is_file && !src_is_dir {
        return Err(-2); // -ENOENT
    }

    let dst_parent = path_parent(&new_p);
    if dst_parent != "/" && !vfs.is_directory(dst_parent) {
        return Err(-2); // -ENOENT
    }

    let dst_is_dir = vfs.directories.contains(&new_p);
    let dst_is_file_or_sym =
        vfs.registered_files.contains_key(&new_p) || RAM_LINKS.lock().symlinks.contains_key(&new_p);

    if src_is_dir {
        let old_prefix = format!("{}/", old_p.trim_end_matches('/'));
        if new_p.starts_with(&old_prefix) {
            return Err(-22); // -EINVAL (cycle)
        }
        if dst_is_file_or_sym {
            return Err(-20); // -ENOTDIR
        }
        if dst_is_dir && !is_ram_dir_empty(vfs, &new_p) {
            return Err(-39); // -ENOTEMPTY
        }
    } else if dst_is_dir {
        return Err(-21); // -EISDIR
    }

    // 2. Persist DiskFS file rename before mutating in-memory state.
    if old_disk && src_is_file {
        let bytes = vfs.read_all_by_path(&old_p)?;
        crate::diskfs::save_file(&new_p, &bytes).map_err(|_| -5i64)?;
        let _ = crate::diskfs::delete_file(&old_p);
    }

    // 3. Relocate directory subtree on RAM VFS.
    if src_is_dir {
        if dst_is_dir {
            vfs.directories.remove(&new_p);
            RAM_LINKS.lock().path_inodes.remove(&new_p);
        }
        let move_dirs: Vec<String> = vfs
            .directories
            .iter()
            .filter(|d| relocate_prefix(d, &old_p, &new_p).is_some())
            .cloned()
            .collect();
        for d in move_dirs {
            vfs.directories.remove(&d);
            if let Some(nd) = relocate_prefix(&d, &old_p, &new_p) {
                vfs.directories.insert(nd);
            }
        }
        let move_files: Vec<(String, super::VfsFileMeta)> = vfs
            .registered_files
            .iter()
            .filter(|(k, _)| relocate_prefix(k, &old_p, &new_p).is_some())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (k, meta) in move_files {
            vfs.registered_files.remove(&k);
            if let Some(nk) = relocate_prefix(&k, &old_p, &new_p) {
                vfs.registered_files.insert(nk, meta);
            }
        }
        let mut tbl = RAM_LINKS.lock();
        let move_syms: Vec<(String, String)> = tbl
            .symlinks
            .iter()
            .filter(|(k, _)| relocate_prefix(k, &old_p, &new_p).is_some())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (k, v) in move_syms {
            tbl.symlinks.remove(&k);
            if let Some(nk) = relocate_prefix(&k, &old_p, &new_p) {
                tbl.symlinks.insert(nk, v);
            }
        }
        let move_inos: Vec<(String, u64)> = tbl
            .path_inodes
            .iter()
            .filter(|(k, _)| relocate_prefix(k, &old_p, &new_p).is_some())
            .map(|(k, &v)| (k.clone(), v))
            .collect();
        for (k, v) in move_inos {
            tbl.path_inodes.remove(&k);
            if let Some(nk) = relocate_prefix(&k, &old_p, &new_p) {
                tbl.path_inodes.insert(nk, v);
            }
        }
        let move_hl: Vec<(String, u64)> = tbl
            .hardlinks
            .iter()
            .filter(|(k, _)| relocate_prefix(k, &old_p, &new_p).is_some())
            .map(|(k, &v)| (k.clone(), v))
            .collect();
        for (k, ino) in move_hl {
            tbl.hardlinks.remove(&k);
            if let Some(nk) = relocate_prefix(&k, &old_p, &new_p) {
                tbl.hardlinks.insert(nk.clone(), ino);
                if let Some(paths) = tbl.inode_paths.get_mut(&ino) {
                    for p in paths.iter_mut() {
                        if *p == k {
                            *p = nk.clone();
                        }
                    }
                }
            }
        }
        return Ok(());
    }

    // 4. Single file or symlink rename: clean destination only after source validation.
    {
        let mut tbl = RAM_LINKS.lock();
        tbl.symlinks.remove(&new_p);
        tbl.path_inodes.remove(&new_p);
        if let Some(victim_ino) = tbl.hardlinks.remove(&new_p) {
            if let Some(paths) = tbl.inode_paths.get_mut(&victim_ino) {
                paths.retain(|x| x != &new_p);
                if paths.is_empty() {
                    tbl.inode_paths.remove(&victim_ino);
                }
            }
        }
        if let Some(old_ino) = tbl.path_inodes.remove(&old_p) {
            tbl.path_inodes.insert(new_p.clone(), old_ino);
        }
        if src_is_sym {
            if let Some(target) = tbl.symlinks.remove(&old_p) {
                tbl.symlinks.insert(new_p.clone(), target);
            }
            drop(tbl);
            vfs.remove_node(&new_p);
            return Ok(());
        }
        if let Some(ino) = tbl.hardlinks.remove(&old_p) {
            tbl.hardlinks.insert(new_p.clone(), ino);
            if let Some(paths) = tbl.inode_paths.get_mut(&ino) {
                for item in paths.iter_mut() {
                    if *item == old_p {
                        *item = new_p.clone();
                    }
                }
            }
        }
    }

    if let Some(meta) = vfs.registered_files.remove(&old_p) {
        vfs.remove_node(&new_p);
        for node in vfs.devices.values_mut() {
            if node.path == old_p {
                node.path = new_p.clone();
            }
        }
        vfs.registered_files.insert(new_p, meta);
        return Ok(());
    }
    Err(-2)
}
