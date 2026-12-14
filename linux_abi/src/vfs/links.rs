#![forbid(unsafe_code)]

//! Enlaces Duros, Enlaces Simbólicos y Resolución Confinada (`MAX_SYMLINK_DEPTH = 8`) para VFS y `ext2`.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use kernel_objects::HandleId;
use ostd::sync::SpinLock;

use super::dir::normalize_path;
use super::CapabilityVfs;

pub const MAX_SYMLINK_DEPTH: usize = 8;
pub const ELOOP: i64 = -40;

#[derive(Default)]
struct RamLinkTable {
    symlinks: BTreeMap<String, String>,
    hardlinks: BTreeMap<String, u64>,
    inode_paths: BTreeMap<u64, Vec<String>>,
    next_ino: u64,
}

impl RamLinkTable {
    const fn new() -> Self {
        Self {
            symlinks: BTreeMap::new(),
            hardlinks: BTreeMap::new(),
            inode_paths: BTreeMap::new(),
            next_ino: 10_000,
        }
    }
}

static RAM_LINKS: SpinLock<RamLinkTable> = SpinLock::new(RamLinkTable::new());

fn join_confined(root_dir: &str, virt: &str) -> String {
    if root_dir.is_empty() || root_dir == "/" {
        String::from(virt)
    } else if virt == "/" {
        String::from(root_dir)
    } else {
        format!("{}{}", root_dir, virt)
    }
}

fn readlink_raw_any(phys_path: &str) -> Option<String> {
    {
        let tbl = RAM_LINKS.lock();
        if let Some(target) = tbl.symlinks.get(phys_path) {
            return Some(target.clone());
        }
    }
    if crate::ext2::split_ext2_path(phys_path).is_some() {
        if let Ok(target) = crate::ext2::readlink(phys_path) {
            return Some(target);
        }
    }
    None
}

/// Rejects symlinks anywhere in a physical path, including its final component.
pub(crate) fn reject_symlink_ancestors(path: &str) -> Result<(), i64> {
    let mut prefix = String::new();
    for component in path.split('/').filter(|s| !s.is_empty()) {
        prefix.push('/');
        prefix.push_str(component);
        if readlink_raw_any(&prefix).is_some() {
            return Err(-13);
        }
    }
    Ok(())
}

fn virtual_path(parts: &[String]) -> String {
    if parts.is_empty() {
        return String::from("/");
    }
    let mut path = String::new();
    for part in parts {
        path.push('/');
        path.push_str(part);
    }
    path
}

/// Resolves guest symlinks in the chroot and checks physical components of bind paths.
pub fn resolve_path_follow(
    root_dir: &str,
    cwd_phys: &str,
    raw_path: &str,
    follow_final: bool,
) -> Result<String, i64> {
    if raw_path.is_empty() {
        return Err(-2);
    }
    let has_trailing_slash = raw_path.ends_with('/') && raw_path != "/";
    let cid = crate::vfs::get_process_container_id(ostd::scheduler::active_slot());
    let binds = crate::container_runtime::container_binds(cid, root_dir);
    let allow_fb = crate::container_runtime::container_allows_fb(cid, root_dir)
        && crate::syscall::sandbox::check_cap(kernel_objects::CAP_RAW_FB).is_ok();
    let map_bind = |virt: &str| -> Result<Option<String>, i64> {
        if cid != 0 && crate::container_runtime::is_fb_device_path(virt) {
            if !allow_fb {
                return Err(-13);
            }
            if !matches!(virt, "/dev/input" | super::fb_dev::PATH_FB0)
                && super::input_dev::device_index(virt).is_none()
            {
                return Err(-2);
            }
            return Ok(Some(String::from(virt)));
        }
        Ok(crate::container_runtime::remap_container_bind(&binds, virt))
    };
    let mut parts: Vec<String> = Vec::new();
    if !raw_path.starts_with('/') {
        let bound_cwd = crate::container_runtime::reverse_map_container_bind(&binds, cwd_phys);
        let cwd = if let Some(guest) = bound_cwd {
            reject_symlink_ancestors(cwd_phys)?;
            guest
        } else if (allow_fb && cwd_phys == "/dev/input")
            || crate::container::inside_root(root_dir, cwd_phys)
        {
            crate::container::virtual_cwd(root_dir, cwd_phys)
        } else {
            return Err(-13);
        };
        parts.extend(cwd.split('/').filter(|s| !s.is_empty()).map(String::from));
    }

    let mut queue: VecDeque<(String, bool)> = raw_path.split('/')
        .filter(|s| !s.is_empty()).map(|s| (String::from(s), false)).collect();
    let mut depth = 0;
    while let Some((seg, from_link)) = queue.pop_front() {
        if seg == "." {
            continue;
        }
        if seg == ".." {
            if parts.pop().is_none() && from_link && root_dir != "/" {
                return Err(-13);
            }
            continue;
        }
        let is_last = queue.is_empty();
        if parts.len() >= 2 && parts[parts.len() - 2] == "dev" && parts[parts.len() - 1] == "pts"
            && (!is_last || has_trailing_slash)
        {
            return Err(-20);
        }
        parts.push(seg);
        let virt = virtual_path(&parts);
        if let Some(bound) = map_bind(&virt)? {
            reject_symlink_ancestors(&bound)?;
            continue;
        }
        if !is_last || follow_final || has_trailing_slash {
            if let Some(target) = readlink_raw_any(&join_confined(root_dir, &virt)) {
                depth += 1;
                if depth > MAX_SYMLINK_DEPTH {
                    return Err(ELOOP);
                }
                parts.pop();
                if target.starts_with('/') {
                    parts.clear();
                }
                for item in target.rsplit('/').filter(|s| !s.is_empty()) {
                    queue.push_front((String::from(item), true));
                }
            }
        }
    }

    let virt = virtual_path(&parts);
    if let Some(bound) = map_bind(&virt)? {
        reject_symlink_ancestors(&bound)?;
        return Ok(bound);
    }
    Ok(join_confined(root_dir, &virt))
}

/// Checks if a normalized physical path is a symbolic link on RAM VFS or `ext2`.
pub fn is_symlink(phys_path: &str) -> bool {
    readlink_raw_any(phys_path).is_some()
}

pub fn readlink_target(phys_path: &str) -> Result<String, i64> {
    readlink_raw_any(phys_path).ok_or(-22i64)
}

pub fn symlink_len(phys_path: &str) -> Option<usize> {
    readlink_raw_any(phys_path).map(|s| s.len())
}

pub fn ram_nlink(phys_path: &str) -> u64 {
    let tbl = RAM_LINKS.lock();
    if let Some(ino) = tbl.hardlinks.get(phys_path) {
        if let Some(paths) = tbl.inode_paths.get(ino) {
            return paths.len().max(1) as u64;
        }
    }
    1
}

pub fn ram_inode_id(phys_path: &str) -> Option<u64> {
    RAM_LINKS.lock().hardlinks.get(phys_path).copied()
}

/// Creates a hard link from `old_phys` to `new_phys` on `ext2` or RAM VFS (sharing `Vmo` handle + `nlink`).
pub fn vfs_link(vfs: &mut CapabilityVfs, old_phys: &str, new_phys: &str) -> Result<(), i64> {
    let old_p = normalize_path(old_phys);
    let new_p = normalize_path(new_phys);

    if crate::ext2::split_ext2_path(&old_p).is_some()
        || crate::ext2::split_ext2_path(&new_p).is_some()
    {
        return crate::ext2::link(&old_p, &new_p);
    }
    if crate::fat32::is_fat32_path(&old_p) || crate::fat32::is_fat32_path(&new_p) {
        return Err(-1); // -EPERM on FAT32
    }
    if vfs.is_directory(&old_p) {
        return Err(-1);
    }
    if vfs.registered_files.contains_key(&new_p) || vfs.is_directory(&new_p) || is_symlink(&new_p) {
        return Err(-17); // -EEXIST
    }

    let meta = vfs.registered_files.get(&old_p).cloned().ok_or(-2i64)?;
    if meta.is_device {
        return Err(-1);
    }

    vfs.record_parent_dirs(&new_p);
    vfs.register_file(new_p.clone(), meta.handle, meta.file_size, false);

    let mut tbl = RAM_LINKS.lock();
    let ino = if let Some(&existing_ino) = tbl.hardlinks.get(&old_p) {
        existing_ino
    } else {
        tbl.next_ino = tbl.next_ino.saturating_add(1).max(10_001);
        let id = tbl.next_ino;
        tbl.hardlinks.insert(old_p.clone(), id);
        tbl.inode_paths.entry(id).or_default().push(old_p);
        id
    };
    tbl.hardlinks.insert(new_p.clone(), ino);
    let list = tbl.inode_paths.entry(ino).or_default();
    if !list.contains(&new_p) {
        list.push(new_p);
    }
    Ok(())
}

/// Creates a symbolic link at `link_phys` pointing to `target`.
pub fn vfs_symlink(vfs: &mut CapabilityVfs, target: &str, link_phys: &str) -> Result<(), i64> {
    let link_p = normalize_path(link_phys);
    if crate::ext2::split_ext2_path(&link_p).is_some() {
        return crate::ext2::symlink(target, &link_p);
    }
    if crate::fat32::is_fat32_path(&link_p) {
        return Err(-1);
    }
    if vfs.registered_files.contains_key(&link_p)
        || vfs.is_directory(&link_p)
        || is_symlink(&link_p)
    {
        return Err(-17); // -EEXIST
    }
    vfs.record_parent_dirs(&link_p);
    RAM_LINKS.lock().symlinks.insert(link_p, String::from(target));
    Ok(())
}

/// Removes a symlink or RAM hardlink entry (cleaning `RAM_LINKS` safely on unlink).
pub fn on_ram_unlink(vfs: &mut CapabilityVfs, phys_path: &str) -> Result<bool, i64> {
    let p = normalize_path(phys_path);
    {
        let mut tbl = RAM_LINKS.lock();
        if tbl.symlinks.remove(&p).is_some() {
            return Ok(true);
        }
        if let Some(ino) = tbl.hardlinks.remove(&p) {
            if let Some(paths) = tbl.inode_paths.get_mut(&ino) {
                paths.retain(|item| item != &p);
                if paths.is_empty() {
                    tbl.inode_paths.remove(&ino);
                }
            }
        }
    }
    Ok(vfs.remove_node(&p))
}

/// Syncs updated `file_size` across all RAM hardlink paths sharing the same `HandleId`.
pub fn sync_shared_handle_size(vfs: &mut CapabilityVfs, handle: HandleId, new_size: usize) {
    if handle == HandleId::null() {
        return;
    }
    for meta in vfs.registered_files.values_mut() {
        if meta.handle == handle {
            meta.file_size = new_size;
        }
    }
}

/// Renames a regular file, symlink, or RAM/ext2 entry.
pub fn vfs_rename(vfs: &mut CapabilityVfs, old_phys: &str, new_phys: &str) -> Result<(), i64> {
    let old_p = normalize_path(old_phys);
    let new_p = normalize_path(new_phys);
    let old_ext2 = crate::ext2::split_ext2_path(&old_p).is_some();
    let new_ext2 = crate::ext2::split_ext2_path(&new_p).is_some();
    if old_ext2 && new_ext2 {
        return crate::ext2::rename(&old_p, &new_p);
    }
    if old_ext2 != new_ext2 {
        return Err(-18); // -EXDEV
    }

    let old_fat = crate::fat32::is_fat32_path(&old_p);
    let new_fat = crate::fat32::is_fat32_path(&new_p);
    if old_fat && new_fat {
        let _io = super::page_cache::lock_fat_io();
        if old_p.eq_ignore_ascii_case(&new_p) {
            return if crate::fat32::stat_path(&old_p).is_some() { Ok(()) } else { Err(-2) };
        }
        let mut data = crate::fat32::read_file(&old_p).map_err(|_| -2i64)?;
        super::page_cache::overlay_read(&old_p, 0, &mut data);
        crate::fat32::write_file(&new_p, &data).map_err(|_| -5i64)?;
        super::page_cache::invalidate_fat_path(&new_p);
        crate::fat32::unlink(&old_p).map_err(|_| -5i64)?;
        super::page_cache::invalidate_fat_path(&old_p);
        return Ok(());
    }
    if old_fat != new_fat {
        return Err(-18); // -EXDEV
    }

    if old_p == new_p {
        return if vfs.path_exists(&old_p) { Ok(()) } else { Err(-2) };
    }
    let mut tbl = RAM_LINKS.lock();
    tbl.symlinks.remove(&new_p);
    if let Some(victim_ino) = tbl.hardlinks.remove(&new_p) {
        if let Some(paths) = tbl.inode_paths.get_mut(&victim_ino) {
            paths.retain(|x| x != &new_p);
        }
    }
    if let Some(target) = tbl.symlinks.remove(&old_p) {
        tbl.symlinks.insert(new_p.clone(), target);
        drop(tbl);
        if let Some(displaced) = vfs.registered_files.remove(&new_p) {
            vfs.release_handle_if_unused(displaced.handle);
        }
        vfs.record_parent_dirs(&new_p);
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
    drop(tbl);

    if let Some(meta) = vfs.registered_files.remove(&old_p) {
        if let Some(displaced) = vfs.registered_files.remove(&new_p) {
            vfs.release_handle_if_unused(displaced.handle);
        }
        vfs.record_parent_dirs(&new_p);
        vfs.registered_files.insert(new_p, meta);
        return Ok(());
    }
    if vfs.is_directory(&old_p) {
        vfs.remove_directory(&old_p);
        vfs.add_directory(&new_p);
        return Ok(());
    }
    Err(-2)
}

/// Appends RAM VFS symlinks belonging directly to `dir_path` into `entries` for `getdents64`.
pub fn list_ram_symlinks_in(dir_path: &str) -> Vec<String> {
    let norm = normalize_path(dir_path);
    let tbl = RAM_LINKS.lock();
    let mut names = Vec::new();
    for k in tbl.symlinks.keys() {
        let parent = match k.rfind('/') {
            Some(0) => "/",
            Some(idx) => &k[..idx],
            None => "/",
        };
        if parent == norm.as_str() {
            if let Some(leaf) = k.rsplit('/').next() {
                if !leaf.is_empty() {
                    names.push(String::from(leaf));
                }
            }
        }
    }
    names
}
