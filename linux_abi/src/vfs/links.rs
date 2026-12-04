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

/// Resolves `raw_path` relative to `(root_dir, cwd_phys)` enforcing chroot jail confinement
/// and dereferencing symlinks recursively up to `MAX_SYMLINK_DEPTH` (`-ELOOP = -40`).
pub fn resolve_path_follow(
    root_dir: &str,
    cwd_phys: &str,
    raw_path: &str,
    follow_final: bool,
) -> Result<String, i64> {
    let p = raw_path;
    if p.is_empty() {
        return Err(-2);
    }
    let has_trailing_slash = p.ends_with('/') && p != "/";

    let mut parts: Vec<String> = Vec::new();
    let mut queue: VecDeque<String> = VecDeque::new();

    if p.starts_with('/') {
        for seg in p.split('/').filter(|s| !s.is_empty()) {
            queue.push_back(String::from(seg));
        }
    } else {
        let cid = crate::vfs::get_process_container_id(ostd::scheduler::active_slot());
        let in_bind = cid != 0 && crate::container_runtime::reverse_map_container_bind(cid, cwd_phys).is_some();
        if !crate::container::inside_root(root_dir, cwd_phys) && !in_bind { return Err(-13); }
        let vcwd = crate::container::virtual_cwd(root_dir, cwd_phys);
        for seg in vcwd.split('/').filter(|s| !s.is_empty()) {
            parts.push(String::from(seg));
        }
        for seg in p.split('/').filter(|s| !s.is_empty()) {
            queue.push_back(String::from(seg));
        }
    }

    let mut depth = 0usize;
    while let Some(seg) = queue.pop_front() {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
            continue;
        }
        let is_last = queue.is_empty();
        if parts.len() >= 2 && parts[parts.len()-2] == "dev" && parts[parts.len()-1] == "pts"
            && (!is_last || has_trailing_slash) {
            return Err(-20); // PTY endpoints cannot be traversed as directories.
        }
        parts.push(seg);

        if !is_last || follow_final || has_trailing_slash {
            let mut virt = String::new();
            for item in &parts {
                virt.push('/');
                virt.push_str(item);
            }
            let cand_phys = join_confined(root_dir, if virt.is_empty() { "/" } else { &virt });
            if let Some(target) = readlink_raw_any(&cand_phys) {
                depth += 1;
                if depth > MAX_SYMLINK_DEPTH {
                    return Err(ELOOP);
                }
                parts.pop();
                if target.starts_with('/') {
                    parts.clear();
                }
                let mut target_segs: Vec<String> = target
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect();
                while let Some(t) = target_segs.pop() {
                    queue.push_front(t);
                }
            }
        }
    }

    let mut final_virt = String::new();
    for item in &parts {
        final_virt.push('/');
        final_virt.push_str(item);
    }
    if final_virt.is_empty() {
        final_virt.push('/');
    }
    if !root_dir.is_empty() && root_dir != "/" {
        let cid = crate::vfs::get_process_container_id(ostd::scheduler::active_slot());
        if cid != 0 {
            if let Some(mapped) = crate::container_runtime::remap_container_bind(cid, &final_virt) {
                return Ok(mapped);
            }
        }
    }
    Ok(join_confined(root_dir, &final_virt))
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
    if old_p == new_p {
        return Ok(());
    }
    let old_ext2 = crate::ext2::split_ext2_path(&old_p).is_some();
    let new_ext2 = crate::ext2::split_ext2_path(&new_p).is_some();
    if old_ext2 && new_ext2 {
        return crate::ext2::rename(&old_p, &new_p);
    }
    if old_ext2 != new_ext2 {
        return Err(-18); // -EXDEV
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
