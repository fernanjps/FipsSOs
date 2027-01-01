#![forbid(unsafe_code)]

//! Enlaces Duros, Enlaces Simbólicos (`MAX_SYMLINK_DEPTH = 40`), Inodos Persistentes
//! y Renombrado Seguro para VFS, DiskFS, FAT32 y `ext2` (`linux_abi::vfs::links`).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use kernel_objects::HandleId;
use ostd::sync::SpinLock;

use super::dir::{normalize_path, path_parent};
use super::CapabilityVfs;

pub const MAX_SYMLINK_DEPTH: usize = 40;
pub const ELOOP: i64 = -40;

pub(super) struct RamLinkTable {
    pub(super) symlinks: BTreeMap<String, String>,
    pub(super) hardlinks: BTreeMap<String, u64>,
    pub(super) inode_paths: BTreeMap<u64, Vec<String>>,
    pub(super) path_inodes: BTreeMap<String, u64>,
    next_ino: u64,
}

impl RamLinkTable {
    const fn new() -> Self {
        Self {
            symlinks: BTreeMap::new(),
            hardlinks: BTreeMap::new(),
            inode_paths: BTreeMap::new(),
            path_inodes: BTreeMap::new(),
            next_ino: 10_000,
        }
    }

    fn alloc_ino(&mut self) -> u64 {
        self.next_ino = self.next_ino.saturating_add(1).max(10_001);
        self.next_ino
    }

    fn get_or_insert_ino(&mut self, path: &str) -> u64 {
        if path == "/" {
            return 2;
        }
        if let Some(&ino) = self.hardlinks.get(path) {
            return ino;
        }
        if let Some(&ino) = self.path_inodes.get(path) {
            return ino;
        }
        let id = self.alloc_ino();
        self.path_inodes.insert(String::from(path), id);
        id
    }
}

pub(super) static RAM_LINKS: SpinLock<RamLinkTable> = SpinLock::new(RamLinkTable::new());

/// Ensures a persistent unique inode exists for `path` in the RAM/DiskFS inode table.
pub fn ensure_path_inode(path: &str) -> u64 {
    let norm = normalize_path(path);
    RAM_LINKS.lock().get_or_insert_ino(&norm)
}

/// Returns the unique persistent inode for `path` (allocating once if not yet assigned).
pub fn path_inode(path: &str) -> u64 {
    ensure_path_inode(path)
}

/// Removes a path's inode entry when unlinked/removed (reclaiming map memory).
pub(crate) fn open_link_count(ino: u64, path: &str, is_dir: bool) -> u64 {
    let tbl = RAM_LINKS.lock();
    if let Some(paths) = tbl.inode_paths.get(&ino) { return paths.len() as u64; }
    if path == "/" || tbl.path_inodes.get(path) == Some(&ino) {
        if is_dir { 2 } else { 1 }
    } else { 0 }
}

pub fn remove_path_inode(path: &str) {
    let norm = normalize_path(path);
    RAM_LINKS.lock().path_inodes.remove(&norm);
}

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

/// Verifies an intermediate path component exists and is a directory before traversing `..`.
fn verify_parent_is_dir(phys: &str) -> Result<(), i64> {
    if phys == "/" || super::pty::is_pts_dir_path(phys) {
        return Ok(());
    }
    if crate::ext2::split_ext2_path(phys).is_some() {
        return match crate::ext2::stat_path(phys) {
            Ok(st) if (st.mode & 0xF000) == 0x4000 => Ok(()),
            Ok(_) => Err(-20), // -ENOTDIR
            Err(e) => Err(e),
        };
    }
    if crate::fat32::is_fat32_path(phys) {
        return match crate::fat32::stat_path(phys) {
            Some((true, _)) => Ok(()),
            Some((false, _)) => Err(-20),
            None => Err(-2),
        };
    }
    let vfs = crate::syscall::GLOBAL_VFS.lock();
    if vfs.is_directory(phys) {
        Ok(())
    } else if vfs.registered_files.contains_key(phys) || is_symlink(phys) {
        Err(-20) // -ENOTDIR
    } else {
        Err(-2) // -ENOENT
    }
}

/// Resolves guest symlinks in the chroot (`MAX_SYMLINK_DEPTH = 40`), validates intermediate
/// directory components before `..`, and checks physical components of bind paths.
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
    let allow_wayland = crate::container_runtime::container_allows_wayland(cid, root_dir)
        && crate::syscall::sandbox::check_cap(kernel_objects::CAP_GUI).is_ok();
    let map_bind = |virt: &str| -> Result<Option<String>, i64> {
        if cid != 0 && allow_wayland && (crate::vfs::dev_consts::is_cpu_or_memory_info(virt)
            || virt == super::audio_dev::PATH_DSP || virt == super::devfs_sysfs::PATH_AUDIO)
        {
            return Ok(Some(String::from(virt)));
        }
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
        if let Some(bound) = crate::container_runtime::remap_container_bind(&binds, virt) {
            return Ok(Some(bound));
        }
        if cid != 0 && virt == crate::container_runtime::PATH_WAYLAND_SOCK && allow_wayland {
            // Never expose an ordinary host file occupying the reserved socket name.
            if !super::unix_sock::is_bound_path(virt) { return Err(-2); }
            return Ok(Some(String::from(virt)));
        }
        if cid != 0 && is_runtime_path(virt) {
            if virt == "/dev/shm/io_ring" { return Err(-13); }
            return Ok(Some(format!("/.fips-tmpfs/{cid}{virt}")));
        }
        if virt == "/.fips-tmpfs" || virt.starts_with("/.fips-tmpfs/") {
            return Err(-13);
        }
        Ok(None)
    };
    let mut parts: Vec<String> = Vec::new();
    if !raw_path.starts_with('/') {
        let bound_cwd = crate::container_runtime::reverse_map_container_bind(&binds, cwd_phys);
        let cwd = if let Some(guest) = bound_cwd {
            reject_symlink_ancestors(cwd_phys)?;
            guest
        } else if let Some(guest) = runtime_guest_path(cid, cwd_phys) {
            String::from(guest)
        } else if (allow_fb && cwd_phys == "/dev/input")
            || crate::container::inside_root(root_dir, cwd_phys)
        {
            crate::container::virtual_cwd(root_dir, cwd_phys)
        } else {
            return Err(-13);
        };
        parts.extend(cwd.split('/').filter(|s| !s.is_empty()).map(String::from));
    }

    let mut queue: VecDeque<(String, bool)> = raw_path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| (String::from(s), false))
        .collect();
    let mut depth = 0;
    while let Some((seg, from_link)) = queue.pop_front() {
        if seg == "." {
            continue;
        }
        if seg == ".." {
            if !parts.is_empty() {
                let cur_virt = virtual_path(&parts);
                let cur_phys = match map_bind(&cur_virt)? {
                    Some(b) => b,
                    None => join_confined(root_dir, &cur_virt),
                };
                verify_parent_is_dir(&cur_phys)?;
            }
            if parts.pop().is_none() && from_link && root_dir != "/" {
                return Err(-13);
            }
            continue;
        }
        let is_last = queue.is_empty();
        if parts.len() >= 2
            && parts[parts.len() - 2] == "dev"
            && parts[parts.len() - 1] == "pts"
            && (!is_last || has_trailing_slash)
        {
            return Err(-20);
        }
        if seg.len() > 255 { return Err(-36); }
        parts.push(seg);
        let virt = virtual_path(&parts);
        if virt.len() >= crate::syscall::fs_entries::PATH_MAX { return Err(-36); }
        if let Some((bind, tail)) = crate::container_runtime::match_container_bind(&binds, &virt) {
            reject_symlink_ancestors(&bind.host_path)?;
            if !is_last || follow_final || has_trailing_slash {
                // Allow relative symlinks confined strictly within `bind.host_path` (L12-30).
                let resolved_phys = crate::container_runtime::resolve_bind_symlink_confined(
                    &bind.host_path,
                    tail,
                    true,
                    readlink_raw_any,
                )?;
                let new_tail = resolved_phys
                    .strip_prefix(bind.host_path.as_str())
                    .unwrap_or("");
                let new_virt = if new_tail.is_empty() {
                    bind.container_path.clone()
                } else {
                    format!("{}{}", bind.container_path, new_tail)
                };
                parts = new_virt
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect();
            }
            continue;
        }
        if let Some(bound) = map_bind(&virt)? {
            if cid != 0 && (bound == crate::container_runtime::PATH_WAYLAND_SOCK
                || bound == super::audio_dev::PATH_DSP
                || bound == super::devfs_sysfs::PATH_AUDIO
                || crate::vfs::dev_consts::is_cpu_or_memory_info(&bound))
                && (!is_last || has_trailing_slash)
            {
                return Err(-20); // the bridge is a leaf, never a parent directory
            }
            reject_symlink_ancestors(&bound)?;
            continue;
        }
        let phys = join_confined(root_dir, &virt);
        if !is_last || follow_final || has_trailing_slash {
            if let Some(target) = readlink_raw_any(&phys) {
                depth += 1;
                if depth > MAX_SYMLINK_DEPTH {
                    return Err(ELOOP);
                }
                parts.pop();
                if target.starts_with('/') {
                    parts.clear();
                }
                if target.ends_with('/') {
                    queue.push_front((String::from("."), true));
                }
                for item in target.rsplit('/').filter(|s| !s.is_empty()) {
                    queue.push_front((String::from(item), true));
                }
            } else if (!is_last || has_trailing_slash)
                && (super::paths::is_virtual_audio_path(&phys, root_dir)
                    || (matches!(parts.last().map(String::as_str), Some("hosts" | "resolv.conf"))
                        && super::network_files::live_ro_container_net_file(&phys).is_some()))
            {
                return Err(-20); // virtual files cannot be directory components
            }
        }
    }

    let virt = virtual_path(&parts);
    if let Some((bind, tail)) = crate::container_runtime::match_container_bind(&binds, &virt) {
        reject_symlink_ancestors(&bind.host_path)?;
        return crate::container_runtime::resolve_bind_symlink_confined(
            &bind.host_path,
            tail,
            follow_final || has_trailing_slash,
            readlink_raw_any,
        );
    }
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
    let tbl = RAM_LINKS.lock();
    tbl.hardlinks
        .get(phys_path)
        .or_else(|| tbl.path_inodes.get(phys_path))
        .copied()
}

/// Creates a hard link from `old_phys` to `new_phys` on `ext2` or RAM VFS (sharing `Vmo` handle + `nlink`).
pub fn vfs_link(vfs: &mut CapabilityVfs, old_phys: &str, new_phys: &str) -> Result<(), i64> {
    let old_p = normalize_path(old_phys);
    let new_p = normalize_path(new_phys);
    super::block_dev::reject_live_ro(&old_p)?;
    super::block_dev::reject_live_ro(&new_p)?;

    if crate::ext2::split_ext2_path(&old_p).is_some()
        || crate::ext2::split_ext2_path(&new_p).is_some()
    {
        return crate::ext2::link(&old_p, &new_p);
    }
    if crate::fat32::is_fat32_path(&old_p) || crate::fat32::is_fat32_path(&new_p) {
        return Err(-1); // -EPERM on FAT32
    }
    if old_p.starts_with("/disk/") != new_p.starts_with("/disk/") {
        return Err(-18); // -EXDEV
    }
    if vfs.is_directory(&old_p) {
        return Err(-1);
    }
    if vfs.registered_files.contains_key(&new_p) || vfs.is_directory(&new_p) || is_symlink(&new_p) {
        return Err(-17); // -EEXIST
    }
    let parent = path_parent(&new_p);
    if parent != "/" && !vfs.is_directory(parent) {
        return Err(-2); // -ENOENT
    }

    let meta = vfs.registered_files.get(&old_p).cloned().ok_or(-2i64)?;
    if meta.is_device {
        return Err(-1);
    }

    vfs.register_file_with_mode(new_p.clone(), meta.handle, meta.file_size, false, meta.mode);

    let mut tbl = RAM_LINKS.lock();
    let ino = if let Some(&existing_ino) = tbl.hardlinks.get(&old_p) {
        existing_ino
    } else {
        let id = tbl.get_or_insert_ino(&old_p);
        tbl.hardlinks.insert(old_p.clone(), id);
        tbl.inode_paths.entry(id).or_default().push(old_p);
        id
    };
    tbl.hardlinks.insert(new_p.clone(), ino);
    tbl.path_inodes.insert(new_p.clone(), ino);
    let list = tbl.inode_paths.entry(ino).or_default();
    if !list.contains(&new_p) {
        list.push(new_p);
    }
    Ok(())
}

/// Creates a symbolic link at `link_phys` pointing to `target`.
pub fn vfs_symlink(vfs: &mut CapabilityVfs, target: &str, link_phys: &str) -> Result<(), i64> {
    let link_p = normalize_path(link_phys);
    super::block_dev::reject_live_ro(&link_p)?;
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
    let parent = path_parent(&link_p);
    if parent != "/" && !vfs.is_directory(parent) {
        return Err(-2); // -ENOENT
    }
    let mut tbl = RAM_LINKS.lock();
    tbl.symlinks.insert(link_p.clone(), String::from(target));
    tbl.get_or_insert_ino(&link_p);
    Ok(())
}

/// Removes a symlink or RAM hardlink entry (cleaning `RAM_LINKS` and inode map on unlink).
pub fn on_ram_unlink(vfs: &mut CapabilityVfs, phys_path: &str) -> Result<bool, i64> {
    let p = normalize_path(phys_path);
    {
        let mut tbl = RAM_LINKS.lock();
        if tbl.symlinks.remove(&p).is_some() {
            tbl.path_inodes.remove(&p);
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
        tbl.path_inodes.remove(&p);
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

pub use super::rename::vfs_rename;

/// Appends RAM VFS symlinks belonging directly to `dir_path` for `getdents64`.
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

fn is_runtime_path(p: &str) -> bool {
    p == "/dev/shm" || p.starts_with("/dev/shm/") || p == "/run" || p.starts_with("/run/")
}

pub fn runtime_guest_path(cid: u32, path: &str) -> Option<&str> {
    if cid == 0 { return None; }
    path.strip_prefix(&format!("/.fips-tmpfs/{cid}")).filter(|p| is_runtime_path(p))
}

/// Mount private RAM paths outside the ext2 root. No host directory or io_ring is aliased.
pub(crate) fn mount_runtime(cid: u32) {
    let mut vfs = crate::syscall::GLOBAL_VFS.lock();
    for dir in ["/dev/shm", "/run", "/run/user", "/run/user/0"] {
        vfs.directories.insert(format!("/.fips-tmpfs/{cid}{dir}"));
    }
}

pub(crate) fn unmount_runtime(cid: u32) {
    let prefix = format!("/.fips-tmpfs/{cid}/");
    let mut vfs = crate::syscall::GLOBAL_VFS.lock();
    let files: Vec<_> = vfs.registered_files.keys()
        .filter(|p| p.starts_with(&prefix)).cloned().collect();
    for file in files {
        let _ = on_ram_unlink(&mut vfs, &file);
    }
    vfs.directories.retain(|p| !p.starts_with(&prefix));
    let mut tbl = RAM_LINKS.lock();
    tbl.symlinks.retain(|p, _| !p.starts_with(&prefix));
    tbl.path_inodes.retain(|p, _| !p.starts_with(&prefix));
}
