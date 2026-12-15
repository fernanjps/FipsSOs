#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;

use super::CapabilityVfs;

#[derive(Clone, Debug)]
pub struct DirEntryInfo {
    pub name: String,
    pub ino: u64,
    pub is_dir: bool,
    pub is_chr: bool,
    pub is_lnk: bool,
    pub is_sock: bool,
    pub size: usize,
}

/// Normalizes an absolute path string resolving `.` and `..` segments.
pub fn normalize_path(path: &str) -> String {
    let p = path.trim();
    if p.is_empty() || p == "/" {
        return String::from("/");
    }
    let mut parts: alloc::vec::Vec<&str> = alloc::vec::Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => {
                parts.push(other);
            }
        }
    }
    if parts.is_empty() {
        return String::from("/");
    }
    let mut out = String::new();
    for seg in parts {
        out.push('/');
        out.push_str(seg);
    }
    out
}

pub(crate) fn path_parent(path: &str) -> &str {
    let p = path.trim_end_matches('/');
    if p.is_empty() {
        return "/";
    }
    match p.rfind('/') {
        Some(0) => "/",
        Some(idx) => &p[..idx],
        None => "/",
    }
}

pub(crate) fn path_basename(path: &str) -> &str {
    let p = path.trim_end_matches('/');
    match p.rfind('/') {
        Some(idx) => &p[idx + 1..],
        None => p,
    }
}

fn join_child(dir: &str, name: &str) -> String {
    if dir == "/" {
        format!("/{}", name)
    } else {
        format!("{}/{}", dir, name)
    }
}

impl CapabilityVfs {
    pub fn is_directory(&self, path: &str) -> bool {
        let norm = normalize_path(path);
        if super::pty::is_pts_dir_path(&norm) || super::procfs_pid::is_proc_dir(&norm) {
            return true;
        }
        if crate::ext2::split_ext2_path(&norm).is_some() {
            return crate::ext2::is_dir(&norm);
        }
        if crate::fat32::is_fat32_path(&norm) {
            return crate::fat32::is_dir(&norm);
        }
        self.directories.contains(&norm)
    }

    /// Adds a directory path to the VFS and assigns a persistent unique inode.
    pub fn add_directory(&mut self, path: &str) {
        let norm = normalize_path(path);
        self.record_parent_dirs(&norm);
        self.directories.insert(norm.clone());
        super::links::ensure_path_inode(&norm);
    }

    /// Lists directory contents with real unique `ino` for `sys_getdents64`.
    pub fn list_directory(&self, dir_path: &str) -> alloc::vec::Vec<DirEntryInfo> {
        let norm_dir = normalize_path(dir_path);
        let mut entries = alloc::vec::Vec::new();
        let mut seen = alloc::collections::BTreeSet::new();

        if super::pty::is_pts_dir_path(&norm_dir) {
            entries.push(DirEntryInfo {
                name: String::from("."),
                ino: 498,
                is_dir: true,
                is_chr: false,
                is_lnk: false,
                is_sock: false,
                size: 4096,
            });
            entries.push(DirEntryInfo {
                name: String::from(".."),
                ino: super::links::path_inode("/dev"),
                is_dir: true,
                is_chr: false,
                is_lnk: false,
                is_sock: false,
                size: 4096,
            });
            for pts_name in super::pty::active_pts_names() {
                let id = pts_name.parse::<u64>().unwrap_or(0);
                entries.push(DirEntryInfo {
                    name: pts_name,
                    ino: 500 + id * 2,
                    is_dir: false,
                    is_chr: true,
                    is_lnk: false,
                    is_sock: false,
                    size: 0,
                });
            }
            return entries;
        }
        if let Some(proc_entries) = super::procfs_pid::list_proc_directory(&norm_dir) {
            return proc_entries;
        }

        let append_sockets = |entries: &mut alloc::vec::Vec<DirEntryInfo>| {
            for (name, ino) in super::unix_sock::list_bound_in_dir(&norm_dir) {
                entries.retain(|entry| entry.name != name);
                entries.push(DirEntryInfo {
                    name, ino, is_dir: false, is_chr: false, is_lnk: false, is_sock: true, size: 0,
                });
            }
        };
        if crate::ext2::split_ext2_path(&norm_dir).is_some() {
            let self_ino = crate::ext2::stat_path(&norm_dir).map_or(2, |s| u64::from(s.ino));
            let par = path_parent(&norm_dir);
            let par_ino = if crate::ext2::split_ext2_path(par).is_some() {
                crate::ext2::stat_path(par).map_or(2, |s| u64::from(s.ino))
            } else {
                super::links::path_inode(par)
            };
            entries.push(DirEntryInfo {
                name: String::from("."),
                ino: self_ino,
                is_dir: true,
                is_chr: false,
                is_lnk: false,
                is_sock: false,
                size: 4096,
            });
            entries.push(DirEntryInfo {
                name: String::from(".."),
                ino: par_ino,
                is_dir: true,
                is_chr: false,
                is_lnk: false,
                is_sock: false,
                size: 4096,
            });
            seen.insert(String::from("."));
            seen.insert(String::from(".."));
            if let Ok(ext_entries) = crate::ext2::list_dir(&norm_dir) {
                for ee in ext_entries {
                    if seen.insert(ee.name.clone()) {
                        entries.push(DirEntryInfo {
                            name: ee.name,
                            ino: u64::from(ee.ino),
                            is_dir: ee.is_dir,
                            is_chr: false,
                            is_lnk: ee.is_symlink,
                            is_sock: false,
                            size: ee.size as usize,
                        });
                    }
                }
            }
            append_sockets(&mut entries);
            return entries;
        }

        if crate::fat32::is_fat32_path(&norm_dir) {
            let self_ino = crate::fat32::stat_path_ino(&norm_dir).map_or(2, |(_, _, i)| i);
            let par = path_parent(&norm_dir);
            let par_ino = if crate::fat32::is_fat32_path(par) {
                crate::fat32::stat_path_ino(par).map_or(2, |(_, _, i)| i)
            } else {
                super::links::path_inode(par)
            };
            entries.push(DirEntryInfo {
                name: String::from("."),
                ino: self_ino,
                is_dir: true,
                is_chr: false,
                is_lnk: false,
                is_sock: false,
                size: 4096,
            });
            entries.push(DirEntryInfo {
                name: String::from(".."),
                ino: par_ino,
                is_dir: true,
                is_chr: false,
                is_lnk: false,
                is_sock: false,
                size: 4096,
            });
            seen.insert(String::from("."));
            seen.insert(String::from(".."));
            let fat_entries = crate::fat32::list_dir(&norm_dir);
            let dir_rel = norm_dir
                .strip_prefix("/mnt/fat0")
                .or_else(|| norm_dir.strip_prefix("/mnt/nvme0"))
                .or_else(|| norm_dir.strip_prefix("/mnt/usb0"))
                .unwrap_or("")
                .trim_matches('/');
            for fe in fat_entries {
                if seen.insert(fe.name.clone()) {
                    let child_rel = if dir_rel.is_empty() {
                        fe.name.clone()
                    } else {
                        format!("{}/{}", dir_rel, fe.name)
                    };
                    let ino = crate::fat32::entry_ino(&child_rel, fe.first_cluster);
                    entries.push(DirEntryInfo {
                        name: fe.name,
                        ino,
                        is_dir: fe.is_dir,
                        is_chr: false,
                        is_lnk: false,
                        is_sock: false,
                        size: fe.size as usize,
                    });
                }
            }
            append_sockets(&mut entries);
            return entries;
        }

        let self_ino = super::links::path_inode(&norm_dir);
        let par_ino = super::links::path_inode(path_parent(&norm_dir));
        entries.push(DirEntryInfo {
            name: String::from("."),
            ino: self_ino,
            is_dir: true,
            is_chr: false,
            is_lnk: false,
            is_sock: false,
            size: 4096,
        });
        entries.push(DirEntryInfo {
            name: String::from(".."),
            ino: par_ino,
            is_dir: true,
            is_chr: false,
            is_lnk: false,
            is_sock: false,
            size: 4096,
        });
        seen.insert(String::from("."));
        seen.insert(String::from(".."));

        // Direct child directories
        for d in &self.directories {
            if d == &norm_dir || d == "/" {
                continue;
            }
            if path_parent(d) == norm_dir.as_str() {
                let name = String::from(path_basename(d));
                if !seen.contains(&name) {
                    seen.insert(name.clone());
                    let child_path = join_child(&norm_dir, &name);
                    entries.push(DirEntryInfo {
                        name,
                        ino: super::links::path_inode(&child_path),
                        is_dir: true,
                        is_chr: false,
                        is_lnk: false,
                        is_sock: false,
                        size: 4096,
                    });
                }
            }
        }

        // Direct child files & devices
        for (fpath, meta) in &self.registered_files {
            if path_parent(fpath) == norm_dir.as_str() {
                let name = String::from(path_basename(fpath));
                if !seen.contains(&name) {
                    seen.insert(name.clone());
                    entries.push(DirEntryInfo {
                        name,
                        ino: super::links::path_inode(fpath),
                        is_dir: false,
                        is_chr: meta.is_device,
                        is_lnk: false,
                        is_sock: false,
                        size: meta.file_size,
                    });
                }
            }
        }

        for sym_name in super::links::list_ram_symlinks_in(&norm_dir) {
            if seen.insert(sym_name.clone()) {
                let child_path = join_child(&norm_dir, &sym_name);
                entries.push(DirEntryInfo {
                    name: sym_name,
                    ino: super::links::path_inode(&child_path),
                    is_dir: false,
                    is_chr: false,
                    is_lnk: true,
                    is_sock: false,
                    size: 0,
                });
            }
        }

        append_sockets(&mut entries);
        if let Some(cid) = norm_dir
            .strip_prefix("/.fips-tmpfs/")
            .and_then(|s| s.strip_suffix("/run/user/0"))
            .and_then(|s| s.parse::<u32>().ok())
        {
            let path = crate::container_runtime::PATH_WAYLAND_SOCK;
            if cid == super::get_process_container_id(ostd::scheduler::active_slot())
                && crate::container_runtime::container_id_allows_wayland(cid)
                && crate::syscall::sandbox::check_cap(kernel_objects::CAP_GUI).is_ok()
                && seen.insert(String::from("wayland-0"))
            {
                let Some((_, ino)) = super::unix_sock::bound_path_mode(path) else { return entries; };
                entries.push(DirEntryInfo {
                    name: String::from("wayland-0"),
                    ino,
                    is_dir: false,
                    is_chr: false,
                    is_lnk: false,
                    is_sock: true,
                    size: 0,
                });
            }
        }

        entries
    }

    /// Removes a directory by path from the VFS directory set.
    pub fn remove_directory(&mut self, path: &str) -> bool {
        let norm = normalize_path(path);
        if norm == "/" || norm == "/disk" {
            return false;
        }
        let has_child_file = self
            .registered_files
            .keys()
            .any(|f| path_parent(f) == norm.as_str());
        let has_child_dir = self
            .directories
            .iter()
            .any(|d| d != &norm && path_parent(d) == norm.as_str());
        let has_child_sym = !super::links::list_ram_symlinks_in(&norm).is_empty();
        if has_child_file || has_child_dir || has_child_sym || !super::unix_sock::list_bound_in_dir(&norm).is_empty() {
            return false;
        }
        self.devices.retain(|_, n| n.path != norm);
        let removed = self.directories.remove(&norm);
        if removed {
            super::links::remove_path_inode(&norm);
        }
        removed
    }
}
