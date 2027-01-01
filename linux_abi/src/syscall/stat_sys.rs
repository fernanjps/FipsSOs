#![forbid(unsafe_code)]

//! POSIX `stat` / `fstat` / `lstat` / `newfstatat` con `st_dev` único por punto de montaje
//! y `st_ino` únicos persistentes por inodo (`linux_abi::syscall::stat_sys`).

use alloc::string::String;
use ostd::arch::syscall::write_user_bytes;

use crate::vfs::fd_table::get_process_node;
use super::compat::AT_EMPTY_PATH;
use super::{get_cwd, link_sys::resolve_at_path, GLOBAL_VFS};

pub const DEV_RAM: u64 = 1;
pub const DEV_DEVFS: u64 = 2;
pub const DEV_PROCFS: u64 = 3;
pub const DEV_SYSFS: u64 = 4;
pub const DEV_DISKFS: u64 = 5;
pub const DEV_EXT2: u64 = 6;
pub const DEV_FAT0: u64 = 7;
pub const DEV_NVME0: u64 = 8;
pub const DEV_USB0: u64 = 9;
pub const DEV_DEVPTS: u64 = 10;

/// Returns a unique `st_dev` identifier for each filesystem/mount point.
pub fn dev_id_for_path(path: &str) -> u64 {
    if crate::vfs::pty::is_pts_dir_path(path) || crate::vfs::pty::parse_pts_index(path).is_some() {
        return DEV_DEVPTS;
    }
    if crate::ext2::split_ext2_path(path).is_some() {
        return DEV_EXT2;
    }
    if let Some(vol_idx) = crate::fat32::volume_index_for_path(path) {
        return match vol_idx {
            0 => DEV_FAT0,
            1 => DEV_NVME0,
            _ => DEV_USB0,
        };
    }
    if path == "/disk" || path.starts_with("/disk/") {
        return DEV_DISKFS;
    }
    if path == "/proc" || path.starts_with("/proc/") {
        return DEV_PROCFS;
    }
    if path == "/sys" || path.starts_with("/sys/") {
        return DEV_SYSFS;
    }
    if path == "/dev" || path.starts_with("/dev/") {
        return DEV_DEVFS;
    }
    DEV_RAM
}

#[derive(Debug, Clone, Copy)]
pub(super) struct StatMeta {
    pub dev: u64,
    pub mode: u32,
    pub size: i64,
    pub ino: u64,
    pub rdev: u64,
    pub nlink: u64,
    pub uid: u32,
    pub gid: u32,
    pub atime: u32,
    pub mtime: u32,
    pub ctime: u32,
}

impl StatMeta {
    #[inline]
    const fn basic(dev: u64, mode: u32, size: i64, ino: u64, rdev: u64, nlink: u64) -> Self {
        Self {
            dev,
            mode,
            size,
            ino,
            rdev,
            nlink,
            uid: 0,
            gid: 0,
            atime: 0,
            mtime: 0,
            ctime: 0,
        }
    }
}

/// Populates and copies a Linux x86_64 `struct stat` (144 bytes) to user space.
pub(super) fn write_linux_stat(statbuf_addr: u64, m: StatMeta) -> i64 {
    if statbuf_addr == 0 {
        return -14; // -EFAULT
    }
    let mut stat = [0u8; 144];
    stat[0..8].copy_from_slice(&m.dev.max(1).to_le_bytes()); // st_dev
    stat[8..16].copy_from_slice(&m.ino.max(1).to_le_bytes()); // st_ino
    stat[16..24].copy_from_slice(&m.nlink.to_le_bytes()); // st_nlink
    stat[24..28].copy_from_slice(&m.mode.to_le_bytes()); // st_mode
    stat[28..32].copy_from_slice(&m.uid.to_le_bytes()); // st_uid
    stat[32..36].copy_from_slice(&m.gid.to_le_bytes()); // st_gid
    stat[40..48].copy_from_slice(&m.rdev.to_le_bytes()); // st_rdev
    stat[48..56].copy_from_slice(&m.size.to_le_bytes()); // st_size
    stat[56..64].copy_from_slice(&4096i64.to_le_bytes()); // st_blksize
    let blocks = (m.size.max(0) + 511) / 512;
    stat[64..72].copy_from_slice(&blocks.to_le_bytes()); // st_blocks
    stat[72..80].copy_from_slice(&(m.atime as i64).to_le_bytes()); // st_atime
    stat[88..96].copy_from_slice(&(m.mtime as i64).to_le_bytes()); // st_mtime
    stat[104..112].copy_from_slice(&(m.ctime as i64).to_le_bytes()); // st_ctime

    if write_user_bytes(statbuf_addr, &stat).is_err() {
        return -14; // -EFAULT
    }
    0
}

fn node_stat_fields(node: &crate::vfs::VfsDeviceNode) -> Result<StatMeta, i64> {
    if let Some(file) = &node.fat_file {
        let (size, linked) = file.stat().map_err(crate::vfs::fat32_io::map_fat32_err)?;
        return Ok(StatMeta::basic(DEV_FAT0 + file.idx as u64, 0o100755, size as i64, file.ino, 0, linked.into()));
    }
    Ok(other_node_stat(node))
}

fn other_node_stat(node: &crate::vfs::VfsDeviceNode) -> StatMeta {
    if let Some(ep) = node.pty {
        let (mode, rdev, dev) = if ep.is_master {
            (0o020666, (5u64 << 8) | 2, DEV_DEVFS)
        } else {
            (0o020620, (136u64 << 8) | (ep.id as u64), DEV_DEVPTS)
        };
        return StatMeta::basic(
            dev,
            mode,
            0,
            500 + (ep.id as u64) * 2 + u64::from(ep.is_master),
            rdev,
            1,
        );
    }
    if let Some(ref mfd) = node.memfd {
        return StatMeta::basic(DEV_RAM, 0o100777, mfd.size() as i64, mfd.ino(), 0, 1);
    }
    if node.eventfd.is_some() || node.timerfd.is_some() || node.signalfd.is_some() || node.inotify.is_some() {
        return StatMeta::basic(DEV_DEVFS, 0o600, 0, node.open_desc_id() | (1 << 63), 0, 1);
    }
    if let Some((mode, ino)) = crate::vfs::procfs_pid::socket_info(node) {
        let dev = if node.unix_sock_id.is_some() { DEV_RAM } else { DEV_DEVFS };
        return StatMeta::basic(dev, mode, 0, ino, 0, 1);
    }
    if node.pipe.is_some() {
        return StatMeta::basic(DEV_DEVFS, 0o010600, 0, node.open_desc_id() | (1 << 63), 0, 1);
    }
    if node.is_device {
        let rdev = if node.fd <= 2 { 0x8801 } else { 0x0109 };
        let ino = crate::vfs::links::path_inode(&node.path);
        return StatMeta::basic(DEV_DEVFS, 0o020666, 0, ino, rdev, 1);
    }
    if let Some(inode) = &node.ext2_inode {
        if let Ok(st) = inode.stat() {
            return StatMeta {
                dev: DEV_EXT2,
                mode: st.mode as u32,
                size: st.size as i64,
                ino: u64::from(st.ino),
                rdev: 0,
                nlink: u64::from(st.nlink),
                uid: st.uid,
                gid: st.gid,
                atime: st.atime,
                mtime: st.mtime,
                ctime: st.ctime,
            };
        }
    }
    if crate::fat32::is_fat32_path(&node.path) {
        if let Some((is_dir, sz, ino)) = crate::fat32::stat_path_ino(&node.path) {
            let mode = if is_dir { 0o040755 } else { 0o100755 };
            let eff_sz = if is_dir { 4096 } else { sz as i64 };
            return StatMeta::basic(dev_id_for_path(&node.path), mode, eff_sz, ino, 0, 1);
        }
    }
    let dev = dev_id_for_path(&node.path);
    let (mode, size) = if node.is_dir {
        (ram_dir_mode(&node.path), 4096i64)
    } else if node.path.ends_with("/etc/hosts") || node.path.ends_with("/etc/resolv.conf") {
        let vfs = GLOBAL_VFS.lock();
        let mode = vfs.registered_files.get(&node.path).map_or(0o100644u32, |m| u32::from(m.mode));
        let sz = vfs.network_file_size(node).unwrap_or(node.file_size) as i64;
        (mode, sz)
    } else {
        let vfs = GLOBAL_VFS.lock();
        let mode = vfs.registered_files.get(&node.path).map_or(0o100755u32, |m| u32::from(m.mode));
        let sz = vfs.shared_vmo_state
            .get(&node.handle.raw())
            .map_or(node.file_size, |(sz, _)| *sz) as i64;
        (mode, sz)
    };
    let ino = node.ram_ino.unwrap_or_else(|| crate::vfs::links::path_inode(&node.path));
    let nlink = if dev == DEV_EXT2 && node.ext2_inode.is_none() {
        1
    } else {
        crate::vfs::links::open_link_count(ino, &node.path, node.is_dir)
    };
    StatMeta::basic(dev, mode, size, ino, 0, nlink)
}

/// Linux `sys_fstat` (syscall 5): retrieves `struct stat` metadata for open descriptor `fd`.
pub fn sys_fstat(fd: u64, statbuf_addr: u64) -> i64 {
    if statbuf_addr == 0 {
        return -14; // -EFAULT
    }

    let slot = ostd::scheduler::active_slot();
    if let Some(node) = get_process_node(slot, fd) {
        if let Err(e) = super::sandbox::check_read_fd_sandbox(&node) {
            return e;
        }
        return node_stat_fields(&node).map_or_else(|e| e, |m| write_linux_stat(statbuf_addr, m));
    }

    -9 // -EBADF
}

/// Queries `StatMeta` for `dirfd + path_addr` (`stat`/`lstat`/`statx`).
pub(super) fn query_stat_fields(
    dirfd: i64,
    path_addr: u64,
    flags: u64,
) -> Result<StatMeta, i64> {
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    let raw_path = super::fs_entries::read_user_cstr_path(path_addr)?;

    if raw_path.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            return Err(-2);
        }
        if dirfd as i32 != -100 {
            let fd = dirfd as u64;
            let node = get_process_node(ostd::scheduler::active_slot(), fd).ok_or(-9i64)?;
            super::sandbox::check_read_fd_sandbox(&node)?;
            return node_stat_fields(&node);
        }
    }
    let raw_path = if raw_path.is_empty() { String::from(".") } else { raw_path };
    let follow_final = (flags & AT_SYMLINK_NOFOLLOW) == 0;
    let resolved = resolve_at_path(dirfd, &raw_path, follow_final)?;
    match query_stat_resolved(&resolved, follow_final) {
        Ok(meta) => Ok(meta),
        Err(-2) if raw_path == "." && get_cwd() == "/" => {
            Ok(StatMeta::basic(DEV_RAM, 0o040755, 4096, crate::vfs::links::path_inode("/"), 0, 2))
        }
        Err(e) => Err(e),
    }
}

/// Queries `StatMeta` for an already-resolved physical path.
pub(super) fn query_stat_resolved(resolved: &str, follow_final: bool) -> Result<StatMeta, i64> {
    super::sandbox::check_read_path_sandbox(resolved)?;

    if crate::vfs::pty::is_ptmx_path(resolved) {
        return Ok(StatMeta::basic(DEV_DEVFS, 0o020666, 0, 499, (5u64 << 8) | 2, 1));
    }
    if crate::vfs::pty::is_pts_dir_path(resolved) {
        return Ok(StatMeta::basic(DEV_DEVPTS, 0o040755, 4096, 498, 0, 2));
    }
    if let Some(id) = crate::vfs::pty::parse_pts_index(resolved) {
        return if crate::vfs::pty::is_active_pts_path(resolved) {
            Ok(StatMeta::basic(
                DEV_DEVPTS,
                0o020620,
                0,
                500 + (id as u64) * 2,
                (136u64 << 8) | (id as u64),
                1,
            ))
        } else {
            Err(-2)
        };
    }
    if follow_final {
        if let Some(node) = crate::vfs::procfs_pid::proc_fd(resolved) {
            if node.unix_sock_id.is_some() || node.socket_id.is_some() {
                super::sandbox::check_read_fd_sandbox(&node)?;
                return node_stat_fields(&node);
            }
        }
    }
    if let Some((mode, ino)) = crate::vfs::unix_sock::bound_path_mode(resolved) {
        return Ok(StatMeta::basic(dev_id_for_path(resolved), mode, 0, ino, 0, 1));
    }
    if let Some(res) = crate::vfs::procfs_pid::query_proc_stat(resolved, follow_final) {
        return res.map(|(mode, size, ino, nlink)| {
            StatMeta::basic(DEV_PROCFS, mode, size, ino, 0, nlink)
        });
    }
    if crate::vfs::ext2_io::is_any_virtual_char_dev(resolved) {
        let ino = crate::vfs::links::path_inode(resolved);
        return Ok(StatMeta::basic(DEV_DEVFS, 0o020666, 0, ino, 0x0109, 1));
    }

    if crate::ext2::split_ext2_path(resolved).is_some() {
        if let Some((_, text)) = crate::vfs::live_ro_container_net_file(resolved) {
            if let Ok(st) = crate::ext2::stat_path(resolved) {
                if follow_final || (st.mode & 0xF000) != 0xA000 {
                    return Ok(StatMeta {
                        dev: DEV_EXT2,
                        mode: 0o100644,
                        size: text.len as i64,
                        ino: u64::from(st.ino),
                        rdev: 0,
                        nlink: u64::from(st.nlink).max(1),
                        uid: st.uid,
                        gid: st.gid,
                        atime: st.atime,
                        mtime: st.mtime,
                        ctime: st.ctime,
                    });
                }
            } else {
                let ino = crate::vfs::links::path_inode(resolved);
                return Ok(StatMeta::basic(DEV_EXT2, 0o100644, text.len as i64, ino, 0, 1));
            }
        }
        let st = crate::ext2::stat_path(resolved)?;
        return Ok(StatMeta {
            dev: DEV_EXT2,
            mode: st.mode as u32,
            size: st.size as i64,
            ino: u64::from(st.ino),
            rdev: 0,
            nlink: u64::from(st.nlink),
            uid: st.uid,
            gid: st.gid,
            atime: st.atime,
            mtime: st.mtime,
            ctime: st.ctime,
        });
    }

    if !follow_final {
        if let Some(slen) = crate::vfs::links::symlink_len(resolved) {
            let ino = crate::vfs::links::path_inode(resolved);
            return Ok(StatMeta::basic(dev_id_for_path(resolved), 0o120777, slen as i64, ino, 0, 1));
        }
    }

    if crate::fat32::is_fat32_path(resolved) {
        if let Some((is_dir, size, ino)) = crate::fat32::stat_path_ino(resolved) {
            let mode = if is_dir { 0o040755 } else { 0o100755 };
            let nlink = if is_dir { 2 } else { 1 };
            return Ok(StatMeta::basic(dev_id_for_path(resolved), mode, size as i64, ino, 0, nlink));
        }
        return Err(-2);
    }

    let dev = dev_id_for_path(resolved);
    let vfs = GLOBAL_VFS.lock();
    if vfs.is_directory(resolved)
        || matches!(
            resolved,
            "/" | "/dev" | "/dev/shm" | "/proc" | "/bin" | "/disk" | "/etc" | "/models" | "/run" | "/run/user" | "/run/user/0"
        )
    {
        let ino = crate::vfs::links::path_inode(resolved);
        return Ok(StatMeta::basic(dev, ram_dir_mode(resolved), 4096, ino, 0, 2));
    }

    if let Some(size) = vfs.get_file_size_by_path(resolved) {
        let mode = if resolved.starts_with("/dev/") {
            0o020666
        } else {
            vfs.registered_files
                .get(resolved)
                .map_or(0o100755u32, |m| u32::from(m.mode))
        };
        let ino = crate::vfs::links::path_inode(resolved);
        let nlink = crate::vfs::links::ram_nlink(resolved);
        return Ok(StatMeta::basic(dev, mode, size as i64, ino, 0, nlink));
    }
    drop(vfs);

    if resolved.starts_with("/disk/") {
        for inode in crate::diskfs::list_files() {
            if inode.used && inode.path == resolved {
                let is_dir = inode.file_type == crate::diskfs::FileType::Directory;
                let mode = if is_dir { 0o040755 } else { 0o100755 };
                let ino = crate::vfs::links::path_inode(resolved);
                return Ok(StatMeta::basic(DEV_DISKFS, mode, inode.size_bytes as i64, ino, 0, if is_dir { 2 } else { 1 }));
            }
        }
    }

    Err(-2)
}

fn ram_dir_mode(path: &str) -> u32 {
    if path == "/dev/shm"
        || path == "/tmp"
        || path.ends_with("/dev/shm")
        || path.ends_with("/tmp")
    {
        0o041777
    } else if path == "/run/user/0" || path.ends_with("/run/user/0") {
        0o040700
    } else {
        0o040755
    }
}

/// Linux `sys_newfstatat` (syscall 262): queries file metadata relative to `dirfd` (`AT_FDCWD`).
pub fn sys_newfstatat(dirfd: i64, path_addr: u64, statbuf_addr: u64, flags: u64) -> i64 {
    if statbuf_addr == 0 {
        return -14; // -EFAULT
    }
    match query_stat_fields(dirfd, path_addr, flags) {
        Ok(meta) => write_linux_stat(statbuf_addr, meta),
        Err(e) => e,
    }
}
