#![forbid(unsafe_code)]

//! Operaciones de entradas de directorio y rutas POSIX (`PATH_MAX = 4096`, `NAME_MAX = 255`,
//! `sys_getdents64` con cursor estable en `ext2` y snapshot por FD, `mkdir`, `unlink`, `rmdir`).

use alloc::string::String;
use alloc::vec::Vec;
use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::mm::validate_user_buffer;

use super::GLOBAL_VFS;

pub const PATH_MAX: usize = 4096;
const NAME_MAX: usize = 255;

/// Reads a NUL-terminated path string up to `PATH_MAX = 4096` bytes from user space
/// in page-clamped blocks (never crossing into an unmapped adjacent page).
pub(crate) fn read_user_cstr_path(path_user_addr: u64) -> Result<String, i64> {
    if path_user_addr == 0 {
        return Err(-14); // -EFAULT
    }
    let mut out = Vec::new();
    let mut chunk = [0u8; 256];
    let mut off = 0usize;

    while off < PATH_MAX {
        let cur_addr = path_user_addr.checked_add(off as u64).ok_or(-14i64)?;
        let to_page_end = 4096usize - ((cur_addr as usize) & 0xFFF);
        let rem = PATH_MAX - off;
        let step = rem.min(chunk.len()).min(to_page_end);
        read_user_bytes(cur_addr, &mut chunk[..step]).map_err(|_| -14i64)?;
        if let Some(nul_pos) = chunk[..step].iter().position(|&b| b == 0) {
            out.extend_from_slice(&chunk[..nul_pos]);
            return String::from_utf8(out).map_err(|_| -22i64);
        }
        out.extend_from_slice(&chunk[..step]);
        off += step;
    }

    // Allow exact 4096-byte path if byte 4096 is NUL? Linux PATH_MAX includes NUL (max 4095 chars).
    Err(-36) // -ENAMETOOLONG
}

fn read_user_resolved_follow(path_user_addr: u64, follow_final: bool) -> Result<String, i64> {
    super::link_sys::read_user_resolved_follow(path_user_addr, follow_final)
}

/// Linux `sys_mkdir` (syscall 83): creates a new directory.
pub fn sys_mkdir(path_addr: u64, mode: u64) -> i64 {
    let resolved = match read_user_resolved_follow(path_addr, true) {
        Ok(p) => p,
        Err(e) => return e,
    };
    create_dir_resolved(&resolved, mode)
}

pub(super) fn create_dir_resolved(resolved: &str, mode: u64) -> i64 {
    if let Err(e) = super::sandbox::check_write_path_sandbox(resolved) {
        return e;
    }
    let effective_mode = super::musl_compat::apply_umask(mode);
    if crate::ext2::split_ext2_path(resolved).is_some() && resolved != "/mnt/ext2" {
        return crate::ext2::mkdir(resolved, effective_mode as u16).map_or_else(|e| e, |()| 0);
    }
    if crate::fat32::is_fat32_path(resolved)
        && resolved != "/mnt/fat0"
        && resolved != "/mnt/nvme0"
        && resolved != "/mnt/usb0"
    {
        if crate::fat32::stat_path(resolved).is_some() {
            return -17; // -EEXIST (POSIX: existing dir precedes -EROFS)
        }
        if let Err(e) = crate::vfs::reject_live_ro(resolved) {
            return e;
        }
        if let Err(e) = crate::fat32::mkdir(resolved) {
            ostd::early_println!("[linux_abi::syscall] sys_mkdir error on fat32: {}", e);
            return if e.contains("ya existe") {
                -17
            } else if e.contains("no encontrado") {
                -2
            } else {
                -5
            };
        }
        return 0;
    }
    let mut vfs = GLOBAL_VFS.lock();
    if vfs.is_directory(resolved)
        || vfs.registered_files.contains_key(resolved)
        || crate::vfs::links::is_symlink(resolved)
    {
        return -17; // -EEXIST
    }
    if crate::vfs::is_path_live_ro(resolved) {
        drop(vfs);
        return crate::vfs::reject_live_ro(resolved).unwrap_err();
    }
    let parent = crate::vfs::dir::path_parent(resolved);
    if parent != "/" && !vfs.is_directory(parent) {
        return if vfs.registered_files.contains_key(parent)
            || crate::vfs::links::is_symlink(parent)
        {
            -20 // -ENOTDIR
        } else {
            -2 // -ENOENT
        };
    }
    if resolved.starts_with("/disk/") || resolved == "/disk" {
        if let Err(e) = crate::diskfs::create_directory(resolved) {
            ostd::early_println!("[linux_abi::syscall] sys_mkdir error on diskfs: {}", e);
            return if e.contains("ya existe") { -17 } else { -5 };
        }
    }
    vfs.add_directory(resolved);
    0
}

fn write_dirent64(
    dirp_addr: u64,
    written: usize,
    count: usize,
    d_ino: u64,
    d_off: i64,
    d_type: u8,
    name: &str,
) -> Result<Option<usize>, i64> {
    let raw_bytes = name.as_bytes();
    let name_len = raw_bytes.len();
    if name_len > NAME_MAX { return Err(-36); }
    let reclen = ((19 + name_len + 1 + 7) & !7) as u16;
    if written + (reclen as usize) > count {
        return if written == 0 { Err(-22) } else { Ok(None) };
    }
    let mut dirent_buf = [0u8; 288];
    dirent_buf[0..8].copy_from_slice(&d_ino.max(1).to_le_bytes());
    dirent_buf[8..16].copy_from_slice(&d_off.to_le_bytes());
    dirent_buf[16..18].copy_from_slice(&reclen.to_le_bytes());
    dirent_buf[18] = d_type;
    dirent_buf[19..19 + name_len].copy_from_slice(&raw_bytes[..name_len]);
    dirent_buf[19 + name_len] = 0;

    if write_user_bytes(dirp_addr + (written as u64), &dirent_buf[..reclen as usize]).is_err() {
        return if written > 0 { Ok(None) } else { Err(-14) };
    }
    Ok(Some(reclen as usize))
}

/// Linux `sys_getdents64` (syscall 217): enumerates directory entries up to `NAME_MAX = 255`.
/// Uses real on-disk byte offsets on `ext2` and an immutable per-FD snapshot on RAM/FAT32/pts/diskfs
/// so concurrent `unlink` during iteration (`rm -rf`) deletes 100% of entries in a single pass.
pub fn sys_getdents64(fd: u64, dirp_addr: u64, count: usize) -> i64 {
    if count == 0 { return -22; }
    if ostd::mm::validate_user_range_bounds(dirp_addr, count).is_err()
        || validate_user_buffer(dirp_addr, count.min(65536), true).is_err()
    {
        return -14; // -EFAULT
    }
    let slot = ostd::scheduler::active_slot();
    let Some(pnode) = crate::vfs::get_process_node(slot, fd) else {
        return -9;
    };
    if let Err(e) = super::sandbox::check_read_fd_sandbox(&pnode) {
        return e;
    }
    if !pnode.is_dir {
        return -20; // -ENOTDIR
    }

    // 1. Direct ext2 directory stream keyed by real on-disk byte offset.
    if let Some(inode) = &pnode.ext2_inode {
        let start_off = pnode.position() as u64;
        let max_batch = (count / 24).clamp(1, 256);
        // Keep real disk offsets intact. In-memory socket entries follow on-disk EOF.
        const SOCK_BASE: u64 = 1 << 62;
        let batch = if start_off >= SOCK_BASE {
            alloc::vec::Vec::new()
        } else {
            match inode.read_dir_from(start_off, max_batch) {
                Ok(v) => v,
                Err(e) => return e,
            }
        };
        if batch.is_empty() {
            let mut written = 0;
            let skip = start_off.saturating_sub(SOCK_BASE) as usize;
            for (i, (name, ino)) in crate::vfs::unix_sock::list_bound_in_dir(&pnode.path)
                .into_iter().enumerate().skip(skip)
            {
                let next = SOCK_BASE + i as u64 + 1;
                match write_dirent64(dirp_addr, written, count, ino, next as i64, 12, &name) {
                    Ok(Some(n)) => { written += n; pnode.seek_to(next as usize); }
                    Ok(None) => break,
                    Err(e) => return e,
                }
            }
            return written as i64;
        }
        let mut written = 0usize;
        let mut next_off = start_off;
        for (entry_next_off, entry) in batch {
            let d_type: u8 = match entry.file_type {
                crate::ext2::superblock::EXT2_FT_DIR => 4,
                crate::ext2::superblock::EXT2_FT_SYMLINK => 10,
                _ => 8,
            };
            match write_dirent64(
                dirp_addr,
                written,
                count,
                u64::from(entry.ino),
                entry_next_off as i64,
                d_type,
                &entry.name,
            ) {
                Ok(Some(step)) => {
                    written += step;
                    next_off = entry_next_off;
                }
                Ok(None) => break,
                Err(e) => return e,
            }
        }
        pnode.seek_to(next_off as usize);
        return written as i64;
    }

    // 2. Non-ext2 directories: immutable per-FD snapshot taken on first read / lseek(0).
    let offset = pnode.position();
    let entries = if let Some(ref snap_lock) = pnode.dir_snapshot {
        let existing = if offset == 0 {
            None
        } else {
            snap_lock.lock().clone()
        };
        match existing {
            Some(v) => v,
            None => {
                let fresh = GLOBAL_VFS.lock().list_directory(&pnode.path);
                *snap_lock.lock() = Some(fresh.clone());
                fresh
            }
        }
    } else {
        GLOBAL_VFS.lock().list_directory(&pnode.path)
    };

    if offset >= entries.len() {
        return 0; // EOF
    }

    let mut written = 0usize;
    let mut next_offset = offset;
    for (idx, entry) in entries[offset..].iter().enumerate() {
        let d_type: u8 = if entry.is_dir {
            4 // DT_DIR
        } else if entry.is_lnk {
            10 // DT_LNK
        } else if entry.is_sock {
            12 // DT_SOCK
        } else if entry.is_chr {
            2 // DT_CHR
        } else {
            8 // DT_REG
        };
        let d_off = (offset + idx + 1) as i64;
        match write_dirent64(dirp_addr, written, count, entry.ino, d_off, d_type, &entry.name) {
            Ok(Some(step)) => {
                written += step;
                next_offset = offset + idx + 1;
            }
            Ok(None) => break,
            Err(e) => return e,
        }
    }

    pnode.seek_to(next_offset);
    written as i64
}

/// Linux `sys_unlink` (87): deletes a file or symlink from ext2, FAT32, DiskFS, or RAM VFS.
pub fn sys_unlink(path_user_addr: u64) -> i64 {
    let resolved = match read_user_resolved_follow(path_user_addr, false) {
        Ok(p) => p,
        Err(e) => return e,
    };
    unlink_resolved(&resolved)
}

pub(super) fn unlink_resolved(resolved: &str) -> i64 {
    if let Err(e) = super::sandbox::check_write_path_sandbox(resolved) {
        return e;
    }

    if super::SYSCALL_TRACE_VERBOSE {
        ostd::early_println!("[linux_abi::syscall] sys_unlink(\"{}\")", resolved);
        ostd::fb_println!("[linux_abi::syscall] sys_unlink(\"{}\")", resolved);
    }

    // Named sockets have their own namespace. Do not also remove a backing file.
    if crate::vfs::unix_sock::unlink_path(resolved) {
        ostd::scheduler::wake_io_waiters();
        return 0;
    }

    if crate::ext2::split_ext2_path(resolved).is_some() && resolved != "/mnt/ext2" {
        return match crate::ext2::unlink(resolved) {
            Ok(()) => 0,
            Err(e) => e,
        };
    }

    if crate::fat32::read_only(resolved) {
        crate::security_audit::record(crate::security_audit::Category::Isolation, "LIVE_RO", -30);
        return -30;
    }
    if let Err(e) = crate::vfs::reject_live_ro(resolved) {
        return e;
    }
    if crate::fat32::is_fat32_path(resolved)
        && resolved != "/mnt/fat0"
        && resolved != "/mnt/nvme0"
        && resolved != "/mnt/usb0"
    {
        let _io = crate::vfs::page_cache::lock_fat_io();
        if let Err(e) = crate::fat32::unlink(resolved) {
            if e.contains("Es un directorio") {
                return -21i64; // -EISDIR
            }
            return -2i64; // -ENOENT
        }
        crate::vfs::page_cache::invalidate_fat_path(resolved);
        return 0;
    }
    let mut vfs = GLOBAL_VFS.lock();
    if resolved.starts_with("/disk/") {
        if let Err(e) = crate::diskfs::delete_file(resolved) {
            ostd::early_println!("[linux_abi::syscall] Fallo en sys_unlink: {}", e);
            if e.contains("Es un directorio") {
                return -21i64; // -EISDIR
            }
            return -2i64; // -ENOENT
        }
    }

    if !crate::vfs::links::is_symlink(resolved) && vfs.is_directory(resolved) {
        return -21; // -EISDIR
    }
    let removed = crate::vfs::links::on_ram_unlink(&mut vfs, resolved).unwrap_or(false);
    if !resolved.starts_with("/disk/") && !removed {
        return -2;
    }
    0
}

/// Linux `sys_rmdir` (syscall 84): removes a persistent or in-memory empty directory.
pub fn sys_rmdir(path_user_addr: u64) -> i64 {
    let resolved = match read_user_resolved_follow(path_user_addr, false) {
        Ok(p) => p,
        Err(e) => return e,
    };
    rmdir_resolved(&resolved)
}

pub(super) fn rmdir_resolved(resolved: &str) -> i64 {
    if let Err(e) = super::sandbox::check_write_path_sandbox(resolved) {
        return e;
    }

    if super::SYSCALL_TRACE_VERBOSE {
        ostd::early_println!("[linux_abi::syscall] sys_rmdir(\"{}\")", resolved);
        ostd::fb_println!("[linux_abi::syscall] sys_rmdir(\"{}\")", resolved);
    }

    if matches!(
        resolved,
        "/disk" | "/mnt/fat0" | "/mnt/nvme0" | "/mnt/usb0" | "/mnt/ext2" | "/"
    ) {
        return -16i64; // -EBUSY
    }

    if crate::ext2::split_ext2_path(resolved).is_some() {
        return match crate::ext2::rmdir(resolved) {
            Ok(()) => 0,
            Err(e) => e,
        };
    }

    if crate::fat32::read_only(resolved) {
        crate::security_audit::record(crate::security_audit::Category::Isolation, "LIVE_RO", -30);
        return -30;
    }
    if let Err(e) = crate::vfs::reject_live_ro(resolved) {
        return e;
    }
    if crate::fat32::is_fat32_path(resolved) {
        if let Err(e) = crate::fat32::rmdir(resolved) {
            if e.contains("no vacio") {
                return -39i64;
            } else if e.contains("no encontrado") {
                return -2i64;
            } else if e.contains("No es un directorio") {
                return -20i64;
            }
            return -5i64;
        }
        return 0;
    }

    let mut vfs = GLOBAL_VFS.lock();
    if resolved.starts_with("/disk/") {
        if let Err(e) = crate::diskfs::delete_directory(resolved) {
            ostd::early_println!("[linux_abi::syscall] Fallo en sys_rmdir: {}", e);
            if e.contains("no vacio") {
                return -39i64;
            } else if e.contains("no encontrado") {
                return -2i64;
            } else if e.contains("No es un directorio") {
                return -20i64;
            }
            return -5i64;
        }
    }

    if !vfs.is_directory(resolved) {
        return if vfs.registered_files.contains_key(resolved)
            || crate::vfs::links::is_symlink(resolved)
        {
            -20 // -ENOTDIR
        } else {
            -2 // -ENOENT
        };
    }
    if !vfs.remove_directory(resolved) {
        return -39i64; // -ENOTEMPTY
    }
    0
}

/// Linux `sys_unlinkat` (263): unlinks a file or removes an empty directory (`AT_REMOVEDIR`).
pub fn sys_unlinkat(dirfd: i64, path_user_addr: u64, flags: u64) -> i64 {
    const AT_REMOVEDIR: u64 = 0x200;
    if flags & !AT_REMOVEDIR != 0 {
        return -22; // EINVAL
    }
    let raw = match read_user_cstr_path(path_user_addr) {
        Ok(path) => path,
        Err(e) => return e,
    };
    let trailing_slash = raw.ends_with('/') && raw != "/";
    let path = if trailing_slash { raw.trim_end_matches('/') } else { &raw };
    let resolved = match super::link_sys::resolve_at_path(
        dirfd,
        if trailing_slash && path.is_empty() { "/" } else { path },
        false,
    ) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if trailing_slash && !GLOBAL_VFS.lock().is_directory(&resolved) {
        return -20; // ENOTDIR
    }
    if (flags & AT_REMOVEDIR) != 0 {
        rmdir_resolved(&resolved)
    } else {
        unlink_resolved(&resolved)
    }
}
