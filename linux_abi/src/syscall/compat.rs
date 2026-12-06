#![forbid(unsafe_code)]

//! Compatibilidad ABI de Linux para binarios ELF64 estáticos (`_start` / `musl` / `glibc` / `rustc`).
//!
//! Aísla las llamadas al sistema requeridas por runtimes estáticos Linux:
//! `readv`, `writev`, `openat`, `fstat`, `newfstatat`, `arch_prctl`,
//! `set_tid_address`, `set_robust_list`, `prlimit64`, `getrandom`, `fcntl`,
//! `nanosleep` y `clock_nanosleep`.

use alloc::string::String;
use ostd::arch::syscall::{read_user_bytes, write_user_bytes, SyscallAction};

use crate::vfs::fd_table::get_process_node;
use super::{get_cwd, link_sys::resolve_at_path, sys_read, sys_write, GLOBAL_VFS};

pub const AT_FDCWD: i64 = -100;
pub const AT_EMPTY_PATH: u64 = 0x1000;

pub const ARCH_SET_FS: u64 = 0x1002;
pub const ARCH_GET_FS: u64 = 0x1003;

const TIMER_ABSTIME: u64 = 1;
const MAX_IOVCNT: u64 = 1024;

/// Reads a NUL-terminated path string (up to 127 bytes) from user memory.
fn read_user_path(addr: u64) -> Result<String, i64> {
    super::fs_dir::read_user_cstr_path(addr)
}

#[derive(Debug, Clone, Copy)]
pub(super) struct StatMeta {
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
    const fn basic(mode: u32, size: i64, ino: u64, rdev: u64, nlink: u64) -> Self {
        Self { mode, size, ino, rdev, nlink, uid: 0, gid: 0, atime: 0, mtime: 0, ctime: 0 }
    }
}

/// Populates and copies a Linux x86_64 `struct stat` (144 bytes) to user space.
fn write_linux_stat(statbuf_addr: u64, m: StatMeta) -> i64 {
    if statbuf_addr == 0 {
        return -14; // -EFAULT
    }
    let mut stat = [0u8; 144];
    stat[0..8].copy_from_slice(&1u64.to_le_bytes()); // st_dev
    stat[8..16].copy_from_slice(&m.ino.max(1).to_le_bytes()); // st_ino
    stat[16..24].copy_from_slice(&m.nlink.to_le_bytes()); // st_nlink
    stat[24..28].copy_from_slice(&m.mode.to_le_bytes()); // st_mode
    stat[28..32].copy_from_slice(&m.uid.to_le_bytes()); // st_uid
    stat[32..36].copy_from_slice(&m.gid.to_le_bytes()); // st_gid
    stat[40..48].copy_from_slice(&m.rdev.to_le_bytes()); // st_rdev
    stat[48..56].copy_from_slice(&m.size.to_le_bytes()); // st_size
    stat[56..64].copy_from_slice(&4096i64.to_le_bytes()); // st_blksize
    let blocks = (m.size + 511) / 512;
    stat[64..72].copy_from_slice(&blocks.to_le_bytes()); // st_blocks
    stat[72..80].copy_from_slice(&(m.atime as i64).to_le_bytes()); // st_atime
    stat[88..96].copy_from_slice(&(m.mtime as i64).to_le_bytes()); // st_mtime
    stat[104..112].copy_from_slice(&(m.ctime as i64).to_le_bytes()); // st_ctime

    if write_user_bytes(statbuf_addr, &stat).is_err() {
        return -14; // -EFAULT
    }
    0
}

/// Linux `sys_readv` (syscall 19): scatter-gather read across `iovcnt` `struct iovec` entries.
pub fn sys_readv(fd: u64, iov_ptr: u64, iovcnt: u64) -> i64 {
    if iovcnt == 0 {
        return 0;
    }
    if iovcnt > MAX_IOVCNT {
        return -22; // -EINVAL
    }
    if iov_ptr == 0 {
        return -14; // -EFAULT
    }

    let mut total: isize = 0;
    for i in 0..iovcnt {
        let mut iov = [0u8; 16];
        if read_user_bytes(iov_ptr + i * 16, &mut iov).is_err() {
            return if total > 0 { total as i64 } else { -14 };
        }
        let base = u64::from_le_bytes([
            iov[0], iov[1], iov[2], iov[3], iov[4], iov[5], iov[6], iov[7],
        ]);
        let len = u64::from_le_bytes([
            iov[8], iov[9], iov[10], iov[11], iov[12], iov[13], iov[14], iov[15],
        ]);
        if len == 0 {
            continue;
        }
        let res = sys_read(fd, base, len as usize);
        if res < 0 {
            return if total > 0 { total as i64 } else { res as i64 };
        }
        total += res;
        if (res as u64) < len {
            break;
        }
    }
    total as i64
}

/// Linux `sys_writev` (syscall 20): vectored write across `iovcnt` `struct iovec` entries.
pub fn sys_writev(fd: u64, iov_ptr: u64, iovcnt: u64) -> i64 {
    if iovcnt == 0 {
        return 0;
    }
    if iovcnt > MAX_IOVCNT {
        return -22; // -EINVAL
    }
    if iov_ptr == 0 {
        return -14; // -EFAULT
    }

    let mut total: isize = 0;
    for i in 0..iovcnt {
        let mut iov = [0u8; 16];
        if read_user_bytes(iov_ptr + i * 16, &mut iov).is_err() {
            return if total > 0 { total as i64 } else { -14 };
        }
        let base = u64::from_le_bytes([
            iov[0], iov[1], iov[2], iov[3], iov[4], iov[5], iov[6], iov[7],
        ]);
        let len = u64::from_le_bytes([
            iov[8], iov[9], iov[10], iov[11], iov[12], iov[13], iov[14], iov[15],
        ]);
        if len == 0 {
            continue;
        }
        let res = sys_write(fd, base, len as usize);
        if res < 0 {
            return if total > 0 { total as i64 } else { res as i64 };
        }
        total += res;
    }
    total as i64
}

/// Linux `sys_openat` (syscall 257): opens a file relative to `dirfd` (`AT_FDCWD = -100`).
pub fn sys_openat(dirfd: i64, pathname_addr: u64, flags: u64, mode: u64) -> i64 {
    super::fs::open_at(dirfd, pathname_addr, flags, mode)
}

fn node_stat_fields(node: &crate::vfs::VfsDeviceNode, fd: u64) -> StatMeta {
    if let Some(ep) = node.pty {
        let (mode, rdev) = if ep.is_master {
            (0o020666, (5u64 << 8) | 2)
        } else {
            (0o020620, (136u64 << 8) | (ep.id as u64))
        };
        return StatMeta::basic(mode, 0, 500 + (ep.id as u64) * 2 + u64::from(ep.is_master), rdev, 1);
    }
    if node.eventfd.is_some() {
        return StatMeta::basic(0o600, 0, fd + 1000, 0, 1);
    }
    if node.pipe.is_some() {
        return StatMeta::basic(0o010600, 0, fd + 1000, 0, 1); // S_IFIFO | 0600
    }
    if node.is_device {
        let rdev = if node.fd <= 2 { 0x8801 } else { 0x0109 };
        return StatMeta::basic(0o020666, 0, fd + 1, rdev, 1);
    }
    if let Some(inode) = &node.ext2_inode {
        if let Ok(st) = inode.stat() {
            return StatMeta {
                mode: st.mode as u32,
                size: st.size as i64,
                ino: st.ino as u64,
                rdev: 0,
                nlink: st.nlink as u64,
                uid: st.uid,
                gid: st.gid,
                atime: st.atime,
                mtime: st.mtime,
                ctime: st.ctime,
            };
        }
    }
    let mode = if node.is_dir { 0o040755u32 } else { 0o100755u32 };
    let size = if node.is_dir {
        4096
    } else if node.path == "/etc/hosts" || node.path.ends_with("/etc/resolv.conf") {
        GLOBAL_VFS.lock().network_file_size(node).unwrap_or(node.file_size) as i64
    } else {
        node.file_size as i64
    };
    let ino = crate::vfs::links::ram_inode_id(&node.path).unwrap_or(fd + 10);
    let nlink = crate::vfs::links::ram_nlink(&node.path);
    StatMeta::basic(mode, size, ino, 0, nlink)
}

/// Linux `sys_fstat` (syscall 5): retrieves `struct stat` metadata for open descriptor `fd`.
pub fn sys_fstat(fd: u64, statbuf_addr: u64) -> i64 {
    if statbuf_addr == 0 {
        return -14; // -EFAULT
    }

    let owner = ostd::scheduler::slot_fd_owner(ostd::scheduler::active_slot());
    let proc_entry = crate::vfs::fd_table::PROCESS_FD_MAP
        .lock()
        .get(&owner)
        .and_then(|t| t.descriptors.get(&fd).cloned());
    if let Some(node) = proc_entry {
        if let Err(e) = super::sandbox::check_read_fd_sandbox(&node) {
            return e;
        }
        return write_linux_stat(statbuf_addr, node_stat_fields(&node, fd));
    }

    if fd <= 2 {
        return write_linux_stat(statbuf_addr, StatMeta::basic(0o020620, 0, fd + 1, 0x8801, 1));
    }

    let vfs_node = GLOBAL_VFS.lock().get_node(fd).cloned();
    if let Some(node) = vfs_node {
        if let Err(e) = super::sandbox::check_read_fd_sandbox(&node) {
            return e;
        }
        return write_linux_stat(statbuf_addr, node_stat_fields(&node, fd));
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
    let raw_path = read_user_path(path_addr)?;

    if raw_path.is_empty() {
        if flags & AT_EMPTY_PATH == 0 { return Err(-2); }
        if dirfd as i32 != -100 {
            let fd = dirfd as u64;
            let node = get_process_node(ostd::scheduler::active_slot(), fd).ok_or(-9i64)?;
            super::sandbox::check_read_fd_sandbox(&node)?;
            return Ok(node_stat_fields(&node, fd));
        }
    }
    let raw_path = if raw_path.is_empty() { String::from(".") } else { raw_path };
    let follow_final = (flags & AT_SYMLINK_NOFOLLOW) == 0;
    let resolved = resolve_at_path(dirfd, &raw_path, follow_final)?;
    super::sandbox::check_read_path_sandbox(&resolved)?;

    if crate::vfs::pty::is_ptmx_path(&resolved) {
        return Ok(StatMeta::basic(0o020666, 0, 499, (5u64 << 8) | 2, 1));
    }
    if crate::vfs::pty::is_pts_dir_path(&resolved) {
        return Ok(StatMeta::basic(0o040755, 4096, 498, 0, 2));
    }
    if let Some(id) = crate::vfs::pty::parse_pts_index(&resolved) {
        return if crate::vfs::pty::is_active_pts_path(&resolved) {
            Ok(StatMeta::basic(0o020620, 0, 500 + (id as u64) * 2, (136u64 << 8) | (id as u64), 1))
        } else {
            Err(-2)
        };
    }
    if crate::vfs::ext2_io::is_any_virtual_char_dev(&resolved) {
        return Ok(StatMeta::basic(0o020666, 0, 12, 0x0109, 1));
    }

    if crate::ext2::split_ext2_path(&resolved).is_some() {
        let st = crate::ext2::stat_path(&resolved)?;
        return Ok(StatMeta {
            mode: st.mode as u32,
            size: st.size as i64,
            ino: st.ino as u64,
            rdev: 0,
            nlink: st.nlink as u64,
            uid: st.uid,
            gid: st.gid,
            atime: st.atime,
            mtime: st.mtime,
            ctime: st.ctime,
        });
    }

    if !follow_final {
        if let Some(slen) = crate::vfs::links::symlink_len(&resolved) {
            return Ok(StatMeta::basic(0o120777, slen as i64, 150, 0, 1));
        }
    }

    let vfs = GLOBAL_VFS.lock();
    if vfs.is_directory(&resolved)
        || matches!(
            resolved.as_str(),
            "/" | "/dev" | "/proc" | "/bin" | "/disk" | "/etc" | "/models"
        )
    {
        return Ok(StatMeta::basic(0o040755, 4096, 2, 0, 2));
    }

    if let Some(size) = vfs.get_file_size_by_path(&resolved) {
        let mode = if resolved.starts_with("/dev/") { 0o020666 } else { 0o100755 };
        let ino = crate::vfs::links::ram_inode_id(&resolved).unwrap_or(100);
        let nlink = crate::vfs::links::ram_nlink(&resolved);
        return Ok(StatMeta::basic(mode, size as i64, ino, 0, nlink));
    }
    drop(vfs);

    if crate::fat32::is_fat32_path(&resolved) {
        if let Some((is_dir, size)) = crate::fat32::stat_path(&resolved) {
            let mode = if is_dir { 0o040755 } else { 0o100644 };
            return Ok(StatMeta::basic(mode, size as i64, 300, 0, 1));
        }
        return Err(-2);
    }

    if resolved.starts_with("/disk/") {
        for inode in crate::diskfs::list_files() {
            if inode.used && inode.path == resolved {
                let mode = if inode.file_type == crate::diskfs::FileType::Directory {
                    0o040755
                } else {
                    0o100644
                };
                return Ok(StatMeta::basic(mode, inode.size_bytes as i64, 200, 0, 1));
            }
        }
    }

    if raw_path == "." && get_cwd() == "/" {
        return Ok(StatMeta::basic(0o040755, 4096, 2, 0, 2));
    }

    Err(-2)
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

/// Linux `sys_arch_prctl` (syscall 158): sets or retrieves Thread-Local Storage `IA32_FS_BASE`.
pub fn sys_arch_prctl(code: u64, addr: u64) -> i64 {
    match code {
        ARCH_SET_FS => {
            if !ostd::arch::syscall::set_user_fs_base_checked(addr) {
                return -22; // -EINVAL (non-canonical or kernel address)
            }
            0
        }
        ARCH_GET_FS => {
            if addr == 0 {
                return -14; // -EFAULT
            }
            let base = ostd::arch::syscall::get_user_fs_base();
            if write_user_bytes(addr, &base.to_le_bytes()).is_err() {
                return -14; // -EFAULT
            }
            0
        }
        _ => -22, // -EINVAL
    }
}

/// Linux `sys_set_tid_address` (syscall 218): registers clear_child_tid pointer and returns caller TID.
pub fn sys_set_tid_address(tidptr: u64) -> i64 {
    ostd::scheduler::set_active_clear_tid(tidptr) as i64
}

/// Linux `sys_set_robust_list` (syscall 273): registers robust futex list head for glibc/musl `_start`.
pub fn sys_set_robust_list(_head: u64, len: usize) -> i64 {
    if len != 24 && len != 0 {
        return -22; // -EINVAL
    }
    0
}

/// Linux `sys_prlimit64` (syscall 302): queries or updates process resource limits (`struct rlimit64`).
pub fn sys_prlimit64(pid: i64, resource: u64, new_rlim_addr: u64, old_rlim_addr: u64) -> i64 {
    if pid < 0 {
        return -22; // -EINVAL
    }
    if new_rlim_addr != 0 {
        let mut check = [0u8; 16];
        if read_user_bytes(new_rlim_addr, &mut check).is_err() {
            return -14; // -EFAULT
        }
    }
    if old_rlim_addr != 0 {
        let (cur, max) = match resource {
            3 => (8u64 * 1024 * 1024, u64::MAX), // RLIMIT_STACK: 8 MiB
            7 => (1024u64, 4096u64),             // RLIMIT_NOFILE
            _ => (u64::MAX, u64::MAX),           // RLIMIT_AS / DATA / CORE / etc.
        };
        let mut buf = [0u8; 16];
        buf[0..8].copy_from_slice(&cur.to_le_bytes());
        buf[8..16].copy_from_slice(&max.to_le_bytes());
        if write_user_bytes(old_rlim_addr, &buf).is_err() {
            return -14; // -EFAULT
        }
    }
    0
}

/// Linux `sys_getrandom` (syscall 318): fills `buflen` bytes via HW-seeded ChaCha20 CSPRNG.
pub fn sys_getrandom(buf_addr: u64, buflen: usize, flags: u64) -> i64 {
    const GRND_NONBLOCK: u64 = 0x1;
    const GRND_RANDOM: u64 = 0x2;
    const GRND_INSECURE: u64 = 0x4;
    if (flags & !(GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE)) != 0 {
        return -22; // -EINVAL
    }
    if buflen == 0 {
        return 0;
    }
    if ostd::mm::validate_user_buffer(buf_addr, buflen, true).is_err() {
        return -14; // -EFAULT
    }

    let mut written = 0usize;
    let mut chunk = [0u8; 256];
    while written < buflen {
        let n = (buflen - written).min(chunk.len());
        if ostd::arch::entropy::fill_bytes(&mut chunk[..n]).is_err() {
            return if written > 0 { written as i64 } else { -11 }; // -EAGAIN: unseeded
        }
        if write_user_bytes(buf_addr + written as u64, &chunk[..n]).is_err() {
            return if written > 0 { written as i64 } else { -14 };
        }
        written += n;
    }
    written as i64
}

/// Linux relative sleep, using the monotonic tick clock.
pub fn sys_nanosleep(req_addr: u64, rem_addr: u64) -> SyscallAction {
    sys_clock_nanosleep(1, 0, req_addr, rem_addr)
}

/// Converts the requested clock deadline once, before handing off the syscall context.
pub fn sys_clock_nanosleep(clock_id: u64, flags: u64, req_addr: u64, rem_addr: u64) -> SyscallAction {
    if !matches!(clock_id, 0 | 1 | 7) || flags & !TIMER_ABSTIME != 0 {
        return SyscallAction::Continue((-22i64) as u64);
    }
    let mut ts = [0; 16];
    if read_user_bytes(req_addr, &mut ts).is_err() {
        return SyscallAction::Continue((-14i64) as u64);
    }
    let sec = i64::from_le_bytes(ts[..8].try_into().unwrap());
    let nsec = i64::from_le_bytes(ts[8..].try_into().unwrap());
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return SyscallAction::Continue((-22i64) as u64);
    }
    let ticks = (sec as u64).saturating_mul(100).saturating_add((nsec as u64).div_ceil(10_000_000));
    let now = ostd::arch::idt::timer_ticks();
    let deadline = if flags == 0 {
        // The current tick may already be almost over. Count full ticks for a relative delay.
        now.saturating_add(ticks).saturating_add(u64::from(ticks != 0))
    } else if clock_id == 0 {
        let rtc = ostd::arch::x86_64::rtc_power::read_rtc();
        let wall_sec = ostd::arch::x86_64::rtc_power::rtc_to_unix_timestamp(&rtc);
        let wall_ticks = (wall_sec as u64).saturating_mul(100).saturating_add(now % 100);
        now.saturating_add(ticks.saturating_sub(wall_ticks))
    } else {
        ticks
    };
    if deadline <= now {
        return SyscallAction::Continue(0);
    }
    let fractional_ns = nsec as u32 % 10_000_000;
    let padding_ns = 10_000_000 + (10_000_000 - fractional_ns) % 10_000_000;
    SyscallAction::Sleep(ostd::scheduler::Sleep::timer(
        deadline,
        if flags == 0 { rem_addr } else { 0 },
        padding_ns,
    ))
}
