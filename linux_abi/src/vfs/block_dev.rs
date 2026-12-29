#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use core::fmt::Write;
use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::mm::validate_user_buffer;
use ostd::storage::BlockDeviceId;

pub const BLKGETSIZE64: u64 = 0x8008_1272;
pub const BLKSSZGET: u64 = 0x1268;
pub const BLKFLSBUF: u64 = 0x1261;
pub const BLKRRPART: u64 = 0x125F;

/// Physical block device or bounded GPT partition slice exposed under `/dev/`.
#[derive(Debug, Clone, Copy)]
pub enum BlockTarget {
    Whole(BlockDeviceId),
    Partition {
        dev: BlockDeviceId,
        index: u8,
        start_lba: u64,
        total_sectors: u64,
    },
}

impl BlockTarget {
    #[inline]
    pub const fn device(self) -> BlockDeviceId {
        match self {
            Self::Whole(d) => d,
            Self::Partition { dev, .. } => dev,
        }
    }

    #[inline]
    pub fn size_bytes(self) -> u64 {
        match self {
            Self::Whole(d) => ostd::storage::device_size_bytes(d),
            Self::Partition { total_sectors, .. } => total_sectors.saturating_mul(512),
        }
    }
}

/// Resolves whole disks (`/dev/sda`, `/dev/nvme0n1`, `/dev/usb0`) and partitions (`/dev/nvme0n1p1..`, `/dev/sda1..`, `/dev/usb0p1..`).
pub fn resolve_block_target(path: &str) -> Option<BlockTarget> {
    match path {
        "/dev/sda" | "/dev/sata0" => Some(BlockTarget::Whole(BlockDeviceId::Sata0)),
        "/dev/nvme0n1" => Some(BlockTarget::Whole(BlockDeviceId::Nvme0n1)),
        "/dev/usb0" => Some(BlockTarget::Whole(BlockDeviceId::Usb0)),
        _ => {
            let (dev, suffix) = if let Some(s) = path.strip_prefix("/dev/nvme0n1p") {
                (BlockDeviceId::Nvme0n1, s)
            } else if let Some(s) = path.strip_prefix("/dev/sda") {
                (BlockDeviceId::Sata0, s)
            } else if let Some(s) = path.strip_prefix("/dev/usb0p") {
                (BlockDeviceId::Usb0, s)
            } else if let Some(s) = path.strip_prefix("/dev/usb0") {
                (BlockDeviceId::Usb0, s)
            } else {
                return None;
            };
            let idx = suffix.parse::<u8>().ok().filter(|&n| (1..=16).contains(&n))?;
            let part = ostd::storage::gpt::find_partition(dev, idx)?;
            Some(BlockTarget::Partition {
                dev,
                index: idx,
                start_lba: part.start_lba,
                total_sectors: part.total_sectors,
            })
        }
    }
}

/// Resolves a VFS device/partition node path to its underlying physical controller ID.
#[inline]
pub fn resolve_block_device(path: &str) -> Option<BlockDeviceId> {
    resolve_block_target(path).map(BlockTarget::device)
}

/// Returns `true` when `path` targets a Live RO internal mount (`/mnt/fat0`, `/mnt/nvme0`,
/// read-only `/mnt/ext2`) or read-only physical block device.
/// In-memory virtual pseudo-nodes overlaid inside a container chroot (`/dev/null`, `/dev/zero`,
/// `/dev/urandom`, `/dev/tty`, `/dev/ptmx`, `/dev/pts/*`, writable `/proc/<pid>/*`) never touch
/// physical storage and remain writable in Live RO mode.
pub fn is_path_live_ro(path: &str) -> bool {
    let norm = super::dir::normalize_path(path);
    if super::ext2_io::is_any_virtual_char_dev(&norm)
        || super::ext2_io::is_virtual_audio(path)
        || super::procfs_task::is_writable_proc_file(&norm)
        || super::pty::is_ptmx_path(&norm)
        || super::pty::is_active_pts_path(&norm)
    {
        return false;
    }
    physical_read_only(&norm)
}

fn physical_read_only(norm: &str) -> bool {
    if (!ostd::boot::internal_rw() && super::paths::internal_fat(norm)) || crate::fat32::read_only(norm) {
        return true;
    }
    if crate::ext2::split_ext2_path(norm).is_some() && crate::ext2::is_read_only() {
        return true;
    }
    resolve_block_device(norm).is_some_and(|dev| ostd::storage::check_write(dev).is_err())
}

/// Rejects mutating operations against Live RO targets with `-EROFS (-30)` and emits audit telemetry.
#[inline]
pub fn reject_live_ro(path: &str) -> Result<(), i64> {
    // Directory and metadata operations never inherit an overlay's data-write exception.
    let norm = super::dir::normalize_path(path);
    if norm == super::devfs_sysfs::PATH_AUDIO || physical_read_only(&norm) {
        crate::security_audit::record(crate::security_audit::Category::Isolation, "LIVE_RO", -30);
        return Err(-30);
    }
    Ok(())
}

/// Reads up to `dst.len()` bytes relative to the start of a whole block device or GPT partition.
pub fn read_block_target_bytes(target: BlockTarget, offset: u64, dst: &mut [u8]) -> Result<usize, &'static str> {
    match target {
        BlockTarget::Whole(dev) => ostd::storage::read_device_bytes(dev, offset, dst),
        BlockTarget::Partition { dev, start_lba, total_sectors, .. } => {
            let part_bytes = total_sectors.saturating_mul(512);
            if offset >= part_bytes || dst.is_empty() {
                return Ok(0);
            }
            let avail = (part_bytes - offset).min(dst.len() as u64) as usize;
            let abs_off = start_lba.saturating_mul(512).saturating_add(offset);
            ostd::storage::read_device_bytes(dev, abs_off, &mut dst[..avail])
        }
    }
}

/// Writes up to `src.len()` bytes relative to the start of a whole block device or GPT partition.
pub fn write_block_target_bytes(target: BlockTarget, offset: u64, src: &[u8]) -> Result<usize, &'static str> {
    match target {
        BlockTarget::Whole(dev) => ostd::storage::write_device_bytes(dev, offset, src),
        BlockTarget::Partition { dev, start_lba, total_sectors, .. } => {
            let part_bytes = total_sectors.saturating_mul(512);
            if offset >= part_bytes || src.is_empty() {
                return Ok(0);
            }
            let avail = (part_bytes - offset).min(src.len() as u64) as usize;
            let abs_off = start_lba.saturating_mul(512).saturating_add(offset);
            ostd::storage::write_device_bytes(dev, abs_off, &src[..avail])
        }
    }
}

/// Dispatches Linux block `ioctl` requests (`BLKGETSIZE64`, `BLKSSZGET`, `BLKFLSBUF`).
pub fn try_block_ioctl(path: &str, request: u64, arg: u64) -> Option<Result<u64, i64>> {
    let target = resolve_block_target(path)?;
    let dev = target.device();
    if !ostd::storage::is_device_ready(dev) {
        return Some(Err(-19)); // -ENODEV
    }
    if matches!(request, BLKFLSBUF | BLKRRPART) {
        if let Err(e) = crate::syscall::sandbox::check_host_admin(kernel_objects::CAP_FS_WRITE) {
            return Some(Err(e));
        }
        if let Err(e) = ostd::storage::check_write(dev) {
            crate::security_audit::record(crate::security_audit::Category::Isolation, "LIVE_RO", e);
            return Some(Err(e));
        }
    }
    match request {
        BLKGETSIZE64 => {
            if arg == 0 {
                return Some(Err(-14));
            }
            let sz = target.size_bytes();
            if write_user_bytes(arg, &sz.to_le_bytes()).is_err() {
                return Some(Err(-14));
            }
            Some(Ok(0))
        }
        BLKSSZGET => {
            if arg == 0 {
                return Some(Err(-14));
            }
            let bsz: u32 = 512;
            if write_user_bytes(arg, &bsz.to_le_bytes()).is_err() {
                return Some(Err(-14));
            }
            Some(Ok(0))
        }
        BLKFLSBUF => Some(
            ostd::storage::flush_device_cache(dev)
                .map(|_| 0)
                .map_err(|_| -5i64),
        ),
        BLKRRPART => {
            if !matches!(target, BlockTarget::Whole(_)) {
                return Some(Err(-22i64));
            }
            if ostd::storage::flush_device_cache(dev).is_err() {
                return Some(Err(-5i64));
            }
            crate::ext2::unmount_if_on(dev);
            crate::fat32::unmount_device(dev);
            if ostd::storage::cache::invalidate_device(dev).is_err() {
                return Some(Err(-5i64));
            }
            ostd::storage::gpt::rescan_device(dev);
            crate::syscall::GLOBAL_VFS.lock().refresh_partition_nodes(dev);
            Some(Ok(0))
        }
        _ => None,
    }
}

/// Lock-free socket / physical block-device/partition read/write path invoked from `sys_read`/`sys_write`
/// AFTER releasing `GLOBAL_VFS.lock()` so hardware MSIs (`0x41`/`0x42`/`0x43`) wake waiters cleanly.
pub fn try_unlocked_sock_or_block_rw(
    slot: u64,
    fd: u64,
    user_buf_vaddr: u64,
    len: usize,
    is_write: bool,
) -> Option<isize> {
    let Some(pnode) = super::get_process_node(slot, fd) else {
        return None;
    };
    if len > 0 && ostd::mm::validate_user_range_bounds(user_buf_vaddr, len).is_err() {
        return Some(-14); // -EFAULT
    }
    let nonblock = (pnode.status_flags() & 0x800) != 0;
    let (sock_opt, unix_opt, block_opt) = (
        pnode.socket_id,
        pnode.unix_sock_id,
        resolve_block_target(&pnode.path).map(|t| (t, pnode.position())),
    );

    if let Some(uid) = unix_opt {
        let chunk = len.min(4096);
        let mut kbuf = [0u8; 4096];
        if is_write {
            if read_user_bytes(user_buf_vaddr, &mut kbuf[..chunk]).is_err() {
                return Some(-14);
            }
            return Some(super::unix_sock::write(uid, &kbuf[..chunk], nonblock).map_or_else(|e| e as isize, |n| n as isize));
        }
        if validate_user_buffer(user_buf_vaddr, chunk, true).is_err() {
            return Some(-14);
        }
        return Some(match super::unix_sock::read(uid, &mut kbuf[..chunk], nonblock) {
            Ok(n) => {
                if n > 0 && write_user_bytes(user_buf_vaddr, &kbuf[..n]).is_err() {
                    -14
                } else {
                    n as isize
                }
            }
            Err(e) => e as isize,
        });
    }

    if let Some(sid) = sock_opt {
        if let Err(e) = pnode.check_socket_namespace() { return Some(e as isize); }
        let mut done = 0usize;
        let mut kbuf = [0u8; 4096];
        while done < len {
            let chunk = (len - done).min(kbuf.len());
            if is_write {
                if read_user_bytes(user_buf_vaddr + done as u64, &mut kbuf[..chunk]).is_err() {
                    return Some(if done > 0 { done as isize } else { -14 });
                }
                match ostd::net::socket_send(sid, &kbuf[..chunk], nonblock) {
                    Ok(n) => {
                        done += n;
                        if n < chunk {
                            break;
                        }
                    }
                    Err(e) => return Some(if done > 0 { done as isize } else { e as isize }),
                }
            } else {
                if validate_user_buffer(user_buf_vaddr + done as u64, chunk, true).is_err() {
                    return Some(-14);
                }
                match ostd::net::socket_recv(sid, &mut kbuf[..chunk], nonblock) {
                    Ok(n) => {
                        if n > 0 && write_user_bytes(user_buf_vaddr + done as u64, &kbuf[..n]).is_err() {
                            return Some(-14);
                        }
                        done += n;
                        break;
                    }
                    Err(e) => return Some(e as isize),
                }
            }
        }
        return Some(done as isize);
    }

    let (btarget, mut off) = block_opt?;
    let acc = pnode.flags & 3;
    if acc == 3 || (is_write && acc == 0) {
        return Some(-9); // -EBADF (O_RDONLY)
    }
    if !is_write && acc == 1 {
        return Some(-9); // -EBADF (O_WRONLY)
    }
    let req_cap = if is_write {
        kernel_objects::CAP_FS_WRITE
    } else {
        kernel_objects::CAP_FS_READ
    };
    if let Err(e) = crate::syscall::sandbox::check_host_admin(req_cap) {
        return Some(e as isize);
    }
    let mut done = 0usize;
    let mut kbuf = [0u8; 4096];
    while done < len {
        let chunk = (len - done).min(kbuf.len());
        if is_write {
            if read_user_bytes(user_buf_vaddr + done as u64, &mut kbuf[..chunk]).is_err() {
                return Some(if done > 0 { done as isize } else { -14 });
            }
            match write_block_target_bytes(btarget, off as u64, &kbuf[..chunk]) {
                Ok(n) => {
                    done += n;
                    off += n;
                    if n < chunk {
                        break;
                    }
                }
                Err("EROFS") => {
                    crate::security_audit::record(
                        crate::security_audit::Category::Isolation,
                        "LIVE_RO",
                        -30,
                    );
                    return Some(if done > 0 { done as isize } else { -30 });
                }
                Err(_) => return Some(if done > 0 { done as isize } else { -5 }),
            }
        } else {
            if validate_user_buffer(user_buf_vaddr + done as u64, chunk, true).is_err() {
                return Some(-14);
            }
            match read_block_target_bytes(btarget, off as u64, &mut kbuf[..chunk]) {
                Ok(n) => {
                    if n > 0 && write_user_bytes(user_buf_vaddr + done as u64, &kbuf[..n]).is_err() {
                        return Some(-14);
                    }
                    done += n;
                    off += n;
                    if n < chunk {
                        break;
                    }
                }
                Err(_) => return Some(if done > 0 { done as isize } else { -5 }),
            }
        }
    }
    pnode.seek_to(off);
    super::update_process_node(slot, fd, pnode);
    Some(done as isize)
}

/// Formats Linux `/proc/partitions` with physical disks (`sda`, `nvme0n1`) and GPT partitions.
pub fn build_partitions_text() -> String {
    let mut out = String::from("major minor  #blocks  name\n\n");
    let parts = ostd::storage::gpt::list_partitions();
    for d in ostd::storage::list_block_devices() {
        let blocks_1k = d.total_sectors / 2;
        let _ = writeln!(out, "{:>4} {:>5} {:>9} {}", d.major, d.minor, blocks_1k, d.name);
        for p in parts.iter().filter(|p| p.dev == d.id) {
            let pblocks_1k = p.total_sectors / 2;
            let pname = match d.id {
                BlockDeviceId::Nvme0n1 => format!("nvme0n1p{}", p.index),
                BlockDeviceId::Sata0 => format!("sda{}", p.index),
                BlockDeviceId::Usb0 => format!("usb0p{}", p.index),
            };
            let _ = writeln!(out, "{:>4} {:>5} {:>9} {}", d.major, p.index as u32, pblocks_1k, pname);
        }
    }
    out
}

/// Formats Linux `/proc/net/dev` with live `lo` loopback and `eth0` (`e1000e` + UDP/DNS) telemetry.
pub fn build_net_dev_text() -> String {
    let snap = ostd::net::snapshot();
    let ext = ostd::net::net_ext_stats();
    format!(
        "Inter-|   Receive                                                |  Transmit\n \
         face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    \
            lo: {:<8} {:<7}    0    0    0     0          0         0 {:<8} {:<7}    0    0    0     0       0          0\n  \
          eth0: {:<8} {:<7}    0    0    0     0          0         0 {:<8} {:<7}    0    0    0     0       0          0\n\
         # e1000e_msi={} irq_wakeups={} udp_tx={} udp_rx={} dns_q={} dns_hits={}\n",
        ext.loopback_bytes,
        ext.loopback_rx,
        ext.loopback_bytes,
        ext.loopback_tx,
        snap.rx_bytes,
        snap.rx_packets,
        snap.tx_bytes,
        snap.tx_packets,
        ext.e1000_msi_irqs,
        ext.net_irq_wakeups,
        ext.udp_tx,
        ext.udp_rx,
        ext.dns_queries,
        ext.dns_hits
    )
}
