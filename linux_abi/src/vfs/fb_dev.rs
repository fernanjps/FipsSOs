#![forbid(unsafe_code)]

use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::mm::validate_user_buffer;

use super::VfsDeviceNode;

pub const PATH_FB0: &str = "/dev/fb0";

/// Standard Linux `<linux/fb.h>` `ioctl` commands for `/dev/fb0`.
pub const FBIOGET_VSCREENINFO: u64 = 0x4600;
pub const FBIOGET_FSCREENINFO: u64 = 0x4602;
/// Compositor backbuffer VMO mapping helper (`arg = desired byte size`, returns mapped `vaddr`).
pub const FB_IOCTL_MAP_BACKBUF: u64 = 0xC010_4605;

const FB_TYPE_PACKED_PIXELS: u32 = 0;
const FB_VISUAL_TRUECOLOR: u32 = 2;

/// Returns `true` when `request` is a standard Linux 32-bit `<linux/fb.h>` geometry ioctl.
pub fn is_standard_fb_ioctl(request: u64) -> bool {
    matches!(request & 0xFFFF_FFFF, FBIOGET_VSCREENINFO | FBIOGET_FSCREENINFO)
}

#[inline]
fn write_bitfield(buf: &mut [u8], base: usize, offset: u8, len: u8) {
    buf[base..base + 4].copy_from_slice(&(offset as u32).to_le_bytes());
    buf[base + 4..base + 8].copy_from_slice(&(len as u32).to_le_bytes());
    buf[base + 8..base + 12].copy_from_slice(&0u32.to_le_bytes());
}

/// Handles `FBIOGET_VSCREENINFO` (`160 B`) and `FBIOGET_FSCREENINFO` (`80 B`) matching Linux x86_64 ABI.
pub fn ioctl_fb0(request: u64, arg: u64) -> Result<u64, i64> {
    if arg == 0 {
        return Err(-14); // -EFAULT
    }
    let geom = ostd::fb_console::framebuffer_geometry();
    let req = request & 0xFFFF_FFFF;

    if req == FBIOGET_VSCREENINFO {
        let mut var = [0u8; 160];
        let xvirt = (geom.pitch_bytes / 4).max(geom.width) as u32;
        var[0..4].copy_from_slice(&(geom.width as u32).to_le_bytes());
        var[4..8].copy_from_slice(&(geom.height as u32).to_le_bytes());
        var[8..12].copy_from_slice(&xvirt.to_le_bytes());
        var[12..16].copy_from_slice(&(geom.height as u32).to_le_bytes());
        var[24..28].copy_from_slice(&(geom.bpp as u32).to_le_bytes());
        write_bitfield(&mut var, 32, geom.red_offset, geom.red_len);
        write_bitfield(&mut var, 44, geom.green_offset, geom.green_len);
        write_bitfield(&mut var, 56, geom.blue_offset, geom.blue_len);
        write_bitfield(&mut var, 68, 24, 8);
        var[96..100].copy_from_slice(&u32::MAX.to_le_bytes());
        var[100..104].copy_from_slice(&u32::MAX.to_le_bytes());
        write_user_bytes(arg, &var).map_err(|_| -14i64)?;
        return Ok(0);
    }

    if req == FBIOGET_FSCREENINFO {
        let phys_start = ostd::fb_console::framebuffer_phys_and_size()
            .map(|(p, _)| p as u64)
            .unwrap_or(0);
        let mut fix = [0u8; 80];
        let id = b"FipSOs-FB\0";
        fix[..id.len()].copy_from_slice(id);
        fix[16..24].copy_from_slice(&phys_start.to_le_bytes());
        fix[24..28].copy_from_slice(&(geom.smem_len as u32).to_le_bytes());
        fix[28..32].copy_from_slice(&FB_TYPE_PACKED_PIXELS.to_le_bytes());
        fix[36..40].copy_from_slice(&FB_VISUAL_TRUECOLOR.to_le_bytes());
        fix[48..52].copy_from_slice(&(geom.pitch_bytes as u32).to_le_bytes());
        write_user_bytes(arg, &fix).map_err(|_| -14i64)?;
        return Ok(0);
    }

    Err(-25)
}

/// Maps physical linear framebuffer MMIO into Ring 3 via `mmap(MAP_SHARED)` on `/dev/fb0`.
pub fn try_mmap_fb0(
    node: &VfsDeviceNode,
    _addr: u64,
    len: usize,
    prot: u64,
    flags: u64,
    offset: usize,
) -> Option<Result<u64, i64>> {
    if node.path != PATH_FB0 {
        return None;
    }
    if (flags & super::MAP_SHARED) == 0 || (flags & super::MAP_FIXED) != 0 {
        return Some(Err(-22));
    }
    let writable = (prot & 0x2) != 0;
    if writable && (node.status_flags() & 3) == 0 {
        return Some(Err(-13));
    }
    let Some((phys_base, smem_len)) = ostd::fb_console::framebuffer_phys_and_size() else {
        return Some(Err(-19)); // -ENODEV
    };
    let aligned_limit = smem_len.div_ceil(4096) * 4096;
    if (offset & 0xFFF) != 0
        || len == 0
        || offset >= aligned_limit
        || offset.checked_add(len).is_none_or(|end| end > aligned_limit)
    {
        return Some(Err(-22)); // -EINVAL
    }
    let res = ostd::mm::map_fb_mmio_to_user(phys_base as u64 + offset as u64, len, writable)
        .map_err(|_| -12i64);
    Some(res)
}

/// Bounded positional read/write on `/dev/fb0` returning `(bytes_or_errno, updated_offset)`.
pub fn transfer_rw(offset: usize, user_buf_vaddr: u64, len: usize, is_write: bool) -> (isize, usize) {
    let smem_len = ostd::fb_console::framebuffer_geometry().smem_len;
    if offset >= smem_len {
        return (if is_write { -28 } else { 0 }, offset);
    }
    let total = len.min(smem_len - offset);
    if validate_user_buffer(user_buf_vaddr, total, !is_write).is_err() {
        return (-14, offset);
    }
    let mut done = 0usize;
    let mut scratch = [0u8; 4096];
    while done < total {
        let chunk = (total - done).min(scratch.len());
        if is_write {
            if read_user_bytes(user_buf_vaddr + done as u64, &mut scratch[..chunk]).is_err() {
                return (-14, offset + done);
            }
            let wrote = ostd::fb_console::write_fb_bytes(offset + done, &scratch[..chunk]);
            if wrote == 0 {
                break;
            }
            done += wrote;
        } else {
            let n = ostd::fb_console::read_fb_bytes(offset + done, &mut scratch[..chunk]);
            if n == 0 {
                break;
            }
            if write_user_bytes(user_buf_vaddr + done as u64, &scratch[..n]).is_err() {
                return (-14, offset + done);
            }
            done += n;
        }
    }
    (done as isize, offset + done)
}

/// Repositions `/dev/fb0` file offset within `0..=smem_len`.
pub fn lseek_fb0(cur_pos: usize, offset: i64, whence: u64) -> i64 {
    let smem_len = ostd::fb_console::framebuffer_geometry().smem_len as i64;
    let next = match whence {
        0 => offset,
        1 => (cur_pos as i64).saturating_add(offset),
        2 => smem_len.saturating_add(offset),
        _ => return -22,
    };
    if next < 0 || next > smem_len {
        return -22;
    }
    next
}

/// Handles `sys_read` / `sys_write` on `/dev/fb0` and advances the per-FD offset.
pub fn handle_fd_rw(
    slot: u64,
    fd: u64,
    proc_node: Option<VfsDeviceNode>,
    node: &VfsDeviceNode,
    user_buf_vaddr: u64,
    len: usize,
    is_write: bool,
) -> isize {
    let bad_mode = if is_write { 0 } else { 1 };
    if proc_node.is_some() && (node.flags & 3) == bad_mode {
        return -9;
    }
    let (rc, next_pos) = transfer_rw(node.position(), user_buf_vaddr, len, is_write);
    if rc > 0 {
        if let Some(pnode) = proc_node {
            pnode.seek_to(next_pos);
            super::update_process_node(slot, fd, pnode);
        }
    }
    rc
}
