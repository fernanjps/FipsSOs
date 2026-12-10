#![forbid(unsafe_code)]

use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::mm::{map_fb_mmio_to_user, validate_user_buffer, FbMapError};
use ostd::sync::{IoMutex, SpinLockGuard};

use super::VfsDeviceNode;

pub const PATH_FB0: &str = "/dev/fb0";

/// Standard Linux `<linux/fb.h>` `ioctl` commands for `/dev/fb0`.
pub const FBIOGET_VSCREENINFO: u64 = 0x4600;
pub const FBIOPUT_VSCREENINFO: u64 = 0x4601;
pub const FBIOGET_FSCREENINFO: u64 = 0x4602;
pub const FBIOPAN_DISPLAY: u64 = 0x4606;
/// Compositor backbuffer VMO mapping helper (`arg = desired byte size`, returns mapped `vaddr`).
pub const FB_IOCTL_MAP_BACKBUF: u64 = 0xC010_4605;

const FB_TYPE_PACKED_PIXELS: u32 = 0;
const FB_VISUAL_TRUECOLOR: u32 = 2;
const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
static FB_FILE_IO: IoMutex<()> = IoMutex::new(());

pub(crate) fn lock_file_io() -> SpinLockGuard<'static, (), false> {
    loop {
        if let Some(guard) = FB_FILE_IO.try_lock() {
            return guard;
        }
        ostd::mm::vm_space::service_pending_tlb_shootdown();
        core::hint::spin_loop();
    }
}

/// Returns `true` when `request` is a standard Linux 32-bit `<linux/fb.h>` geometry ioctl.
pub fn is_standard_fb_ioctl(request: u64) -> bool {
    matches!(
        request & 0xFFFF_FFFF,
        FBIOGET_VSCREENINFO | FBIOPUT_VSCREENINFO | FBIOGET_FSCREENINFO | FBIOPAN_DISPLAY
    )
}

fn fill_vscreeninfo(geom: ostd::fb_console::FbGeometry) -> [u8; 160] {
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
    var[96..100].copy_from_slice(&u32::MAX.to_le_bytes());
    var[100..104].copy_from_slice(&u32::MAX.to_le_bytes());
    var
}

#[inline]
fn write_bitfield(buf: &mut [u8], base: usize, offset: u8, len: u8) {
    buf[base..base + 4].copy_from_slice(&(offset as u32).to_le_bytes());
    buf[base + 4..base + 8].copy_from_slice(&(len as u32).to_le_bytes());
    buf[base + 8..base + 12].copy_from_slice(&0u32.to_le_bytes());
}

/// Handles `FBIOGET_VSCREENINFO`, `FBIOPUT_VSCREENINFO`, `FBIOGET_FSCREENINFO`, and `FBIOPAN_DISPLAY`.
pub fn ioctl_fb0(request: u64, arg: u64) -> Result<u64, i64> {
    if arg == 0 {
        return Err(-14); // -EFAULT
    }
    let geom = ostd::fb_console::framebuffer_geometry().ok_or(-19i64)?;
    let req = request & 0xFFFF_FFFF;

    if req == FBIOGET_VSCREENINFO {
        let var = fill_vscreeninfo(geom);
        write_user_bytes(arg, &var).map_err(|_| -14i64)?;
        return Ok(0);
    }

    if req == FBIOPUT_VSCREENINFO {
        let mut requested = [0u8; 160];
        read_user_bytes(arg, &mut requested).map_err(|_| -14i64)?;
        let xres = u32::from_le_bytes(requested[0..4].try_into().unwrap());
        let yres = u32::from_le_bytes(requested[4..8].try_into().unwrap());
        let bpp = u32::from_le_bytes(requested[24..28].try_into().unwrap());
        if xres > geom.width as u32 || yres > geom.height as u32 || (bpp != 0 && bpp != geom.bpp as u32) {
            return Err(-22); // -EINVAL
        }
        // Adjust to active hardware geometry without breaking linear framebuffer pitch/VRAM.
        let adjusted = fill_vscreeninfo(geom);
        write_user_bytes(arg, &adjusted).map_err(|_| -14i64)?;
        return Ok(0);
    }

    if req == FBIOPAN_DISPLAY {
        let mut requested = [0u8; 160];
        read_user_bytes(arg, &mut requested).map_err(|_| -14i64)?;
        let xoff = u32::from_le_bytes(requested[16..20].try_into().unwrap()) as usize;
        let yoff = u32::from_le_bytes(requested[20..24].try_into().unwrap()) as usize;
        let xvirt = (geom.pitch_bytes / 4).max(geom.width);
        if xoff.saturating_add(geom.width) > xvirt || yoff != 0 {
            return Err(-22); // -EINVAL
        }
        return Ok(0);
    }

    if req == FBIOGET_FSCREENINFO {
        let phys_start = ostd::fb_console::framebuffer_phys_and_size()
            .map(|(p, _)| p)
            .unwrap_or(0);
        let smem_len = u32::try_from(geom.smem_len).map_err(|_| -75i64)?;
        let mut fix = [0u8; 80];
        let id = b"FipSOs-FB\0";
        fix[..id.len()].copy_from_slice(id);
        fix[16..24].copy_from_slice(&phys_start.to_le_bytes());
        fix[24..28].copy_from_slice(&smem_len.to_le_bytes());
        fix[28..32].copy_from_slice(&FB_TYPE_PACKED_PIXELS.to_le_bytes());
        fix[36..40].copy_from_slice(&FB_VISUAL_TRUECOLOR.to_le_bytes());
        fix[48..52].copy_from_slice(&(geom.pitch_bytes as u32).to_le_bytes());
        write_user_bytes(arg, &fix).map_err(|_| -14i64)?;
        return Ok(0);
    }

    Err(-25)
}

/// Maps physical linear framebuffer MMIO into Ring 3 via `mmap(MAP_SHARED)` on `/dev/fb0`.
pub fn mmap_fb0(
    node: &VfsDeviceNode,
    len: usize,
    prot: u64,
    flags: u64,
    offset: usize,
) -> Result<u64, i64> {
    if flags & (super::MAP_SHARED | super::MAP_PRIVATE) != super::MAP_SHARED
        || flags & (super::MAP_FIXED | MAP_FIXED_NOREPLACE) != 0
    {
        return Err(-22);
    }
    let access = node.status_flags() & 3;
    let writable = (prot & super::PROT_WRITE) != 0;
    let may_write = access == 2;
    if access == 1 || (writable && !may_write) || prot & super::PROT_EXEC != 0 {
        return Err(-13);
    }
    map_fb_mmio_to_user(offset, len, writable, may_write).map_err(|err| match err {
        FbMapError::Unavailable => -19,
        FbMapError::InvalidRange => -22,
        FbMapError::NoMemory => -12,
    })
}

/// Transfers at the given framebuffer byte offset and returns a byte count or errno.
fn transfer_rw(offset: usize, user_buf_vaddr: u64, len: usize, is_write: bool) -> isize {
    let Some(geom) = ostd::fb_console::framebuffer_geometry() else { return -19; };
    let smem_len = geom.smem_len;
    if offset >= smem_len {
        return if is_write { -28 } else { 0 };
    }
    let total = len.min(smem_len - offset);
    if validate_user_buffer(user_buf_vaddr, total, !is_write).is_err() {
        return -14;
    }
    let mut done = 0usize;
    let mut scratch = [0u8; 1024];
    while done < total {
        let chunk = (total - done).min(scratch.len());
        if is_write {
            if read_user_bytes(user_buf_vaddr + done as u64, &mut scratch[..chunk]).is_err() {
                return if done == 0 { -14 } else { done as isize };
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
                return if done == 0 { -14 } else { done as isize };
            }
            done += n;
        }
    }
    done as isize
}

/// Repositions `/dev/fb0` file offset within `0..=smem_len`.
pub fn lseek_fb0(cur_pos: usize, offset: i64, whence: u64) -> i64 {
    let Some(geom) = ostd::fb_console::framebuffer_geometry() else { return -19; };
    let Ok(smem_len) = i64::try_from(geom.smem_len) else { return -75; };
    let next = match whence {
        0 => Some(offset),
        1 => i64::try_from(cur_pos).ok().and_then(|pos| pos.checked_add(offset)),
        2 => smem_len.checked_add(offset),
        _ => None,
    };
    next.filter(|next| (0..=smem_len).contains(next)).unwrap_or(-22)
}

/// Handles `sys_read` / `sys_write` on `/dev/fb0` and advances the per-FD offset.
pub fn handle_fd_rw(
    node: &VfsDeviceNode,
    process_owned: bool,
    user_buf_vaddr: u64,
    len: usize,
    is_write: bool,
) -> isize {
    let bad_mode = if is_write { 0 } else { 1 };
    if process_owned && (node.status_flags() & 3) == bad_mode {
        return -9;
    }
    let _io = lock_file_io();
    let rc = transfer_rw(node.position(), user_buf_vaddr, len, is_write);
    if rc > 0 && process_owned {
        node.advance(rc as usize);
    }
    rc
}
