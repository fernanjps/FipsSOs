#![forbid(unsafe_code)]

//! Vectored I/O (`sys_readv` = 19, `sys_writev` = 20) with checked arithmetic
//! and POSIX partial-write early termination (`linux_abi::syscall::iovec_sys`).

use ostd::arch::syscall::read_user_bytes;

use super::file_pos_io::{sys_pread64, sys_pwrite64};
use super::{sys_read, sys_write};

const MAX_IOVCNT: u64 = 1024;
const RWF_SUPPORTED_MASK: u64 = 0x1F; // HIPRI | DSYNC | SYNC | NOWAIT | APPEND

#[inline]
fn read_iovec_entry(iov_ptr: u64, idx: u64) -> Result<(u64, u64), i64> {
    let off = idx.checked_mul(16).ok_or(-14i64)?;
    let addr = iov_ptr.checked_add(off).ok_or(-14i64)?;
    let mut iov = [0u8; 16];
    read_user_bytes(addr, &mut iov).map_err(|_| -14i64)?;
    let base = u64::from_le_bytes(iov[0..8].try_into().unwrap());
    let len = u64::from_le_bytes(iov[8..16].try_into().unwrap());
    Ok((base, len))
}

#[inline]
fn check_iov_bounds(base: u64, len: u64) -> Result<(), i64> {
    if len == 0 {
        return Ok(());
    }
    let len_usize = usize::try_from(len).map_err(|_| -14i64)?;
    ostd::mm::validate_user_range_bounds(base, len_usize).map_err(|_| -14i64)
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

    let mut total: i64 = 0;
    for i in 0..iovcnt {
        let (base, len) = match read_iovec_entry(iov_ptr, i) {
            Ok(v) => v,
            Err(e) => return if total > 0 { total } else { e },
        };
        if len == 0 {
            continue;
        }
        if let Err(e) = check_iov_bounds(base, len) {
            return if total > 0 { total } else { e };
        }
        let max_rem = (i64::MAX - total) as u64;
        if max_rem == 0 {
            break;
        }
        let step_len = len.min(max_rem) as usize;
        let res = sys_read(fd, base, step_len);
        if res < 0 {
            return if total > 0 { total } else { res as i64 };
        }
        total = match total.checked_add(res as i64) {
            Some(v) => v,
            None => return i64::MAX,
        };
        if (res as usize) < step_len {
            break;
        }
    }
    total
}

/// Linux `sys_writev` (syscall 20): vectored write across `iovcnt` `struct iovec` entries.
/// Stops immediately on the first partial write so pipe/socket byte streams are never corrupted.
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

    let mut total: i64 = 0;
    for i in 0..iovcnt {
        let (base, len) = match read_iovec_entry(iov_ptr, i) {
            Ok(v) => v,
            Err(e) => return if total > 0 { total } else { e },
        };
        if len == 0 {
            continue;
        }
        if let Err(e) = check_iov_bounds(base, len) {
            return if total > 0 { total } else { e };
        }
        let max_rem = (i64::MAX - total) as u64;
        if max_rem == 0 {
            break;
        }
        let step_len = len.min(max_rem) as usize;
        let res = sys_write(fd, base, step_len);
        if res < 0 {
            return if total > 0 { total } else { res as i64 };
        }
        total = match total.checked_add(res as i64) {
            Some(v) => v,
            None => return i64::MAX,
        };
        if (res as usize) < step_len {
            break;
        }
    }
    total
}

fn decode_hilo_offset(pos_l: u64, pos_h: u64) -> i64 {
    if pos_l == u64::MAX && (pos_h == u64::MAX || pos_h == 0) {
        return -1;
    }
    (((pos_h & 0xFFFF_FFFF) << 32) | (pos_l & 0xFFFF_FFFF)) as i64
}

/// Linux `sys_preadv` (syscall 295): positional vectored read without moving the FD cursor.
pub fn sys_preadv(fd: u64, iov_ptr: u64, iovcnt: u64, pos_l: u64, pos_h: u64) -> i64 {
    let base_off = decode_hilo_offset(pos_l, pos_h);
    if base_off < 0 {
        return -22; // -EINVAL
    }
    if iovcnt == 0 {
        return 0;
    }
    if iovcnt > MAX_IOVCNT {
        return -22;
    }
    if iov_ptr == 0 {
        return -14;
    }
    let mut total: i64 = 0;
    let mut off = base_off;
    for i in 0..iovcnt {
        let (base, len) = match read_iovec_entry(iov_ptr, i) {
            Ok(v) => v,
            Err(e) => return if total > 0 { total } else { e },
        };
        if len == 0 {
            continue;
        }
        if let Err(e) = check_iov_bounds(base, len) {
            return if total > 0 { total } else { e };
        }
        let max_rem = (i64::MAX - total) as u64;
        if max_rem == 0 {
            break;
        }
        let step_len = len.min(max_rem) as usize;
        let res = sys_pread64(fd, base, step_len, off);
        if res < 0 {
            return if total > 0 { total } else { res };
        }
        total = total.saturating_add(res);
        off = off.saturating_add(res);
        if (res as usize) < step_len {
            break;
        }
    }
    total
}

/// Linux `sys_pwritev` (syscall 296): positional vectored write without moving the FD cursor.
pub fn sys_pwritev(fd: u64, iov_ptr: u64, iovcnt: u64, pos_l: u64, pos_h: u64) -> i64 {
    let base_off = decode_hilo_offset(pos_l, pos_h);
    if base_off < 0 {
        return -22; // -EINVAL
    }
    if iovcnt == 0 {
        return 0;
    }
    if iovcnt > MAX_IOVCNT {
        return -22;
    }
    if iov_ptr == 0 {
        return -14;
    }
    let mut total: i64 = 0;
    let mut off = base_off;
    for i in 0..iovcnt {
        let (base, len) = match read_iovec_entry(iov_ptr, i) {
            Ok(v) => v,
            Err(e) => return if total > 0 { total } else { e },
        };
        if len == 0 {
            continue;
        }
        if let Err(e) = check_iov_bounds(base, len) {
            return if total > 0 { total } else { e };
        }
        let max_rem = (i64::MAX - total) as u64;
        if max_rem == 0 {
            break;
        }
        let step_len = len.min(max_rem) as usize;
        let res = sys_pwrite64(fd, base, step_len, off);
        if res < 0 {
            return if total > 0 { total } else { res };
        }
        total = total.saturating_add(res);
        off = off.saturating_add(res);
        if (res as usize) < step_len {
            break;
        }
    }
    total
}

/// Linux `sys_preadv2` (syscall 327): vectored read with optional offset (`-1` = current FD offset).
pub fn sys_preadv2(fd: u64, iov_ptr: u64, iovcnt: u64, pos_l: u64, pos_h: u64, flags: u64) -> i64 {
    if (flags & !RWF_SUPPORTED_MASK) != 0 {
        return -22; // -EINVAL
    }
    if flags != 0 { return -95; } // No per-request I/O modes yet.
    if decode_hilo_offset(pos_l, pos_h) == -1 {
        return sys_readv(fd, iov_ptr, iovcnt);
    }
    sys_preadv(fd, iov_ptr, iovcnt, pos_l, pos_h)
}

/// Linux `sys_pwritev2` (syscall 328): vectored write with optional offset (`-1` = current FD offset).
pub fn sys_pwritev2(fd: u64, iov_ptr: u64, iovcnt: u64, pos_l: u64, pos_h: u64, flags: u64) -> i64 {
    // Alpine musl implements pwrite via pwritev2(RWF_NOAPPEND). The positional
    // path already clears O_APPEND on its private cursor, leaving the shared
    // open description and its offset unchanged.
    const RWF_NOAPPEND: u64 = 0x20;
    if flags & !(RWF_SUPPORTED_MASK | RWF_NOAPPEND) != 0 {
        return -22;
    }
    if flags & !RWF_NOAPPEND != 0 {
        return -95;
    }
    if decode_hilo_offset(pos_l, pos_h) == -1 {
        // writev uses the shared cursor and cannot override append atomically.
        if flags != 0 { return -95; }
        return sys_writev(fd, iov_ptr, iovcnt);
    }
    sys_pwritev(fd, iov_ptr, iovcnt, pos_l, pos_h)
}
