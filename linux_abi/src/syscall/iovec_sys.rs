#![forbid(unsafe_code)]

//! Vectored I/O (`sys_readv` = 19, `sys_writev` = 20) with checked arithmetic
//! and POSIX partial-write early termination (`linux_abi::syscall::iovec_sys`).

use ostd::arch::syscall::read_user_bytes;

use super::{sys_read, sys_write};

const MAX_IOVCNT: u64 = 1024;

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
