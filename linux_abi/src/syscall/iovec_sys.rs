#![forbid(unsafe_code)]

//! Vectored I/O (`sys_readv` = 19, `sys_writev` = 20) with checked arithmetic
//! and POSIX partial-write early termination (`linux_abi::syscall::iovec_sys`).

use ostd::arch::syscall::read_user_bytes;

use super::file_pos_io::{sys_pread64, sys_pwrite64};
use super::{sys_read, sys_write};

const MAX_IOVCNT: u64 = 1024;
const RWF_SUPPORTED_MASK: u64 = 0x1F; // HIPRI | DSYNC | SYNC | NOWAIT | APPEND

pub(super) fn read_iovecs(iov_ptr: u64, count: u64) -> Result<alloc::vec::Vec<(u64, usize)>, i64> {
    if count > MAX_IOVCNT { return Err(-22); }
    ostd::mm::validate_user_range_bounds(iov_ptr, count as usize * 16).map_err(|_| -14i64)?;
    let mut entries = alloc::vec::Vec::new();
    entries.try_reserve_exact(count as usize).map_err(|_| -12i64)?;
    for idx in 0..count {
        let mut raw = [0u8; 16];
        read_user_bytes(iov_ptr + idx * 16, &mut raw).map_err(|_| -14i64)?;
        let base = u64::from_le_bytes(raw[..8].try_into().unwrap());
        let len = u64::from_le_bytes(raw[8..].try_into().unwrap());
        entries.push((base, usize::try_from(len).map_err(|_| -22i64)?));
    }
    super::iov_bounds::validate(&entries, ostd::mm::validate_user_range_bounds)?;
    Ok(entries)
}

fn transfer(ptr: u64, count: u64, io: impl Fn(u64, usize, i64) -> i64) -> i64 {
    let entries = match read_iovecs(ptr, count) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut total = 0;
    for (base, len) in entries {
        if len == 0 { continue; }
        let n = io(base, len, total);
        if n < 0 { return if total > 0 { total } else { n }; }
        total += n;
        if n as usize != len { break; }
    }
    total
}

pub fn sys_readv(fd: u64, ptr: u64, count: u64) -> i64 {
    transfer(ptr, count, |base, len, _| sys_read(fd, base, len) as i64)
}

pub fn sys_writev(fd: u64, ptr: u64, count: u64) -> i64 {
    transfer(ptr, count, |base, len, _| sys_write(fd, base, len) as i64)
}

fn decode_hilo_offset(pos_l: u64, pos_h: u64) -> i64 {
    if pos_l == u64::MAX && (pos_h == u64::MAX || pos_h == 0) {
        return -1;
    }
    (((pos_h & 0xFFFF_FFFF) << 32) | (pos_l & 0xFFFF_FFFF)) as i64
}

pub fn sys_preadv(fd: u64, ptr: u64, count: u64, pos_l: u64, pos_h: u64) -> i64 {
    let offset = decode_hilo_offset(pos_l, pos_h);
    if offset < 0 { return -22; }
    transfer(ptr, count, |base, len, total| match offset.checked_add(total) {
        Some(at) => sys_pread64(fd, base, len, at),
        None => -75, // EOVERFLOW
    })
}

pub fn sys_pwritev(fd: u64, ptr: u64, count: u64, pos_l: u64, pos_h: u64) -> i64 {
    let offset = decode_hilo_offset(pos_l, pos_h);
    if offset < 0 { return -22; }
    transfer(ptr, count, |base, len, total| match offset.checked_add(total) {
        Some(at) => sys_pwrite64(fd, base, len, at),
        None => -75, // EOVERFLOW
    })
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
