#![forbid(unsafe_code)]

//! Linux x86_64 `AF_UNIX` ancillary control message (`cmsghdr`, `SOL_SOCKET`/`SCM_RIGHTS`)
//! parsing, encoding, `CMSG_ALIGN = 8` arithmetic, and atomic FD-installation rollback.

use alloc::vec::Vec;

pub const SOL_SOCKET: i32 = 1;
pub const SCM_RIGHTS: i32 = 1;
pub const CMSG_ALIGN_BYTES: usize = 8;
pub const CMSG_HDRLEN: usize = 16;
pub const MAX_SCM_RIGHTS_FDS: usize = 64;
pub const MAX_CONTROL_BYTES: usize = 4096;

pub const MSG_CTRUNC: u32 = 0x08;
pub const MSG_TRUNC: u32 = 0x20;
pub const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;

/// Linux x86_64 `CMSG_ALIGN(len)` (8-byte boundary alignment).
#[inline]
pub const fn cmsg_align(len: usize) -> usize {
    (len.saturating_add(CMSG_ALIGN_BYTES - 1)) & !(CMSG_ALIGN_BYTES - 1)
}

/// Linux x86_64 `CMSG_LEN(data_len)` (`sizeof(struct cmsghdr) + data_len`).
#[inline]
pub const fn cmsg_len(data_len: usize) -> usize {
    CMSG_HDRLEN.saturating_add(data_len)
}

/// Linux x86_64 `CMSG_SPACE(data_len)` (`CMSG_ALIGN(sizeof(struct cmsghdr) + data_len)`).
#[inline]
pub const fn cmsg_space(data_len: usize) -> usize {
    cmsg_align(cmsg_len(data_len))
}

/// Parses a raw Linux x86_64 `msg_control` buffer and extracts all `SOL_SOCKET`/`SCM_RIGHTS` FDs.
/// Enforces alignment, bounds, and the 64-FD cap before any descriptor is touched.
pub fn parse_cmsg_rights_bytes(buf: &[u8]) -> Result<Vec<i32>, i64> {
    if buf.len() > MAX_CONTROL_BYTES {
        return Err(-22); // -EINVAL
    }
    let mut fds = Vec::new();
    let mut off = 0usize;
    while off < buf.len() {
        let rem = buf.len() - off;
        if rem < CMSG_HDRLEN {
            return Err(-22); // -EINVAL: truncated cmsghdr
        }
        let len_u64 = u64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
        let level = i32::from_le_bytes(buf[off + 8..off + 12].try_into().unwrap());
        let ctype = i32::from_le_bytes(buf[off + 12..off + 16].try_into().unwrap());
        let clen = usize::try_from(len_u64).map_err(|_| -22i64)?;
        if clen < CMSG_HDRLEN || clen > rem {
            return Err(-22); // -EINVAL
        }
        if level != SOL_SOCKET || ctype != SCM_RIGHTS {
            return Err(-22); // -EINVAL
        }
        let data_len = clen - CMSG_HDRLEN;
        if data_len % 4 != 0 {
            return Err(-22); // -EINVAL
        }
        let count = data_len / 4;
        if fds.len().saturating_add(count) > MAX_SCM_RIGHTS_FDS {
            return Err(-22); // -EINVAL
        }
        fds.try_reserve(count).map_err(|_| -12i64)?;
        let data_start = off + CMSG_HDRLEN;
        for i in 0..count {
            let p = data_start + i * 4;
            let fd = i32::from_le_bytes(buf[p..p + 4].try_into().unwrap());
            if fd < 0 {
                return Err(-9); // -EBADF
            }
            fds.push(fd);
        }
        let step = cmsg_align(clen);
        if step == 0 {
            return Err(-22);
        }
        off = off.saturating_add(step);
    }
    Ok(fds)
}

/// Computes `(deliver_count, written_controllen, ctrunc)` for writing `total_fds` into `user_controllen`.
pub fn plan_cmsg_rights_write(total_fds: usize, user_controllen: usize) -> (usize, usize, bool) {
    if total_fds == 0 {
        return (0, 0, false);
    }
    if user_controllen < CMSG_HDRLEN + 4 {
        return (0, 0, true);
    }
    let max_fit = (user_controllen - CMSG_HDRLEN) / 4;
    let deliver = total_fds.min(max_fit);
    let clen = cmsg_len(deliver * 4);
    let space = cmsg_space(deliver * 4).min(user_controllen);
    debug_assert!(space >= clen);
    (deliver, space, deliver < total_fds)
}

/// Encodes one `SOL_SOCKET`/`SCM_RIGHTS` `cmsghdr` + `fds` array into `out`, zeroing alignment padding.
/// Returns `(written_controllen, cmsg_len)`.
pub fn encode_cmsg_rights(fds: &[i32], user_controllen: usize, out: &mut [u8]) -> (usize, usize) {
    if fds.is_empty() {
        return (0, 0);
    }
    let clen = cmsg_len(fds.len() * 4);
    let written = cmsg_space(fds.len() * 4).min(user_controllen).min(out.len());
    if written < clen { return (0, 0); }
    out[..written].fill(0);
    out[0..8].copy_from_slice(&(clen as u64).to_le_bytes());
    out[8..12].copy_from_slice(&SOL_SOCKET.to_le_bytes());
    out[12..16].copy_from_slice(&SCM_RIGHTS.to_le_bytes());
    for (idx, &fd) in fds.iter().enumerate() {
        let p = CMSG_HDRLEN + idx * 4;
        out[p..p + 4].copy_from_slice(&fd.to_le_bytes());
    }
    (written, clen)
}

/// The reservation owns the original packet. These IDs are private receive copies,
/// including on MSG_PEEK. Transfer the installed prefix and release the rest once.
pub fn with_recvmsg_rights(
    ids: &[u64], control_ptr: u64, controllen: u64,
    mut publish: impl FnMut(&[u64], usize, u32) -> Result<(), i64>,
    discard: impl FnOnce(&[u64]),
) -> Result<(), i64> {
    if ids.len() > MAX_SCM_RIGHTS_FDS {
        discard(ids);
        return Err(-22);
    }
    let cap = if control_ptr == 0 { 0 } else { controllen as usize };
    let (count, len, truncated) = plan_cmsg_rights_write(ids.len(), cap);
    // An open on another CPU can claim a predicted FD during copyout. EAGAIN
    // from install_process_fds_batch means nothing was published. Recompute
    // the numbers with the original packet reserved and the private IDs pinned.
    let flags = if truncated { MSG_CTRUNC } else { 0 };
    let mut result = publish(&ids[..count], len, flags);
    for _ in 1..8 {
        if count == 0 || result != Err(-11) { break; }
        result = publish(&ids[..count], len, flags);
    }
    discard(if result.is_ok() { &ids[count..] } else { ids });
    result
}

#[cfg(not(test))]
mod kernel_bridge {
    use alloc::vec::Vec;
    use ostd::arch::syscall::{read_user_bytes, write_user_bytes};

    use super::{
        encode_cmsg_rights, parse_cmsg_rights_bytes, with_recvmsg_rights, MAX_CONTROL_BYTES,
        MSG_CMSG_CLOEXEC,
    };
    use crate::vfs::{
        install_process_fds_batch, stage_rights, unix_sock,
    };

    /// Reads and validates `msghdr.msg_control` from the sender, cloning and staging all FDs in-flight.
    pub fn parse_sendmsg_rights(
        slot: u64,
        sender_uid: u64,
        control_ptr: u64,
        controllen: u64,
    ) -> Result<Vec<u64>, i64> {
        if controllen == 0 {
            return Ok(Vec::new());
        }
        if control_ptr == 0 {
            return Err(-14); // -EFAULT
        }
        let clen = usize::try_from(controllen).map_err(|_| -22i64)?;
        if clen > MAX_CONTROL_BYTES {
            return Err(-22); // -EINVAL
        }
        let mut raw = Vec::new();
        raw.try_reserve_exact(clen).map_err(|_| -12i64)?;
        raw.resize(clen, 0);
        read_user_bytes(control_ptr, &mut raw).map_err(|_| -14i64)?;

        let fd_nums = parse_cmsg_rights_bytes(&raw)?;
        stage_rights(slot, sender_uid, &fd_nums)
    }

    /// Receive uses private copies of the queued IDs. Publish only after both user writes
    /// succeed, then release all remaining references, including the MSG_CTRUNC tail.
    pub fn deliver_recvmsg_rights(
        slot: u64,
        ids: &[u64],
        control_ptr: u64,
        controllen: u64,
        flags: u64,
        mut finish: impl FnMut(usize, u32) -> Result<(), i64>,
    ) -> Result<(), i64> {
        let cloexec = flags & MSG_CMSG_CLOEXEC != 0;
        with_recvmsg_rights(ids, control_ptr, controllen, |selected, len, extra| {
            install_process_fds_batch(slot, selected, cloexec, |fds| {
                if !fds.is_empty() {
                    // Keep control storage off the kernel stack even for 64 FDs.
                    let mut out = Vec::new();
                    out.try_reserve_exact(len).map_err(|_| -12i64)?;
                    out.resize(len, 0);
                    let (written, _) = encode_cmsg_rights(fds, len, &mut out);
                    write_user_bytes(control_ptr, &out[..written]).map_err(|_| -14i64)?;
                }
                finish(len, extra)
            })
        }, unix_sock::discard_inflight_ids)
    }
}

#[cfg(not(test))]
pub use kernel_bridge::{deliver_recvmsg_rights, parse_sendmsg_rights};
