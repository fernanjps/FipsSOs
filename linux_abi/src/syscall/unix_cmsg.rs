#![forbid(unsafe_code)]

//! Linux x86_64 `AF_UNIX` ancillary control message (`cmsghdr`, `SOL_SOCKET`/`SCM_RIGHTS`)
//! parsing, encoding, `CMSG_ALIGN = 8` arithmetic, and atomic FD-installation rollback.

use alloc::vec::Vec;

pub const SOL_SOCKET: i32 = 1;
pub const SCM_RIGHTS: i32 = 1;
pub const CMSG_ALIGN_BYTES: usize = 8;
pub const CMSG_HDRLEN: usize = 16;
pub const MAX_SCM_RIGHTS_FDS: usize = 16;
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
/// Enforces alignment, bounds, and the 16-FD cap before any descriptor is touched.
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

#[cfg(not(test))]
mod kernel_bridge {
    use alloc::vec::Vec;
    use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
    use ostd::mm::validate_user_buffer;

    use super::{
        encode_cmsg_rights, parse_cmsg_rights_bytes, plan_cmsg_rights_write, MAX_CONTROL_BYTES,
        MSG_CMSG_CLOEXEC, MSG_CTRUNC,
    };
    use crate::vfs::{
        get_process_node, install_process_fds_batch, remove_process_fd, unix_sock, VfsDeviceNode,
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
        if fd_nums.is_empty() {
            return Ok(Vec::new());
        }
        let mut nodes: Vec<VfsDeviceNode> = Vec::new();
        nodes.try_reserve_exact(fd_nums.len()).map_err(|_| -12i64)?;
        for raw_fd in fd_nums {
            let mut node = get_process_node(slot, raw_fd as u64).ok_or(-9i64)?;
            if node.unix_sock_id == Some(sender_uid) {
                return Err(-22); // Prevent direct self-referential AF_UNIX FD cycle
            }
            node.fd = 0;
            node.flags &= !0x80000;
            nodes.push(node);
        }
        unix_sock::register_inflight_fds(nodes)
    }

    /// Cleanly rolls back FDs already installed in `slot` during a failed `recvmsg`.
    pub fn rollback_installed_fds(slot: u64, fds: &[u64]) {
        for &fd in fds {
            if let Some(node) = remove_process_fd(slot, fd) {
                let _ = crate::syscall::release_closed_fd_node(node);
            }
        }
    }

    /// Installs received `SCM_RIGHTS` FDs into `slot`'s FD table and writes `cmsghdr` to `control_ptr`.
    /// On `-EMFILE` or `-EFAULT`, returns `Err((errno, untouched_rights_ids))` so the caller can
    /// requeue or cleanly discard without losing or leaking a single frame.
    pub fn deliver_recvmsg_rights(
        slot: u64,
        rights_ids: Vec<u64>,
        control_ptr: u64,
        controllen: u64,
        flags: u64,
    ) -> Result<(usize, u32, Vec<u64>), (i64, Vec<u64>)> {
        if rights_ids.is_empty() {
            return Ok((0, 0, Vec::new()));
        }
        let user_cap = if control_ptr == 0 {
            0usize
        } else {
            usize::try_from(controllen).unwrap_or(MAX_CONTROL_BYTES).min(MAX_CONTROL_BYTES)
        };
        let (deliver_count, written_len, ctrunc) =
            plan_cmsg_rights_write(rights_ids.len(), user_cap);
        let extra_flags = if ctrunc { MSG_CTRUNC } else { 0 };
        if deliver_count == 0 {
            unix_sock::discard_inflight_ids(&rights_ids);
            return Ok((0, extra_flags, Vec::new()));
        }
        if validate_user_buffer(control_ptr, written_len, true).is_err() {
            return Err((-14, rights_ids));
        }

        let mut i32_fds = Vec::new();
        if i32_fds.try_reserve_exact(deliver_count).is_err() {
            return Err((-12, rights_ids));
        }
        let mut out_buf = Vec::new();
        if out_buf.try_reserve_exact(written_len).is_err() {
            return Err((-12, rights_ids));
        }
        out_buf.resize(written_len, 0);

        let nodes = unix_sock::snapshot_inflight_nodes(&rights_ids[..deliver_count]);
        if nodes.len() != deliver_count {
            return Err((-9, rights_ids));
        }
        let cloexec = (flags & MSG_CMSG_CLOEXEC) != 0;
        let installed = match install_process_fds_batch(slot, nodes, cloexec) {
            Ok(fds) => fds,
            Err(e) => return Err((e, rights_ids)),
        };

        for &fd in &installed {
            i32_fds.push(fd as i32);
        }
        let (actual_len, _) = encode_cmsg_rights(&i32_fds, user_cap, &mut out_buf);
        if write_user_bytes(control_ptr, &out_buf[..actual_len]).is_err() {
            // Detach delivered IDs from INFLIGHT_FDS before closing installed FDs so pipe/pty
            // refcounts decrement exactly once.
            unix_sock::detach_inflight_ids(&rights_ids[..deliver_count]);
            rollback_installed_fds(slot, &installed);
            unix_sock::discard_inflight_ids(&rights_ids[deliver_count..]);
            return Err((-14, Vec::new()));
        }

        // Ownership of delivered FDs moved cleanly into receiver's ProcessFdTable; discard truncated tail.
        unix_sock::detach_inflight_ids(&rights_ids[..deliver_count]);
        if deliver_count < rights_ids.len() {
            unix_sock::discard_inflight_ids(&rights_ids[deliver_count..]);
        }
        Ok((actual_len, extra_flags, installed))
    }
}

#[cfg(not(test))]
pub use kernel_bridge::{deliver_recvmsg_rights, parse_sendmsg_rights, rollback_installed_fds};
