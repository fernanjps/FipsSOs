#![forbid(unsafe_code)]

//! Bounded SMP-Safe PTY Subsystem (`/dev/ptmx` + `/dev/pts/0..15`).
//!
//! All PTY slots live in a fixed static table (zero heap allocations on open/close),
//! ensuring deterministic `UsedFr delta = +0 frames` across full PTY lifecycles.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use ostd::sync::SpinLock;

use super::devfs_sysfs::{PATH_DEV_PTMX, PATH_DEV_PTS};
use super::ext2_io::is_virtual_dev;
use super::fd_table::{alloc_unified_fd, VfsDeviceNode};
use super::pty_ldisc::{LineDiscipline, Termios, Winsize, VMIN, VTIME};
use crate::syscall::epoll::{POLLHUP, POLLIN, POLLOUT};

pub const MAX_PTYS: usize = 16;

/// Identifies an open PTY descriptor endpoint stored inside `VfsDeviceNode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PtyEndpoint {
    pub id: u8,
    pub is_master: bool,
}

struct PtySlot {
    allocated: bool,
    locked: bool,
    master_refs: u32,
    slave_refs: u32,
    slave_ever_opened: bool,
    session_id: u64,
    fg_pgrp: u64,
    ldisc: LineDiscipline,
}

impl PtySlot {
    const fn empty() -> Self {
        Self {
            allocated: false,
            locked: true,
            master_refs: 0,
            slave_refs: 0,
            slave_ever_opened: false,
            session_id: 0,
            fg_pgrp: 0,
            ldisc: LineDiscipline::new(),
        }
    }

    fn reset(&mut self) {
        self.allocated = false;
        self.locked = true;
        self.master_refs = 0;
        self.slave_refs = 0;
        self.slave_ever_opened = false;
        self.session_id = 0;
        self.fg_pgrp = 0;
        self.ldisc.reset();
    }
}

static PTY_TABLE: SpinLock<[PtySlot; MAX_PTYS]> =
    SpinLock::new([const { PtySlot::empty() }; MAX_PTYS]);

/// Strips container chroot prefixes (`/mnt/ext2/containers/<name>` or `/containers/<name>`)
/// to inspect whether a resolved path targets `/dev/ptmx`, `/dev/pts`, or `/dev/pts/<N>`.
fn strip_container_prefix(path: &str) -> &str {
    let rest = path
        .strip_prefix("/mnt/ext2/containers/")
        .or_else(|| path.strip_prefix("/containers/"));
    if let Some(after) = rest {
        if let Some(slash) = after.find('/') {
            return &after[slash..];
        }
    }
    path
}

pub fn is_ptmx_path(path: &str) -> bool {
    is_virtual_dev(path, PATH_DEV_PTMX)
}

pub fn is_pts_dir_path(path: &str) -> bool {
    is_virtual_dev(path, PATH_DEV_PTS)
}

/// Parses `/dev/pts/<N>` (host or container-confined) returning `Some(id)` when `0 <= N < MAX_PTYS`.
pub fn parse_pts_index(path: &str) -> Option<u8> {
    let tail = strip_container_prefix(path).strip_prefix("/dev/pts/")?;
    if tail.is_empty() || tail.contains('/') {
        return None;
    }
    let idx: usize = tail.parse().ok()?;
    if idx < MAX_PTYS { Some(idx as u8) } else { None }
}

pub fn is_active_pts_path(path: &str) -> bool {
    let Some(id) = parse_pts_index(path) else {
        return false;
    };
    let tbl = PTY_TABLE.lock();
    tbl[id as usize].allocated
}

pub fn active_pts_names() -> Vec<String> {
    let tbl = PTY_TABLE.lock();
    let mut out = Vec::new();
    for (idx, slot) in tbl.iter().enumerate() {
        if slot.allocated {
            out.push(format!("{}", idx));
        }
    }
    out
}

/// Allocates a new PTY slot (locked by default) with `master_refs = 1`.
pub fn alloc_master() -> Result<u8, i64> {
    let mut tbl = PTY_TABLE.lock();
    for (idx, slot) in tbl.iter_mut().enumerate() {
        if !slot.allocated {
            slot.reset();
            slot.allocated = true;
            slot.locked = true;
            slot.master_refs = 1;
            return Ok(idx as u8);
        }
    }
    Err(-28) // -ENOSPC
}

/// Opens slave endpoint `/dev/pts/<id>` if allocated and unlocked.
pub fn open_slave(id: u8) -> Result<(), i64> {
    if (id as usize) >= MAX_PTYS {
        return Err(-2); // -ENOENT
    }
    let mut tbl = PTY_TABLE.lock();
    let slot = &mut tbl[id as usize];
    if !slot.allocated {
        return Err(-2); // -ENOENT
    }
    if slot.locked {
        return Err(-5); // -EIO (locked until TIOCSPTLCK(0))
    }
    if slot.master_refs == 0 {
        return Err(-5); // -EIO (master already closed)
    }
    slot.slave_refs = slot.slave_refs.saturating_add(1);
    slot.slave_ever_opened = true;
    Ok(())
}

/// Increments endpoint refcount on `dup`/`dup2`/`dup3`/`fcntl(F_DUPFD)`/`fork`.
pub fn inc_ref(ep: PtyEndpoint) {
    if (ep.id as usize) >= MAX_PTYS {
        return;
    }
    let mut tbl = PTY_TABLE.lock();
    let slot = &mut tbl[ep.id as usize];
    if !slot.allocated {
        return;
    }
    if ep.is_master {
        slot.master_refs = slot.master_refs.saturating_add(1);
    } else {
        slot.slave_refs = slot.slave_refs.saturating_add(1);
    }
}

/// Decrements endpoint refcount on `close`/descriptor replacement/exit.
/// Frees the PTY slot when both master and slave refcounts reach zero.
pub fn dec_ref(ep: PtyEndpoint) {
    if (ep.id as usize) >= MAX_PTYS {
        return;
    }
    let mut tbl = PTY_TABLE.lock();
    let slot = &mut tbl[ep.id as usize];
    if !slot.allocated {
        return;
    }
    if ep.is_master {
        slot.master_refs = slot.master_refs.saturating_sub(1);
    } else {
        slot.slave_refs = slot.slave_refs.saturating_sub(1);
    }
    if slot.master_refs == 0 && slot.slave_refs == 0 {
        slot.reset();
    }
}

/// Attempts to open `/dev/ptmx`, `/dev/pts/<N>`, or controlling `/dev/tty` as a process-local PTY node.
pub fn try_open_pty_node(path: &str, flags: u64) -> Option<Result<VfsDeviceNode, i64>> {
    if is_ptmx_path(path) {
        let id = match alloc_master() {
            Ok(id) => id,
            Err(e) => return Some(Err(e)),
        };
        let fd = alloc_unified_fd();
        return Some(Ok(VfsDeviceNode::new_pty(
            fd,
            String::from(PATH_DEV_PTMX),
            PtyEndpoint { id, is_master: true },
            flags,
        )));
    }
    if let Some(id) = parse_pts_index(path) {
        if let Err(e) = open_slave(id) {
            return Some(Err(e));
        }
        let fd = alloc_unified_fd();
        return Some(Ok(VfsDeviceNode::new_pty(
            fd,
            format!("/dev/pts/{}", id),
            PtyEndpoint { id, is_master: false },
            flags,
        )));
    }
    if super::ext2_io::is_virtual_tty(path) {
        let ctty = ostd::scheduler::get_active_ctty();
        if ctty >= 0 && (ctty as usize) < MAX_PTYS {
            let id = ctty as u8;
            if open_slave(id).is_ok() {
                let fd = alloc_unified_fd();
                return Some(Ok(VfsDeviceNode::new_pty(
                    fd,
                    format!("/dev/pts/{}", id),
                    PtyEndpoint { id, is_master: false },
                    flags,
                )));
            }
        }
    }
    None
}

/// Reads from a PTY endpoint. Returns `Err(-11)` (`-EAGAIN`) when no data is immediately available.
pub fn read_endpoint(ep: PtyEndpoint, dst: &mut [u8]) -> Result<usize, i64> {
    if (ep.id as usize) >= MAX_PTYS {
        return Err(-9);
    }
    let mut tbl = PTY_TABLE.lock();
    let slot = &mut tbl[ep.id as usize];
    if !slot.allocated {
        return Err(-5); // -EIO
    }
    if ep.is_master {
        if !slot.ldisc.out_queue.is_empty() {
            return Ok(slot.ldisc.out_queue.pop_into(dst, false));
        }
        if slot.slave_refs == 0 && slot.slave_ever_opened {
            return Err(-5); // -EIO (all slaves closed)
        }
        Err(-11) // -EAGAIN
    } else if slot.ldisc.termios.is_canonical() {
        if !slot.ldisc.in_queue.is_empty() {
            return Ok(slot.ldisc.in_queue.pop_into(dst, true));
        }
        if slot.ldisc.eof_pending > 0 {
            slot.ldisc.eof_pending -= 1;
            return Ok(0);
        }
        if slot.master_refs == 0 {
            return Ok(0); // EOF when master closed
        }
        Err(-11) // -EAGAIN
    } else {
        let vmin = slot.ldisc.termios.c_cc[VMIN] as usize;
        let vtime = slot.ldisc.termios.c_cc[VTIME];
        if !slot.ldisc.in_queue.is_empty() {
            if vmin == 0 || slot.ldisc.in_queue.len() >= vmin.min(dst.len()) || slot.master_refs == 0 {
                return Ok(slot.ldisc.in_queue.pop_into(dst, false));
            }
            return Err(-11);
        }
        if slot.master_refs == 0 {
            return Ok(0);
        }
        if vmin == 0 && vtime == 0 {
            return Ok(0);
        }
        Err(-11)
    }
}

/// Writes to a PTY endpoint. Returns `(bytes_written, optional_signal, fg_pgrp)`.
pub fn write_endpoint(ep: PtyEndpoint, src: &[u8]) -> Result<(usize, Option<u8>, u64), i64> {
    if (ep.id as usize) >= MAX_PTYS {
        return Err(-9);
    }
    let mut tbl = PTY_TABLE.lock();
    let slot = &mut tbl[ep.id as usize];
    if !slot.allocated {
        return Err(-5); // -EIO
    }
    if ep.is_master {
        let (n, sig) = slot.ldisc.feed_from_master(src);
        let fg = slot.fg_pgrp;
        Ok((n, sig, fg))
    } else {
        if slot.master_refs == 0 {
            return Err(-5); // -EIO
        }
        let n = slot.ldisc.write_from_slave(src);
        if n == 0 && !src.is_empty() {
            return Err(-11); // -EAGAIN
        }
        Ok((n, None, 0))
    }
}

/// Returns Linux `poll`/`epoll` readiness bitmask for a PTY endpoint.
pub fn poll_mask(ep: PtyEndpoint) -> u32 {
    if (ep.id as usize) >= MAX_PTYS {
        return POLLHUP;
    }
    let tbl = PTY_TABLE.lock();
    let slot = &tbl[ep.id as usize];
    if !slot.allocated {
        return POLLHUP;
    }
    let mut ev = 0u32;
    if ep.is_master {
        if !slot.ldisc.out_queue.is_empty() {
            ev |= POLLIN;
        }
        if slot.slave_refs == 0 && slot.slave_ever_opened {
            ev |= POLLHUP;
        } else if slot.ldisc.in_queue.free_space() > 0 {
            ev |= POLLOUT;
        }
    } else {
        if slot.ldisc.slave_has_readable() {
            ev |= POLLIN;
        }
        if slot.master_refs == 0 {
            ev |= POLLHUP;
        } else if slot.ldisc.out_queue.free_space() > 0 {
            ev |= POLLOUT;
        }
    }
    ev
}

pub fn get_termios(id: u8) -> Result<Termios, i64> {
    let tbl = PTY_TABLE.lock();
    let slot = tbl.get(id as usize).ok_or(-9i64)?;
    if !slot.allocated { return Err(-5); }
    Ok(slot.ldisc.termios)
}

pub fn set_termios(id: u8, next: Termios, flush_in: bool) -> Result<(), i64> {
    let mut tbl = PTY_TABLE.lock();
    let slot = tbl.get_mut(id as usize).ok_or(-9i64)?;
    if !slot.allocated { return Err(-5); }
    slot.ldisc.on_termios_update(next, flush_in);
    Ok(())
}

pub fn get_winsize(id: u8) -> Result<Winsize, i64> {
    let tbl = PTY_TABLE.lock();
    let slot = tbl.get(id as usize).ok_or(-9i64)?;
    if !slot.allocated { return Err(-5); }
    Ok(slot.ldisc.winsize)
}

/// Updates PTY winsize; returns `Some(fg_pgrp)` if size changed and `SIGWINCH` should be sent.
pub fn set_winsize(id: u8, next: Winsize) -> Result<Option<u64>, i64> {
    let mut tbl = PTY_TABLE.lock();
    let slot = tbl.get_mut(id as usize).ok_or(-9i64)?;
    if !slot.allocated { return Err(-5); }
    let changed = slot.ldisc.winsize != next;
    slot.ldisc.winsize = next;
    if changed && slot.fg_pgrp > 0 {
        Ok(Some(slot.fg_pgrp))
    } else {
        Ok(None)
    }
}

pub fn set_lock(id: u8, locked: bool) -> Result<(), i64> {
    let mut tbl = PTY_TABLE.lock();
    let slot = tbl.get_mut(id as usize).ok_or(-9i64)?;
    if !slot.allocated { return Err(-5); }
    slot.locked = locked;
    Ok(())
}

pub fn get_pgrp(id: u8) -> Result<u64, i64> {
    let tbl = PTY_TABLE.lock();
    let slot = tbl.get(id as usize).ok_or(-9i64)?;
    if !slot.allocated { return Err(-5); }
    Ok(slot.fg_pgrp)
}

pub fn set_pgrp(id: u8, pgid: u64) -> Result<(), i64> {
    let mut tbl = PTY_TABLE.lock();
    let slot = tbl.get_mut(id as usize).ok_or(-9i64)?;
    if !slot.allocated { return Err(-5); }
    slot.fg_pgrp = pgid;
    Ok(())
}

pub fn set_ctty(id: u8, sid: u64, pgid: u64) -> Result<(), i64> {
    let mut tbl = PTY_TABLE.lock();
    let slot = tbl.get_mut(id as usize).ok_or(-9i64)?;
    if !slot.allocated { return Err(-5); }
    slot.session_id = sid;
    slot.fg_pgrp = pgid;
    Ok(())
}

pub fn fionread(ep: PtyEndpoint) -> Result<u32, i64> {
    let tbl = PTY_TABLE.lock();
    let slot = tbl.get(ep.id as usize).ok_or(-9i64)?;
    if !slot.allocated { return Err(-5); }
    let len = if ep.is_master {
        slot.ldisc.out_queue.len()
    } else {
        slot.ldisc.in_queue.len()
    };
    Ok(len as u32)
}

pub fn raw_vtime_ticks(id: u8) -> u64 {
    let tbl = PTY_TABLE.lock();
    let Some(slot) = tbl.get(id as usize) else { return 0; };
    if !slot.allocated || slot.ldisc.termios.is_canonical() {
        return 0;
    }
    (slot.ldisc.termios.c_cc[VTIME] as u64).saturating_mul(10)
}
