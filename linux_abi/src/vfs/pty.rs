#![forbid(unsafe_code)]

//! Bounded SMP-Safe PTY Subsystem (`/dev/ptmx` + `/dev/pts/0..15`).
//!
//! All PTY slots live in a fixed static table (zero heap allocations on open/close),
//! ensuring deterministic `UsedFr delta = +0 frames` across full PTY lifecycles.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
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
    generation: u64,
}

struct PtySlot {
    allocated: bool,
    owner_container_id: u32,
    generation: u64,
    last_input: u64,
    hangup: Option<(u64, u64)>,
    locked: bool,
    master_refs: u32,
    slave_refs: u32,
    slave_ever_opened: bool,
    session_id: u64,
    fg_pgrp: u64,
    ldisc: LineDiscipline,
    master_rx_epoch: AtomicU64,
    slave_rx_epoch: AtomicU64,
    master_tx_epoch: AtomicU64,
    slave_tx_epoch: AtomicU64,
}

impl PtySlot {
    const fn empty() -> Self {
        Self {
            allocated: false,
            owner_container_id: 0,
            generation: 0,
            last_input: 0,
            hangup: None,
            locked: true,
            master_refs: 0,
            slave_refs: 0,
            slave_ever_opened: false,
            session_id: 0,
            fg_pgrp: 0,
            ldisc: LineDiscipline::new(),
            master_rx_epoch: AtomicU64::new(0),
            slave_rx_epoch: AtomicU64::new(0),
            master_tx_epoch: AtomicU64::new(0),
            slave_tx_epoch: AtomicU64::new(0),
        }
    }

    fn reset(&mut self) {
        self.allocated = false;
        self.owner_container_id = 0;
        self.locked = true;
        self.master_refs = 0;
        self.slave_refs = 0;
        self.slave_ever_opened = false;
        self.session_id = 0;
        self.fg_pgrp = 0;
        self.ldisc.reset();
        self.master_rx_epoch.store(0, Ordering::Relaxed);
        self.slave_rx_epoch.store(0, Ordering::Relaxed);
        self.master_tx_epoch.store(0, Ordering::Relaxed);
        self.slave_tx_epoch.store(0, Ordering::Relaxed);
    }
}

static HANGUP_PENDING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

static PTY_TABLE: SpinLock<[PtySlot; MAX_PTYS]> =
    SpinLock::new([const { PtySlot::empty() }; MAX_PTYS]);

/// Strips container chroot prefixes (`/mnt/ext2/containers/<name>` or `/containers/<name>`)
/// to inspect whether a resolved path targets `/dev/ptmx`, `/dev/pts`, or `/dev/pts/<N>`.
fn strip_container_prefix(path: &str) -> String {
    let root = super::get_process_root(ostd::scheduler::active_slot());
    if !root.is_empty() && root != "/" {
        if let Some(rel) = path.strip_prefix(root.as_str()) {
            return if rel.is_empty() { String::from("/") } else { String::from(rel) };
        }
    }
    let rest = path
        .strip_prefix("/mnt/ext2/containers/")
        .or_else(|| path.strip_prefix("/containers/"));
    if let Some(after) = rest {
        if let Some(slash) = after.find('/') {
            return String::from(&after[slash..]);
        }
    }
    String::from(path)
}

pub fn is_ptmx_path(path: &str) -> bool {
    is_virtual_dev(path, PATH_DEV_PTMX)
}

pub fn is_pts_dir_path(path: &str) -> bool {
    is_virtual_dev(path, PATH_DEV_PTS)
}

/// Parses `/dev/pts/<N>` (host or container-confined) returning `Some(id)` when `0 <= N < MAX_PTYS`.
pub fn parse_pts_index(path: &str) -> Option<u8> {
    let stripped = strip_container_prefix(path);
    let tail = stripped.strip_prefix("/dev/pts/")?;
    if tail.is_empty() || !tail.bytes().all(|b| b.is_ascii_digit()) || (tail.len() > 1 && tail.starts_with('0')) {
        return None;
    }
    let idx: usize = tail.parse().ok()?;
    if idx < MAX_PTYS { Some(idx as u8) } else { None }
}

pub fn is_active_pts_path(path: &str) -> bool {
    let Some(id) = parse_pts_index(path) else {
        return false;
    };
    let caller_cid = super::get_process_container_id(ostd::scheduler::active_slot());
    let tbl = PTY_TABLE.lock();
    let slot = &tbl[id as usize];
    slot.allocated && slot.owner_container_id == caller_cid
}

pub fn active_pts_names() -> Vec<String> {
    let caller_cid = super::get_process_container_id(ostd::scheduler::active_slot());
    let tbl = PTY_TABLE.lock();
    let mut out = Vec::new();
    for (idx, slot) in tbl.iter().enumerate() {
        if slot.allocated && slot.owner_container_id == caller_cid {
            out.push(format!("{}", idx));
        }
    }
    out
}

/// Allocates a new PTY slot (locked by default) tagged with the active `container_id` (`L12-20`).
fn alloc_master() -> Result<PtyEndpoint, i64> {
    let owner_cid = super::get_process_container_id(ostd::scheduler::active_slot());
    let mut tbl = PTY_TABLE.lock();
    for (idx, slot) in tbl.iter_mut().enumerate() {
        if !slot.allocated && slot.hangup.is_none() {
            slot.reset();
            slot.generation += 1;
            slot.allocated = true;
            slot.owner_container_id = owner_cid;
            slot.locked = true;
            slot.master_refs = 1;
            return Ok(PtyEndpoint { id: idx as u8, is_master: true, generation: slot.generation });
        }
    }
    Err(-28) // -ENOSPC
}

/// Opens slave endpoint `/dev/pts/<id>` if allocated, unlocked, and owned by the caller's container.
fn open_slave(slot: &mut PtySlot, id: u8, caller_cid: u32) -> Result<PtyEndpoint, i64> {
    if !slot.allocated { return Err(-5); }
    if slot.owner_container_id != caller_cid {
        return Err(-13); // -EACCES: cross-container / host PTY access denied (L12-20)
    }
    open_controlling_slave(slot, id)
}

/// Opens the slave endpoint of a PTY already bound to the caller's own controlling session (`sid`).
fn open_controlling_slave(slot: &mut PtySlot, id: u8) -> Result<PtyEndpoint, i64> {
    if !slot.allocated { return Err(-5); }
    if slot.locked {
        return Err(-5); // -EIO (locked until TIOCSPTLCK(0))
    }
    if slot.master_refs == 0 {
        return Err(-5); // -EIO (master already closed)
    }
    slot.slave_refs = slot.slave_refs.saturating_add(1);
    slot.slave_ever_opened = true;
    Ok(PtyEndpoint { id, is_master: false, generation: slot.generation })
}

/// Increments endpoint refcount on `dup`/`dup2`/`dup3`/`fcntl(F_DUPFD)`/`fork`.
pub fn inc_ref(ep: PtyEndpoint) {
    if (ep.id as usize) >= MAX_PTYS {
        return;
    }
    let mut tbl = PTY_TABLE.lock();
    let slot = &mut tbl[ep.id as usize];
    if !slot.allocated || slot.generation != ep.generation {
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
    if !slot.allocated || slot.generation != ep.generation {
        return;
    }
    if ep.is_master {
        slot.master_refs -= 1;
        if slot.master_refs == 0 {
            slot.slave_rx_epoch.fetch_add(1, Ordering::Release);
            slot.slave_tx_epoch.fetch_add(1, Ordering::Release);
            if slot.fg_pgrp != 0 {
                slot.hangup = Some((slot.session_id, slot.fg_pgrp));
                HANGUP_PENDING.store(true, core::sync::atomic::Ordering::Release);
            }
            slot.session_id = 0;
            slot.fg_pgrp = 0;
        }
    } else {
        slot.slave_refs -= 1;
        if slot.slave_refs == 0 {
            slot.master_rx_epoch.fetch_add(1, Ordering::Release);
            slot.master_tx_epoch.fetch_add(1, Ordering::Release);
        }
    }
    if slot.master_refs == 0 && slot.slave_refs == 0 {
        slot.reset();
    }
}

/// Drain captured groups after descriptor and scheduler teardown have released their locks.
pub fn deliver_hangups() {
    if !HANGUP_PENDING.swap(false, core::sync::atomic::Ordering::AcqRel) { return; }
    let pending: [Option<(u64, u64)>; MAX_PTYS] = {
        let mut table = PTY_TABLE.lock();
        core::array::from_fn(|i| table[i].hangup.take())
    };
    for (sid, pgid) in pending.into_iter().flatten() {
        let _ = ostd::scheduler::send_signal_pgrp(sid, pgid, 1);
    }
}

pub fn detach_session(sid: u64) {
    if sid == 0 { return; }
    for slot in PTY_TABLE.lock().iter_mut().filter(|s| s.session_id == sid) {
        if slot.fg_pgrp != 0 {
            slot.hangup = Some((sid, slot.fg_pgrp));
            HANGUP_PENDING.store(true, core::sync::atomic::Ordering::Release);
        }
        slot.session_id = 0;
        slot.fg_pgrp = 0;
    }
}

/// Attempts to open `/dev/ptmx`, `/dev/pts/<N>`, or controlling `/dev/tty` as a process-local PTY node.
pub fn try_open_pty_node(path: &str, flags: u64) -> Option<Result<VfsDeviceNode, i64>> {
    let caller_cid = super::get_process_container_id(ostd::scheduler::active_slot());
    let endpoint = if is_ptmx_path(path) {
        alloc_master()
    } else if strip_container_prefix(path).starts_with("/dev/pts/") {
        let Some(id) = parse_pts_index(path) else { return Some(Err(-5)); };
        open_slave(&mut PTY_TABLE.lock()[id as usize], id, caller_cid)
    } else if super::ext2_io::is_virtual_dev(path, super::devfs_sysfs::PATH_DEV_TTY) {
        let sid = ostd::scheduler::get_active_sid();
        let mut table = PTY_TABLE.lock();
        let Some((id, slot)) = table
            .iter_mut()
            .enumerate()
            .find(|(_, s)| s.allocated && sid != 0 && s.session_id == sid)
        else {
            return Some(Err(-6)); // ENXIO, no controlling terminal
        };
        open_controlling_slave(slot, id as u8)
    } else {
        return None;
    };
    Some(endpoint.map(|ep| {
        let name = if ep.is_master { String::from(PATH_DEV_PTMX) } else { format!("/dev/pts/{}", ep.id) };
        VfsDeviceNode::new_pty(alloc_unified_fd(), name, ep, flags)
    }))
}

/// Reads from a PTY endpoint. Returns `Err(-11)` (`-EAGAIN`) when no data is immediately available.
pub fn read_endpoint(ep: PtyEndpoint, dst: &mut [u8], nonblock: bool, start: u64) -> Result<usize, i64> {
    if (ep.id as usize) >= MAX_PTYS {
        return Err(-9);
    }
    let mut tbl = PTY_TABLE.lock();
    let slot = &mut tbl[ep.id as usize];
    if !slot.allocated || slot.generation != ep.generation {
        return Err(-5); // -EIO
    }
    if ep.is_master {
        if !slot.ldisc.out_queue.is_empty() {
            let n = slot.ldisc.out_queue.pop_into(dst, false);
            if n > 0 {
                slot.slave_tx_epoch.fetch_add(1, Ordering::Release);
            }
            return Ok(n);
        }
        if slot.slave_refs == 0 && slot.slave_ever_opened {
            return Err(-5); // -EIO (all slaves closed)
        }
        Err(-11) // -EAGAIN
    } else if slot.ldisc.termios.is_canonical() {
        if !slot.ldisc.in_queue.is_empty() {
            let n = slot.ldisc.in_queue.pop_into(dst, true);
            if n > 0 {
                slot.master_tx_epoch.fetch_add(1, Ordering::Release);
            }
            return Ok(n);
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
        let available = slot.ldisc.in_queue.len();
        if nonblock && available == 0 && slot.master_refs != 0 { return Err(-11); }
        let timer_active = vtime != 0 && (vmin == 0 || available > 0);
        let since = if vmin == 0 { start } else { start.max(slot.last_input) };
        let expired = timer_active && ostd::arch::idt::timer_ticks().saturating_sub(since) >= u64::from(vtime) * 10;
        if expired || slot.master_refs == 0 || (vmin == 0 && vtime == 0)
            || (available > 0 && (nonblock || available >= vmin.min(dst.len()))) {
            let n = slot.ldisc.in_queue.pop_into(dst, false);
            if n > 0 {
                slot.master_tx_epoch.fetch_add(1, Ordering::Release);
            }
            return Ok(n);
        }
        Err(-11)
    }
}

/// Writes to a PTY endpoint. Returns `(bytes_written, optional_signal, fg_pgrp)`.
pub fn write_endpoint(ep: PtyEndpoint, src: &[u8]) -> Result<(usize, Option<u8>, (u64, u64)), i64> {
    if (ep.id as usize) >= MAX_PTYS {
        return Err(-9);
    }
    let mut tbl = PTY_TABLE.lock();
    let slot = &mut tbl[ep.id as usize];
    if !slot.allocated || slot.generation != ep.generation {
        return Err(-5); // -EIO
    }
    if ep.is_master {
        if slot.slave_refs == 0 && slot.slave_ever_opened { return Err(-5); }
        let (n, sig) = slot.ldisc.feed_from_master(src);
        if n == 0 && !src.is_empty() { return Err(-11); }
        if n > 0 {
            slot.last_input = ostd::arch::idt::timer_ticks();
            slot.slave_rx_epoch.fetch_add(1, Ordering::Release);
            if !slot.ldisc.out_queue.is_empty() {
                slot.master_rx_epoch.fetch_add(1, Ordering::Release);
            }
        }
        let fg = (slot.session_id, slot.fg_pgrp);
        Ok((n, sig, fg))
    } else {
        if slot.master_refs == 0 {
            return Err(-5); // -EIO
        }
        let n = slot.ldisc.write_from_slave(src);
        if n == 0 && !src.is_empty() {
            return Err(-11); // -EAGAIN
        }
        if n > 0 {
            slot.master_rx_epoch.fetch_add(1, Ordering::Release);
        }
        Ok((n, None, (0, 0)))
    }
}

/// Returns `(POLL_MASK, [rx_epoch, tx_epoch])` for a PTY endpoint.
pub fn poll_readiness(ep: PtyEndpoint) -> (u32, [u64; 2]) {
    if (ep.id as usize) >= MAX_PTYS {
        return (POLLHUP, [0, 0]);
    }
    let tbl = PTY_TABLE.lock();
    let slot = &tbl[ep.id as usize];
    if !slot.allocated || slot.generation != ep.generation {
        return (POLLHUP, [0, 0]);
    }
    let mut ev = 0u32;
    let epochs = if ep.is_master {
        if !slot.ldisc.out_queue.is_empty() {
            ev |= POLLIN;
        }
        if slot.slave_refs == 0 && slot.slave_ever_opened {
            ev |= POLLHUP;
        } else if slot.ldisc.in_queue.free_space() > 0 {
            ev |= POLLOUT;
        }
        [
            slot.master_rx_epoch.load(Ordering::Acquire),
            slot.master_tx_epoch.load(Ordering::Acquire),
        ]
    } else {
        if slot.ldisc.slave_has_readable() || (slot.master_refs == 0 && !slot.ldisc.in_queue.is_empty()) {
            ev |= POLLIN;
        }
        if slot.master_refs == 0 {
            ev |= POLLHUP;
        } else if slot.ldisc.out_queue.free_space() > 0 {
            ev |= POLLOUT;
        }
        [
            slot.slave_rx_epoch.load(Ordering::Acquire),
            slot.slave_tx_epoch.load(Ordering::Acquire),
        ]
    };
    (ev, epochs)
}

/// Returns Linux `poll`/`epoll` readiness bitmask for a PTY endpoint.
pub fn poll_mask(ep: PtyEndpoint) -> u32 {
    poll_readiness(ep).0
}

pub fn get_termios(ep: PtyEndpoint) -> Result<Termios, i64> {
    let tbl = PTY_TABLE.lock();
    let slot = tbl.get(ep.id as usize).ok_or(-9i64)?;
    if !slot.allocated || slot.generation != ep.generation { return Err(-5); }
    Ok(slot.ldisc.termios)
}

pub fn set_termios(ep: PtyEndpoint, next: Termios, flush_in: bool) -> Result<(), i64> {
    let mut tbl = PTY_TABLE.lock();
    let slot = tbl.get_mut(ep.id as usize).ok_or(-9i64)?;
    if !slot.allocated || slot.generation != ep.generation { return Err(-5); }
    slot.ldisc.on_termios_update(next, flush_in);
    Ok(())
}

pub fn get_winsize(ep: PtyEndpoint) -> Result<Winsize, i64> {
    let tbl = PTY_TABLE.lock();
    let slot = tbl.get(ep.id as usize).ok_or(-9i64)?;
    if !slot.allocated || slot.generation != ep.generation { return Err(-5); }
    Ok(slot.ldisc.winsize)
}

/// Updates PTY winsize; returns `Some(fg_pgrp)` if size changed and `SIGWINCH` should be sent.
pub fn set_winsize(ep: PtyEndpoint, next: Winsize) -> Result<Option<(u64, u64)>, i64> {
    let mut tbl = PTY_TABLE.lock();
    let slot = tbl.get_mut(ep.id as usize).ok_or(-9i64)?;
    if !slot.allocated || slot.generation != ep.generation { return Err(-5); }
    let changed = slot.ldisc.winsize != next;
    slot.ldisc.winsize = next;
    if changed && slot.fg_pgrp > 0 {
        Ok(Some((slot.session_id, slot.fg_pgrp)))
    } else {
        Ok(None)
    }
}

pub fn set_lock(ep: PtyEndpoint, locked: bool) -> Result<(), i64> {
    let mut tbl = PTY_TABLE.lock();
    let slot = tbl.get_mut(ep.id as usize).ok_or(-9i64)?;
    if !slot.allocated || slot.generation != ep.generation { return Err(-5); }
    slot.locked = locked;
    Ok(())
}

pub fn get_pgrp(ep: PtyEndpoint) -> Result<u64, i64> {
    let tbl = PTY_TABLE.lock();
    let slot = tbl.get(ep.id as usize).ok_or(-9i64)?;
    if !slot.allocated || slot.generation != ep.generation { return Err(-5); }
    Ok(slot.fg_pgrp)
}

pub fn set_pgrp(ep: PtyEndpoint, sid: u64, pgid: u64) -> Result<(), i64> {
    let mut tbl = PTY_TABLE.lock();
    let slot = tbl.get_mut(ep.id as usize).ok_or(-9i64)?;
    if !slot.allocated || slot.generation != ep.generation { return Err(-5); }
    if slot.session_id != sid || sid == 0 { return Err(-25); }
    slot.fg_pgrp = pgid;
    Ok(())
}

pub fn set_ctty(ep: PtyEndpoint, sid: u64, pgid: u64) -> Result<(), i64> {
    let mut tbl = PTY_TABLE.lock();
    if tbl.iter().enumerate().any(|(i,s)| i != ep.id as usize && s.session_id == sid) { return Err(-1); }
    let slot = tbl.get_mut(ep.id as usize).ok_or(-9i64)?;
    if !slot.allocated || slot.generation != ep.generation { return Err(-5); }
    if slot.hangup.is_some() || slot.master_refs == 0 || (slot.session_id != 0 && slot.session_id != sid) { return Err(-1); }
    slot.session_id = sid;
    slot.fg_pgrp = pgid;
    Ok(())
}

pub fn fionread(ep: PtyEndpoint) -> Result<u32, i64> {
    let tbl = PTY_TABLE.lock();
    let slot = tbl.get(ep.id as usize).ok_or(-9i64)?;
    if !slot.allocated || slot.generation != ep.generation { return Err(-5); }
    let len = if ep.is_master {
        slot.ldisc.out_queue.len()
    } else {
        slot.ldisc.in_queue.len()
    };
    Ok(len as u32)
}
