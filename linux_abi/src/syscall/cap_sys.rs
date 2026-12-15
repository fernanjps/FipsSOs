#![forbid(unsafe_code)]

//! Process capability handle syscalls (`SYS_FIPS_CAP = 501`) and lifecycle inheritance (`fork`/`exec`/`exit`).
//!
//! Clones `Arc<dyn KernelObject>` under `PROCESS_CAP_TABLES` and drops the `SpinLock` before
//! heap allocations or user-space copies (`L12-08`).

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use kernel_objects::{
    Channel, ChannelError, ChannelTransferError, HandleError, HandleId, HandleTable, KernelObject,
    MessagePacket, Rights, TransferredHandle, Vmo, VmoUsage, MAX_HANDLES_PER_PROCESS,
};
use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::sync::SpinLock;

pub const SYS_FIPS_CAP: u64 = 501;

pub const FIPS_CAP_CREATE_VMO: u64 = 1;
pub const FIPS_CAP_READ_VMO: u64 = 2;
pub const FIPS_CAP_WRITE_VMO: u64 = 3;
pub const FIPS_CAP_DUPLICATE: u64 = 4;
pub const FIPS_CAP_CHAN_CREATE: u64 = 5;
pub const FIPS_CAP_CHAN_SEND: u64 = 6;
pub const FIPS_CAP_CHAN_RECV: u64 = 7;
pub const FIPS_CAP_CLOSE: u64 = 8;
pub const FIPS_CAP_COUNT: u64 = 9;

pub(super) static PROCESS_CAP_TABLES: SpinLock<BTreeMap<u64, HandleTable>> =
    SpinLock::new(BTreeMap::new());

#[inline]
fn active_cap_owner() -> u64 {
    ostd::scheduler::slot_fd_owner(ostd::scheduler::active_slot())
}

pub(super) fn map_handle_err(err: HandleError) -> i64 {
    match err {
        HandleError::NotFound(_) => -9,             // -EBADF
        HandleError::AccessDenied { .. } => -13,    // -EACCES
        HandleError::WrongObjectType { .. } => -22, // -EINVAL
        HandleError::TableFull => -24,              // -EMFILE
    }
}

pub(super) fn map_channel_err(err: ChannelError) -> i64 {
    match err {
        ChannelError::PeerClosed => -32,        // -EPIPE
        ChannelError::PayloadTooLarge(_) => -90, // -EMSGSIZE
        ChannelError::TooManyHandles(_) => -24, // -EMFILE
        ChannelError::QuotaExceeded => -105,    // -ENOBUFS
        ChannelError::OutOfMemory => -12,       // -ENOMEM
        ChannelError::SelfTransferCycle => -40, // -ELOOP
        ChannelError::QueueFull => super::cap_ipc::channel_err_extra(err),
    }
}

/// Clones parent capability `HandleTable` into `child_slot` on `fork`/`clone`.
pub fn on_fork_slot(parent_owner: u64, child_slot: u64) {
    let mut map = PROCESS_CAP_TABLES.lock();
    let cloned = map
        .get(&parent_owner)
        .map(HandleTable::clone_for_fork)
        .unwrap_or_else(HandleTable::new);
    map.insert(child_slot, cloned);
}

/// Enforces `execve` capability confinement: purges old `VMO_MAPPINGS`, clones from `src_owner`
/// (if spawning a new child slot), and drops handles lacking `Rights::TRANSFER`.
pub fn on_exec_slot(src_owner: u64, dst_slot: u64) -> usize {
    super::cap_ipc::purge_owner_vmo_mappings(dst_slot);
    let mut map = PROCESS_CAP_TABLES.lock();
    if src_owner != dst_slot {
        let inherited = map
            .get(&src_owner)
            .map(HandleTable::clone_for_fork)
            .unwrap_or_else(HandleTable::new);
        map.insert(dst_slot, inherited);
    }
    map.get_mut(&dst_slot)
        .map(HandleTable::retain_for_exec)
        .unwrap_or(0)
}

/// Purges all capability handles and VMO mapping entries when attaching into a container (`L12-30`).
pub fn clear_slot_caps(slot: u64) {
    let owner = ostd::scheduler::slot_fd_owner(slot);
    super::cap_ipc::purge_owner_vmo_mappings(owner);
    let old = PROCESS_CAP_TABLES.lock().remove(&owner);
    drop(old);
}

/// Closes all capability handles belonging to exiting/reaped `owner_slot` and purges VMO map entries.
pub fn on_exit_slot(owner_slot: u64) -> usize {
    super::cap_ipc::purge_owner_vmo_mappings(owner_slot);
    let table = PROCESS_CAP_TABLES.lock().remove(&owner_slot);
    table.map_or(0, |tbl| tbl.len())
}

fn cap_create_vmo(owner: u64, size_bytes: usize, rights_raw: u64, tag_ptr: u64) -> i64 {
    if size_bytes == 0 || size_bytes > 4 * 1024 * 1024 {
        return -22; // -EINVAL
    }
    let aligned = size_bytes.div_ceil(4096) * 4096;
    let pages = aligned / 4096;
    if let Err(e) = crate::container::charge_extra_cgroup_pages(pages) {
        return e;
    }
    let mut tag = [0u8; 256];
    let copy_len = if tag_ptr != 0 {
        let n = size_bytes.min(256);
        if read_user_bytes(tag_ptr, &mut tag[..n]).is_err() {
            crate::container::uncharge_extra_cgroup_pages(pages);
            return -14; // -EFAULT
        }
        n
    } else {
        0
    };
    let vmo = match Vmo::new(aligned, VmoUsage::ProcessMemory) {
        Ok(v) => v,
        Err(_) => {
            crate::container::uncharge_extra_cgroup_pages(pages);
            return -12; // -ENOMEM
        }
    };
    if copy_len > 0 && vmo.write(0, &tag[..copy_len]).is_err() {
        crate::container::uncharge_extra_cgroup_pages(pages);
        return -22;
    }
    let rights = Rights::from_bits_truncate(rights_raw as u32);
    let mut map = PROCESS_CAP_TABLES.lock();
    let tbl = map.entry(owner).or_insert_with(HandleTable::new);
    match tbl.try_insert(vmo as Arc<dyn KernelObject>, rights) {
        Ok(hid) => hid.raw() as i64,
        Err(e) => {
            drop(map);
            crate::container::uncharge_extra_cgroup_pages(pages);
            map_handle_err(e)
        }
    }
}

fn cap_read_vmo(owner: u64, raw_id: u64, user_dst: u64, len: usize) -> i64 {
    if len == 0 {
        return 0;
    }
    if len > 65536 {
        return -22;
    }
    let vmo_obj = {
        let map = PROCESS_CAP_TABLES.lock();
        let Some(tbl) = map.get(&owner) else {
            return -9; // -EBADF
        };
        let entry = match tbl.get(HandleId::from_raw(raw_id as u32), Rights::READ) {
            Ok(e) => e,
            Err(e) => return map_handle_err(e),
        };
        if let Err(e) = entry.as_vmo() {
            return map_handle_err(e);
        }
        Arc::clone(entry.object())
    };
    let Some(vmo) = vmo_obj.as_vmo() else {
        return -22;
    };
    let max_len = len.min(vmo.size_bytes());
    let mut kbuf = Vec::new();
    if kbuf.try_reserve_exact(max_len).is_err() {
        return -12;
    }
    kbuf.resize(max_len, 0);
    if vmo.read(0, &mut kbuf).is_err() {
        return -22;
    }
    if write_user_bytes(user_dst, &kbuf).is_err() {
        return -14; // -EFAULT
    }
    max_len as i64
}

fn cap_write_vmo(owner: u64, raw_id: u64, user_src: u64, len: usize) -> i64 {
    if len == 0 {
        return 0;
    }
    if len > 65536 {
        return -22;
    }
    let vmo_obj = {
        let map = PROCESS_CAP_TABLES.lock();
        let Some(tbl) = map.get(&owner) else {
            return -9; // -EBADF
        };
        let entry = match tbl.get(HandleId::from_raw(raw_id as u32), Rights::WRITE) {
            Ok(e) => e,
            Err(e) => return map_handle_err(e),
        };
        if let Err(e) = entry.as_vmo() {
            return map_handle_err(e);
        }
        Arc::clone(entry.object())
    };
    let Some(vmo) = vmo_obj.as_vmo() else {
        return -22;
    };
    if len > vmo.size_bytes() {
        return -28; // -ENOSPC
    }
    let mut kbuf = Vec::new();
    if kbuf.try_reserve_exact(len).is_err() {
        return -12;
    }
    kbuf.resize(len, 0);
    if read_user_bytes(user_src, &mut kbuf).is_err() {
        return -14; // -EFAULT
    }
    if vmo.write(0, &kbuf).is_err() {
        return -22;
    }
    len as i64
}

fn cap_chan_create(owner: u64, out_pair_ptr: u64) -> i64 {
    let (ch_a, ch_b) = Channel::create_pair();
    let base_rights = Rights::READ | Rights::WRITE | Rights::TRANSFER | Rights::DUPLICATE;
    let (ha, hb) = {
        let mut map = PROCESS_CAP_TABLES.lock();
        let tbl = map.entry(owner).or_insert_with(HandleTable::new);
        let ha = match tbl.try_insert(ch_a as Arc<dyn KernelObject>, base_rights) {
            Ok(h) => h.raw(),
            Err(e) => return map_handle_err(e),
        };
        let hb = match tbl.try_insert(ch_b as Arc<dyn KernelObject>, base_rights) {
            Ok(h) => h.raw(),
            Err(e) => {
                let _ = tbl.remove(HandleId::from_raw(ha));
                return map_handle_err(e);
            }
        };
        (ha, hb)
    };
    let mut pair_bytes = [0u8; 8];
    pair_bytes[0..4].copy_from_slice(&ha.to_le_bytes());
    pair_bytes[4..8].copy_from_slice(&hb.to_le_bytes());
    if write_user_bytes(out_pair_ptr, &pair_bytes).is_err() {
        let mut map = PROCESS_CAP_TABLES.lock();
        if let Some(tbl) = map.get_mut(&owner) {
            let _ = tbl.remove(HandleId::from_raw(ha));
            let _ = tbl.remove(HandleId::from_raw(hb));
        }
        return -14;
    }
    0
}

fn cap_chan_send(owner: u64, ch_raw: u64, xfer_raw: u64, atten_raw: u64, has_gui: bool) -> i64 {
    let ch_id = HandleId::from_raw(ch_raw as u32);
    let xfer_id = HandleId::from_raw(xfer_raw as u32);
    let mut map = PROCESS_CAP_TABLES.lock();
    let tbl = map.entry(owner).or_insert_with(HandleTable::new);
    let ch_obj = {
        let entry = match tbl.get(ch_id, Rights::WRITE) {
            Ok(e) => e,
            Err(e) => return map_handle_err(e),
        };
        if entry.as_channel().is_err() {
            return -22;
        }
        Arc::clone(entry.object())
    };
    let Some(ch) = ch_obj.as_channel() else {
        return -22;
    };
    if ch.requires_gui() && !has_gui {
        return -13;
    }
    let attenuated = if atten_raw == u64::MAX {
        None
    } else {
        Some(Rights::from_bits_truncate(atten_raw as u32))
    };
    match ch.send_transferred(tbl, Vec::new(), &[(xfer_id, attenuated)]) {
        Ok(()) => 0,
        Err(ChannelTransferError::Handle(e)) => map_handle_err(e),
        Err(ChannelTransferError::Channel(e)) => map_channel_err(e),
    }
}

fn cap_chan_recv(owner: u64, ch_raw: u64, out_handle_ptr: u64, has_gui: bool) -> i64 {
    if ostd::mm::validate_user_buffer(out_handle_ptr, 4, true).is_err() {
        return -14;
    }
    let ch_obj = {
        let map = PROCESS_CAP_TABLES.lock();
        let Some(tbl) = map.get(&owner) else {
            return -9;
        };
        let entry = match tbl.get(HandleId::from_raw(ch_raw as u32), Rights::READ) {
            Ok(e) => e,
            Err(e) => return map_handle_err(e),
        };
        if entry.as_channel().is_err() {
            return -22;
        }
        Arc::clone(entry.object())
    };
    let Some(ch) = ch_obj.as_channel() else {
        return -22;
    };
    if ch.requires_gui() && !has_gui {
        return -13;
    }
    let pkt = match ch.try_pop_packet_checked(usize::MAX, MAX_HANDLES_PER_PROCESS) {
        Ok(Some(p)) => p,
        Ok(None) => return -11, // -EAGAIN
        Err(e) => return map_channel_err(e),
    };
    let pkt_data = pkt.data;
    let first_handle = if !pkt.transferred.is_empty() {
        let mut map = PROCESS_CAP_TABLES.lock();
        let tbl = map.entry(owner).or_insert_with(HandleTable::new);
        if tbl.len().saturating_add(1) > MAX_HANDLES_PER_PROCESS {
            drop(map);
            ch.push_front_rollback(MessagePacket::with_transferred(pkt_data, pkt.transferred));
            return -24;
        }
        let mut iter = pkt.transferred.into_iter();
        let first = iter.next().unwrap();
        match tbl.try_install_transferred(first) {
            Ok(hid) => Some(hid),
            Err(_) => {
                drop(map);
                return -24;
            }
        }
    } else {
        None
    };
    let new_raw = first_handle.map_or(0, |h| h.raw());
    if write_user_bytes(out_handle_ptr, &new_raw.to_le_bytes()).is_err() {
        let mut restored = Vec::new();
        if let Some(h) = first_handle {
            let mut map = PROCESS_CAP_TABLES.lock();
            if let Some(tbl) = map.get_mut(&owner) {
                if let Ok(ent) = tbl.remove(h) {
                    restored.push(TransferredHandle {
                        object: Arc::clone(ent.object()),
                        rights: ent.rights(),
                    });
                }
            }
        }
        ch.push_front_rollback(MessagePacket::with_transferred(pkt_data, restored));
        return -14;
    }
    new_raw as i64
}

/// FipSOs capability authority syscall (`SYS_FIPS_CAP = 501`).
pub fn sys_fips_cap(cmd: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64, _arg5: u64) -> i64 {
    if matches!(cmd, FIPS_CAP_CHAN_SEND | FIPS_CAP_CHAN_RECV | 13..=17) {
        super::fs::reclaim_dead_process_fds();
    }
    let owner = active_cap_owner();
    if cmd >= 10 {
        return super::cap_ipc::dispatch_cap_ipc(owner, cmd, arg1, arg2, arg3, arg4);
    }
    let has_gui = matches!(cmd, FIPS_CAP_CHAN_SEND | FIPS_CAP_CHAN_RECV)
        && super::sandbox::check_gui_sandbox().is_ok();
    match cmd {
        FIPS_CAP_CREATE_VMO => cap_create_vmo(owner, arg1 as usize, arg2, arg3),
        FIPS_CAP_READ_VMO => cap_read_vmo(owner, arg1, arg2, arg3 as usize),
        FIPS_CAP_WRITE_VMO => cap_write_vmo(owner, arg1, arg2, arg3 as usize),
        FIPS_CAP_DUPLICATE => {
            let mut map = PROCESS_CAP_TABLES.lock();
            let tbl = map.entry(owner).or_insert_with(HandleTable::new);
            let hid = HandleId::from_raw(arg1 as u32);
            let new_rights = Rights::from_bits_truncate(arg2 as u32);
            match tbl.duplicate(hid, new_rights) {
                Ok(new_id) => new_id.raw() as i64,
                Err(e) => map_handle_err(e),
            }
        }
        FIPS_CAP_CHAN_CREATE => cap_chan_create(owner, arg1),
        FIPS_CAP_CHAN_SEND => cap_chan_send(owner, arg1, arg2, arg3, has_gui),
        FIPS_CAP_CHAN_RECV => cap_chan_recv(owner, arg1, arg2, has_gui),
        FIPS_CAP_CLOSE => {
            let mut map = PROCESS_CAP_TABLES.lock();
            let tbl = map.entry(owner).or_insert_with(HandleTable::new);
            let hid = HandleId::from_raw(arg1 as u32);
            match tbl.remove(hid) {
                Ok(_) => 0,
                Err(e) => map_handle_err(e),
            }
        }
        FIPS_CAP_COUNT => PROCESS_CAP_TABLES.lock().get(&owner).map_or(0, |t| t.len()) as i64,
        _ => -22, // -EINVAL
    }
}
