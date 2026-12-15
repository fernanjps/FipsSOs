#![forbid(unsafe_code)]

//! Process capability handle syscalls (`SYS_FIPS_CAP = 501`) and lifecycle inheritance (`fork`/`exec`/`exit`).
//!
//! User copies and VMO allocations run outside the per-owner handle lock.

use alloc::sync::Arc;
use alloc::vec::Vec;
use kernel_objects::{
    Channel, ChannelError, ChannelTransferError, HandleError, HandleId, HandleTable, KernelObject,
    Rights, TransferredHandle, Vmo, VmoUsage,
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

// Fixed scheduler slots avoid allocating or cloning tables under a global map lock.
static TABLES: [SpinLock<HandleTable>; ostd::scheduler::MAX_PROCESS_SLOTS] =
    [const { SpinLock::new(HandleTable::new()) }; ostd::scheduler::MAX_PROCESS_SLOTS];

pub(super) fn table(owner: u64) -> &'static SpinLock<HandleTable> {
    &TABLES[owner as usize]
}

pub(super) fn deliver_handles(
    owner: u64,
    handles: &[TransferredHandle],
    copyout: impl FnOnce(&[HandleId]) -> Result<i64, i64>,
) -> Result<i64, i64> {
    let mut ids = [HandleId::null(); 4];
    if handles.len() > ids.len() { return Err(-90); }
    let ids = &mut ids[..handles.len()];
    {
        let mut tbl = table(owner).lock();
        for (i, th) in handles.iter().enumerate() {
            match tbl.stage(th.clone()) {
                Ok(id) => ids[i] = id,
                Err(e) => {
                    tbl.finish_staged(&ids[..i], false);
                    return Err(map_handle_err(e));
                }
            }
        }
    }
    let result = copyout(ids);
    table(owner).lock().finish_staged(ids, result.is_ok());
    result
}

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
    let cloned = table(parent_owner).lock().clone_for_fork();
    let old = core::mem::replace(&mut *table(child_slot).lock(), cloned);
    drop(old);
}

/// Enforces `execve` capability confinement: purges old `VMO_MAPPINGS`, clones from `src_owner`
/// (if spawning a new child slot), and drops handles lacking `Rights::TRANSFER`.
pub fn on_exec_slot(src_owner: u64, dst_slot: u64) -> usize {
    super::cap_ipc::purge_owner_vmo_mappings(dst_slot);
    if src_owner != dst_slot {
        on_fork_slot(src_owner, dst_slot);
    }
    table(dst_slot).lock().retain_for_exec()
}

/// Purges all capability handles and VMO mapping entries when attaching into a container (`L12-30`).
pub fn clear_slot_caps(slot: u64) {
    let owner = ostd::scheduler::slot_fd_owner(slot);
    on_exit_slot(owner);
}

/// Closes all capability handles belonging to exiting/reaped `owner_slot` and purges VMO map entries.
pub fn on_exit_slot(owner_slot: u64) -> usize {
    super::cap_ipc::purge_owner_vmo_mappings(owner_slot);
    let old = core::mem::take(&mut *table(owner_slot).lock());
    old.len()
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
    crate::container::record_vmo_charge(&vmo, 0);
    let rights = Rights::from_bits_truncate(rights_raw as u32);
    let mut tbl = table(owner).lock();
    match tbl.try_insert(vmo as Arc<dyn KernelObject>, rights) {
        Ok(hid) => hid.raw() as i64,
        Err(e) => map_handle_err(e),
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
        let tbl = table(owner).lock();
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
        let tbl = table(owner).lock();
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
    let pair = [
        TransferredHandle { object: ch_a, rights: base_rights },
        TransferredHandle { object: ch_b, rights: base_rights },
    ];
    deliver_handles(owner, &pair, |ids| {
        let mut bytes = [0; 8];
        bytes[..4].copy_from_slice(&ids[0].raw().to_le_bytes());
        bytes[4..].copy_from_slice(&ids[1].raw().to_le_bytes());
        write_user_bytes(out_pair_ptr, &bytes).map_err(|_| -14i64)?;
        Ok(0)
    }).unwrap_or_else(|e| e)
}

fn cap_chan_send(owner: u64, ch_raw: u64, xfer_raw: u64, atten_raw: u64, has_gui: bool) -> i64 {
    let ch_id = HandleId::from_raw(ch_raw as u32);
    let right = (atten_raw != u64::MAX).then(|| Rights::from_bits_truncate(atten_raw as u32));
    send_packet(owner, ch_id, has_gui, Vec::new(), &[(HandleId::from_raw(xfer_raw as u32), right)])
}

pub(super) fn send_packet(
    owner: u64,
    ch_id: HandleId,
    has_gui: bool,
    data: Vec<u8>,
    specs: &[(HandleId, Option<Rights>)],
) -> i64 {
    let mut transferred = Vec::new();
    if transferred.try_reserve_exact(specs.len()).is_err() { return -12; }
    let mut tbl = table(owner).lock();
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
    if let Err(err) = ch.stage_transfer(&mut tbl, specs, &mut transferred) {
        return match err {
            ChannelTransferError::Handle(e) => map_handle_err(e),
            ChannelTransferError::Channel(e) => map_channel_err(e),
        };
    }
    drop(tbl);
    let result = ch.write_msg(kernel_objects::MessagePacket::with_transferred(data, transferred));
    if !specs.is_empty() {
        table(owner).lock().finish_outgoing(specs, result.is_ok());
    }
    result.map(|_| 0).unwrap_or_else(map_channel_err)
}

fn cap_chan_recv(owner: u64, ch_raw: u64, out_handle_ptr: u64, has_gui: bool) -> i64 {
    if ostd::mm::validate_user_buffer(out_handle_ptr, 4, true).is_err() {
        return -14;
    }
    let ch_obj = {
        let tbl = table(owner).lock();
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
    match ch.receive_with(0, 1, |pkt| {
        deliver_handles(owner, &pkt.transferred, |ids| {
            let raw = ids.first().map_or(0, |id| id.raw());
            write_user_bytes(out_handle_ptr, &raw.to_le_bytes()).map_err(|_| -14i64)?;
            Ok(raw as i64)
        })
    }) {
        Ok(Some(result)) => result.unwrap_or_else(|e| e),
        Ok(None) => -11,
        Err(ChannelError::TooManyHandles(_)) => -90,
        Err(e) => map_channel_err(e),
    }
}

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
            let mut tbl = table(owner).lock();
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
            let mut tbl = table(owner).lock();
            let hid = HandleId::from_raw(arg1 as u32);
            match tbl.remove(hid) {
                Ok(_) => 0,
                Err(e) => map_handle_err(e),
            }
        }
        FIPS_CAP_COUNT => table(owner).lock().len() as i64,
        _ => -22, // -EINVAL
    }
}
