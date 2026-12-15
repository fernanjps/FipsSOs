#![forbid(unsafe_code)]

//! Capability Channel IPC and Container-Isolated `ServiceListener` commands (`L12-08`).
//!
//! Clones `Arc<dyn KernelObject>` under `PROCESS_CAP_TABLES` and drops the `SpinLock` before
//! heap allocations or user-space copies, using peek-checked pop + rollback so messages and
//! handles are never lost on `-EMSGSIZE`, `-EFAULT`, or `-EMFILE`.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use kernel_objects::{
    ChannelError, HandleId, HandleTable, KernelObject, MessagePacket, Rights, ServiceError,
    ServiceListener, TransferredHandle, MAX_HANDLES_PER_PROCESS, MAX_SERVICE_NAME_LEN,
};
use ostd::arch::syscall::{read_user_bytes, write_user_bytes};

use super::cap_sys::{map_channel_err, map_handle_err, PROCESS_CAP_TABLES};

const MAX_IPC_MSG_DATA: usize = 20480;
const CHAN_MSG_DESC_BYTES: usize = 48;

#[derive(Clone, Copy)]
struct ParsedChanMsg {
    data_ptr: u64,
    data_len: u32,
    data_cap: u32,
    handles: [u32; 4],
    handle_count: u32,
    atten_rights: u32,
}

fn read_chan_msg_desc(ptr: u64) -> Result<ParsedChanMsg, i64> {
    if ptr == 0 {
        return Err(-14); // -EFAULT
    }
    let mut raw = [0u8; CHAN_MSG_DESC_BYTES];
    read_user_bytes(ptr, &mut raw).map_err(|_| -14i64)?;
    Ok(ParsedChanMsg {
        data_ptr: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
        data_len: u32::from_le_bytes(raw[8..12].try_into().unwrap()),
        data_cap: u32::from_le_bytes(raw[12..16].try_into().unwrap()),
        handles: [
            u32::from_le_bytes(raw[16..20].try_into().unwrap()),
            u32::from_le_bytes(raw[20..24].try_into().unwrap()),
            u32::from_le_bytes(raw[24..28].try_into().unwrap()),
            u32::from_le_bytes(raw[28..32].try_into().unwrap()),
        ],
        handle_count: u32::from_le_bytes(raw[32..36].try_into().unwrap()),
        atten_rights: u32::from_le_bytes(raw[36..40].try_into().unwrap()),
    })
}

fn write_chan_msg_reply(ptr: u64, data_len: u32, data_cap: u32, handles: &[HandleId]) -> Result<(), i64> {
    let mut out = [0u8; 28];
    out[0..4].copy_from_slice(&data_len.to_le_bytes());
    out[4..8].copy_from_slice(&data_cap.to_le_bytes());
    for i in 0..4 {
        let h_raw = handles.get(i).map_or(0, |h| h.raw());
        out[8 + i * 4..12 + i * 4].copy_from_slice(&h_raw.to_le_bytes());
    }
    out[24..28].copy_from_slice(&(handles.len() as u32).to_le_bytes());
    write_user_bytes(ptr + 8, &out).map_err(|_| -14i64)
}

fn read_service_name(ptr: u64, len: usize) -> Result<String, i64> {
    if ptr == 0 {
        return Err(-14); // -EFAULT
    }
    if len == 0 || len > MAX_SERVICE_NAME_LEN {
        return Err(-22); // -EINVAL
    }
    let mut buf = Vec::new();
    buf.try_reserve_exact(len).map_err(|_| -12i64)?;
    buf.resize(len, 0);
    read_user_bytes(ptr, &mut buf).map_err(|_| -14i64)?;
    String::from_utf8(buf).map_err(|_| -22i64)
}

fn map_svc_err(e: ServiceError) -> i64 {
    match e {
        ServiceError::InvalidName => -22,   // -EINVAL
        ServiceError::AlreadyExists => -17, // -EEXIST
        ServiceError::NotFound => -2,       // -ENOENT
        ServiceError::QueueFull => -11,     // -EAGAIN
        ServiceError::RegistryFull => -28,  // -ENOSPC
        ServiceError::AccessDenied => -13,  // -EACCES
    }
}

pub(super) fn cmd_chan_msg_send(owner: u64, ch_raw: u64, desc_ptr: u64) -> i64 {
    let has_gui = super::sandbox::check_gui_sandbox().is_ok();
    let desc = match read_chan_msg_desc(desc_ptr) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let dlen = desc.data_len as usize;
    let hcnt = desc.handle_count as usize;
    if dlen > MAX_IPC_MSG_DATA || hcnt > 4 {
        return -22; // -EINVAL
    }
    let mut data = Vec::new();
    if dlen > 0 {
        if desc.data_ptr == 0 {
            return -14; // -EFAULT
        }
        if data.try_reserve_exact(dlen).is_err() {
            return -12; // -ENOMEM
        }
        data.resize(dlen, 0);
        if read_user_bytes(desc.data_ptr, &mut data).is_err() {
            return -14; // -EFAULT
        }
    }
    let atten = if desc.atten_rights == u32::MAX {
        None
    } else {
        Some(Rights::from_bits_truncate(desc.atten_rights))
    };
    let mut specs = [(HandleId::null(), None); 4];
    for i in 0..hcnt {
        specs[i] = (HandleId::from_raw(desc.handles[i]), atten);
    }

    let mut map = PROCESS_CAP_TABLES.lock();
    let tbl = map.entry(owner).or_insert_with(HandleTable::new);
    let ch_obj = {
        let entry = match tbl.get(HandleId::from_raw(ch_raw as u32), Rights::WRITE) {
            Ok(e) => e,
            Err(e) => return map_handle_err(e),
        };
        if let Err(e) = entry.as_channel() {
            return map_handle_err(e);
        }
        Arc::clone(entry.object())
    };
    let Some(ch) = ch_obj.as_channel() else {
        return -22;
    };
    if ch.requires_gui() && !has_gui {
        return -13;
    }
    match ch.send_transferred(tbl, data, &specs[..hcnt]) {
        Ok(()) => 0,
        Err(kernel_objects::ChannelTransferError::Handle(e)) => map_handle_err(e),
        Err(kernel_objects::ChannelTransferError::Channel(e)) => map_channel_err(e),
    }
}

pub(super) fn cmd_chan_msg_recv(owner: u64, ch_raw: u64, desc_ptr: u64) -> i64 {
    let has_gui = super::sandbox::check_gui_sandbox().is_ok();
    let desc = match read_chan_msg_desc(desc_ptr) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let dcap = desc.data_cap as usize;
    if dcap > MAX_IPC_MSG_DATA || (dcap > 0 && desc.data_ptr == 0) {
        return -22; // -EINVAL
    }

    // Clone channel Arc under brief lock and release SpinLock before popping/copying user bytes.
    let ch_obj = {
        let mut map = PROCESS_CAP_TABLES.lock();
        let tbl = map.entry(owner).or_insert_with(HandleTable::new);
        let entry = match tbl.get(HandleId::from_raw(ch_raw as u32), Rights::READ) {
            Ok(e) => e,
            Err(e) => return map_handle_err(e),
        };
        if let Err(e) = entry.as_channel() {
            return map_handle_err(e);
        }
        Arc::clone(entry.object())
    };
    let Some(ch) = ch_obj.as_channel() else {
        return -22;
    };
    if ch.requires_gui() && !has_gui {
        return -13;
    }

    // Peek-checked pop: fails with -EMSGSIZE (-90) without popping if payload/handles do not fit.
    let pkt = match ch.try_pop_packet_checked(dcap, 4) {
        Ok(Some(packet)) => packet,
        Ok(None) => return -11, // -EAGAIN
        Err(ChannelError::PayloadTooLarge(_)) | Err(ChannelError::TooManyHandles(_)) => {
            return -90; // -EMSGSIZE (message preserved intact in channel queue)
        }
        Err(e) => return map_channel_err(e),
    };

    // Copy payload to user space outside all locks; roll back packet on -EFAULT.
    if !pkt.data.is_empty() && write_user_bytes(desc.data_ptr, &pkt.data).is_err() {
        ch.push_front_rollback(pkt);
        return -14; // -EFAULT
    }

    // Install transferred handles under brief PROCESS_CAP_TABLES lock, rolling back on -EMFILE.
    let data_len = pkt.data.len() as u32;
    let mut installed = [HandleId::null(); 4];
    let mut installed_cnt = 0usize;
    let pkt_data = pkt.data;
    if !pkt.transferred.is_empty() {
        let mut map = PROCESS_CAP_TABLES.lock();
        let tbl = map.entry(owner).or_insert_with(HandleTable::new);
        if tbl.len().saturating_add(pkt.transferred.len()) > MAX_HANDLES_PER_PROCESS {
            drop(map);
            ch.push_front_rollback(MessagePacket::with_transferred(pkt_data, pkt.transferred));
            return -24; // -EMFILE
        }
        for th in pkt.transferred {
            match tbl.try_install_transferred(th) {
                Ok(hid) => {
                    installed[installed_cnt] = hid;
                    installed_cnt += 1;
                }
                Err(_) => {
                    let mut restored = Vec::new();
                    for h in installed.iter().take(installed_cnt) {
                        if let Ok(ent) = tbl.remove(*h) {
                            restored.push(TransferredHandle {
                                object: Arc::clone(ent.object()),
                                rights: ent.rights(),
                            });
                        }
                    }
                    drop(map);
                    ch.push_front_rollback(MessagePacket::with_transferred(pkt_data, restored));
                    return -24; // -EMFILE
                }
            }
        }
    }

    // Write descriptor reply outside all locks; if -EFAULT, reclaim installed handles and re-queue packet.
    if let Err(err) = write_chan_msg_reply(desc_ptr, data_len, desc.data_cap, &installed[..installed_cnt]) {
        let mut restored = Vec::new();
        if installed_cnt > 0 {
            let mut map = PROCESS_CAP_TABLES.lock();
            if let Some(tbl) = map.get_mut(&owner) {
                for h in installed.iter().take(installed_cnt) {
                    if let Ok(ent) = tbl.remove(*h) {
                        restored.push(TransferredHandle {
                            object: Arc::clone(ent.object()),
                            rights: ent.rights(),
                        });
                    }
                }
            }
        }
        ch.push_front_rollback(MessagePacket::with_transferred(pkt_data, restored));
        return err;
    }
    0
}

pub(super) fn cmd_svc_register(owner: u64, name_ptr: u64, name_len: usize) -> i64 {
    let name = match read_service_name(name_ptr, name_len) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let cid = crate::vfs::get_process_container_id(ostd::scheduler::active_slot());
    if ServiceListener::is_gui_service(&name) {
        if cid != 0 {
            return -13; // Containers cannot register host GUI compositor services.
        }
        if let Err(e) = super::sandbox::check_gui_sandbox() {
            return e;
        }
    }
    let allow_reserved = if cid != 0 {
        false
    } else if ServiceListener::is_gui_service(&name) {
        super::sandbox::check_gui_sandbox().is_ok()
    } else {
        super::sandbox::check_host_admin(kernel_objects::CAP_SPAWN).is_ok()
    };
    let listener = match ServiceListener::register_in_namespace(cid, &name, allow_reserved) {
        Ok(l) => l,
        Err(e) => return map_svc_err(e),
    };
    let mut map = PROCESS_CAP_TABLES.lock();
    let tbl = map.entry(owner).or_insert_with(HandleTable::new);
    match tbl.try_insert(
        listener as Arc<dyn KernelObject>,
        Rights::READ | Rights::WRITE | Rights::TRANSFER,
    ) {
        Ok(hid) => hid.raw() as i64,
        Err(e) => map_handle_err(e),
    }
}

pub(super) fn cmd_svc_accept(owner: u64, listener_raw: u64, out_pid_ptr: u64) -> i64 {
    let cid = crate::vfs::get_process_container_id(ostd::scheduler::active_slot());
    let listener_obj = {
        let mut map = PROCESS_CAP_TABLES.lock();
        let tbl = map.entry(owner).or_insert_with(HandleTable::new);
        let entry = match tbl.get(HandleId::from_raw(listener_raw as u32), Rights::READ) {
            Ok(e) => e,
            Err(e) => return map_handle_err(e),
        };
        if let Err(e) = entry.as_service_listener() {
            return map_handle_err(e);
        }
        Arc::clone(entry.object())
    };
    let Some(listener) = listener_obj.as_service_listener() else {
        return -22;
    };
    if listener.namespace_id() != cid {
        return -13; // -EACCES: cross-container listener access denied
    }
    if ServiceListener::is_gui_service(listener.name()) {
        if cid != 0 {
            return -13;
        }
        if let Err(e) = super::sandbox::check_gui_sandbox() {
            return e;
        }
    }
    let Some((srv_ch, peer_pid)) = listener.try_accept() else {
        return -11; // -EAGAIN
    };
    if out_pid_ptr != 0 && write_user_bytes(out_pid_ptr, &peer_pid.to_le_bytes()).is_err() {
        listener.push_front_rollback((srv_ch, peer_pid));
        return -14; // -EFAULT (connection preserved)
    }
    let mut map = PROCESS_CAP_TABLES.lock();
    let tbl = map.entry(owner).or_insert_with(HandleTable::new);
    let rights = Rights::READ | Rights::WRITE | Rights::TRANSFER | Rights::DUPLICATE;
    match tbl.try_insert(Arc::clone(&srv_ch) as Arc<dyn KernelObject>, rights) {
        Ok(hid) => hid.raw() as i64,
        Err(e) => {
            drop(map);
            listener.push_front_rollback((srv_ch, peer_pid));
            map_handle_err(e)
        }
    }
}

pub(super) fn cmd_svc_connect(owner: u64, name_ptr: u64, name_len: usize) -> i64 {
    let name = match read_service_name(name_ptr, name_len) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let cid = crate::vfs::get_process_container_id(ostd::scheduler::active_slot());
    if ServiceListener::is_gui_service(&name) {
        if cid != 0 {
            return -13;
        }
        if let Err(e) = super::sandbox::check_gui_sandbox() {
            return e;
        }
    }
    let peer_pid = ostd::scheduler::active_pid();
    let cli_ch = match ServiceListener::connect_in_namespace(cid, &name, peer_pid) {
        Ok(c) => c,
        Err(e) => return map_svc_err(e),
    };
    let mut map = PROCESS_CAP_TABLES.lock();
    let tbl = map.entry(owner).or_insert_with(HandleTable::new);
    let rights = Rights::READ | Rights::WRITE | Rights::TRANSFER | Rights::DUPLICATE;
    match tbl.try_insert(cli_ch as Arc<dyn KernelObject>, rights) {
        Ok(hid) => hid.raw() as i64,
        Err(e) => map_handle_err(e),
    }
}
