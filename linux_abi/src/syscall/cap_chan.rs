#![forbid(unsafe_code)]

//! Capability Channel IPC and Container-Isolated `ServiceListener` commands (`L12-08`).
//!
//! User copies and VMO allocations run outside the per-owner handle lock.
//! The queue retains handles on `-EMSGSIZE`, `-EFAULT`, or `-EMFILE`.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use kernel_objects::{
    ChannelError, HandleId, KernelObject, Rights, ServiceError,
    ServiceListener, MAX_SERVICE_NAME_LEN,
};
use ostd::arch::syscall::{read_user_bytes, write_user_bytes};

use super::cap_sys::{map_channel_err, map_handle_err, table};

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

    super::cap_sys::send_packet(
        owner, HandleId::from_raw(ch_raw as u32), has_gui, data, &specs[..hcnt],
    )
}

pub(super) fn cmd_chan_msg_recv(owner: u64, ch_raw: u64, desc_ptr: u64) -> i64 {
    let has_gui = super::sandbox::check_gui_sandbox().is_ok();
    let desc = match read_chan_msg_desc(desc_ptr) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let dcap = desc.data_cap as usize;
    if dcap > MAX_IPC_MSG_DATA {
        return -22; // -EINVAL
    }

    // Clone channel Arc under brief lock and release SpinLock before popping/copying user bytes.
    let ch_obj = {
        let tbl = table(owner).lock();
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

    if dcap > 0 && desc.data_ptr == 0 { return -14; }
    // Peek-checked pop: fails with -EMSGSIZE (-90) without popping if payload/handles do not fit.
    match ch.receive_with(dcap, 4, |pkt| {
        if !pkt.data.is_empty() {
            write_user_bytes(desc.data_ptr, &pkt.data).map_err(|_| -14i64)?;
        }
        super::cap_sys::deliver_handles(owner, &pkt.transferred, |ids| {
            write_chan_msg_reply(desc_ptr, pkt.data.len() as u32, desc.data_cap, ids)?;
            Ok(0)
        })
    }) {
        Ok(Some(result)) => result.unwrap_or_else(|e| e),
        Ok(None) => -11,
        Err(ChannelError::TooManyHandles(_)) => -90,
        Err(e) => map_channel_err(e),
    }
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
    let mut tbl = table(owner).lock();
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
        let tbl = table(owner).lock();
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
    listener.accept_with(|srv_ch, peer_pid| {
        if out_pid_ptr != 0 {
            write_user_bytes(out_pid_ptr, &peer_pid.to_le_bytes()).map_err(|_| -14i64)?;
        }
        let rights = Rights::READ | Rights::WRITE | Rights::TRANSFER | Rights::DUPLICATE;
        table(owner).lock().try_insert(srv_ch, rights)
            .map(|id| id.raw() as i64).map_err(map_handle_err)
    }).unwrap_or(Err(-11)).unwrap_or_else(|e| e)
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
    let mut tbl = table(owner).lock();
    let rights = Rights::READ | Rights::WRITE | Rights::TRANSFER | Rights::DUPLICATE;
    match tbl.try_insert(cli_ch as Arc<dyn KernelObject>, rights) {
        Ok(hid) => hid.raw() as i64,
        Err(e) => map_handle_err(e),
    }
}
