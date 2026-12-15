#![forbid(unsafe_code)]

//! Capability IPC extensions (`SYS_FIPS_CAP = 501` cmds 10..18): paged VMOs, Zero-Copy `mmap`/`munmap`,
//! multi-handle `Channel` messages, and named `ServiceListener` rendezvous.

use alloc::sync::Arc;
use alloc::vec::Vec;
use kernel_objects::{
    max_paged_vmo_bytes, ChannelError, HandleId, HandleTable, KernelObject, Rights, ServiceError,
    ServiceListener, Vmo, VmoUsage, MAX_SERVICE_NAME_LEN,
};
use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::mm::{
    vm_space::{map_cap_frames, map_cap_dma}, unmap_user_pages_checked, VmSpaceToken,
    PAGE_SIZE,
};
use ostd::sync::SpinLock;

use super::cap_sys::{map_channel_err, map_handle_err, PROCESS_CAP_TABLES};

pub const FIPS_CAP_CREATE_PAGED_VMO: u64 = 10;
pub const FIPS_CAP_MAP_VMO: u64 = 11;
pub const FIPS_CAP_UNMAP_VMO: u64 = 12;
pub const FIPS_CAP_CHAN_MSG_SEND: u64 = 13;
pub const FIPS_CAP_CHAN_MSG_RECV: u64 = 14;
pub const FIPS_CAP_SVC_REGISTER: u64 = 15;
pub const FIPS_CAP_SVC_ACCEPT: u64 = 16;
pub const FIPS_CAP_SVC_CONNECT: u64 = 17;
pub const FIPS_CAP_VMO_INFO: u64 = 18;

const PROT_WRITE: u64 = 0x2;
const PROT_EXEC: u64 = 0x4;
const MAX_IPC_MSG_DATA: usize = 20480;
const CHAN_MSG_DESC_BYTES: usize = 48;

#[derive(Clone, Copy)]
struct VmoMappingEntry {
    owner_slot: u64,
    cr3: VmSpaceToken,
    vaddr: u64,
    len: usize,
}

static VMO_MAPPINGS: SpinLock<Vec<VmoMappingEntry>> = SpinLock::new(Vec::new());

/// Purges any residual VMO mapping tracking entries for an exiting process slot.
pub fn purge_owner_vmo_mappings(owner_slot: u64) {
    let mut maps = VMO_MAPPINGS.lock();
    maps.retain(|m| m.owner_slot != owner_slot);
}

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
    let data_ptr = u64::from_le_bytes(raw[0..8].try_into().unwrap());
    let data_len = u32::from_le_bytes(raw[8..12].try_into().unwrap());
    let data_cap = u32::from_le_bytes(raw[12..16].try_into().unwrap());
    let handles = [
        u32::from_le_bytes(raw[16..20].try_into().unwrap()),
        u32::from_le_bytes(raw[20..24].try_into().unwrap()),
        u32::from_le_bytes(raw[24..28].try_into().unwrap()),
        u32::from_le_bytes(raw[28..32].try_into().unwrap()),
    ];
    let handle_count = u32::from_le_bytes(raw[32..36].try_into().unwrap());
    let atten_rights = u32::from_le_bytes(raw[36..40].try_into().unwrap());
    Ok(ParsedChanMsg {
        data_ptr,
        data_len,
        data_cap,
        handles,
        handle_count,
        atten_rights,
    })
}

fn write_chan_msg_reply(ptr: u64, data_len: u32, handles: &[HandleId]) -> Result<(), i64> {
    let mut out = [0u8; 28]; // data_len(4) @ +8 .. handle_count(4) @ +32 -> 28 bytes at offset +8
    let mut raw_full = [0u8; CHAN_MSG_DESC_BYTES];
    read_user_bytes(ptr, &mut raw_full).map_err(|_| -14i64)?;
    out[0..4].copy_from_slice(&data_len.to_le_bytes());
    out[4..8].copy_from_slice(&raw_full[12..16]); // preserve data_cap
    for i in 0..4 {
        let h_raw = handles.get(i).map_or(0, |h| h.raw());
        out[8 + i * 4..12 + i * 4].copy_from_slice(&h_raw.to_le_bytes());
    }
    out[24..28].copy_from_slice(&(handles.len() as u32).to_le_bytes());
    write_user_bytes(ptr + 8, &out).map_err(|_| -14i64)
}

fn read_service_name(ptr: u64, len: usize) -> Result<alloc::string::String, i64> {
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
    alloc::string::String::from_utf8(buf).map_err(|_| -22i64)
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

fn cmd_create_paged_vmo(owner: u64, size_bytes: usize, rights_raw: u64) -> i64 {
    if size_bytes == 0 || size_bytes > max_paged_vmo_bytes() {
        return -22; // -EINVAL
    }
    let aligned = size_bytes.div_ceil(PAGE_SIZE) * PAGE_SIZE;
    let vmo = match Vmo::new_paged_frames(aligned, VmoUsage::ProcessMemory) {
        Ok(v) => v,
        Err(_) => return -12, // -ENOMEM
    };
    let rights = Rights::from_bits_truncate(rights_raw as u32);
    let mut map = PROCESS_CAP_TABLES.lock();
    let tbl = map.entry(owner).or_insert_with(HandleTable::new);
    match tbl.try_insert(vmo as Arc<dyn KernelObject>, rights) {
        Ok(hid) => hid.raw() as i64,
        Err(e) => map_handle_err(e),
    }
}

fn cmd_map_vmo(owner: u64, vmo_raw: u64, prot: u64, offset: usize, len: usize) -> i64 {
    if len == 0 || (offset % PAGE_SIZE) != 0 {
        return -22; // -EINVAL
    }
    let writable = (prot & PROT_WRITE) != 0;
    let executable = (prot & PROT_EXEC) != 0;
    if executable || prot & !3 != 0 {
        return -13; // -EACCES (strict W^X)
    }
    let req_rights = if writable {
        Rights::MAP | Rights::READ | Rights::WRITE
    } else {
        Rights::MAP | Rights::READ
    };
    let obj = {
        let mut map = PROCESS_CAP_TABLES.lock();
        let tbl = map.entry(owner).or_insert_with(HandleTable::new);
        let entry = match tbl.get(HandleId::from_raw(vmo_raw as u32), req_rights) {
            Ok(e) => e,
            Err(e) => return map_handle_err(e),
        };
        if let Err(e) = entry.as_vmo() {
            return map_handle_err(e);
        }
        Arc::clone(entry.object())
    };
    let Some(vmo) = obj.as_vmo() else {
        return -22;
    };
    let Some(aligned_len) = len.checked_next_multiple_of(PAGE_SIZE) else { return -22; };
    let Some(end) = offset.checked_add(aligned_len) else {
        return -22;
    };
    if end > vmo.size_bytes() {
        return -22; // -EINVAL
    }

    let mapped_res = if let Some(frames) = vmo.paged_frames() {
        let start_pg = offset / PAGE_SIZE;
        let end_pg = start_pg + (aligned_len / PAGE_SIZE);
        map_cap_frames(&frames[start_pg..end_pg], writable)
    } else if let Some(dma) = vmo.try_dma_buffer() {
        map_cap_dma(dma, offset, aligned_len, writable)
    } else {
        return -19; // -ENODEV
    };
    let Ok(vaddr) = mapped_res else {
        return -12; // -ENOMEM
    };

    let cr3 = ostd::mm::active_vm_space_token();
    let mut maps = VMO_MAPPINGS.lock();
    if maps.try_reserve(1).is_err() {
        drop(maps);
        let _ = unmap_user_pages_checked(vaddr, aligned_len);
        return -12;
    }
    maps.push(VmoMappingEntry {
        owner_slot: owner,
        cr3,
        vaddr,
        len: aligned_len,
    });
    vaddr as i64
}

fn cmd_unmap_vmo(owner: u64, vaddr: u64, len: usize) -> i64 {
    if len == 0 || (vaddr & 0xFFF) != 0 {
        return -22; // -EINVAL
    }
    let Some(aligned_len) = len.checked_next_multiple_of(PAGE_SIZE) else { return -22; };
    let cr3 = ostd::mm::active_vm_space_token();
    let found = {
        let mut maps = VMO_MAPPINGS.lock();
        if let Some(pos) = maps
            .iter()
            .position(|m| m.owner_slot == owner && m.cr3 == cr3 && m.vaddr == vaddr && m.len == aligned_len)
        {
            maps.remove(pos);
            true
        } else {
            false
        }
    };
    if !found {
        return -22; // -EINVAL
    }
    match unmap_user_pages_checked(vaddr, aligned_len) {
        Ok(true) => 0,
        Ok(false) => -5, // hardware invalidation timed out; frames were quarantined
        Err(_) => -22,
    }
}

fn cmd_chan_msg_send(owner: u64, ch_raw: u64, desc_ptr: u64) -> i64 {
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
    if ch.requires_gui() && !has_gui { return -13; }
    match ch.send_transferred(tbl, data, &specs[..hcnt]) {
        Ok(()) => 0,
        Err(kernel_objects::ChannelTransferError::Handle(e)) => map_handle_err(e),
        Err(kernel_objects::ChannelTransferError::Channel(e)) => map_channel_err(e),
    }
}

fn cmd_chan_msg_recv(owner: u64, ch_raw: u64, desc_ptr: u64) -> i64 {
    let has_gui = super::sandbox::check_gui_sandbox().is_ok();
    let desc = match read_chan_msg_desc(desc_ptr) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let dcap = desc.data_cap as usize;
    if dcap > MAX_IPC_MSG_DATA || (dcap > 0 && desc.data_ptr == 0) {
        return -22; // -EINVAL
    }

    let mut map = PROCESS_CAP_TABLES.lock();
    let tbl = map.entry(owner).or_insert_with(HandleTable::new);
    let ch_obj = {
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
    if ch.requires_gui() && !has_gui { return -13; }
    let (data, _, installed) = match ch.recv_transferred(tbl) {
        Ok(Some(packet)) => packet,
        Ok(None) => return -11,
        Err(e) => return map_channel_err(e),
    };
    drop(map);
    let result = if data.len() > dcap || installed.len() > 4 {
        Err(-90)
    } else if !data.is_empty() && write_user_bytes(desc.data_ptr, &data).is_err() {
        Err(-14)
    } else {
        write_chan_msg_reply(desc_ptr, data.len() as u32, &installed)
    };
    if let Err(err) = result {
        if let Some(tbl) = PROCESS_CAP_TABLES.lock().get_mut(&owner) {
            for h in installed { let _ = tbl.remove(h); }
        }
        return err;
    }
    0
}

fn cmd_svc_register(owner: u64, name_ptr: u64, name_len: usize) -> i64 {
    let name = match read_service_name(name_ptr, name_len) {
        Ok(s) => s,
        Err(e) => return e,
    };
    if ServiceListener::is_gui_service(&name) {
        if let Err(e) = super::sandbox::check_gui_sandbox() { return e; }
    }
    let allow_reserved = if ServiceListener::is_gui_service(&name) {
        super::sandbox::check_gui_sandbox().is_ok()
    } else {
        super::sandbox::check_host_admin(kernel_objects::CAP_SPAWN).is_ok()
    };
    let listener = match ServiceListener::register_with_authority(&name, allow_reserved) {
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

fn cmd_svc_accept(owner: u64, listener_raw: u64, out_pid_ptr: u64) -> i64 {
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
    if ServiceListener::is_gui_service(listener.name()) {
        if let Err(e) = super::sandbox::check_gui_sandbox() { return e; }
    }
    let Some((srv_ch, peer_pid)) = listener.try_accept() else {
        return -11; // -EAGAIN
    };
    if out_pid_ptr != 0 && write_user_bytes(out_pid_ptr, &peer_pid.to_le_bytes()).is_err() {
        return -14; // -EFAULT
    }
    let mut map = PROCESS_CAP_TABLES.lock();
    let tbl = map.entry(owner).or_insert_with(HandleTable::new);
    let rights = Rights::READ | Rights::WRITE | Rights::TRANSFER | Rights::DUPLICATE;
    match tbl.try_insert(srv_ch as Arc<dyn KernelObject>, rights) {
        Ok(hid) => hid.raw() as i64,
        Err(e) => map_handle_err(e),
    }
}

fn cmd_svc_connect(owner: u64, name_ptr: u64, name_len: usize) -> i64 {
    let name = match read_service_name(name_ptr, name_len) {
        Ok(s) => s,
        Err(e) => return e,
    };
    if ServiceListener::is_gui_service(&name) {
        if let Err(e) = super::sandbox::check_gui_sandbox() {
            return e;
        }
    }
    let peer_pid = ostd::scheduler::active_pid();
    let cli_ch = match ServiceListener::connect(&name, peer_pid) {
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

fn cmd_vmo_info(owner: u64, vmo_raw: u64, out_size_ptr: u64) -> i64 {
    if out_size_ptr == 0 {
        return -14; // -EFAULT
    }
    let sz = {
        let mut map = PROCESS_CAP_TABLES.lock();
        let tbl = map.entry(owner).or_insert_with(HandleTable::new);
        let entry = match tbl.get(HandleId::from_raw(vmo_raw as u32), Rights::READ | Rights::MAP) {
            Ok(e) => e,
            Err(e) => return map_handle_err(e),
        };
        let vmo = match entry.as_vmo() {
            Ok(v) => v,
            Err(e) => return map_handle_err(e),
        };
        vmo.size_bytes() as u64
    };
    if write_user_bytes(out_size_ptr, &sz.to_le_bytes()).is_err() {
        return -14; // -EFAULT
    }
    0
}

/// Dispatches extended IPC and shared-VMO commands (`10..=18`) for `SYS_FIPS_CAP = 501`.
pub fn dispatch_cap_ipc(owner: u64, cmd: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64) -> i64 {
    match cmd {
        FIPS_CAP_CREATE_PAGED_VMO => cmd_create_paged_vmo(owner, arg1 as usize, arg2),
        FIPS_CAP_MAP_VMO => cmd_map_vmo(owner, arg1, arg2, arg3 as usize, arg4 as usize),
        FIPS_CAP_UNMAP_VMO => cmd_unmap_vmo(owner, arg1, arg2 as usize),
        FIPS_CAP_CHAN_MSG_SEND => cmd_chan_msg_send(owner, arg1, arg2),
        FIPS_CAP_CHAN_MSG_RECV => cmd_chan_msg_recv(owner, arg1, arg2),
        FIPS_CAP_SVC_REGISTER => cmd_svc_register(owner, arg1, arg2 as usize),
        FIPS_CAP_SVC_ACCEPT => cmd_svc_accept(owner, arg1, arg2),
        FIPS_CAP_SVC_CONNECT => cmd_svc_connect(owner, arg1, arg2 as usize),
        FIPS_CAP_VMO_INFO => cmd_vmo_info(owner, arg1, arg2),
        _ => -22, // -EINVAL
    }
}

/// Ensures `ChannelError::QueueFull` translates to `-EAGAIN` in `cap_sys`.
pub(super) fn channel_err_extra(err: ChannelError) -> i64 {
    match err {
        ChannelError::QueueFull => -11,
        _ => -22,
    }
}
