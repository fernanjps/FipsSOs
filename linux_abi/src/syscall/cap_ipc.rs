#![forbid(unsafe_code)]

//! Capability IPC dispatcher (`SYS_FIPS_CAP = 501` cmds 10..18), split across
//! `cap_vmo` (shared/paged VMOs) and `cap_chan` (channels + isolated services).

use kernel_objects::ChannelError;

pub use super::cap_vmo::{on_munmap_range, purge_owner_vmo_mappings};

pub const FIPS_CAP_CREATE_PAGED_VMO: u64 = 10;
pub const FIPS_CAP_MAP_VMO: u64 = 11;
pub const FIPS_CAP_UNMAP_VMO: u64 = 12;
pub const FIPS_CAP_CHAN_MSG_SEND: u64 = 13;
pub const FIPS_CAP_CHAN_MSG_RECV: u64 = 14;
pub const FIPS_CAP_SVC_REGISTER: u64 = 15;
pub const FIPS_CAP_SVC_ACCEPT: u64 = 16;
pub const FIPS_CAP_SVC_CONNECT: u64 = 17;
pub const FIPS_CAP_VMO_INFO: u64 = 18;

/// Dispatches extended IPC and shared-VMO commands (`10..=18`) for `SYS_FIPS_CAP = 501`.
pub fn dispatch_cap_ipc(owner: u64, cmd: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64) -> i64 {
    match cmd {
        FIPS_CAP_CREATE_PAGED_VMO => super::cap_vmo::cmd_create_paged_vmo(owner, arg1 as usize, arg2),
        FIPS_CAP_MAP_VMO => super::cap_vmo::cmd_map_vmo(owner, arg1, arg2, arg3 as usize, arg4 as usize),
        FIPS_CAP_UNMAP_VMO => super::cap_vmo::cmd_unmap_vmo(owner, arg1, arg2 as usize),
        FIPS_CAP_CHAN_MSG_SEND => super::cap_chan::cmd_chan_msg_send(owner, arg1, arg2),
        FIPS_CAP_CHAN_MSG_RECV => super::cap_chan::cmd_chan_msg_recv(owner, arg1, arg2),
        FIPS_CAP_SVC_REGISTER => super::cap_chan::cmd_svc_register(owner, arg1, arg2 as usize),
        FIPS_CAP_SVC_ACCEPT => super::cap_chan::cmd_svc_accept(owner, arg1, arg2),
        FIPS_CAP_SVC_CONNECT => super::cap_chan::cmd_svc_connect(owner, arg1, arg2 as usize),
        FIPS_CAP_VMO_INFO => super::cap_vmo::cmd_vmo_info(owner, arg1, arg2),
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
