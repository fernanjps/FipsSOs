#![forbid(unsafe_code)]

//! Ring 0 Packet Firewall Control IOCTL (`FIPSOS_IOCTL_FIREWALL_CTL`).
//! Requires `CAP_NET` (enforced in `sys_ioctl`, returning `-EACCES` to sandboxed apps).

use ostd::mm::{read_user_bytes, write_user_bytes};
use ostd::net::firewall::{self, FwAction, FwProto, MAX_FW_RULES};

const FW_CTL_REQ_SIZE: usize = 40;
const FW_STATUS_HDR_SIZE: usize = 32;
const FW_RULE_INFO_SIZE: usize = 24;
const FW_STATUS_RESP_SIZE: usize = FW_STATUS_HDR_SIZE + MAX_FW_RULES * FW_RULE_INFO_SIZE;

const FW_OP_STATUS: u32 = 1;
const FW_OP_ADD: u32 = 2;
const FW_OP_DEL: u32 = 3;
const FW_OP_RESET: u32 = 4;
const FW_OP_SET_POLICY: u32 = 5;
const FW_OP_SET_RATE: u32 = 6;

/// Dispatches `FIPSOS_IOCTL_FIREWALL_CTL` (`0xC010_530C`).
pub fn handle_firewall_ioctl(user_arg: u64) -> Result<u64, i64> {
    super::sandbox::check_host_admin(kernel_objects::CAP_NET)?;
    if user_arg == 0 {
        return Err(-14); // -EFAULT
    }
    let mut req = [0u8; FW_CTL_REQ_SIZE];
    read_user_bytes(user_arg, &mut req).map_err(|_| -14i64)?;

    let op = u32::from_le_bytes([req[0], req[1], req[2], req[3]]);
    let id = u32::from_le_bytes([req[4], req[5], req[6], req[7]]);
    let action_raw = req[8];
    let proto_raw = req[9];
    let prefix_len = req[10];
    let dst_port = u16::from_le_bytes([req[12], req[13]]);
    let src_ip = [req[16], req[17], req[18], req[19]];
    let data_ptr = u64::from_le_bytes(req[24..32].try_into().unwrap());
    let data_len = u64::from_le_bytes(req[32..40].try_into().unwrap());

    match op {
        FW_OP_STATUS => {
            if data_ptr == 0 || (data_len as usize) < FW_STATUS_RESP_SIZE {
                return Err(-22); // -EINVAL
            }
            let snap = firewall::snapshot();
            let mut out = [0u8; FW_STATUS_RESP_SIZE];
            out[0..4].copy_from_slice(&u32::from(snap.default_allow).to_le_bytes());
            out[4..8].copy_from_slice(&(snap.rule_count as u32).to_le_bytes());
            out[8..16].copy_from_slice(&snap.rx_allowed.to_le_bytes());
            out[16..24].copy_from_slice(&snap.rx_dropped.to_le_bytes());
            out[24..32].copy_from_slice(&snap.conntrack_hits.to_le_bytes());
            for i in 0..snap.rule_count {
                let r = &snap.rules[i];
                let off = FW_STATUS_HDR_SIZE + i * FW_RULE_INFO_SIZE;
                out[off..off + 4].copy_from_slice(&r.id.to_le_bytes());
                out[off + 4] = r.action as u8;
                out[off + 5] = r.proto as u8;
                out[off + 6] = r.src_prefix_len;
                out[off + 8..off + 10].copy_from_slice(&r.dst_port.to_le_bytes());
                out[off + 12..off + 16].copy_from_slice(&r.src_ip);
                out[off + 16..off + 24].copy_from_slice(&r.hits.to_le_bytes());
            }
            write_user_bytes(data_ptr, &out).map_err(|_| -14i64)?;
            Ok(snap.rule_count as u64)
        }
        FW_OP_ADD => {
            let action = FwAction::from_u8(action_raw).ok_or(-22i64)?;
            let proto = FwProto::from_u8(proto_raw).ok_or(-22i64)?;
            let id_ptr = user_arg.checked_add(4).ok_or(-14i64)?;
            ostd::mm::validate_user_buffer(id_ptr, 4, true).map_err(|_| -14i64)?;
            let new_id = firewall::add_rule(action, proto, src_ip, prefix_len, dst_port)?;
            // Validate the output before changing the policy and roll back if copying fails.
            if write_user_bytes(id_ptr, &new_id.to_le_bytes()).is_err() {
                let _ = firewall::delete_rule(new_id);
                return Err(-14);
            }
            crate::vfs::devfs_sysfs::invalidate_hwmon_cache();
            Ok(new_id as u64)
        }
        FW_OP_DEL => {
            firewall::delete_rule(id)?;
            crate::vfs::devfs_sysfs::invalidate_hwmon_cache();
            Ok(0)
        }
        FW_OP_RESET => {
            firewall::reset_rules();
            crate::vfs::devfs_sysfs::invalidate_hwmon_cache();
            Ok(0)
        }
        // op 6 reuses the 40-byte request. No change to the existing status ABI.
        FW_OP_SET_RATE => {
            let window = u32::from_le_bytes(req[8..12].try_into().unwrap());
            let duration = u32::from_le_bytes(req[12..16].try_into().unwrap());
            firewall::configure_rate(id as usize, window.into(), duration.into())?;
            Ok(0)
        }
        FW_OP_SET_POLICY => {
            let allow = match action_raw {
                0 => true,  // FW_ACT_ALLOW -> default_allow
                1 => false, // FW_ACT_DENY  -> default_deny (+ stateful conntrack)
                _ => return Err(-22),
            };
            firewall::set_default_allow(allow);
            crate::vfs::devfs_sysfs::invalidate_hwmon_cache();
            Ok(u64::from(allow))
        }
        _ => Err(-22),
    }
}
