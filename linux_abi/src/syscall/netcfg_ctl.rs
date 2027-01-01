#![forbid(unsafe_code)]

//! Network configuration ioctl (`FIPSOS_IOCTL_NETCFG_CTL`) and VFS resolver synchronization.

use ostd::mm::{read_user_bytes, write_user_bytes};
use ostd::net::{
    active_driver_name, apply_static_config_with_dns2, current_config, dhcp, snapshot,
};

use super::GLOBAL_VFS;

const NETCFG_IOCTL_SIZE: usize = 76;
const OP_STATUS: u32 = 1;
const OP_DHCP: u32 = 2;
const OP_STATIC: u32 = 3;

/// Synchronizes `/etc/resolv.conf`, `/etc/hosts`, and `/sys/fipsos/hwmon` after any IP/DNS change.
pub fn sync_network_vfs() {
    GLOBAL_VFS.lock().sync_resolv_conf();
    crate::vfs::sync_ext2_container_resolv_conf();
}

fn fill_status_buf(buf: &mut [u8; NETCFG_IOCTL_SIZE], op: u32) {
    let cfg = current_config();
    let hw = snapshot();
    let drv = active_driver_name().as_bytes();

    buf.fill(0);
    buf[0..4].copy_from_slice(&op.to_le_bytes());
    buf[4..8].copy_from_slice(&cfg.mode.as_u32().to_le_bytes());
    buf[8..12].copy_from_slice(&(u32::from(hw.present && hw.link_up)).to_le_bytes());
    buf[12..16].copy_from_slice(&cfg.lease_secs.to_le_bytes());
    buf[16..20].copy_from_slice(&cfg.ip);
    buf[20..24].copy_from_slice(&cfg.netmask);
    buf[24..28].copy_from_slice(&cfg.gateway);
    buf[28..32].copy_from_slice(&cfg.dns);
    buf[32..36].copy_from_slice(&cfg.dhcp_server);
    buf[36..42].copy_from_slice(&hw.mac);
    let drv_len = drv.len().min(31);
    buf[44..44 + drv_len].copy_from_slice(&drv[..drv_len]);
}

/// Dispatches `FIPSOS_IOCTL_NETCFG_CTL` (protected by host `CAP_NET`).
pub fn handle_netcfg_ioctl(user_arg: u64) -> Result<u64, i64> {
    super::sandbox::check_host_admin(kernel_objects::CAP_NET)?;
    if user_arg == 0 {
        return Err(-14); // -EFAULT
    }
    let mut buf = [0u8; NETCFG_IOCTL_SIZE];
    read_user_bytes(user_arg, &mut buf).map_err(|_| -14i64)?;
    let op = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);

    match op {
        OP_STATUS => {
            fill_status_buf(&mut buf, op);
            write_user_bytes(user_arg, &buf).map_err(|_| -14i64)?;
            Ok(0)
        }
        OP_DHCP => {
            dhcp::renew_dhcp().map_err(|_| -110i64)?; // -ETIMEDOUT
            sync_network_vfs();
            fill_status_buf(&mut buf, op);
            write_user_bytes(user_arg, &buf).map_err(|_| -14i64)?;
            Ok(0)
        }
        OP_STATIC => {
            let ip = [buf[16], buf[17], buf[18], buf[19]];
            let mask = [buf[20], buf[21], buf[22], buf[23]];
            let gw = [buf[24], buf[25], buf[26], buf[27]];
            let dns = [buf[28], buf[29], buf[30], buf[31]];
            let dns2 = [buf[32], buf[33], buf[34], buf[35]];
            apply_static_config_with_dns2(ip, mask, gw, dns, dns2).map_err(|_| -22i64)?; // -EINVAL
            sync_network_vfs();
            fill_status_buf(&mut buf, op);
            write_user_bytes(user_arg, &buf).map_err(|_| -14i64)?;
            Ok(0)
        }
        _ => Err(-22), // -EINVAL
    }
}

/// Dispatches `FIPSOS_IOCTL_NET_PING` (20-byte packet: ip[4], seq:u16, timeout_ms:u16,
/// received:u32, ttl:u32, rtt_us:u32), protected by `CAP_NET` in `sys_ioctl`.
pub fn handle_net_ping_ioctl(user_arg: u64) -> Result<u64, i64> {
    super::sandbox::check_host_admin(kernel_objects::CAP_NET)?;
    const PING_IOCTL_SIZE: usize = 20;
    if user_arg == 0 {
        return Err(-14); // -EFAULT
    }
    let mut buf = [0u8; PING_IOCTL_SIZE];
    read_user_bytes(user_arg, &mut buf).map_err(|_| -14i64)?;
    let dst_ip = [buf[0], buf[1], buf[2], buf[3]];
    let seq = u16::from_le_bytes([buf[4], buf[5]]);
    let timeout_ms = u16::from_le_bytes([buf[6], buf[7]]);
    if !ostd::net::icmp::is_valid_destination(dst_ip) {
        return Err(-22); // -EINVAL
    }
    let reply = ostd::net::icmp::ping_ipv4(
        dst_ip,
        if seq == 0 { 1 } else { seq },
        if timeout_ms == 0 { 1000 } else { u64::from(timeout_ms) },
    );
    buf[8..12].copy_from_slice(&u32::from(reply.received).to_le_bytes());
    buf[12..16].copy_from_slice(&u32::from(reply.ttl).to_le_bytes());
    buf[16..20].copy_from_slice(&reply.rtt_us.to_le_bytes());
    write_user_bytes(user_arg, &buf).map_err(|_| -14i64)?;
    Ok(u64::from(reply.received))
}
