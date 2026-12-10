//! Pure IPv4 address and next-hop decisions shared by configuration and routing.

/// Validates that `mask` is a contiguous IPv4 subnet mask (excluding `0.0.0.0` and `255.255.255.255`).
pub const fn is_valid_netmask(mask: [u8; 4]) -> bool {
    let m = u32::from_be_bytes(mask);
    if m == 0 || m == u32::MAX {
        return false;
    }
    let inv = !m;
    (inv & inv.wrapping_add(1)) == 0
}

/// Validates that `ip` is a usable unicast IPv4 host address (not zero, loopback, multicast, or broadcast).
pub const fn is_valid_unicast_ip(ip: [u8; 4]) -> bool {
    let v = u32::from_be_bytes(ip);
    if v == 0 || v == u32::MAX {
        return false;
    }
    if ip[0] == 0 || ip[0] == 127 || ip[0] >= 224 {
        return false;
    }
    true
}

/// Validates that `ip` is neither the network address nor the directed broadcast of `mask`.
pub const fn is_valid_host_in_subnet(ip: [u8; 4], mask: [u8; 4]) -> bool {
    if !is_valid_unicast_ip(ip) || !is_valid_netmask(mask) {
        return false;
    }
    let v = u32::from_be_bytes(ip);
    let m = u32::from_be_bytes(mask);
    let host_bits = v & !m;
    let inv = !m;
    // Allow /31 point-to-point (inv == 1), reject network/broadcast for /30 and wider.
    if inv > 1 && (host_bits == 0 || host_bits == inv) {
        return false;
    }
    true
}

/// Returns `true` if `a` and `b` share the same IPv4 subnet under `mask`.
#[inline]
pub const fn same_subnet(a: [u8; 4], b: [u8; 4], mask: [u8; 4]) -> bool {
    let av = u32::from_be_bytes(a);
    let bv = u32::from_be_bytes(b);
    let mv = u32::from_be_bytes(mask);
    (av & mv) == (bv & mv)
}

pub fn is_broadcast(ip: [u8; 4], mask: [u8; 4], dst_ip: [u8; 4]) -> bool {
    if dst_ip == [255, 255, 255, 255] {
        return true;
    }
    if ip == [0; 4] || !is_valid_netmask(mask) {
        return false;
    }
    let m = u32::from_be_bytes(mask);
    let inv = !m;
    if inv <= 1 {
        return false;
    }
    let d = u32::from_be_bytes(dst_ip);
    let l = u32::from_be_bytes(ip);
    (d & m) == (l & m) && (d & inv) == inv
}

/// Selects a direct destination, an on-link gateway, or an Ethernet broadcast target.
/// The unspecified address indicates that no route is available.
pub fn next_hop(ip: [u8; 4], netmask: [u8; 4], gateway: [u8; 4], dst_ip: [u8; 4]) -> [u8; 4] {
    if is_broadcast(ip, netmask, dst_ip) {
        dst_ip
    } else if !is_valid_host_in_subnet(ip, netmask) || !is_valid_unicast_ip(dst_ip) {
        [0; 4]
    } else if same_subnet(dst_ip, ip, netmask) {
        if is_valid_host_in_subnet(dst_ip, netmask) { dst_ip } else { [0; 4] }
    } else if gateway != ip && same_subnet(gateway, ip, netmask)
        && is_valid_host_in_subnet(gateway, netmask)
    {
        gateway
    } else {
        [0; 4]
    }
}
