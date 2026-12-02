//! SMP-safe Dynamic/Static IPv4 Configuration, Subnet Routing & Bounded ARP Cache (`ostd::net::config`).

use core::sync::atomic::{AtomicU64, Ordering};

use crate::sync::SpinLock;

/// Deterministic fallback IPv4 parameters used only when no DHCP server answers or link is down.
pub const FALLBACK_IPV4: [u8; 4] = [10, 0, 2, 15];
pub const FALLBACK_NETMASK: [u8; 4] = [255, 255, 255, 0];
pub const FALLBACK_GATEWAY: [u8; 4] = [10, 0, 2, 2];
pub const FALLBACK_DNS: [u8; 4] = [10, 0, 2, 3];

/// Active IPv4 configuration acquisition mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetMode {
    Fallback,
    Dhcp,
    Static,
}

impl NetMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dhcp => "dhcp",
            Self::Static => "static",
            Self::Fallback => "fallback",
        }
    }

    pub const fn as_u32(self) -> u32 {
        match self {
            Self::Fallback => 0,
            Self::Dhcp => 1,
            Self::Static => 2,
        }
    }
}

/// Complete active IPv4 configuration for the primary network interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetConfig {
    pub ip: [u8; 4],
    pub netmask: [u8; 4],
    pub gateway: [u8; 4],
    pub dns: [u8; 4],
    pub dhcp_server: [u8; 4],
    pub lease_secs: u32,
    pub mode: NetMode,
}

impl NetConfig {
    pub const fn fallback() -> Self {
        Self {
            ip: FALLBACK_IPV4,
            netmask: FALLBACK_NETMASK,
            gateway: FALLBACK_GATEWAY,
            dns: FALLBACK_DNS,
            dhcp_server: [0, 0, 0, 0],
            lease_secs: 0,
            mode: NetMode::Fallback,
        }
    }
}

static NET_CONFIG: SpinLock<NetConfig> = SpinLock::new(NetConfig::fallback());
static NET_CONFIG_EPOCH: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
struct ArpEntry {
    valid: bool,
    ip: [u8; 4],
    mac: [u8; 6],
    tick: u64,
}

impl ArpEntry {
    const fn empty() -> Self {
        Self {
            valid: false,
            ip: [0; 4],
            mac: [0; 6],
            tick: 0,
        }
    }
}

const ARP_CACHE_LEN: usize = 16;
static ARP_CACHE: SpinLock<[ArpEntry; ARP_CACHE_LEN]> =
    SpinLock::new([ArpEntry::empty(); ARP_CACHE_LEN]);

/// Returns the active IPv4 configuration snapshot.
pub fn current_config() -> NetConfig {
    *NET_CONFIG.lock()
}

/// Returns the monotonic configuration epoch incremented on every network config update.
#[inline]
pub fn config_epoch() -> u64 {
    NET_CONFIG_EPOCH.load(Ordering::Acquire)
}

/// Returns the currently assigned IPv4 address.
pub fn current_ipv4() -> [u8; 4] {
    NET_CONFIG.lock().ip
}

/// Returns the currently configured IPv4 subnet mask.
pub fn current_netmask_ipv4() -> [u8; 4] {
    NET_CONFIG.lock().netmask
}

/// Returns the currently configured default gateway IPv4 address.
pub fn current_gateway_ipv4() -> [u8; 4] {
    NET_CONFIG.lock().gateway
}

/// Returns the active DNS resolver IPv4 address.
pub fn current_dns_ipv4() -> [u8; 4] {
    NET_CONFIG.lock().dns
}

/// Applies a new `NetConfig`, invalidates the ARP and DNS caches, and bumps the config epoch.
pub fn apply_config(cfg: NetConfig) {
    *NET_CONFIG.lock() = cfg;
    arp_cache_clear();
    if let Some(mut guard) = super::NET_STACK.try_lock() {
        guard.gateway_mac = None;
    } else {
        super::NET_STACK.lock().gateway_mac = None;
    }
    super::dns::clear_cache();
    NET_CONFIG_EPOCH.fetch_add(1, Ordering::Release);
}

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

/// Validates and applies a static IPv4 configuration.
pub fn validate_static_config(
    ip: [u8; 4],
    netmask: [u8; 4],
    gateway: [u8; 4],
    dns: [u8; 4],
) -> Result<NetConfig, &'static str> {
    if !is_valid_netmask(netmask) {
        return Err("Mascara de subred IPv4 invalida");
    }
    if !is_valid_host_in_subnet(ip, netmask) {
        return Err("Direccion IPv4 local invalida");
    }
    if !is_valid_host_in_subnet(gateway, netmask) || gateway == ip {
        return Err("Gateway IPv4 invalido");
    }
    if !same_subnet(ip, gateway, netmask) {
        return Err("El gateway debe pertenecer a la misma subred");
    }
    let effective_dns = if dns == [0, 0, 0, 0] { gateway } else { dns };
    if !is_valid_unicast_ip(effective_dns) {
        return Err("Servidor DNS IPv4 invalido");
    }
    Ok(NetConfig {
        ip,
        netmask,
        gateway,
        dns: effective_dns,
        dhcp_server: [0, 0, 0, 0],
        lease_secs: 0,
        mode: NetMode::Static,
    })
}

/// Validates and applies a static IPv4 configuration immediately.
pub fn apply_static_config(
    ip: [u8; 4],
    netmask: [u8; 4],
    gateway: [u8; 4],
    dns: [u8; 4],
) -> Result<NetConfig, &'static str> {
    let cfg = validate_static_config(ip, netmask, gateway, dns)?;
    apply_config(cfg);
    Ok(cfg)
}

/// Returns `true` if `a` and `b` share the same IPv4 subnet under `mask`.
#[inline]
pub const fn same_subnet(a: [u8; 4], b: [u8; 4], mask: [u8; 4]) -> bool {
    let av = u32::from_be_bytes(a);
    let bv = u32::from_be_bytes(b);
    let mv = u32::from_be_bytes(mask);
    (av & mv) == (bv & mv)
}

/// Returns `true` if `dst_ip` is the limited broadcast (`255.255.255.255`) or subnet directed broadcast.
#[inline]
pub fn is_broadcast_ipv4(dst_ip: [u8; 4]) -> bool {
    if dst_ip == [255, 255, 255, 255] {
        return true;
    }
    let cfg = current_config();
    let m = u32::from_be_bytes(cfg.netmask);
    let inv = !m;
    if inv <= 1 {
        return false;
    }
    let d = u32::from_be_bytes(dst_ip);
    let l = u32::from_be_bytes(cfg.ip);
    (d & m) == (l & m) && (d & inv) == inv
}

/// Real subnet-mask next-hop routing decision:
/// - Same subnet `(dst_ip & netmask) == (local_ip & netmask)` -> direct ARP to `dst_ip`
/// - External subnet -> route via `gateway`.
#[inline]
pub fn next_hop_ipv4(dst_ip: [u8; 4]) -> [u8; 4] {
    let cfg = current_config();
    if same_subnet(dst_ip, cfg.ip, cfg.netmask) {
        dst_ip
    } else {
        cfg.gateway
    }
}

/// Looks up a cached Ethernet MAC address for `ip`.
pub fn arp_cache_lookup(ip: [u8; 4]) -> Option<[u8; 6]> {
    let table = ARP_CACHE.lock();
    for entry in table.iter() {
        if entry.valid && entry.ip == ip {
            return Some(entry.mac);
        }
    }
    None
}

/// Inserts or refreshes `(ip -> mac)` in the bounded ARP table without heap allocation.
pub fn arp_cache_insert(ip: [u8; 4], mac: [u8; 6]) {
    if ip == [0, 0, 0, 0] || mac == [0; 6] || mac == [0xFF; 6] {
        return;
    }
    let now = crate::arch::idt::timer_ticks();
    let mut table = ARP_CACHE.lock();
    let mut oldest_idx = 0usize;
    let mut oldest_tick = u64::MAX;
    for (idx, entry) in table.iter_mut().enumerate() {
        if entry.valid && entry.ip == ip {
            entry.mac = mac;
            entry.tick = now;
            return;
        }
        if !entry.valid {
            *entry = ArpEntry {
                valid: true,
                ip,
                mac,
                tick: now,
            };
            return;
        }
        if entry.tick < oldest_tick {
            oldest_tick = entry.tick;
            oldest_idx = idx;
        }
    }
    table[oldest_idx] = ArpEntry {
        valid: true,
        ip,
        mac,
        tick: now,
    };
}

/// Clears all entries from the ARP cache.
pub fn arp_cache_clear() {
    let mut table = ARP_CACHE.lock();
    for entry in table.iter_mut() {
        *entry = ArpEntry::empty();
    }
}
