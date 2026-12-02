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

static NET_CONFIG_EPOCH: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
struct ArpEntry {
    valid: bool,
    ip: [u8; 4],
    mac: [u8; 6],
}

impl ArpEntry {
    const fn empty() -> Self {
        Self {
            valid: false,
            ip: [0; 4],
            mac: [0; 6],
        }
    }
}

const ARP_CACHE_LEN: usize = 16;
struct Interface {
    config: NetConfig,
    arp: [ArpEntry; ARP_CACHE_LEN],
    arp_replace: usize,
}

static INTERFACE: SpinLock<Interface> = SpinLock::new(Interface {
    config: NetConfig { ip: [0; 4], netmask: [0; 4], gateway: [0; 4], dns: [0; 4],
        dhcp_server: [0; 4], lease_secs: 0, mode: NetMode::Fallback },
    arp: [ArpEntry::empty(); ARP_CACHE_LEN],
    arp_replace: 0,
});

/// Returns the active IPv4 configuration snapshot.
pub fn current_config() -> NetConfig {
    INTERFACE.lock().config
}

/// Returns the monotonic configuration epoch incremented on every network config update.
#[inline]
pub fn config_epoch() -> u64 {
    NET_CONFIG_EPOCH.load(Ordering::Acquire)
}

/// Returns the currently assigned IPv4 address.
pub fn current_ipv4() -> [u8; 4] {
    current_config().ip
}

/// Returns the currently configured IPv4 subnet mask.
pub fn current_netmask_ipv4() -> [u8; 4] {
    current_config().netmask
}

/// Returns the currently configured default gateway IPv4 address.
pub fn current_gateway_ipv4() -> [u8; 4] {
    current_config().gateway
}

/// Returns the active DNS resolver IPv4 address.
pub fn current_dns_ipv4() -> [u8; 4] {
    current_config().dns
}

/// Takes a consistent network snapshot and its epoch.
pub fn config_snapshot() -> (NetConfig, u64) {
    let interface = INTERFACE.lock();
    (interface.config, config_epoch())
}

/// Applies a configuration and invalidates cached routes and obsolete wire sessions.
pub fn apply_config(cfg: NetConfig) {
    apply_config_if_current(cfg, None);
}

pub(super) fn apply_config_if_current(cfg: NetConfig, expected_epoch: Option<u64>) -> bool {
    // RX dispatch serializes commits and inbound delivery. TX takes the TCP registry before
    // the NIC. Release both before touching listeners or DNS.
    let _rx = super::rx_dispatch::RX_DISPATCH.lock();
    let (old, epoch) = config_snapshot();
    if expected_epoch.is_some_and(|expected| expected != epoch) {
        return false;
    }
    let identity_changed = (old.ip, old.netmask, old.gateway) != (cfg.ip, cfg.netmask, cfg.gateway);
    if identity_changed {
        super::remote_shell::clear_wire_session();
    }
    let mut tcp = super::tcp_client::TCP_REGISTRY.lock();
    {
        let _nic = super::NET_STACK.lock();
        let mut interface = INTERFACE.lock();
        interface.config = cfg;
        interface.arp.fill(ArpEntry::empty());
        interface.arp_replace = 0;
        NET_CONFIG_EPOCH.fetch_add(1, Ordering::Release);
    }
    if identity_changed {
        for conn in tcp.values_mut().filter(|c| c.state != super::tcp_client::TcpState::Closed) {
            conn.reset(102); // ENETRESET
        }
    }
    drop(tcp);
    if identity_changed {
        super::tcp_server::clear_wire_backlog();
    }
    super::dns::clear_cache();
    true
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
    broadcast_in_config(current_config(), dst_ip)
}

pub(super) fn broadcast_in_config(cfg: NetConfig, dst_ip: [u8; 4]) -> bool {
    if dst_ip == [255, 255, 255, 255] {
        return true;
    }
    if cfg.ip == [0; 4] {
        return false;
    }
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
    next_hop_for(current_config(), dst_ip)
}

pub(super) fn next_hop_for(cfg: NetConfig, dst_ip: [u8; 4]) -> [u8; 4] {
    if same_subnet(dst_ip, cfg.ip, cfg.netmask) {
        dst_ip
    } else {
        cfg.gateway
    }
}

/// Looks up an ARP entry only while the caller's routing snapshot is current.
pub(super) fn arp_cache_lookup(ip: [u8; 4], epoch: u64) -> Option<[u8; 6]> {
    let interface = INTERFACE.lock();
    if config_epoch() != epoch {
        return None;
    }
    interface.arp.iter().find(|entry| entry.valid && entry.ip == ip).map(|entry| entry.mac)
}

/// Learns an on-link neighbour. RX dispatch serializes this with configuration updates.
pub(super) fn arp_cache_insert(ip: [u8; 4], mac: [u8; 6]) {
    let mut interface = INTERFACE.lock();
    let cfg = interface.config;
    if ip == cfg.ip || !same_subnet(cfg.ip, ip, cfg.netmask)
        || !is_valid_host_in_subnet(ip, cfg.netmask) || mac == [0; 6] || mac[0] & 1 != 0
    {
        return;
    }
    let slot = interface.arp.iter().position(|entry| entry.valid && entry.ip == ip)
        .or_else(|| interface.arp.iter().position(|entry| !entry.valid));
    let slot = slot.unwrap_or_else(|| {
        let oldest = interface.arp_replace;
        interface.arp_replace = (oldest + 1) % ARP_CACHE_LEN;
        oldest
    });
    interface.arp[slot] = ArpEntry { valid: true, ip, mac };
}

/// Returns a zero-heap snapshot of all valid entries in the 16-entry ARP cache.
pub fn arp_cache_snapshot() -> ([([u8; 4], [u8; 6]); ARP_CACHE_LEN], usize) {
    let interface = INTERFACE.lock();
    let mut out = [([0u8; 4], [0u8; 6]); ARP_CACHE_LEN];
    let mut count = 0usize;
    for entry in interface.arp.iter() {
        if entry.valid && count < ARP_CACHE_LEN {
            out[count] = (entry.ip, entry.mac);
            count += 1;
        }
    }
    (out, count)
}
