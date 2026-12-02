//! RFC 2131 Bare-Metal DHCPv4 Client (`ostd::net::dhcp`).
//!
//! Implements the complete DORA sequence (`DISCOVER` -> `OFFER` -> `REQUEST` -> `ACK`),
//! `DHCPNAK` handling, bounded retries, strict TLV bounds validation, and zero-heap RX staging
//! shared safely with `rx_dispatch` under SMP.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::sync::SpinLock;
use super::arp_ipv4::build_udp_payload_frame;
use super::config::{
    apply_config, is_valid_host_in_subnet, is_valid_netmask, is_valid_unicast_ip, NetConfig,
    NetMode,
};
use super::{read_tsc, NET_STACK};

const DHCP_MAGIC_COOKIE: [u8; 4] = [0x63, 0x82, 0x53, 0x63];

const DHCP_OPT_PAD: u8 = 0;
const DHCP_OPT_SUBNET_MASK: u8 = 1;
const DHCP_OPT_ROUTER: u8 = 3;
const DHCP_OPT_DNS: u8 = 6;
const DHCP_OPT_REQUESTED_IP: u8 = 50;
const DHCP_OPT_LEASE_TIME: u8 = 51;
const DHCP_OPT_MSG_TYPE: u8 = 53;
const DHCP_OPT_SERVER_ID: u8 = 54;
const DHCP_OPT_PARAM_REQ_LIST: u8 = 55;
const DHCP_OPT_END: u8 = 255;

const DHCP_DISCOVER: u8 = 1;
const DHCP_OFFER: u8 = 2;
const DHCP_REQUEST: u8 = 3;
const DHCP_ACK: u8 = 5;
const DHCP_NAK: u8 = 6;

const MAX_DHCP_ATTEMPTS: usize = 3;
const OFFER_TIMEOUT_MS: u64 = 350;
const ACK_TIMEOUT_MS: u64 = 350;

const DHCP_RX_SLOTS: usize = 4;
const DHCP_MAX_PAYLOAD: usize = 576;

#[derive(Clone, Copy)]
struct DhcpRxSlot {
    used: bool,
    src_ip: [u8; 4],
    len: usize,
    data: [u8; DHCP_MAX_PAYLOAD],
}

impl DhcpRxSlot {
    const fn empty() -> Self {
        Self {
            used: false,
            src_ip: [0; 4],
            len: 0,
            data: [0; DHCP_MAX_PAYLOAD],
        }
    }
}

struct DhcpRxRing {
    slots: [DhcpRxSlot; DHCP_RX_SLOTS],
    head: usize,
    tail: usize,
}

impl DhcpRxRing {
    const fn new() -> Self {
        Self {
            slots: [DhcpRxSlot::empty(); DHCP_RX_SLOTS],
            head: 0,
            tail: 0,
        }
    }

    fn clear(&mut self) {
        for slot in &mut self.slots {
            slot.used = false;
            slot.len = 0;
        }
        self.head = 0;
        self.tail = 0;
    }

    fn push(&mut self, src_ip: [u8; 4], payload: &[u8]) {
        if payload.len() < 240 {
            return;
        }
        let copy_len = payload.len().min(DHCP_MAX_PAYLOAD);
        let slot = &mut self.slots[self.tail];
        slot.used = true;
        slot.src_ip = src_ip;
        slot.len = copy_len;
        slot.data[..copy_len].copy_from_slice(&payload[..copy_len]);
        self.tail = (self.tail + 1) % DHCP_RX_SLOTS;
        if self.tail == self.head && self.slots[self.head].used {
            self.head = (self.head + 1) % DHCP_RX_SLOTS;
        }
    }

    fn pop(&mut self, out: &mut [u8; DHCP_MAX_PAYLOAD]) -> Option<([u8; 4], usize)> {
        for _ in 0..DHCP_RX_SLOTS {
            let idx = self.head;
            if self.slots[idx].used {
                let src_ip = self.slots[idx].src_ip;
                let len = self.slots[idx].len;
                out[..len].copy_from_slice(&self.slots[idx].data[..len]);
                self.slots[idx].used = false;
                self.slots[idx].len = 0;
                self.head = (self.head + 1) % DHCP_RX_SLOTS;
                return Some((src_ip, len));
            }
            if self.head == self.tail {
                break;
            }
            self.head = (self.head + 1) % DHCP_RX_SLOTS;
        }
        None
    }
}

/// Snapshot of the last DHCPv4 lease state.
#[derive(Debug, Clone, Copy)]
pub struct DhcpStatus {
    pub acquired: bool,
    pub ip: [u8; 4],
    pub subnet: [u8; 4],
    pub gateway: [u8; 4],
    pub server: [u8; 4],
    pub dns: [u8; 4],
    pub lease_time: u32,
}

impl DhcpStatus {
    pub const fn fallback() -> Self {
        let fb = NetConfig::fallback();
        Self {
            acquired: false,
            ip: fb.ip,
            subnet: fb.netmask,
            gateway: fb.gateway,
            server: [0, 0, 0, 0],
            dns: fb.dns,
            lease_time: 0,
        }
    }
}

struct ParsedDhcpReply {
    msg_type: u8,
    yiaddr: [u8; 4],
    subnet_mask: [u8; 4],
    router: [u8; 4],
    server_id: [u8; 4],
    dns: [u8; 4],
    lease_secs: u32,
}

static DHCP_RX_RING: SpinLock<DhcpRxRing> = SpinLock::new(DhcpRxRing::new());
static DHCP_STATUS: SpinLock<DhcpStatus> = SpinLock::new(DhcpStatus::fallback());
static DHCP_INITIALIZED: AtomicBool = AtomicBool::new(false);
static DHCP_XID_SEQ: AtomicU32 = AtomicU32::new(1);

/// Enqueues a received UDP port 68 DHCP payload from `rx_dispatch` without heap allocation.
pub(super) fn enqueue_rx_payload(src_ip: [u8; 4], payload: &[u8]) {
    DHCP_RX_RING.lock().push(src_ip, payload);
}

pub fn status() -> DhcpStatus {
    *DHCP_STATUS.lock()
}

pub fn is_acquired() -> bool {
    DHCP_INITIALIZED.load(Ordering::Acquire)
}

fn next_xid(mac: [u8; 6]) -> u32 {
    let seq = DHCP_XID_SEQ.fetch_add(1, Ordering::Relaxed);
    let mac_mix = u32::from_be_bytes([mac[2], mac[3], mac[4], mac[5]]);
    let tsc_mix = read_tsc() as u32;
    let raw = tsc_mix ^ mac_mix.rotate_left(7) ^ seq.wrapping_mul(0x9E37_79B9) ^ 0x4448_4350;
    if raw == 0 { 0x4448_4351 } else { raw }
}

/// Builds an RFC 2131 BOOTP/DHCP client payload (`DISCOVER` or `REQUEST`).
fn build_dhcp_payload(
    msg_type: u8,
    xid: u32,
    client_mac: [u8; 6],
    req_ip: Option<[u8; 4]>,
    server_id: Option<[u8; 4]>,
    out: &mut [u8; 300],
) -> usize {
    out.fill(0);
    out[0] = 1; // BOOTREQUEST
    out[1] = 1; // Ethernet (10Mb)
    out[2] = 6; // Hardware address length
    out[3] = 0; // Hops

    out[4..8].copy_from_slice(&xid.to_be_bytes());
    out[8..10].copy_from_slice(&0u16.to_be_bytes()); // secs
    out[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // Broadcast flag

    // ciaddr, yiaddr, siaddr, giaddr = 0.0.0.0 (bytes 12..28)
    out[28..34].copy_from_slice(&client_mac); // chaddr
    out[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

    let mut idx = 240usize;

    // Option 53: DHCP Message Type
    out[idx] = DHCP_OPT_MSG_TYPE;
    out[idx + 1] = 1;
    out[idx + 2] = msg_type;
    idx += 3;

    if let Some(ip) = req_ip {
        out[idx] = DHCP_OPT_REQUESTED_IP;
        out[idx + 1] = 4;
        out[idx + 2..idx + 6].copy_from_slice(&ip);
        idx += 6;
    }

    if let Some(srv) = server_id {
        out[idx] = DHCP_OPT_SERVER_ID;
        out[idx + 1] = 4;
        out[idx + 2..idx + 6].copy_from_slice(&srv);
        idx += 6;
    }

    // Option 55: Parameter Request List [1 (Subnet Mask), 3 (Router), 6 (DNS), 51 (Lease Time)]
    out[idx] = DHCP_OPT_PARAM_REQ_LIST;
    out[idx + 1] = 4;
    out[idx + 2] = DHCP_OPT_SUBNET_MASK;
    out[idx + 3] = DHCP_OPT_ROUTER;
    out[idx + 4] = DHCP_OPT_DNS;
    out[idx + 5] = DHCP_OPT_LEASE_TIME;
    idx += 6;

    // Option 255: End
    out[idx] = DHCP_OPT_END;
    idx += 1;

    idx.max(300)
}

/// Strictly parses a BOOTP/DHCP reply payload with bounds-checked TLV option decoding.
fn parse_dhcp_payload(
    payload: &[u8],
    udp_src_ip: [u8; 4],
    expected_xid: u32,
    expected_mac: [u8; 6],
) -> Option<ParsedDhcpReply> {
    if payload.len() < 240 {
        return None;
    }
    if payload[0] != 2 || payload[1] != 1 || payload[2] != 6 {
        return None;
    }
    let xid = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
    if xid != expected_xid || payload[28..34] != expected_mac {
        return None;
    }
    if payload[236..240] != DHCP_MAGIC_COOKIE {
        return None;
    }

    let yiaddr = [payload[16], payload[17], payload[18], payload[19]];
    let siaddr = [payload[20], payload[21], payload[22], payload[23]];

    let mut msg_type: Option<u8> = None;
    let mut subnet_mask: Option<[u8; 4]> = None;
    let mut router: Option<[u8; 4]> = None;
    let mut dns: Option<[u8; 4]> = None;
    let mut server_id: Option<[u8; 4]> = None;
    let mut lease_secs: u32 = 86400;

    let mut idx = 240usize;
    while idx < payload.len() {
        let opt = payload[idx];
        if opt == DHCP_OPT_END {
            break;
        }
        if opt == DHCP_OPT_PAD {
            idx += 1;
            continue;
        }
        if idx + 1 >= payload.len() {
            break;
        }
        let len = payload[idx + 1] as usize;
        let val_start = idx + 2;
        let Some(val_end) = val_start.checked_add(len) else {
            break;
        };
        if val_end > payload.len() {
            break;
        }
        let val = &payload[val_start..val_end];

        match opt {
            DHCP_OPT_MSG_TYPE if len == 1 => {
                msg_type = Some(val[0]);
            }
            DHCP_OPT_SUBNET_MASK if len == 4 => {
                let candidate = [val[0], val[1], val[2], val[3]];
                if is_valid_netmask(candidate) {
                    subnet_mask = Some(candidate);
                }
            }
            DHCP_OPT_ROUTER if len >= 4 => {
                let candidate = [val[0], val[1], val[2], val[3]];
                if is_valid_unicast_ip(candidate) {
                    router = Some(candidate);
                }
            }
            DHCP_OPT_DNS if len >= 4 => {
                let candidate = [val[0], val[1], val[2], val[3]];
                if is_valid_unicast_ip(candidate) {
                    dns = Some(candidate);
                }
            }
            DHCP_OPT_SERVER_ID if len == 4 => {
                let candidate = [val[0], val[1], val[2], val[3]];
                if is_valid_unicast_ip(candidate) {
                    server_id = Some(candidate);
                }
            }
            DHCP_OPT_LEASE_TIME if len == 4 => {
                lease_secs = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
            }
            _ => {}
        }
        idx = val_end;
    }

    let mt = msg_type?;
    if mt == DHCP_NAK {
        return Some(ParsedDhcpReply {
            msg_type: DHCP_NAK,
            yiaddr: [0; 4],
            subnet_mask: [255, 255, 255, 0],
            router: [0; 4],
            server_id: server_id.unwrap_or(udp_src_ip),
            dns: [0; 4],
            lease_secs: 0,
        });
    }

    let mask = subnet_mask.unwrap_or([255, 255, 255, 0]);
    if !is_valid_host_in_subnet(yiaddr, mask) {
        return None;
    }
    let srv = server_id
        .or_else(|| is_valid_unicast_ip(siaddr).then_some(siaddr))
        .or_else(|| is_valid_unicast_ip(udp_src_ip).then_some(udp_src_ip))
        .unwrap_or([0; 4]);
    let gw = router.unwrap_or(srv);
    let resolved_dns = dns.unwrap_or(gw);

    Some(ParsedDhcpReply {
        msg_type: mt,
        yiaddr,
        subnet_mask: mask,
        router: gw,
        server_id: srv,
        dns: resolved_dns,
        lease_secs,
    })
}

fn transmit_dhcp_broadcast(src_mac: [u8; 6], payload: &[u8]) -> bool {
    let mut tx_frame = [0u8; 512];
    let frame_len = build_udp_payload_frame(
        src_mac,
        [0xFF; 6],
        [0, 0, 0, 0],
        [255, 255, 255, 255],
        68,
        67,
        payload,
        &mut tx_frame,
    );
    NET_STACK.lock().nic.transmit_frame(&tx_frame[..frame_len])
}

fn wait_dhcp_reply(
    xid: u32,
    src_mac: [u8; 6],
    expected_msg_type: u8,
    timeout_ms: u64,
) -> Option<ParsedDhcpReply> {
    let mut rx_payload = [0u8; DHCP_MAX_PAYLOAD];
    let deadline = crate::time::tsc_deadline_ms(timeout_ms);
    while !crate::time::tsc_expired(deadline) {
        let _ = super::rx_dispatch::drain_nic_frames(16);
        while let Some((udp_src_ip, len)) = DHCP_RX_RING.lock().pop(&mut rx_payload) {
            if let Some(reply) = parse_dhcp_payload(&rx_payload[..len], udp_src_ip, xid, src_mac) {
                if reply.msg_type == expected_msg_type || reply.msg_type == DHCP_NAK {
                    return Some(reply);
                }
            }
        }
        core::hint::spin_loop();
    }
    None
}

/// Runs a full RFC 2131 DORA exchange (`DISCOVER` -> `OFFER` -> `REQUEST` -> `ACK`)
/// with bounded retries and `DHCPNAK` recovery. Applies the acquired `NetConfig` on `ACK`.
pub fn renew_dhcp() -> Result<NetConfig, &'static str> {
    let (present, src_mac, link_up) = {
        let guard = NET_STACK.lock();
        (
            guard.nic.is_present(),
            guard.nic.mac_address(),
            guard.nic.snapshot().link_up,
        )
    };
    if !present || !link_up {
        return Err("Enlace de red no disponible");
    }

    let mut dhcp_payload = [0u8; 300];
    for attempt in 1..=MAX_DHCP_ATTEMPTS {
        let xid = next_xid(src_mac);
        DHCP_RX_RING.lock().clear();

        crate::early_println!(
            "[ostd::net::dhcp] DORA intento {}/{} (UDP 68->67, XID={:#010x}, MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x})",
            attempt,
            MAX_DHCP_ATTEMPTS,
            xid,
            src_mac[0], src_mac[1], src_mac[2], src_mac[3], src_mac[4], src_mac[5]
        );

        // 1. DHCPDISCOVER
        let disc_len = build_dhcp_payload(DHCP_DISCOVER, xid, src_mac, None, None, &mut dhcp_payload);
        if !transmit_dhcp_broadcast(src_mac, &dhcp_payload[..disc_len]) {
            continue;
        }

        // 2. DHCPOFFER
        let Some(offer) = wait_dhcp_reply(xid, src_mac, DHCP_OFFER, OFFER_TIMEOUT_MS) else {
            continue;
        };
        if offer.msg_type == DHCP_NAK {
            crate::early_println!("[ostd::net::dhcp] DHCPNAK recibido tras DISCOVER; reintentando...");
            continue;
        }

        crate::early_println!(
            "[ostd::net::dhcp] DHCPOFFER: IP={}.{}.{}.{} MASK={}.{}.{}.{} GW={}.{}.{}.{} SRV={}.{}.{}.{}",
            offer.yiaddr[0], offer.yiaddr[1], offer.yiaddr[2], offer.yiaddr[3],
            offer.subnet_mask[0], offer.subnet_mask[1], offer.subnet_mask[2], offer.subnet_mask[3],
            offer.router[0], offer.router[1], offer.router[2], offer.router[3],
            offer.server_id[0], offer.server_id[1], offer.server_id[2], offer.server_id[3]
        );

        // 3. DHCPREQUEST
        let srv_opt = is_valid_unicast_ip(offer.server_id).then_some(offer.server_id);
        let req_len = build_dhcp_payload(
            DHCP_REQUEST,
            xid,
            src_mac,
            Some(offer.yiaddr),
            srv_opt,
            &mut dhcp_payload,
        );
        if !transmit_dhcp_broadcast(src_mac, &dhcp_payload[..req_len]) {
            continue;
        }

        // 4. DHCPACK (or DHCPNAK)
        let Some(ack) = wait_dhcp_reply(xid, src_mac, DHCP_ACK, ACK_TIMEOUT_MS) else {
            continue;
        };
        if ack.msg_type == DHCP_NAK {
            crate::early_println!("[ostd::net::dhcp] DHCPNAK recibido tras REQUEST; reiniciando DORA...");
            continue;
        }

        let cfg = NetConfig {
            ip: ack.yiaddr,
            netmask: ack.subnet_mask,
            gateway: ack.router,
            dns: ack.dns,
            dhcp_server: ack.server_id,
            lease_secs: ack.lease_secs,
            mode: NetMode::Dhcp,
        };

        {
            let mut st = DHCP_STATUS.lock();
            st.acquired = true;
            st.ip = cfg.ip;
            st.subnet = cfg.netmask;
            st.gateway = cfg.gateway;
            st.server = cfg.dhcp_server;
            st.dns = cfg.dns;
            st.lease_time = cfg.lease_secs;
        }
        DHCP_INITIALIZED.store(true, Ordering::Release);
        apply_config(cfg);

        crate::early_println!(
            "[ostd::net::dhcp] DHCPACK confirmado: IP={}.{}.{}.{} MASK={}.{}.{}.{} GW={}.{}.{}.{} DNS={}.{}.{}.{} Lease={}s",
            cfg.ip[0], cfg.ip[1], cfg.ip[2], cfg.ip[3],
            cfg.netmask[0], cfg.netmask[1], cfg.netmask[2], cfg.netmask[3],
            cfg.gateway[0], cfg.gateway[1], cfg.gateway[2], cfg.gateway[3],
            cfg.dns[0], cfg.dns[1], cfg.dns[2], cfg.dns[3],
            cfg.lease_secs
        );
        return Ok(cfg);
    }

    Err("Timeout negociando DHCPv4 (sin respuesta ACK)")
}

/// Boot-time DHCPv4 discovery: applies the negotiated lease on `ACK`, or falls back cleanly
/// to `10.0.2.15/24`, `gw=10.0.2.2`, `dns=10.0.2.3` (`NetMode::Fallback`) without blocking boot.
pub fn discover_and_configure() {
    if let Err(reason) = renew_dhcp() {
        let fb = NetConfig::fallback();
        {
            *DHCP_STATUS.lock() = DhcpStatus::fallback();
        }
        DHCP_INITIALIZED.store(false, Ordering::Release);
        apply_config(fb);
        crate::early_println!(
            "[ostd::net::dhcp] {} -> fallback IP={}.{}.{}.{} MASK={}.{}.{}.{} GW={}.{}.{}.{} DNS={}.{}.{}.{}",
            reason,
            fb.ip[0], fb.ip[1], fb.ip[2], fb.ip[3],
            fb.netmask[0], fb.netmask[1], fb.netmask[2], fb.netmask[3],
            fb.gateway[0], fb.gateway[1], fb.gateway[2], fb.gateway[3],
            fb.dns[0], fb.dns[1], fb.dns[2], fb.dns[3]
        );
    }
}
