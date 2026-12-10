//! Bounded, allocation-free DHCPv4 discovery and runtime DORA.

mod packet;

use core::sync::atomic::{AtomicU32, Ordering};
use core::task::Poll;

use crate::sync::SpinLock;
use crate::time::{tsc_deadline_ms, tsc_expired};

use super::arp_ipv4::build_udp_payload_frame;
use super::config::{apply_config, apply_config_if_current, config_epoch};
use super::{current_config, read_tsc, NetConfig, NetMode, NET_STACK};
use packet::{Reply, ReplyKind};

const RETRY_MS: [u64; 3] = [400, 800, 1600];
const LINK_WAIT_MS: u64 = 3000;
const EXCHANGE_TIMEOUT_MS: u64 = 2 * (RETRY_MS[0] + RETRY_MS[1] + RETRY_MS[2]) + 200;
static XID_SEQ: AtomicU32 = AtomicU32::new(1);
const TIMEOUT: &str = "Timeout negociando DHCPv4 (sin respuesta ACK)";

#[derive(Clone, Copy)]
enum Selection {
    Offer,
    Ack(NetConfig),
}

struct Receive {
    xid: u32,
    mac: [u8; 6],
    selection: Selection,
    reply: Option<Reply>,
}

// The first valid reply for the current phase wins. An inactive exchange cannot stage data.
static RECEIVE: SpinLock<Option<Receive>> = SpinLock::new(None);

pub(super) fn enqueue_rx_payload(payload: &[u8], dst_ip: [u8; 4], dst_mac: [u8; 6]) -> bool {
    let mut receive = RECEIVE.lock();
    let Some(rx) = receive.as_mut() else {
        return false;
    };
    if rx.reply.is_some() || (dst_mac != rx.mac && dst_mac != [255; 6]) {
        return false;
    }
    rx.reply = packet::parse_reply(payload, dst_ip, rx.xid, rx.mac, rx.selection);
    rx.reply.is_some()
}

/// Snapshot of the active DHCPv4 lease, or the default values when no lease is active.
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
        Self::from_config(NetConfig::fallback())
    }

    const fn from_config(cfg: NetConfig) -> Self {
        Self {
            acquired: matches!(cfg.mode, NetMode::Dhcp),
            ip: cfg.ip,
            subnet: cfg.netmask,
            gateway: cfg.gateway,
            server: cfg.dhcp_server,
            dns: cfg.dns,
            lease_time: cfg.lease_secs,
        }
    }
}

pub fn status() -> DhcpStatus {
    let cfg = current_config();
    if cfg.mode == NetMode::Dhcp {
        DhcpStatus::from_config(cfg)
    } else {
        DhcpStatus::fallback()
    }
}

pub fn is_acquired() -> bool {
    current_config().mode == NetMode::Dhcp
}

fn next_xid(mac: [u8; 6]) -> u32 {
    let mac = u32::from_be_bytes([mac[2], mac[3], mac[4], mac[5]]);
    let seq = XID_SEQ.fetch_add(1, Ordering::Relaxed);
    (read_tsc() as u32 ^ mac.rotate_left(7) ^ seq.wrapping_mul(0x9e37_79b9)).max(1)
}

/// Exclusive DHCP exchange. Each poll performs at most one transmission and never waits for RX.
pub struct Exchange {
    mac: [u8; 6],
    epoch: u64,
    xid: u32,
    selection: Selection,
    attempt: usize,
    link_deadline: u64,
    deadline: u64,
    exchange_deadline: u64,
}

impl Exchange {
    pub fn start() -> Result<Self, &'static str> {
        let mac = {
            let net = NET_STACK.lock();
            if !net.nic.is_present() {
                return Err("Controlador de red no disponible");
            }
            net.nic.mac_address()
        };
        {
            let mut rx = RECEIVE.lock();
            if rx.is_some() {
                return Err("DHCPv4 ya esta negociando");
            }
            *rx = Some(Receive {
                xid: 0,
                mac,
                selection: Selection::Offer,
                reply: None,
            });
        }
        Ok(Self {
            mac,
            epoch: config_epoch(),
            xid: next_xid(mac),
            selection: Selection::Offer,
            attempt: 0,
            link_deadline: tsc_deadline_ms(LINK_WAIT_MS),
            deadline: 0,
            exchange_deadline: 0,
        })
    }

    fn send(&mut self) {
        let selection = self.selection;
        {
            let mut rx = RECEIVE.lock();
            *rx = Some(Receive {
                xid: self.xid,
                mac: self.mac,
                selection,
                reply: None,
            });
        }
        let secs = ((self.attempt.saturating_sub(1)) * 2) as u16;
        let payload = packet::request(self.xid, self.mac, secs, selection);
        let mut frame = [0u8; 342];
        let len = build_udp_payload_frame(
            self.mac, [255; 6], [0; 4], [255; 4], 68, 67, &payload, &mut frame,
        );
        let _ = NET_STACK.lock().nic.transmit_frame(&frame[..len]);
        self.deadline = tsc_deadline_ms(RETRY_MS[self.attempt - 1]);
    }

    pub fn poll(&mut self) -> Poll<Result<NetConfig, &'static str>> {
        if config_epoch() != self.epoch {
            return Poll::Ready(Err("La configuracion de red cambio durante DHCPv4"));
        }
        if self.exchange_deadline == 0 {
            if !NET_STACK.lock().nic.link_up() && !tsc_expired(self.link_deadline) {
                return Poll::Pending;
            }
            // Try DORA even if the NIC still reports link down after the wait.
            self.exchange_deadline = tsc_deadline_ms(EXCHANGE_TIMEOUT_MS);
        }
        if tsc_expired(self.exchange_deadline) {
            return Poll::Ready(Err(TIMEOUT));
        }
        let reply = RECEIVE.lock().as_mut().and_then(|rx| rx.reply.take());
        match reply {
            Some(Reply {
                kind: ReplyKind::Offer,
                config,
            }) => {
                crate::early_println!(
                    "[ostd::net::dhcp] DHCPOFFER: IP={}",
                    core::net::Ipv4Addr::from(config.ip)
                );
                self.selection = Selection::Ack(config);
                self.attempt = 0;
            }
            Some(Reply {
                kind: ReplyKind::Ack,
                config,
            }) => {
                if !apply_config_if_current(config, Some(self.epoch)) {
                    return Poll::Ready(Err("La configuracion de red cambio durante DHCPv4"));
                }
                crate::early_println!(
                    "[ostd::net::dhcp] DHCP_OK confirmado: IP={} MASK={} GW={} DNS={} DNS2={} Lease={}s (DHCPACK confirmado: IP={})",
                    core::net::Ipv4Addr::from(config.ip),
                    core::net::Ipv4Addr::from(config.netmask),
                    core::net::Ipv4Addr::from(config.gateway),
                    core::net::Ipv4Addr::from(config.dns),
                    core::net::Ipv4Addr::from(config.dns2),
                    config.lease_secs,
                    core::net::Ipv4Addr::from(config.ip)
                );
                return Poll::Ready(Ok(config));
            }
            Some(Reply {
                kind: ReplyKind::Nak,
                ..
            }) => {
                crate::early_println!(
                    "[ostd::net::dhcp] DHCPNAK recibido tras REQUEST, reiniciando DORA"
                );
                self.xid = next_xid(self.mac);
                self.selection = Selection::Offer;
                self.attempt = 0;
            }
            None if self.deadline != 0 && !tsc_expired(self.deadline) => return Poll::Pending,
            None => {}
        }

        if self.attempt == RETRY_MS.len() {
            return Poll::Ready(Err(TIMEOUT));
        }
        self.attempt += 1;
        if matches!(self.selection, Selection::Offer) {
            crate::early_println!(
                "[ostd::net::dhcp] DORA intento {}/{} (UDP 68->67, XID={:#010x})",
                self.attempt,
                RETRY_MS.len(),
                self.xid
            );
        }
        self.send();
        Poll::Pending
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        *RECEIVE.lock() = None;
    }
}

/// Synchronous entry point for boot and the CLI. RX and each wait run without network locks held.
pub fn renew_dhcp() -> Result<NetConfig, &'static str> {
    let mut exchange = Exchange::start()?;
    loop {
        let irq = super::hal::irq_epoch();
        super::rx_dispatch::drain_nic_frames(64);
        if let Poll::Ready(result) = exchange.poll() {
            return result;
        }
        let deadline = if exchange.exchange_deadline == 0 {
            exchange.link_deadline
        } else {
            exchange.deadline.min(exchange.exchange_deadline)
        };
        super::rx_dispatch::wait_net_irq_brief(irq, deadline);
    }
}

/// Boot-time DHCP discovery with a bounded fallback to 10.0.2.15/24.
pub fn discover_and_configure() {
    if let Err(reason) = renew_dhcp() {
        let fallback = NetConfig::fallback();
        apply_config(fallback);
        let snap = super::snapshot();
        crate::early_println!(
            "[ostd::net::dhcp] {} -> FALLBACK_STATIC (fallback IP={}/24) GW={} DNS={} TX={} RX={}",
            reason,
            core::net::Ipv4Addr::from(fallback.ip),
            core::net::Ipv4Addr::from(fallback.gateway),
            core::net::Ipv4Addr::from(fallback.dns),
            snap.tx_packets,
            snap.rx_packets
        );
    }
}
