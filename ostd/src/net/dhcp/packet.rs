//! DHCP wire encoding and validation, kept independent of NIC and exchange state.

use super::super::config::{
    is_valid_host_in_subnet, is_valid_netmask, is_valid_unicast_ip, same_subnet,
};
use super::{NetConfig, NetMode, Selection};

const COOKIE: [u8; 4] = [0x63, 0x82, 0x53, 0x63];
const HEADER_LEN: usize = 240;
const PAD: u8 = 0;
const END: u8 = 255;
const MASK: u8 = 1;
const ROUTER: u8 = 3;
const DNS: u8 = 6;
const REQUESTED_IP: u8 = 50;
const LEASE: u8 = 51;
const OVERLOAD: u8 = 52;
const TYPE: u8 = 53;
const SERVER: u8 = 54;
const PARAMETERS: u8 = 55;
const DISCOVER: u8 = 1;
const REQUEST: u8 = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum ReplyKind {
    Offer = 2,
    Ack = 5,
    Nak = 6,
}

#[derive(Clone, Copy)]
pub(super) struct Reply {
    pub kind: ReplyKind,
    pub config: NetConfig,
}

pub(super) fn request(xid: u32, mac: [u8; 6], secs: u16, selection: Selection) -> [u8; 300] {
    let mut out = [0u8; 300];
    out[..3].copy_from_slice(&[1, 1, 6]);
    out[4..8].copy_from_slice(&xid.to_be_bytes());
    out[8..10].copy_from_slice(&secs.to_be_bytes());
    match selection {
        Selection::Renew(cfg, broadcast) => {
            out[10] = if broadcast { 0x80 } else { 0x00 };
            out[12..16].copy_from_slice(&cfg.ip); // ciaddr per RFC 2131 Section 4.3.6
        }
        _ => {
            out[10] = 0x80; // Broadcast replies until the address is assigned.
        }
    }
    out[28..34].copy_from_slice(&mac);
    out[236..HEADER_LEN].copy_from_slice(&COOKIE);

    let mut at = HEADER_LEN;
    let mut append = |code: u8, value: &[u8]| {
        out[at] = code;
        out[at + 1] = value.len() as u8;
        at += 2;
        out[at..at + value.len()].copy_from_slice(value);
        at += value.len();
    };
    match selection {
        Selection::Offer => append(TYPE, &[DISCOVER]),
        Selection::Ack(offer) => {
            append(TYPE, &[REQUEST]);
            append(REQUESTED_IP, &offer.ip);
            append(SERVER, &offer.dhcp_server);
        }
        Selection::Renew(_, _) => {
            append(TYPE, &[REQUEST]);
        }
    }
    append(PARAMETERS, &[MASK, ROUTER, DNS, LEASE]);
    out[at] = END;
    out
}

#[derive(Default)]
struct Options<'a> {
    kind: Option<u8>,
    mask: Option<[u8; 4]>,
    routers: Option<&'a [u8]>,
    dns: Option<&'a [u8]>,
    server: Option<[u8; 4]>,
    lease: Option<u32>,
    overload: Option<u8>,
}

fn set<T>(slot: &mut Option<T>, value: T) -> Option<()> {
    slot.replace(value).is_none().then_some(())
}

impl<'a> Options<'a> {
    fn read(&mut self, mut bytes: &'a [u8], main: bool) -> Option<()> {
        while let Some((&code, rest)) = bytes.split_first() {
            bytes = rest;
            match code {
                PAD => continue,
                END => return Some(()),
                _ => {}
            }
            let (&len, rest) = bytes.split_first()?;
            let (value, remaining) = rest.split_at_checked(usize::from(len))?;
            bytes = remaining;
            match code {
                TYPE if main && value.len() == 1 => set(&mut self.kind, value[0])?,
                MASK if value.len() == 4 => set(&mut self.mask, value.try_into().ok()?)?,
                SERVER if value.len() == 4 => set(&mut self.server, value.try_into().ok()?)?,
                ROUTER if len != 0 && len % 4 == 0 => set(&mut self.routers, value)?,
                DNS if len != 0 && len % 4 == 0 => set(&mut self.dns, value)?,
                LEASE if value.len() == 4 => {
                    set(&mut self.lease, u32::from_be_bytes(value.try_into().ok()?))?;
                }
                OVERLOAD if main && value.len() == 1 && matches!(value[0], 1..=3) => {
                    set(&mut self.overload, value[0])?;
                }
                TYPE | MASK | SERVER | ROUTER | DNS | LEASE | OVERLOAD => return None,
                _ => {}
            }
        }
        self.kind.map(|_| ())
    }
}

fn addresses(bytes: &[u8]) -> impl Iterator<Item = [u8; 4]> + '_ {
    bytes.chunks_exact(4).map(|a| [a[0], a[1], a[2], a[3]])
}

pub(super) fn parse_reply(
    bytes: &[u8],
    dst_ip: [u8; 4],
    xid: u32,
    mac: [u8; 6],
    selection: Selection,
) -> Option<Reply> {
    let (header, options) = bytes.split_at_checked(HEADER_LEN)?;
    if xid == 0
        || header[..3] != [2, 1, 6]
        || header[4..8] != xid.to_be_bytes()
        || header[28..34] != mac
        || header[236..] != COOKIE
    {
        return None;
    }
    let ip: [u8; 4] = header[16..20].try_into().ok()?;
    if dst_ip != [255; 4] && (dst_ip == [0; 4] || dst_ip != ip) {
        return None;
    }
    let mut opts = Options::default();
    opts.read(options, true)?;
    let overload = opts.overload.unwrap_or(0);
    if overload & 1 != 0 {
        opts.read(&header[108..236], false)?;
    }
    if overload & 2 != 0 {
        opts.read(&header[44..108], false)?;
    }

    let siaddr: [u8; 4] = header[20..24].try_into().ok()?;
    let server = opts
        .server
        .or_else(|| is_valid_unicast_ip(siaddr).then_some(siaddr))
        .filter(|&server| is_valid_unicast_ip(server))?;
    let (kind, default_mask) = match (opts.kind?, selection) {
        (kind, Selection::Offer) if kind == ReplyKind::Offer as u8 => {
            // In the absence of option 1, use the default mask for the address class.
            let mask = match ip[0] {
                0..=127 => [255, 0, 0, 0],
                128..=191 => [255, 255, 0, 0],
                _ => [255, 255, 255, 0],
            };
            (ReplyKind::Offer, mask)
        }
        (kind, Selection::Ack(offer)) if server == offer.dhcp_server => {
            if kind == ReplyKind::Nak as u8 && ip == [0; 4] {
                return Some(Reply {
                    kind: ReplyKind::Nak,
                    config: offer,
                });
            }
            if kind != ReplyKind::Ack as u8 || ip != offer.ip {
                return None;
            }
            (ReplyKind::Ack, offer.netmask)
        }
        (kind, Selection::Renew(cur, rebinding)) if rebinding || server == cur.dhcp_server => {
            if kind == ReplyKind::Nak as u8 && (ip == [0; 4] || ip == cur.ip) {
                return Some(Reply {
                    kind: ReplyKind::Nak,
                    config: cur,
                });
            }
            if kind != ReplyKind::Ack as u8 || ip != cur.ip {
                return None;
            }
            (ReplyKind::Ack, cur.netmask)
        }
        _ => return None,
    };

    let netmask = opts.mask.unwrap_or(default_mask);
    if !is_valid_netmask(netmask) || !is_valid_host_in_subnet(ip, netmask) {
        return None;
    }
    // A renewal ACK may omit unchanged options.
    let previous = match selection {
        Selection::Renew(cur, _) => Some(cur),
        _ => None,
    };
    let gateway = opts.routers
        .and_then(|routers| addresses(routers).find(|&router| {
            router != ip
                && same_subnet(ip, router, netmask)
                && is_valid_host_in_subnet(router, netmask)
        }))
        .or_else(|| previous.filter(|c| opts.routers.is_none() && c.netmask == netmask).map(|c| c.gateway))
        .unwrap_or([0; 4]);
    let mut dns = [0u8; 4];
    let mut dns2 = [0u8; 4];
    if let Some(servers) = opts.dns {
        for addr in addresses(servers) {
            if is_valid_unicast_ip(addr) {
                if dns == [0; 4] {
                    dns = addr;
                } else if dns2 == [0; 4] && addr != dns {
                    dns2 = addr;
                    break;
                }
            }
        }
    }
    if let Some(cur) = previous.filter(|_| opts.dns.is_none()) {
        dns = cur.dns;
        dns2 = cur.dns2;
    }
    let lease_secs = opts.lease.filter(|&lease| lease > 0).unwrap_or(3600);
    Some(Reply {
        kind,
        config: NetConfig {
            ip,
            netmask,
            gateway,
            dns,
            dns2,
            dhcp_server: server,
            lease_secs,
            mode: NetMode::Dhcp,
        },
    })
}
