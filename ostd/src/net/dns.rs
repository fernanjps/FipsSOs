//! Minimal RFC 1035 In-Kernel DNS Resolver Client (`ostd::net::dns`) over UDP.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU16, AtomicU64, Ordering};

use crate::sync::SpinLock;
use super::{config_epoch, config_snapshot, read_tsc, udp};

struct DnsCacheEntry {
    ip: [u8; 4],
    expire_tick: u64,
    epoch: u64,
    resolver: ([u8; 4], u16),
}

static DNS_CACHE: SpinLock<BTreeMap<String, DnsCacheEntry>> = SpinLock::new(BTreeMap::new());
static NEXT_TXID: AtomicU16 = AtomicU16::new(0x5F01);
static DNS_QUERIES: AtomicU64 = AtomicU64::new(0);
static DNS_CACHE_HITS: AtomicU64 = AtomicU64::new(0);

#[inline]
pub fn stats() -> (u64, u64) {
    (
        DNS_QUERIES.load(Ordering::Relaxed),
        DNS_CACHE_HITS.load(Ordering::Relaxed),
    )
}

/// Clears all cached DNS A-record resolutions (e.g. after a network reconfiguration).
pub fn clear_cache() {
    DNS_CACHE.lock().clear();
}

fn parse_ipv4_literal(s: &str) -> Option<[u8; 4]> {
    let mut octs = [0u8; 4];
    let mut n = 0usize;
    for part in s.split('.') {
        if n >= 4 {
            return None;
        }
        octs[n] = part.parse::<u8>().ok()?;
        n += 1;
    }
    (n == 4).then_some(octs)
}

fn encode_dns_query(hostname: &str, txid: u16) -> Result<Vec<u8>, &'static str> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1 standard query
    pkt.extend_from_slice(&1u16.to_be_bytes());      // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes());      // ANCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes());      // NSCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes());      // ARCOUNT = 0

    let trimmed = hostname.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("Nombre DNS invalido");
    }
    for label in trimmed.split('.') {
        let len = label.len();
        if len == 0 || len > 63 {
            return Err("Etiqueta DNS invalida");
        }
        pkt.push(len as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // root label
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A (1)
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN (1)
    Ok(pkt)
}

/// Decodes an RFC 1035 domain name starting at `off`, following up to 16 `0xC0` pointers.
fn decode_dns_name(pkt: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut next_off = None;
    let mut jumps = 0usize;
    while off < pkt.len() {
        let len = pkt[off];
        if (len & 0xC0) == 0xC0 {
            if off + 2 > pkt.len() || jumps >= 16 {
                return None;
            }
            if next_off.is_none() {
                next_off = Some(off + 2);
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[off + 1] as usize);
            if ptr < 12 || ptr >= off {
                return None;
            }
            off = ptr;
            jumps += 1;
            continue;
        }
        if len == 0 {
            let end = next_off.unwrap_or(off + 1);
            return Some((out, end));
        }
        if len > 63 || off + 1 + (len as usize) > pkt.len() {
            return None;
        }
        if !out.is_empty() {
            if out.len() + 1 + (len as usize) > 253 {
                return None;
            }
            out.push('.');
        }
        let label = core::str::from_utf8(&pkt[off + 1..off + 1 + usize::from(len)]).ok()?;
        if !label.bytes().all(|byte| byte.is_ascii_graphic() && byte != b'.') {
            return None;
        }
        out.push_str(label);
        off += 1 + (len as usize);
    }
    None
}

enum DnsAnswer {
    A([u8; 4], u32),
    Cname(String, u32),
}

fn parse_dns_reply(pkt: &[u8], query: &[u8]) -> Option<DnsAnswer> {
    let header = pkt.get(..12)?;
    let flags = u16::from_be_bytes(header[2..4].try_into().ok()?);
    if header[..2] != query[..2] || flags & 0xfa0f != 0x8000 || header[4..6] != [0, 1]
        || !pkt.get(12..query.len())?.eq_ignore_ascii_case(&query[12..])
    {
        return None;
    }
    let an_count = u16::from_be_bytes(header[6..8].try_into().ok()?);
    let (mut current, question_end) = decode_dns_name(pkt, 12)?;
    if question_end + 4 != query.len() {
        return None;
    }
    let mut chain_ttl = u32::MAX;
    for hop in 0..=4 {
        let mut off = query.len();
        let mut address = None;
        let mut target: Option<String> = None;
        for _ in 0..an_count {
            let (owner, next) = decode_dns_name(pkt, off)?;
            let rr = pkt.get(next..next + 10)?;
            let rtype = u16::from_be_bytes(rr[0..2].try_into().ok()?);
            let ttl = u32::from_be_bytes(rr[4..8].try_into().ok()?);
            let rdlen = usize::from(u16::from_be_bytes(rr[8..10].try_into().ok()?));
            let rdata_at = next + 10;
            off = rdata_at + rdlen;
            let rdata = pkt.get(rdata_at..off)?;
            if rr[2..4] != [0, 1] || !owner.eq_ignore_ascii_case(&current) {
                continue;
            }
            match rtype {
                1 if rdata.len() == 4 && address.is_none() => {
                    address = Some((rdata.try_into().ok()?, ttl));
                }
                5 if !rdata.is_empty() => {
                    let (alias, end) = decode_dns_name(pkt, rdata_at)?;
                    if end != off || alias.is_empty()
                        || target.as_ref().is_some_and(|name| !name.eq_ignore_ascii_case(&alias))
                    {
                        return None;
                    }
                    target = Some(alias);
                    chain_ttl = chain_ttl.min(ttl);
                }
                5 => return None,
                _ => {}
            }
        }
        if let Some(alias) = target {
            if address.is_some() || alias.eq_ignore_ascii_case(&current) {
                return None;
            }
            current = alias;
        } else if let Some((ip, ttl)) = address {
            return Some(DnsAnswer::A(ip, chain_ttl.min(ttl)));
        } else {
            return (hop > 0).then_some(DnsAnswer::Cname(current, chain_ttl));
        }
    }
    None
}

/// Resolves an IPv4 address for `hostname` using configured DNS servers, with fallback to `1.1.1.1`/`8.8.8.8`.
pub fn resolve_a(hostname: &str) -> Result<[u8; 4], &'static str> {
    let (cfg, epoch) = config_snapshot();
    let mut servers = [[0u8; 4]; 4];
    let mut count = 0usize;
    for cand in [cfg.dns, cfg.dns2] {
        if cand != [0; 4] && !servers[..count].contains(&cand) {
            servers[count] = cand;
            count += 1;
        }
    }
    if cfg.gateway != [0; 4] {
        for pub_dns in [[1, 1, 1, 1], [8, 8, 8, 8]] {
            if !servers[..count].contains(&pub_dns) && count < servers.len() {
                servers[count] = pub_dns;
                count += 1;
            }
        }
    }
    for &srv in &servers[..count] {
        if let Ok(ip) = resolve(hostname, srv, 53, epoch) {
            return Ok(ip);
        }
    }
    Err("Timeout o fallo resolviendo registro A/CNAME en DNS")
}

/// Resolves an IPv4 address for `hostname` by sending an RFC 1035 UDP query to `dns_ip:dns_port`.
pub fn resolve_a_via(hostname: &str, dns_ip: [u8; 4], dns_port: u16) -> Result<[u8; 4], &'static str> {
    resolve(hostname, dns_ip, dns_port, config_epoch())
}

fn resolve(hostname: &str, dns_ip: [u8; 4], dns_port: u16, epoch: u64) -> Result<[u8; 4], &'static str> {
    let name = hostname.trim();
    if let Some(ip) = parse_ipv4_literal(name) {
        return Ok(ip);
    }
    if name.eq_ignore_ascii_case("localhost") {
        return Ok([127, 0, 0, 1]);
    }

    if dns_ip == [0; 4] {
        return Err("No hay servidor DNS configurado");
    }
    let now_tick = crate::arch::idt::timer_ticks();
    {
        let cache = DNS_CACHE.lock();
        if let Some(hit) = cache.get(name) {
            if now_tick < hit.expire_tick && hit.epoch == epoch
                && config_epoch() == epoch && hit.resolver == (dns_ip, dns_port)
            {
                DNS_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
                return Ok(hit.ip);
            }
        }
    }

    let mut current = String::from(name);
    let mut resolved = None;
    let mut alias_ttl = u32::MAX;
    for _hop in 0..4 {
        let txid = NEXT_TXID.fetch_add(1, Ordering::Relaxed) ^ ((read_tsc() & 0xFF) as u16);
        let query = encode_dns_query(&current, txid)?;
        let sid = udp::create_socket().map_err(|_| "Sin socket UDP para consulta DNS")?;
        if udp::connect(sid, dns_ip, dns_port).is_err() {
            let _ = udp::close(sid);
            return Err("No se pudo asociar el socket DNS");
        }
        DNS_QUERIES.fetch_add(1, Ordering::Relaxed);

        let mut rx_buf = [0u8; 512];
        let mut answer = None;
        for _attempt in 0..2 {
            if config_epoch() != epoch || udp::sendto(sid, &query, None).is_err() {
                break;
            }
            if let Ok((n, _, _)) = udp::recvfrom(sid, &mut rx_buf, false) {
                if let Some(ans) = parse_dns_reply(&rx_buf[..n], &query) {
                    answer = Some(ans);
                    break;
                }
            }
        }
        let _ = udp::close(sid);

        match answer {
            Some(DnsAnswer::A(ip, ttl_sec)) => {
                let ttl_ticks = u64::from(ttl_sec.min(alias_ttl).min(300)) * 100;
                let mut cache = DNS_CACHE.lock();
                if config_epoch() == epoch && ttl_ticks != 0 {
                    cache.insert(
                        String::from(name),
                        DnsCacheEntry {
                            ip,
                            expire_tick: now_tick.saturating_add(ttl_ticks),
                            epoch,
                            resolver: (dns_ip, dns_port),
                        },
                    );
                }
                resolved = Some(ip);
                break;
            }
            Some(DnsAnswer::Cname(next_name, ttl)) => {
                alias_ttl = alias_ttl.min(ttl);
                current = next_name;
            }
            None => break,
        }
    }
    resolved.ok_or("Timeout o fallo resolviendo registro A en DNS")
}
