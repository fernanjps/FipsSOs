//! CDC control/data association and little-endian RNDIS wire format.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Protocol {
    Ecm(u8), // iMACAddress
    Rndis,
}

#[derive(Copy, Clone, Debug)]
pub struct Function {
    pub protocol: Protocol,
    pub config: u8,
    pub control: u8,
    pub data: u8,
    pub alt: u8,
    pub rx: (u8, u16),
    pub tx: (u8, u16),
}

fn records(mut rest: &[u8]) -> impl Iterator<Item = &[u8]> + Clone {
    core::iter::from_fn(move || {
        let len = usize::from(*rest.first()?);
        let (d, tail) = rest.split_at_checked(len)?;
        rest = tail;
        (len >= 2).then_some(d)
    })
}

pub fn parse(buf: &[u8]) -> Option<Function> {
    if !super::descriptors::valid_config(buf) { return None; }
    let all = records(&buf[9..]);
    let mut scan = all.clone();
    while let Some(ctrl) = scan.next() {
        if ctrl[1] != 4 || ctrl[3] != 0 { continue; }
        let mut protocol = match &ctrl[5..8] {
            [2, 6, _] => Protocol::Ecm(0),
            [2, 2, 255] | [0xe0, 1, 3] => Protocol::Rndis,
            _ => continue,
        };
        let control = ctrl[2];
        let mut slave = None;
        for d in scan.clone().take_while(|d| d[1] != 4) {
            match d {
                [_, 0x24, 6, master, data, ..] if *master == control && *data != control => {
                    if slave.replace(*data).is_some() { return None; }
                }
                [2, 0x24] | [3..=4, 0x24, 0 | 1, ..] | [3, 0x24, 2] => return None,
                [13, 0x24, 15, mac, ..] if protocol == Protocol::Ecm(0) && *mac != 0 => protocol = Protocol::Ecm(*mac),
                [_, 0x24, 6 | 15, ..] => return None,
                _ => (),
            }
        }
        if protocol == Protocol::Ecm(0) { continue; }
        let data = slave.or_else(|| control.checked_add(1))?;
        let mut it = all.clone();
        while let Some(iface) = it.next() {
            if iface[1] != 4 || iface[2] != data || iface[5] != 10 || iface[4] != 2 { continue; }
            let (mut rx, mut tx) = (None, None);
            for ep in it.clone().take_while(|d| d[1] != 4).filter(|d| d[1] == 5) {
                let addr = ep[2];
                let mps = u16::from_le_bytes([ep[4], ep[5]]);
                if ep[3] & 3 != 2 || addr & 0x70 != 0 || addr & 15 == 0 ||
                    !matches!(mps, 8 | 16 | 32 | 64 | 512 | 1024) { return None; }
                let dest = if addr & 128 != 0 { &mut rx } else { &mut tx };
                if dest.replace((addr, mps)).is_some() { return None; }
            }
            return Some(Function { protocol, config: buf[5], control, data, alt: iface[3], rx: rx?, tx: tx? });
        }
    }
    None
}

pub fn language(d: &[u8]) -> Option<u16> {
    if d.len() < 4 || d.len() % 2 != 0 || d[1] != 3 || usize::from(d[0]) != d.len() {
        return None;
    }
    let lang = u16::from_le_bytes([d[2], d[3]]);
    (lang != 0).then_some(lang)
}

fn unicast(mac: [u8; 6]) -> Option<[u8; 6]> {
    (mac[0] & 1 == 0 && mac != [0; 6]).then_some(mac)
}

pub fn mac_string(d: &[u8]) -> Option<[u8; 6]> {
    if d.get(..2)? != [26, 3] || d.len() != 26 { return None; }
    let mut mac = [0; 6];
    for (i, c) in d[2..].chunks_exact(2).enumerate() {
        if c[1] != 0 { return None; }
        mac[i / 2] = (mac[i / 2] << 4) | (c[0] as char).to_digit(16)? as u8;
    }
    unicast(mac)
}

pub const INIT: u32 = 2;
pub const QUERY: u32 = 4;
pub const SET: u32 = 5;
const ADDRESS: u32 = 0x01010102;
const FILTER: u32 = 0x0001010e;
pub const CONTROL_BYTES: usize = 1024;
pub const RX_BYTES: usize = 4096;
pub const HEADER: usize = 44;

fn word(buf: &[u8], pos: usize) -> Option<u32> {
    Some(u32::from_le_bytes(buf.get(pos..pos + 4)?.try_into().ok()?))
}

fn put(buf: &mut [u8], pos: usize, value: u32) {
    buf[pos..pos + 4].copy_from_slice(&value.to_le_bytes());
}

pub fn request(op: u32, id: u32, buffer: &mut [u8; 32]) -> Option<&[u8]> {
    let words: &[u32] = match op {
        INIT => &[INIT, 24, id, 1, 0, RX_BYTES as u32],
        QUERY => &[QUERY, 28, id, ADDRESS, 0, 0, 0],
        SET => &[SET, 32, id, FILTER, 4, 20, 0, 0x0d], // directed, all multicast, broadcast
        _ => return None,
    };
    for (i, &value) in words.iter().enumerate() { put(buffer, i * 4, value); }
    Some(&buffer[..words.len() * 4])
}

pub fn completion(op: u32, id: u32, bytes: &[u8]) -> Option<Option<[u8; 6]>> {
    if bytes.len() > CONTROL_BYTES || word(bytes, 4)? as usize != bytes.len() { return None; }
    let msg = bytes;
    if word(msg, 0)? != (op | 0x80000000) || word(msg, 8)? != id || word(msg, 12)? != 0 {
        return None;
    }
    match op {
        INIT if msg.len() >= 52 && word(msg, 16)? == 1 && word(msg, 28)? == 0
            && word(msg, 32)? != 0 && word(msg, 36)? >= 1558 => Some(None),
        QUERY if word(msg, 16)? == 6 => {
            let offset = 8usize.checked_add(word(msg, 20)? as usize)?;
            if offset < 24 || offset % 4 != 0 { return None; }
            Some(Some(unicast(msg.get(offset..)?.get(..6)?.try_into().ok()?)?))
        }
        SET if msg.len() == 16 => Some(None),
        _ => None,
    }
}

pub fn packet_header(len: usize) -> Option<[u8; HEADER]> {
    if !(14..=1514).contains(&len) { return None; }
    let mut h = [0; HEADER];
    put(&mut h, 0, 1);
    put(&mut h, 4, (len + HEADER) as u32);
    put(&mut h, 8, (HEADER - 8) as u32);
    put(&mut h, 12, len as u32);
    Some(h)
}

pub fn packet(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    if bytes.len() > RX_BYTES { return None; }
    let (msg, rest) = bytes.split_at_checked(word(bytes, 4)? as usize)?;
    let off = (word(msg, 8)? as usize).checked_add(8)?;
    let len = word(msg, 12)? as usize;
    if word(msg, 0)? != 1 || off < HEADER || off % 4 != 0 || !(14..=1514).contains(&len)
        || msg.get(16..HEADER)?.iter().any(|&v| v != 0) { return None; }
    Some((msg.get(off..off.checked_add(len)?)?, rest))
}

/// Validate the whole USB transfer before exposing its first frame. One
/// trailing zero is allowed for devices avoiding a zero-length USB packet.
pub fn valid_batch(mut bytes: &[u8]) -> bool {
    loop {
        let Some((_, rest)) = packet(bytes) else { return false; };
        if rest.is_empty() || rest == [0] { return true; }
        bytes = rest;
    }
}
