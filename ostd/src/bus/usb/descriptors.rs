//! Hardware-independent xHCI capability and HID descriptor decoding.
use alloc::vec::Vec;

pub const BIOS_OWNED: u32 = 1 << 16;
pub const OS_OWNED: u32 = 1 << 24;

/// The first pointer is absolute in DWORDs. Subsequent pointers are relative.
pub fn legacy_offset(first: u16, size: usize, mut read: impl FnMut(usize) -> u32)
    -> Result<Option<usize>, ()>
{
    if first == 0 { return Ok(None); }
    let mut off = usize::from(first) * 4;
    for _ in 0..256 {
        if off < 0x20 || off.checked_add(4).is_none_or(|end| end > size) { return Err(()); }
        let header = read(off);
        if header == u32::MAX { return Err(()); }
        if header & 0xff == 1 {
            // A next capability must not alias USBLEGCTLSTS.
            if header & 0xff00 == 0x100 || off.checked_add(8).is_none_or(|end| end > size) {
                return Err(());
            }
            return Ok(Some(off));
        }
        let next = ((header >> 8) & 0xff) as usize;
        if next == 0 { return Ok(None); }
        // Unsigned relative links cannot go backwards without wrapping.
        off = off.checked_add(next * 4).ok_or(())?;
    }
    Err(())
}

/// Disjoint operational, doorbell and runtime register ranges within BAR0.
pub struct RegisterWindows(pub [(usize, usize); 3]);

impl RegisterWindows {
    pub fn valid(&self, size: usize) -> bool {
        self.0.iter().enumerate().all(|(i, &(start, end))| {
            start >= 0x20 && start < end && end <= size &&
                self.0[..i].iter().all(|&(lo, hi)| end <= lo || start >= hi)
        })
    }

    pub fn extended(&self, off: usize, bytes: usize) -> bool {
        off.checked_add(bytes).is_some_and(|end|
            self.0.iter().all(|&(lo, hi)| end <= lo || off >= hi))
    }
}

/// A stuck semaphore, vanished function or changed capability ID is fatal
/// to this controller only. An iteration cap also covers a frozen clock.
pub fn wait_owned(mut read: impl FnMut() -> u32, mut expired: impl FnMut() -> bool) -> bool {
    for _ in 0..50_000_000 {
        let header = read();
        if header & 0xff != 1 { return false; }
        if header & (BIOS_OWNED | OS_OWNED) == OS_OWNED { return true; }
        if expired() { break; }
        core::hint::spin_loop();
    }
    false
}

/// Validate the complete configuration before accepting any interface,
/// including MSC fallback after an invalid composite HID descriptor.
pub fn valid_config(buf: &[u8]) -> bool {
    if buf.len() < 9 || buf[0] != 9 || buf[1] != 2 || buf[5] == 0
        || usize::from(u16::from_le_bytes([buf[2], buf[3]])) != buf.len() {
        return false;
    }
    let mut rest = &buf[9..];
    let mut hid = false;
    while !rest.is_empty() {
        let n = usize::from(rest[0]);
        if n < 2 || n > rest.len() { return false; }
        match rest[1] {
            2 => return false,
            4 if n < 9 => return false,
            4 => hid = rest[5] == 3,
            5 if n < 7 => return false,
            0x21 if hid && (n < 9 || rest[5] == 0 || n != 6 + 3 * usize::from(rest[5])) => return false,
            _ => {}
        }
        rest = &rest[n..];
    }
    true
}

pub fn report_bytes(packet: u16, residual: u32) -> Option<usize> {
    if packet == 0 || packet > 64 { return None; }
    usize::from(packet).checked_sub(residual as usize)
}

pub fn disable_smi(ctl: u32) -> u32 {
    // Preserve reserved fields, disable all enables and acknowledge latched W1C events.
    (ctl & 0x000e_1fee) | 0xe000_0000
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HidDeviceKind {
    Keyboard,
    Mouse,
    Gamepad,
}

impl HidDeviceKind {
    pub const fn usage_id(self) -> u8 {
        match self {
            Self::Keyboard => 0x06,
            Self::Mouse => 0x02,
            Self::Gamepad => 0x05,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Keyboard => "Teclado USB HID",
            Self::Mouse => "Raton USB HID",
            Self::Gamepad => "Gamepad USB HID",
        }
    }
}

#[derive(Clone, Copy)]
pub struct BootEndpoint {
    pub configuration: u8,
    pub interface: u8,
    pub kind: HidDeviceKind,
    pub is_boot: bool,
    pub report_len: u16,
    pub dci: u8,
    pub max_packet: u16,
    pub interval: u8,
}

pub fn parse_boot_endpoints(buf: &[u8]) -> Vec<BootEndpoint> {
    let mut endpoints: Vec<BootEndpoint> = Vec::new();
    if !valid_config(buf) {
        return endpoints;
    }
    let mut i = 0;
    let mut interface: Option<(u8, HidDeviceKind, bool)> = None;
    let mut gamepad_fallback: Option<BootEndpoint> = None;
    let mut report_len = 0;
    while i + 2 <= buf.len() {
        let len = usize::from(buf[i]);
        if len < 2 || i + len > buf.len() {
            return Vec::new();
        }
        match buf[i + 1] {
            4 => {
                interface = None;
                report_len = 0;
                if buf[i + 3] == 0 && buf[i + 4] != 0 && buf[i + 5] == 3 {
                    if buf[i + 6] == 1 {
                        interface = match buf[i + 7] {
                            1 => Some((buf[i + 2], HidDeviceKind::Keyboard, true)),
                            2 => Some((buf[i + 2], HidDeviceKind::Mouse, true)),
                            _ => None,
                        };
                    } else if buf[i + 6] == 0 && buf[i + 7] == 0 {
                        interface = Some((buf[i + 2], HidDeviceKind::Gamepad, false));
                    }
                }
            }
            0x21 if len >= 6 => {
                let entries = usize::from(buf[i + 5]);
                if entries <= (len - 6) / 3 {
                    for entry in buf[i + 6..i + 6 + entries * 3].chunks_exact(3) {
                        if entry[0] == 0x22 { report_len = u16::from_le_bytes([entry[1], entry[2]]); }
                    }
                }
            }
            5 if len >= 7 => {
                if let Some((iface, kind, is_boot)) = interface {
                    let address = buf[i + 2];
                    let number = address & 0xf;
                    // One IN transaction per polling interval. Do not mask off
                    // reserved bits or silently accept high-bandwidth endpoints.
                    let max_packet = u16::from_le_bytes([buf[i + 4], buf[i + 5]]);
                    let min = match kind {
                        HidDeviceKind::Keyboard => 8,
                        HidDeviceKind::Mouse => 3,
                        HidDeviceKind::Gamepad => 4,
                    };
                    if address & 0xf0 == 0x80 && number != 0 && buf[i + 3] & 3 == 3
                        && (min..=64).contains(&max_packet) && buf[i + 6] != 0
                        && (is_boot || (1..=2048).contains(&report_len))
                    {
                        let ep = BootEndpoint {
                            configuration: buf[5], interface: iface, kind, is_boot, report_len,
                            dci: number * 2 + 1, max_packet, interval: buf[i + 6],
                        };
                        if is_boot {
                            if !endpoints.iter().any(|e| e.dci == ep.dci || e.interface == iface) {
                                endpoints.push(ep);
                            }
                        } else if gamepad_fallback.is_none() {
                            gamepad_fallback = Some(ep);
                        }
                    }
                }
            }
            _ => {}
        }
        i += len;
    }
    if i != buf.len() { return Vec::new(); }
    if endpoints.is_empty() { endpoints.extend(gamepad_fallback); }
    endpoints
}

/// Some boot mice suppress the wheel under SET_PROTOCOL(Boot). Keep the
/// default report protocol only for a verified boot-compatible byte layout.
/// Report IDs, packed axes and global push/pop require a different decoder.
pub fn wheel_layout(mut desc: &[u8]) -> bool {
    let (mut page, mut size, mut count, mut bits) = (0u32, 0u32, 0u32, 0u32);
    let mut usages = [0; 3];
    let mut num = 0;
    let mut axes = 0;
    while let Some((&tag, rest)) = desc.split_first() {
        let len = match tag & 3 { 3 => 4, n => usize::from(n) };
        if tag == 0xfe || rest.len() < len { return false; }
        let mut raw = [0; 4];
        raw[..len].copy_from_slice(&rest[..len]);
        let value = u32::from_le_bytes(raw);
        desc = &rest[len..];
        match tag & 0xfc {
            0x04 => page = value,
            0x74 => size = value,
            0x94 => count = value,
            0x84 | 0xa4 | 0xb4 => return false,
            0x08 if num < usages.len() => {
                usages[num] = value;
                num += 1;
            }
            0x80 => {
                if size == 0 || count == 0 || size > 64 || count > 64 { return false; }
                let end = bits + size * count;
                if end > 64 { return false; }
                if bits < 8 {
                    if end > 8 || (value & 1 == 0 && (page != 9 || size != 1)) { return false; }
                } else if bits < 32 {
                    if page != 1 || size != 8 || value & 7 != 6 { return false; }
                    for i in 0..count.min(3 - axes) as usize {
                        if i >= num || usages[i] != [0x30, 0x31, 0x38][axes as usize] { return false; }
                        axes += 1;
                    }
                }
                bits = end;
            }
            _ => {}
        }
        if tag & 0x0c == 0 { num = 0; }
    }
    axes == 3 && bits % 8 == 0
}

/// Decoded USB HID Boot Mouse report (`buttons`, signed `dx`, `dy`, `wheel`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HidMouseReport {
    pub buttons: u8,
    pub dx: i8,
    pub dy: i8,
    pub wheel: i8,
}

/// Accepts any Boot/Extended HID mouse report of 3 to 8 bytes, taking the first 3 bytes
/// (`buttons`, `dx`, `dy`) and optional 4th byte (`wheel`) for compatibility with 5–8 byte mice.
pub fn parse_hid_mouse_report(rep: &[u8]) -> Option<HidMouseReport> {
    if !(3..=8).contains(&rep.len()) {
        return None;
    }
    let buttons = rep[0] & 7;
    let dx = rep[1] as i8;
    let dy = rep[2] as i8;
    let wheel = if rep.len() >= 4 { rep[3] as i8 } else { 0 };
    Some(HidMouseReport { buttons, dx, dy, wheel })
}
