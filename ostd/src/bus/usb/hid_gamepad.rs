//! USB HID Gamepad/Joystick decoder (Usage Page 0x01, Usage 0x04/0x05)
//! and shared 16-byte state snapshot for `/dev/js0`.

use core::sync::atomic::{AtomicU64, Ordering};
use crate::sync::SpinLock;

/// Compact 16-byte gamepad state exposed to userland via `/dev/js0`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GamepadState {
    pub buttons_mask: u16,
    pub dpad: u8,
    pub connected: u8,
    pub axis_lx: i16,
    pub axis_ly: i16,
    pub axis_rx: i16,
    pub axis_ry: i16,
    pub seq: u32,
}

static GAMEPAD: SpinLock<GamepadState> = SpinLock::new(GamepadState {
    buttons_mask: 0,
    dpad: 0,
    connected: 0,
    axis_lx: 0,
    axis_ly: 0,
    axis_rx: 0,
    axis_ry: 0,
    seq: 0,
});
static GAMEPAD_EVENTS: AtomicU64 = AtomicU64::new(0);

/// Returns `true` if a USB HID Report Descriptor declares Generic Desktop (0x01)
/// with Joystick (0x04) or Gamepad (0x05) top-level usage.
pub fn is_gamepad_report_descriptor(desc: &[u8]) -> bool {
    let mut i = 0usize;
    let mut generic_desktop = false;
    let mut usage = None;
    let mut depth = 0usize;
    let mut found = false;
    while i < desc.len() {
        let prefix = desc[i];
        if prefix == 0xFE {
            if desc.len() - i < 3 { return false; }
            let len = 3 + usize::from(desc[i + 1]);
            if len > desc.len() - i { return false; }
            i += len;
            continue;
        }
        let size = match prefix & 0x03 {
            3 => 4,
            n => usize::from(n),
        };
        if size >= desc.len() - i { return false; }
        let tag_type = (prefix >> 2) & 0x3F;
        let mut value = [0; 4];
        value[..size].copy_from_slice(&desc[i + 1..i + 1 + size]);
        let value = u32::from_le_bytes(value);
        match tag_type {
            0x01 if size != 0 => generic_desktop = value == 1,
            0x02 if size != 0 => usage = Some(if size == 4 { value } else if generic_desktop { value | 0x10000 } else { 0 }),
            0x21 => return false, // Report IDs are outside the supported fixed layouts.
            0x28 if size == 1 => {
                if depth == 0 && value == 1 && matches!(usage, Some(0x10004 | 0x10005)) {
                    found = true;
                }
                depth += 1;
            }
            0x30 => {
                if depth == 0 { return false; }
                depth -= 1;
            }
            _ => {}
        }
        if tag_type & 3 == 0 { usage = None; }
        i += 1 + size;
    }
    found && depth == 0
}

#[inline]
fn hat_to_dpad(hat: u8) -> u8 {
    match hat & 0x0F {
        0 => 0x01,       // N -> Up
        1 => 0x01 | 0x08,// NE -> Up+Right
        2 => 0x08,       // E -> Right
        3 => 0x02 | 0x08,// SE -> Down+Right
        4 => 0x02,       // S -> Down
        5 => 0x02 | 0x04,// SW -> Down+Left
        6 => 0x04,       // W -> Left
        7 => 0x01 | 0x04,// NW -> Up+Left
        _ => 0x00,
    }
}

#[inline]
fn u8_axis_to_i16(v: u8) -> i16 {
    ((i32::from(v) - 128) * 256).clamp(i16::MIN as i32, i16::MAX as i32) as i16
}

/// Decodes the supported fixed layouts, without a Report ID prefix.
/// Four axes: `[lx, ly, rx, ry, buttons_low:hat, buttons_high, ...]`.
/// Two axes: `[lx, ly, hat, buttons_low, buttons_high?]`.
pub fn parse_hid_gamepad_report(rep: &[u8]) -> Option<GamepadState> {
    if rep.len() < 4 || rep.len() > 64 {
        return None;
    }
    if rep.len() >= 6 {
        let lx = u8_axis_to_i16(rep[0]);
        let ly = u8_axis_to_i16(rep[1]);
        let rx = u8_axis_to_i16(rep[2]);
        let ry = u8_axis_to_i16(rep[3]);
        let dpad = hat_to_dpad(rep[4] & 0x0F);
        let btns = (u16::from(rep[5]) << 4) | u16::from(rep[4] >> 4);
        return Some(GamepadState {
            buttons_mask: btns,
            dpad,
            connected: 1,
            axis_lx: lx,
            axis_ly: ly,
            axis_rx: rx,
            axis_ry: ry,
            seq: 0,
        });
    }
    Some(GamepadState {
        buttons_mask: u16::from_le_bytes([rep[3], rep.get(4).copied().unwrap_or(0)]) & 0x0FFF,
        dpad: hat_to_dpad(rep[2] & 0x0F),
        connected: 1,
        axis_lx: u8_axis_to_i16(rep[0]),
        axis_ly: u8_axis_to_i16(rep[1]),
        axis_rx: 0,
        axis_ry: 0,
        seq: 0,
    })
}

pub fn set_connected(connected: bool) {
    let mut g = GAMEPAD.lock();
    g.connected = u8::from(connected);
    if !connected {
        g.buttons_mask = 0;
        g.dpad = 0;
        g.axis_lx = 0;
        g.axis_ly = 0;
        g.axis_rx = 0;
        g.axis_ry = 0;
    }
    g.seq = g.seq.wrapping_add(1);
}

pub fn on_usb_hid_report(rep: &[u8]) {
    if let Some(parsed) = parse_hid_gamepad_report(rep) {
        let mut g = GAMEPAD.lock();
        let next_seq = g.seq.wrapping_add(1);
        *g = parsed;
        g.seq = next_seq;
        GAMEPAD_EVENTS.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn inject_test_state(
    buttons_mask: u16,
    dpad: u8,
    connected: u8,
    axis_lx: i16,
    axis_ly: i16,
    axis_rx: i16,
    axis_ry: i16,
) -> u32 {
    let mut g = GAMEPAD.lock();
    g.buttons_mask = if connected == 0 { 0 } else { buttons_mask };
    g.dpad = if connected == 0 { 0 } else { dpad };
    g.connected = u8::from(connected != 0);
    g.axis_lx = if connected == 0 { 0 } else { axis_lx };
    g.axis_ly = if connected == 0 { 0 } else { axis_ly };
    g.axis_rx = if connected == 0 { 0 } else { axis_rx };
    g.axis_ry = if connected == 0 { 0 } else { axis_ry };
    g.seq = g.seq.wrapping_add(1);
    GAMEPAD_EVENTS.fetch_add(1, Ordering::Relaxed);
    g.seq
}

pub fn snapshot() -> GamepadState {
    *GAMEPAD.lock()
}

pub fn events_count() -> u64 {
    GAMEPAD_EVENTS.load(Ordering::Relaxed)
}

pub fn to_le_bytes(st: &GamepadState) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..2].copy_from_slice(&st.buttons_mask.to_le_bytes());
    out[2] = st.dpad;
    out[3] = st.connected;
    out[4..6].copy_from_slice(&st.axis_lx.to_le_bytes());
    out[6..8].copy_from_slice(&st.axis_ly.to_le_bytes());
    out[8..10].copy_from_slice(&st.axis_rx.to_le_bytes());
    out[10..12].copy_from_slice(&st.axis_ry.to_le_bytes());
    out[12..16].copy_from_slice(&st.seq.to_le_bytes());
    out
}
