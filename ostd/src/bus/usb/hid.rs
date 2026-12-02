//! USB HID Boot Protocol Decoders for Keyboard (`bInterfaceProtocol = 0x01`)
//! and Mouse (`bInterfaceProtocol = 0x02`).
//!
//! Translates 8-byte Boot Keyboard reports and 3-4 byte Boot Mouse reports into
//! the shared kernel input queues used transparently alongside PS/2.

use super::xhci_enum::XhciHidSlot;

/// Decoded USB HID Boot Mouse report (`buttons`, signed `dx`, `dy`, `wheel`).
#[derive(Debug, Clone, Copy, Default)]
pub struct HidMouseReport {
    pub buttons: u8,
    pub dx: i8,
    pub dy: i8,
    pub wheel: i8,
}

/// Parses a 3-to-8 byte USB HID Boot Protocol mouse report (`[buttons, dx, dy, wheel?]`).
#[inline]
pub fn parse_hid_mouse_report(rep: &[u8; 8]) -> HidMouseReport {
    HidMouseReport {
        buttons: rep[0] & 0x07,
        dx: rep[1] as i8,
        dy: rep[2] as i8,
        wheel: rep[3] as i8,
    }
}

/// Translates a USB HID Keyboard Usage ID + modifier bitmask into an ASCII byte.
#[inline]
pub(super) fn hid_keycode_to_ascii(modifier: u8, keycode: u8) -> Option<u8> {
    if keycode == 0 {
        return None;
    }
    let shift = (modifier & 0x22) != 0;
    let ctrl = (modifier & 0x11) != 0;
    match keycode {
        0x04..=0x1D => {
            if ctrl {
                Some((keycode - 0x04) + 1)
            } else {
                Some(if shift { b'A' + (keycode - 0x04) } else { b'a' + (keycode - 0x04) })
            }
        }
        0x1E..=0x26 => Some(if shift {
            b"!@#$%^&*("[(keycode - 0x1E) as usize]
        } else {
            b'1' + (keycode - 0x1E)
        }),
        0x27 => Some(if shift { b')' } else { b'0' }),
        0x28 | 0x58 => Some(b'\n'),
        0x29 => Some(0x1B),
        0x2A => Some(0x08),
        0x2B => Some(b'\t'),
        0x2C => Some(b' '),
        0x2D => Some(if shift { b'_' } else { b'-' }),
        0x2E => Some(if shift { b'+' } else { b'=' }),
        0x2F => Some(if shift { b'{' } else { b'[' }),
        0x30 => Some(if shift { b'}' } else { b']' }),
        0x31 => Some(if shift { b'|' } else { b'\\' }),
        0x33 => Some(if shift { b':' } else { b';' }),
        0x34 => Some(if shift { b'"' } else { b'\'' }),
        0x35 => Some(if shift { b'~' } else { b'`' }),
        0x36 => Some(if shift { b'<' } else { b',' }),
        0x37 => Some(if shift { b'>' } else { b'.' }),
        0x38 => Some(if shift { b'?' } else { b'/' }),
        0x59..=0x61 => Some(b'1' + (keycode - 0x59)),
        0x62 => Some(b'0'),
        _ => None,
    }
}

/// Translates a USB HID Boot Keyboard usage code into TTY bytes or GUI Super events.
pub fn decode_hid_boot_keycode(modifier: u8, keycode: u8) {
    match keycode {
        0x4A => super::push_hid_bytes(b"\x1b[H"),  // Home
        0x4B => super::push_hid_bytes(b"\x1b[5~"), // PageUp
        0x4C => super::push_hid_bytes(b"\x1b[3~"), // Delete
        0x4D => super::push_hid_bytes(b"\x1b[F"),  // End
        0x4E => super::push_hid_bytes(b"\x1b[6~"), // PageDown
        0x4F => super::push_hid_bytes(b"\x1b[C"),  // Right
        0x50 => super::push_hid_bytes(b"\x1b[D"),  // Left
        0x51 => super::push_hid_bytes(b"\x1b[B"),  // Down
        0x52 => super::push_hid_bytes(b"\x1b[A"),  // Up
        0xE3 | 0xE7 => {
            crate::arch::x86_64::keyboard::push_gui_event(crate::arch::x86_64::keyboard::GUI_EV_SUPER_TAP)
        }
        _ => {
            if let Some(b) = hid_keycode_to_ascii(modifier, keycode) {
                super::push_hid_bytes(&[b]);
            }
        }
    }
}

/// Decodes an 8-byte boot USB HID keyboard report, separating `Super` taps/combos from TTY keys.
pub fn handle_hid_kbd_report(
    slot: &mut XhciHidSlot,
    rep: &[u8; 8],
    kbd_keys: &mut [(u8, u8); 16],
    kbd_count: &mut usize,
    gui_events: &mut [u16; 16],
    gui_ev_count: &mut usize,
) {
    use crate::arch::x86_64::keyboard::{GUI_EV_SUPER_COMBO_BASE, GUI_EV_SUPER_TAP};
    let modifier = rep[0];
    let has_gui_key = |m: u8, ks: &[u8]| (m & 0x88) != 0 || ks.iter().any(|&x| x == 0xE3 || x == 0xE7);
    let prev_gui = has_gui_key(slot.prev_kbd_mod, &slot.prev_kbd_keys);
    let now_gui = has_gui_key(modifier, &rep[2..8]);
    if !prev_gui && now_gui {
        slot.super_combo_used = false;
    }
    for &k in &rep[2..8] {
        if k == 0 || k == 0xE3 || k == 0xE7 || slot.prev_kbd_keys.contains(&k) {
            continue;
        }
        if now_gui {
            let ch = match k {
                0x04..=0x1D => Some(b'a' + (k - 0x04)),
                0x1E..=0x26 => Some(b'1' + (k - 0x1E)),
                0x27 => Some(b'0'),
                _ => None,
            };
            if let Some(c) = ch {
                slot.super_combo_used = true;
                if *gui_ev_count < gui_events.len() {
                    gui_events[*gui_ev_count] = GUI_EV_SUPER_COMBO_BASE | (c as u16);
                    *gui_ev_count += 1;
                }
            }
        } else if *kbd_count < kbd_keys.len() {
            kbd_keys[*kbd_count] = (modifier, k);
            *kbd_count += 1;
        }
    }
    if prev_gui && !now_gui {
        if !slot.super_combo_used && *gui_ev_count < gui_events.len() {
            gui_events[*gui_ev_count] = GUI_EV_SUPER_TAP;
            *gui_ev_count += 1;
        }
        slot.super_combo_used = false;
    }
    slot.prev_kbd_mod = modifier;
    slot.prev_kbd_keys.copy_from_slice(&rep[2..8]);
}

/// Processes a raw boot keyboard report slice directly (used by tests and fallback paths).
pub fn process_hid_boot_report(report: &[u8]) {
    if report.len() < 3 {
        return;
    }
    let modifier = report[0];
    for &key in &report[2..report.len().min(8)] {
        if key != 0 {
            decode_hid_boot_keycode(modifier, key);
        }
    }
}
