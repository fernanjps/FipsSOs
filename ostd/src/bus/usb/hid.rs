//! USB HID Boot Protocol Decoders for Keyboard (`bInterfaceProtocol = 0x01`)
//! and Mouse (`bInterfaceProtocol = 0x02`).
//!
//! Translates 8-byte Boot Keyboard reports (with `CapsLock` / `NumLock` state) and
//! `>= 3`-byte Boot/Extended Mouse reports into the shared kernel input queues.

use super::xhci_enum::XhciHidSlot;

/// Decoded USB HID Boot Mouse report (`buttons`, signed `dx`, `dy`, `wheel`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HidMouseReport {
    pub buttons: u8,
    pub dx: i8,
    pub dy: i8,
    pub wheel: i8,
}

/// Accepts any Boot/Extended HID mouse report of `>= 3` bytes, taking the first 3 bytes
/// (`buttons`, `dx`, `dy`) and optional 4th byte (`wheel`) for compatibility with 5–8 byte mice.
pub fn parse_hid_mouse_report(rep: &[u8]) -> Option<HidMouseReport> {
    if rep.len() < 3 {
        return None;
    }
    let buttons = rep[0] & 7;
    let dx = rep[1] as i8;
    let dy = rep[2] as i8;
    let wheel = if rep.len() >= 4 { rep[3] as i8 } else { 0 };
    Some(HidMouseReport { buttons, dx, dy, wheel })
}

/// Translates a USB HID Keyboard Usage ID + modifier bitmask + lock LED state into an ASCII byte.
#[inline]
pub fn hid_keycode_to_ascii_with_locks(
    modifier: u8,
    keycode: u8,
    caps_lock: bool,
    num_lock: bool,
) -> Option<u8> {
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
                let upper = shift ^ caps_lock;
                Some(if upper { b'A' + (keycode - 0x04) } else { b'a' + (keycode - 0x04) })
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
        0x54 => Some(b'/'),
        0x55 => Some(b'*'),
        0x56 => Some(b'-'),
        0x57 => Some(b'+'),
        0x59..=0x61 if num_lock => Some(b'1' + (keycode - 0x59)),
        0x62 if num_lock => Some(b'0'),
        0x63 if num_lock => Some(b'.'),
        _ => None,
    }
}

/// Translates a USB HID Keyboard Usage ID + modifier bitmask into an ASCII byte (`CapsLock=false`, `NumLock=true`).
#[inline]
pub fn hid_keycode_to_ascii(modifier: u8, keycode: u8) -> Option<u8> {
    hid_keycode_to_ascii_with_locks(modifier, keycode, false, true)
}

/// Translates a USB HID Boot Keyboard usage code + lock states into TTY bytes or GUI Super events.
pub fn decode_hid_boot_keycode_with_locks(modifier: u8, keycode: u8, caps_lock: bool, num_lock: bool) {
    let has_ctrl = (modifier & 0x11) != 0;
    let has_shift = (modifier & 0x22) != 0;
    if modifier & 0x40 != 0 && keycode == 0x1f {
        crate::arch::x86_64::keyboard::push_gui_event(0x90);
        return;
    }
    if has_ctrl && has_shift && (keycode == 0x06 || keycode == 0x19) {
        use crate::arch::x86_64::keyboard::{GUI_EV_CTRL_SHIFT_C, GUI_EV_CTRL_SHIFT_V, push_gui_event};
        push_gui_event(if keycode == 0x06 { GUI_EV_CTRL_SHIFT_C } else { GUI_EV_CTRL_SHIFT_V });
        return;
    }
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
        // Numpad navigation when NumLock is off
        0x59 if !num_lock => super::push_hid_bytes(b"\x1b[F"),  // End
        0x5A if !num_lock => super::push_hid_bytes(b"\x1b[B"),  // Down
        0x5B if !num_lock => super::push_hid_bytes(b"\x1b[6~"), // PageDown
        0x5C if !num_lock => super::push_hid_bytes(b"\x1b[D"),  // Left
        0x5E if !num_lock => super::push_hid_bytes(b"\x1b[C"),  // Right
        0x5F if !num_lock => super::push_hid_bytes(b"\x1b[H"),  // Home
        0x60 if !num_lock => super::push_hid_bytes(b"\x1b[A"),  // Up
        0x61 if !num_lock => super::push_hid_bytes(b"\x1b[5~"), // PageUp
        0x63 if !num_lock => super::push_hid_bytes(b"\x1b[3~"), // Delete
        0xE3 | 0xE7 => {
            crate::arch::x86_64::keyboard::push_gui_event(crate::arch::x86_64::keyboard::GUI_EV_SUPER_TAP)
        }
        _ => {
            if let Some(b) = hid_keycode_to_ascii_with_locks(modifier, keycode, caps_lock, num_lock) {
                super::push_hid_bytes(&[b]);
            }
        }
    }
}

/// Translates a USB HID Boot Keyboard usage code into TTY bytes or GUI Super events.
pub fn decode_hid_boot_keycode(modifier: u8, keycode: u8) {
    decode_hid_boot_keycode_with_locks(modifier, keycode, false, true);
}

/// Decodes an 8-byte boot USB HID keyboard report, tracking `CapsLock`/`NumLock`
/// and separating `Super` taps/combos from TTY keys.
pub fn handle_hid_kbd_report(
    slot: &mut XhciHidSlot,
    rep: &[u8],
    kbd_keys: &mut [(u8, u8, bool, bool)],
    kbd_count: &mut usize,
    gui_events: &mut [u16],
    gui_ev_count: &mut usize,
) {
    use crate::arch::x86_64::keyboard::{GUI_EV_SUPER_COMBO_BASE, GUI_EV_SUPER_TAP};
    let [modifier, _, keys @ ..] = rep else { return; };
    if keys.len() != 6 {
        return;
    }
    let prev_gui = slot.prev_kbd_mod & 0x88 != 0;
    let now_gui = modifier & 0x88 != 0;
    if keys.iter().any(|key| matches!(key, 1..=3)) {
        crate::arch::x86_64::input_events::push_usb_hid_report(
            slot.prev_kbd_mod, &slot.prev_kbd_keys, *modifier, &slot.prev_kbd_keys,
        );
        slot.prev_kbd_mod = *modifier;
        slot.super_combo_used = true;
        return;
    }
    if !prev_gui && now_gui {
        slot.super_combo_used = false;
    }
    for (i, &k) in keys.iter().enumerate() {
        if k == 0 || (0xe0..=0xe7).contains(&k) || slot.prev_kbd_keys.contains(&k) || keys[..i].contains(&k) {
            continue;
        }
        if k == 0x39 {
            slot.caps_lock = !slot.caps_lock;
            continue;
        }
        if k == 0x53 {
            slot.num_lock = !slot.num_lock;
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
            kbd_keys[*kbd_count] = (*modifier, k, slot.caps_lock, slot.num_lock);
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
    crate::arch::x86_64::input_events::push_usb_hid_report(
        slot.prev_kbd_mod,
        &slot.prev_kbd_keys,
        *modifier,
        keys,
    );
    slot.prev_kbd_mod = *modifier;
    slot.prev_kbd_keys.copy_from_slice(keys);
}

/// Processes a raw boot keyboard report slice directly (used by tests and fallback paths).
pub fn process_hid_boot_report(report: &[u8]) {
    if report.len() != 8 || report[2..].iter().any(|key| matches!(key, 1..=3)) {
        return;
    }
    let modifier = report[0];
    for &key in &report[2..] {
        if key != 0 {
            decode_hid_boot_keycode(modifier, key);
        }
    }
}
