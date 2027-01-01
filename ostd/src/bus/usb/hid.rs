//! USB HID Boot Protocol Decoders for Keyboard (`bInterfaceProtocol = 0x01`)
//! and Mouse (`bInterfaceProtocol = 0x02`).
//!
//! Translates 8-byte Boot Keyboard reports (with `CapsLock` / `NumLock` state) and
//! `>= 3`-byte Boot/Extended Mouse reports into the shared kernel input queues.

use super::xhci_enum::HidPipe;
pub use super::descriptors::{parse_hid_mouse_report, HidMouseReport};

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
    if modifier & 0x44 != 0 && has_ctrl && keycode == 0x2A {
        crate::arch::x86_64::keyboard::push_gui_event(crate::arch::x86_64::keyboard::GUI_EV_CTRL_ALT_BKSP);
        return;
    }
    if modifier & 0x44 != 0 && matches!(keycode, 0x2B | 0x3D) {
        use crate::arch::x86_64::keyboard::{GUI_EV_ALT_F4, GUI_EV_ALT_SHIFT_TAB, GUI_EV_ALT_TAB, push_gui_event};
        push_gui_event(if keycode == 0x3D { GUI_EV_ALT_F4 } else if has_shift { GUI_EV_ALT_SHIFT_TAB } else { GUI_EV_ALT_TAB });
        return;
    }
    if modifier & 0x40 != 0 && keycode == 0x1f {
        crate::arch::x86_64::keyboard::push_gui_event(0x90);
        return;
    }
    if (modifier & 0x88) != 0 && matches!(keycode, 0x3A | 0x3B | 0x3C) {
        use crate::arch::x86_64::keyboard::{GUI_EV_VOL_DOWN, GUI_EV_VOL_MUTE, GUI_EV_VOL_UP, push_gui_event};
        push_gui_event(match keycode {
            0x3A => GUI_EV_VOL_MUTE,
            0x3B => GUI_EV_VOL_DOWN,
            _ => GUI_EV_VOL_UP,
        });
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
        0x7F => crate::arch::x86_64::keyboard::push_gui_event(crate::arch::x86_64::keyboard::GUI_EV_VOL_MUTE),
        0x80 => crate::arch::x86_64::keyboard::push_gui_event(crate::arch::x86_64::keyboard::GUI_EV_VOL_UP),
        0x81 => crate::arch::x86_64::keyboard::push_gui_event(crate::arch::x86_64::keyboard::GUI_EV_VOL_DOWN),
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
    slot: &mut HidPipe,
    rep: &[u8],
    kbd_keys: &mut [(u8, u8, bool, bool)],
    kbd_count: &mut usize,
    gui_events: &mut [u16],
    gui_ev_count: &mut usize,
) {
    use crate::arch::x86_64::keyboard::{
        GUI_EV_SUPER_COMBO_BASE, GUI_EV_SUPER_TAP, GUI_EV_VOL_DOWN, GUI_EV_VOL_MUTE, GUI_EV_VOL_UP,
    };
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
        slot.super_combo_used = now_gui;
        return;
    }
    // A held volume key can precede GUI, or arrive in the GUI-release report.
    let volume = keys.iter().any(|k| matches!(k, 0x3A..=0x3C | 0x7F..=0x81));
    if !prev_gui && now_gui {
        slot.super_combo_used = volume;
    } else if prev_gui && volume {
        slot.super_combo_used = true;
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
            let ev = match k {
                0x3A | 0x7F => Some(GUI_EV_VOL_MUTE),
                0x3B | 0x81 => Some(GUI_EV_VOL_DOWN),
                0x3C | 0x80 => Some(GUI_EV_VOL_UP),
                0x04..=0x1D => Some(GUI_EV_SUPER_COMBO_BASE | ((b'a' + (k - 0x04)) as u16)),
                0x1E..=0x26 => Some(GUI_EV_SUPER_COMBO_BASE | ((b'1' + (k - 0x1E)) as u16)),
                0x27 => Some(GUI_EV_SUPER_COMBO_BASE | (b'0' as u16)),
                _ => None,
            };
            if let Some(code) = ev {
                slot.super_combo_used = true;
                if *gui_ev_count < gui_events.len() {
                    gui_events[*gui_ev_count] = code;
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
