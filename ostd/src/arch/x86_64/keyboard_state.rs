//! Set 1 decoder and decoded PS/2 + HID FIFO. No port I/O or nested locks.
use core::task::Waker;

/// Dedicated GUI key events returned by `try_pop_gui_key_event` (`FB_IOCTL_POLL_KEY`)
/// without injecting control bytes into normal TTY streams.
pub const GUI_EV_SUPER_TAP: u16 = 0x1001;
pub const GUI_EV_SUPER_COMBO_BASE: u16 = 0x1100;
pub const GUI_EV_CTRL_SHIFT_C: u16 = 0x1203;
pub const GUI_EV_CTRL_SHIFT_V: u16 = 0x1216;
pub const GUI_EV_ALT_TAB: u16 = 0x1301;
pub const GUI_EV_ALT_SHIFT_TAB: u16 = 0x1302;
pub const GUI_EV_ALT_F4: u16 = 0x1303;
pub const GUI_EV_CTRL_ALT_BKSP: u16 = 0x1304;
pub const GUI_EV_VOL_MUTE: u16 = 0x1401;
pub const GUI_EV_VOL_DOWN: u16 = 0x1402;
pub const GUI_EV_VOL_UP: u16 = 0x1403;

const KEY_RING_CAPACITY: usize = 256;

/// Scancode Set 1 unshifted lookup table for make codes `0x00..0x5D` (`0x5B`/`0x5C` handled as extended Super).
static SCANCODE_SET1_NORMAL: [u8; 93] = [
    0,    0x1B, b'1', b'2', b'3', b'4', b'5', b'6', // 0x00..0x07
    b'7', b'8', b'9', b'0', b'-', b'=', 0x08, b'\t', // 0x08..0x0F
    b'q', b'w', b'e', b'r', b't', b'y', b'u', b'i', // 0x10..0x17
    b'o', b'p', b'[', b']', b'\n', 0,   b'a', b's', // 0x18..0x1F (0x1C = Enter, 0x1D = LCtrl)
    b'd', b'f', b'g', b'h', b'j', b'k', b'l', b';', // 0x20..0x27
    b'\'', b'`', 0,   b'\\', b'z', b'x', b'c', b'v', // 0x28..0x2F (0x2A = LShift)
    b'b', b'n', b'm', b',', b'.', b'/', 0,    b'*', // 0x30..0x37 (0x36 = RShift)
    0,    b' ', 0,    0,    0,    0,    0,    0,    // 0x38..0x3F (0x39 = Space, 0x3A = CapsLock)
    0,    0,    0,    0,    0,    0,    0,    b'7', // 0x40..0x47
    b'8', b'9', b'-', b'4', b'5', b'6', b'+', b'1', // 0x48..0x4F
    b'2', b'3', b'0', b'.', 0,    0,    0,    0,    // 0x50..0x57
    0,    0,    0,    0,    0,                      // 0x58..0x5C
];

/// Scancode Set 1 shifted lookup table for make codes `0x00..0x5D`.
static SCANCODE_SET1_SHIFTED: [u8; 93] = [
    0,    0x1B, b'!', b'@', b'#', b'$', b'%', b'^', // 0x00..0x07
    b'&', b'*', b'(', b')', b'_', b'+', 0x08, b'\t', // 0x08..0x0F
    b'Q', b'W', b'E', b'R', b'T', b'Y', b'U', b'I', // 0x10..0x17
    b'O', b'P', b'{', b'}', b'\n', 0,   b'A', b'S', // 0x18..0x1F
    b'D', b'F', b'G', b'H', b'J', b'K', b'L', b':', // 0x20..0x27
    b'"', b'~', 0,    b'|', b'Z', b'X', b'C', b'V', // 0x28..0x2F
    b'B', b'N', b'M', b'<', b'>', b'?', 0,    b'*', // 0x30..0x37
    0,    b' ', 0,    0,    0,    0,    0,    0,    // 0x38..0x3F
    0,    0,    0,    0,    0,    0,    0,    b'7', // 0x40..0x47
    b'8', b'9', b'-', b'4', b'5', b'6', b'+', b'1', // 0x48..0x4F
    b'2', b'3', b'0', b'.', 0,    0,    0,    0,    // 0x50..0x57
    0,    0,    0,    0,    0,                      // 0x58..0x5C
];

#[derive(Clone, Copy, Default)]
pub(super) enum Scroll {
    #[default]
    None,
    Reset,
    Back,
    Forward,
}

pub(super) struct KeyboardState {
    pub(super) scroll: Scroll,
    pub(super) dropped: u64,
    /// Unified chronological FIFO ring: `0x0000..=0x00FF` are ASCII/control bytes,
    /// `>= 0x0100` are dedicated `GUI_EV_*` events (preserves exact typing + shortcut order).
    buf: [u16; KEY_RING_CAPACITY],
    head: usize,
    tail: usize,
    len: usize,
    left_shift: bool,
    right_shift: bool,
    left_alt: bool,
    right_alt: bool,
    left_ctrl: bool,
    right_ctrl: bool,
    left_super: bool,
    right_super: bool,
    super_combo_used: bool,
    volume_keys: u8,
    caps_lock: bool,
    extended: bool,
    pub(super) waker: Option<Waker>,
}

impl KeyboardState {
    pub(super) const fn new() -> Self {
        Self {
            scroll: Scroll::None,
            dropped: 0,
            buf: [0; KEY_RING_CAPACITY],
            head: 0,
            tail: 0,
            len: 0,
            left_shift: false,
            right_shift: false,
            left_alt: false,
            right_alt: false,
            left_ctrl: false,
            right_ctrl: false,
            left_super: false,
            right_super: false,
            super_combo_used: false,
            volume_keys: 0,
            caps_lock: false,
            extended: false,
            waker: None,
        }
    }

    fn append(&mut self, ev: u16) {
        self.buf[self.tail] = ev;
        self.tail = (self.tail + 1) % KEY_RING_CAPACITY;
        self.len += 1;
    }

    // A full ring rejects a whole decoded event, never part of an ANSI
    // sequence. Make/break state and E0 are processed before admission.
    fn reserve(&mut self, count: usize) -> bool {
        if count > KEY_RING_CAPACITY - self.len {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        true
    }

    pub(super) fn push_gui_ev(&mut self, ev: u16) {
        if self.reserve(1) { self.append(ev); }
    }

    pub(super) fn push_bytes(&mut self, bytes: &[u8]) -> Option<Waker> {
        if bytes.is_empty() || !self.reserve(bytes.len()) { return None; }
        for &byte in bytes { self.append(u16::from(byte)); }
        self.waker.take()
    }

    fn push_byte(&mut self, byte: u8) -> Option<Waker> {
        self.push_bytes(&[byte])
    }

    pub(super) fn pop_gui_or_byte(&mut self) -> Option<u16> {
        if self.len == 0 {
            return None;
        }
        let ev = self.buf[self.head];
        self.head = (self.head + 1) % KEY_RING_CAPACITY;
        self.len -= 1;
        Some(ev)
    }

    pub(super) fn pop_byte(&mut self) -> Option<u8> {
        while self.len > 0 {
            let ev = self.buf[self.head];
            self.head = (self.head + 1) % KEY_RING_CAPACITY;
            self.len -= 1;
            if ev < 0x0100 {
                return Some(ev as u8);
            }
        }
        None
    }

    pub(super) fn has_byte(&self) -> bool {
        for i in 0..self.len {
            if self.buf[(self.head + i) % KEY_RING_CAPACITY] < 0x0100 {
                return true;
            }
        }
        false
    }

    pub(super) fn handle_scancode(&mut self, scancode: u8) -> Option<Waker> {
        if scancode == 0xE0 {
            self.extended = true;
            return None;
        }

        // Track held keys even when the make code precedes Super.
        let volume_bit = match (self.extended, scancode & 0x7F) {
            (false, code @ 0x3B..=0x3D) => 1 << (code - 0x3B),
            (true, 0x20) => 8,
            (true, 0x2E) => 16,
            (true, 0x30) => 32,
            _ => 0,
        };
        if scancode & 0x80 != 0 { self.volume_keys &= !volume_bit; }
        else { self.volume_keys |= volume_bit; }

        if self.extended {
            self.extended = false;
            // Handle break codes for extended keys
            if (scancode & 0x80) != 0 {
                let make = scancode & 0x7F;
                if make == 0x38 {
                    self.right_alt = false;
                } else if make == 0x1D {
                    self.right_ctrl = false;
                } else if make == 0x5B || make == 0x5C {
                    let pressed = if make == 0x5B { self.left_super } else { self.right_super };
                    if !pressed { return None; }
                    if make == 0x5B { self.left_super = false; } else { self.right_super = false; }
                    if !self.left_super && !self.right_super {
                        if !self.super_combo_used { self.push_gui_ev(GUI_EV_SUPER_TAP); }
                        self.super_combo_used = false;
                    }
                }
                return None;
            }
            if scancode == 0x38 {
                self.right_alt = true;
                return None;
            }
            if scancode == 0x1D {
                self.right_ctrl = true;
                return None;
            }
            if scancode == 0x5B {
                if !self.left_super && !self.right_super {
                    self.super_combo_used = self.volume_keys != 0;
                }
                self.left_super = true;
                return None;
            }
            if scancode == 0x5C {
                if !self.left_super && !self.right_super {
                    self.super_combo_used = self.volume_keys != 0;
                }
                self.right_super = true;
                return None;
            }
            return match scancode {
                // Multimedia volume keys (PS/2 Set 1 E0-prefixed).
                // Mark super_combo_used if Super is held so releasing Super does not open Start Menu.
                0x20 => {
                    if self.left_super || self.right_super { self.super_combo_used = true; }
                    self.push_gui_ev(GUI_EV_VOL_MUTE);
                    None
                }
                0x2E => {
                    if self.left_super || self.right_super { self.super_combo_used = true; }
                    self.push_gui_ev(GUI_EV_VOL_DOWN);
                    None
                }
                0x30 => {
                    if self.left_super || self.right_super { self.super_combo_used = true; }
                    self.push_gui_ev(GUI_EV_VOL_UP);
                    None
                }
                // Page Up / Page Down -> Scroll console history
                0x49 => { self.scroll = Scroll::Back; None }
                0x51 => { self.scroll = Scroll::Forward; None }
                // Arrow Up / Down -> Shift scrolls history, otherwise ANSI CSI
                0x48 if self.left_shift || self.right_shift => { self.scroll = Scroll::Back; None }
                0x50 if self.left_shift || self.right_shift => { self.scroll = Scroll::Forward; None }
                0x48 | 0x50 | 0x4D | 0x4B | 0x47 | 0x4F => {
                    self.scroll = Scroll::Reset;
                    let ch = match scancode {
                        0x48 => b'A', 0x50 => b'B', 0x4D => b'C',
                        0x4B => b'D', 0x47 => b'H', _ => b'F',
                    };
                    self.push_bytes(&[0x1B, b'[', ch])
                }
                // Match HID Delete, distinct from a PTY's DEL backspace.
                0x53 => {
                    self.scroll = Scroll::Reset;
                    self.push_bytes(b"\x1b[3~")
                }
                0x1C => { self.scroll = Scroll::Reset; self.push_byte(b'\n') }
                0x35 => { self.scroll = Scroll::Reset; self.push_byte(b'/') }
                _ => None,
            };
        }

        match scancode {
            0x2A => {
                self.left_shift = true;
                None
            }
            0xAA => {
                self.left_shift = false;
                None
            }
            0x36 => {
                self.right_shift = true;
                None
            }
            0xB6 => {
                self.right_shift = false;
                None
            }
            0x38 => {
                self.left_alt = true;
                None
            }
            0xB8 => {
                self.left_alt = false;
                None
            }
            0x1D => {
                self.left_ctrl = true;
                None
            }
            0x9D => {
                self.left_ctrl = false;
                None
            }
            0x3A => {
                self.caps_lock = !self.caps_lock;
                None
            }
            code if (code & 0x80) != 0 => None, // Key release (break code)
            code => {
                if self.right_alt && code == 0x03 {
                    return self.push_byte(0x90); // AltGr + 2
                }
                if self.left_alt || self.right_alt {
                    if (self.left_ctrl || self.right_ctrl) && code == 0x0E {
                        self.push_gui_ev(GUI_EV_CTRL_ALT_BKSP);
                        return None;
                    }
                    if code == 0x0F || code == 0x3E {
                        self.push_gui_ev(match code {
                            0x3E => GUI_EV_ALT_F4,
                            _ if self.left_shift || self.right_shift => GUI_EV_ALT_SHIFT_TAB,
                            _ => GUI_EV_ALT_TAB,
                        });
                        return None;
                    }
                    // Spanish/Latam Alt shortcuts: 1='|', 2='>', 3='<', 4='~'
                    let alt_ch = match code {
                        0x02 => Some(b'|'), 0x03 => Some(b'>'), 0x04 => Some(b'<'), 0x05 => Some(b'~'), _ => None,
                    };
                    if let Some(c) = alt_ch {
                        self.scroll = Scroll::Reset;
                        return self.push_byte(c);
                    }
                }

                let idx = code as usize;
                if idx >= SCANCODE_SET1_NORMAL.len() {
                    return None;
                }
                if self.left_super || self.right_super {
                    match code {
                        0x3B => { self.super_combo_used = true; self.push_gui_ev(GUI_EV_VOL_MUTE); return None; }
                        0x3C => { self.super_combo_used = true; self.push_gui_ev(GUI_EV_VOL_DOWN); return None; }
                        0x3D => { self.super_combo_used = true; self.push_gui_ev(GUI_EV_VOL_UP); return None; }
                        _ => {}
                    }
                    let base_ch = SCANCODE_SET1_NORMAL[idx];
                    if base_ch.is_ascii_lowercase() || base_ch.is_ascii_digit() {
                        self.super_combo_used = true;
                        self.push_gui_ev(GUI_EV_SUPER_COMBO_BASE | (base_ch as u16));
                    }
                    return None;
                }
                let shift = self.left_shift || self.right_shift;
                let mut ch = if shift {
                    SCANCODE_SET1_SHIFTED[idx]
                } else {
                    SCANCODE_SET1_NORMAL[idx]
                };

                if self.caps_lock {
                    if ch.is_ascii_lowercase() {
                        ch = ch.to_ascii_uppercase();
                    } else if ch.is_ascii_uppercase() {
                        ch = ch.to_ascii_lowercase();
                    }
                }

                if self.left_ctrl || self.right_ctrl {
                    if (self.left_shift || self.right_shift) && matches!(ch, b'c' | b'C' | b'v' | b'V') {
                        self.push_gui_ev(if matches!(ch, b'c' | b'C') {
                            GUI_EV_CTRL_SHIFT_C
                        } else {
                            GUI_EV_CTRL_SHIFT_V
                        });
                        return None;
                    } else if ch.is_ascii_alphabetic() {
                        ch = (ch.to_ascii_lowercase() - b'a') + 1;
                    } else if matches!(ch, b'1'..=b'4') {
                        ch = 0x81 + (ch - b'1');
                    }
                }

                if code == 0x3F && !shift && !self.left_ctrl && !self.right_ctrl {
                    ch = 0x85; // F5
                }

                if ch != 0 {
                    self.scroll = Scroll::Reset;
                    self.push_byte(ch)
                } else {
                    None
                }
            }
        }
    }
}
