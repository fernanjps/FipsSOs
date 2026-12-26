use core::task::Waker;

use crate::sync::SpinLock;

/// PS/2 Controller I/O ports.
pub const PS2_DATA_PORT: u16 = 0x60;
pub const PS2_STATUS_PORT: u16 = 0x64;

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

const KEY_RING_CAPACITY: usize = 256;
const GUI_EV_CAPACITY: usize = 64;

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

struct KeyboardState {
    buf: [u8; KEY_RING_CAPACITY],
    head: usize,
    tail: usize,
    len: usize,
    gui_ev_buf: [u16; GUI_EV_CAPACITY],
    gui_ev_head: usize,
    gui_ev_tail: usize,
    gui_ev_len: usize,
    left_shift: bool,
    right_shift: bool,
    left_alt: bool,
    right_alt: bool,
    left_ctrl: bool,
    right_ctrl: bool,
    left_super: bool,
    right_super: bool,
    super_combo_used: bool,
    caps_lock: bool,
    extended: bool,
    waker: Option<Waker>,
}

impl KeyboardState {
    const fn new() -> Self {
        Self {
            buf: [0; KEY_RING_CAPACITY],
            head: 0,
            tail: 0,
            len: 0,
            gui_ev_buf: [0; GUI_EV_CAPACITY],
            gui_ev_head: 0,
            gui_ev_tail: 0,
            gui_ev_len: 0,
            left_shift: false,
            right_shift: false,
            left_alt: false,
            right_alt: false,
            left_ctrl: false,
            right_ctrl: false,
            left_super: false,
            right_super: false,
            super_combo_used: false,
            caps_lock: false,
            extended: false,
            waker: None,
        }
    }

    fn push_gui_ev(&mut self, ev: u16) {
        if self.gui_ev_len < GUI_EV_CAPACITY {
            self.gui_ev_buf[self.gui_ev_tail] = ev;
            self.gui_ev_tail = (self.gui_ev_tail + 1) % GUI_EV_CAPACITY;
            self.gui_ev_len += 1;
        }
    }

    fn pop_gui_ev(&mut self) -> Option<u16> {
        if self.gui_ev_len == 0 {
            return None;
        }
        let ev = self.gui_ev_buf[self.gui_ev_head];
        self.gui_ev_head = (self.gui_ev_head + 1) % GUI_EV_CAPACITY;
        self.gui_ev_len -= 1;
        Some(ev)
    }

    fn push_byte(&mut self, byte: u8) -> Option<Waker> {
        if self.len < KEY_RING_CAPACITY {
            self.buf[self.tail] = byte;
            self.tail = (self.tail + 1) % KEY_RING_CAPACITY;
            self.len += 1;
        }
        self.waker.take()
    }

    fn pop_byte(&mut self) -> Option<u8> {
        if self.len == 0 {
            return None;
        }
        let byte = self.buf[self.head];
        self.head = (self.head + 1) % KEY_RING_CAPACITY;
        self.len -= 1;
        Some(byte)
    }

    fn handle_scancode(&mut self, scancode: u8) -> Option<Waker> {
        if scancode == 0xE0 {
            self.extended = true;
            return None;
        }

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
                    self.super_combo_used = false;
                }
                self.left_super = true;
                return None;
            }
            if scancode == 0x5C {
                if !self.left_super && !self.right_super {
                    self.super_combo_used = false;
                }
                self.right_super = true;
                return None;
            }
            return match scancode {
                // Page Up (RePag) -> Scroll console backward 10 lines
                0x49 => {
                    crate::fb_console::scroll_history_backward(10);
                    None
                }
                // Page Down (AvPag) -> Scroll console forward 10 lines
                0x51 => {
                    crate::fb_console::scroll_history_forward(10);
                    None
                }
                // Arrow Up -> If Shift pressed, scroll backward 10 lines; else ANSI "\x1b[A"
                0x48 => {
                    if self.left_shift || self.right_shift {
                        crate::fb_console::scroll_history_backward(10);
                        None
                    } else {
                        crate::fb_console::reset_scroll();
                        let w1 = self.push_byte(0x1B);
                        let w2 = self.push_byte(b'[');
                        let w3 = self.push_byte(b'A');
                        w1.or(w2).or(w3)
                    }
                }
                // Arrow Down -> If Shift pressed, scroll forward 10 lines; else ANSI "\x1b[B"
                0x50 => {
                    if self.left_shift || self.right_shift {
                        crate::fb_console::scroll_history_forward(10);
                        None
                    } else {
                        crate::fb_console::reset_scroll();
                        let w1 = self.push_byte(0x1B);
                        let w2 = self.push_byte(b'[');
                        let w3 = self.push_byte(b'B');
                        w1.or(w2).or(w3)
                    }
                }
                // Arrow Right -> ANSI "\x1b[C"
                0x4D => {
                    crate::fb_console::reset_scroll();
                    let w1 = self.push_byte(0x1B);
                    let w2 = self.push_byte(b'[');
                    let w3 = self.push_byte(b'C');
                    w1.or(w2).or(w3)
                }
                // Arrow Left -> ANSI "\x1b[D"
                0x4B => {
                    crate::fb_console::reset_scroll();
                    let w1 = self.push_byte(0x1B);
                    let w2 = self.push_byte(b'[');
                    let w3 = self.push_byte(b'D');
                    w1.or(w2).or(w3)
                }
                // Home -> ANSI "\x1b[H"
                0x47 => {
                    crate::fb_console::reset_scroll();
                    let w1 = self.push_byte(0x1B);
                    let w2 = self.push_byte(b'[');
                    let w3 = self.push_byte(b'H');
                    w1.or(w2).or(w3)
                }
                // End -> ANSI "\x1b[F"
                0x4F => {
                    crate::fb_console::reset_scroll();
                    let w1 = self.push_byte(0x1B);
                    let w2 = self.push_byte(b'[');
                    let w3 = self.push_byte(b'F');
                    w1.or(w2).or(w3)
                }
                // Match HID Delete, distinct from a PTY's DEL backspace.
                0x53 => {
                    crate::fb_console::reset_scroll();
                    b"\x1b[3~".iter().fold(None, |wake, &b| wake.or(self.push_byte(b)))
                }
                // Keypad Enter (0x1C with E0)
                0x1C => {
                    crate::fb_console::reset_scroll();
                    self.push_byte(b'\n')
                }
                // Keypad / (0x35 with E0)
                0x35 => {
                    crate::fb_console::reset_scroll();
                    self.push_byte(b'/')
                }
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
                    self.push_gui_ev(0x90); // AltGr + 2, independent of Shift + 2
                    return None;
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
                        crate::fb_console::reset_scroll();
                        return self.push_byte(c);
                    }
                }

                let idx = code as usize;
                if idx >= SCANCODE_SET1_NORMAL.len() {
                    return None;
                }
                if self.left_super || self.right_super {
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
                    crate::fb_console::reset_scroll();
                    self.push_byte(ch)
                } else {
                    None
                }
            }
        }
    }
}

static KEYBOARD: SpinLock<KeyboardState> = SpinLock::new(KeyboardState::new());

/// Drains any pending byte from the PS/2 controller output buffer at boot.
pub fn init() {
    // SAFETY: Reading PS/2 controller status (0x64) and data (0x60) in Ring 0.
    unsafe {
        for _ in 0..16 {
            if (inb(PS2_STATUS_PORT) & 0x01) != 0 {
                let _ = inb(PS2_DATA_PORT);
            } else {
                break;
            }
        }
    }
}

/// Invoked from `__rust_keyboard_irq_handler` (`IRQ1`, Vector `0x21`) when a key event arrives.
pub(crate) fn on_irq1() {
    defer_ps2();
}

// Leave the byte in the controller until the polling path can safely take
// input, scheduler and framebuffer locks. IRQ1 and IRQ12 share the same port.
static PS2_PENDING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub(crate) fn defer_ps2() {
    PS2_PENDING.store(true, core::sync::atomic::Ordering::Release);
}

pub(crate) fn ps2_pending() -> bool {
    PS2_PENDING.load(core::sync::atomic::Ordering::Acquire)
}

pub(crate) fn drain_pending_ps2() {
    if PS2_PENDING.swap(false, core::sync::atomic::Ordering::AcqRel) {
        drain_ps2(24);
    }
}

/// Serializes the shared 8042 status/data ports across IRQ and polling paths on all CPUs.
pub(crate) fn drain_ps2(limit: usize) {
    static DRAIN: SpinLock<()> = SpinLock::new(());
    let Some(_drain) = DRAIN.try_lock() else {
        defer_ps2();
        return;
    };
    for _ in 0..limit {
        // SAFETY: Both ports belong to the 8042, and DRAIN guards the status/data pair.
        let status = unsafe { inb(PS2_STATUS_PORT) };
        if status & 1 == 0 {
            return;
        }
        let byte = unsafe { inb(PS2_DATA_PORT) };
        if status & 0x20 != 0 {
            super::mouse::process_packet_byte(byte);
        } else {
            super::input_events::push_ps2_scancode(byte);
            let waker = KEYBOARD.lock().handle_scancode(byte);
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }
    defer_ps2();
}

/// Registers a `Waker` to be notified on the next keystroke.
pub fn register_waker(waker: Waker) {
    KEYBOARD.lock().waker = Some(waker);
}

/// Attempts a non-blocking read of a decoded ASCII character from the `IRQ1` keyboard buffer,
/// PCIe xHCI USB HID keyboard, TCP remote console (port 2222), or fallback serial console.
pub fn try_read_char() -> Option<u8> {
    if let Some(ch) = KEYBOARD.lock().pop_byte() {
        return Some(ch);
    }
    if let Some(ch) = crate::bus::xhci::pop_hid_byte() {
        return Some(ch);
    }
    crate::net::tcp::poll_remote_console_tcp();
    if let Some(ch) = crate::net::tcp::pop_remote_console_byte() {
        return Some(ch);
    }
    super::serial::try_read_byte()
}

/// Immediately extracts a single pending key from the `IRQ1` PS/2 ring buffer, USB HID xHCI,
/// TCP remote console, hardware PS/2 controller port (`0x60`), or fallback UART `0x3F8`.
pub fn try_pop_key_nonblocking() -> Option<u8> {
    if let Some(ch) = KEYBOARD.lock().pop_byte() {
        return Some(ch);
    }
    if let Some(ch) = crate::bus::xhci::pop_hid_byte() {
        return Some(ch);
    }
    crate::net::tcp::poll_remote_console_tcp();
    if let Some(ch) = crate::net::tcp::pop_remote_console_byte() {
        return Some(ch);
    }

    drain_ps2(4);

    if let Some(ch) = KEYBOARD.lock().pop_byte() {
        return Some(ch);
    }
    if let Some(ch) = crate::bus::xhci::pop_hid_byte() {
        return Some(ch);
    }
    crate::net::tcp::poll_remote_console_tcp();
    if let Some(ch) = crate::net::tcp::pop_remote_console_byte() {
        return Some(ch);
    }

    super::serial::try_read_byte()
}

/// Enqueues a GUI-only key event (`GUI_EV_SUPER_TAP` or `GUI_EV_SUPER_COMBO_BASE | ch`)
/// from an external input driver such as USB xHCI HID.
pub fn push_gui_event(ev: u16) {
    if let Some(mut guard) = KEYBOARD.try_lock() {
        guard.push_gui_ev(ev);
    } else {
        KEYBOARD.lock().push_gui_ev(ev);
    }
}

/// Pops the next GUI key event (`Super` tap/combo first, otherwise standard decoded byte)
/// for `FB_IOCTL_POLL_KEY`.
pub fn try_pop_gui_key_event() -> Option<u32> {
    crate::bus::xhci::poll_xhci_events();
    if let Some(ev) = KEYBOARD.lock().pop_gui_ev() {
        return Some(ev as u32);
    }
    let ch = try_pop_key_nonblocking();
    if let Some(ev) = KEYBOARD.lock().pop_gui_ev() {
        return Some(ev as u32);
    }
    ch.map(|b| b as u32)
}

/// Non-blocking check returning `true` if a decoded key byte is queued in the PS/2 ring buffer.
pub fn has_pending_key() -> bool {
    KEYBOARD.try_lock().map_or(false, |k| k.len > 0)
}

/// Cooperatively waits for the next console/keyboard input event without 100% CPU busy-waiting,
/// polling PS/2, USB xHCI HID, TCP remote console, and UART COM1 between `sti; hlt; cli` cycles.
pub fn wait_for_input_event() -> u8 {
    loop {
        crate::net::poll_network_and_remote_console();
        if crate::scheduler::online_cpu_count() == 1 {
            crate::bus::xhci::service_hotplug();
        }
        crate::bus::xhci::poll_xhci_events();
        if let Some(ch) = try_pop_key_nonblocking() {
            return ch;
        }

        // Idle Power Governor: record idle tick on Core 0 while sleeping in HLT
        crate::scheduler::record_idle_tick(0);
        let rflags: u64;
        // SAFETY: Reading RFLAGS in Ring 0.
        unsafe {
            core::arch::asm!("pushfq", "pop {}", out(reg) rflags, options(nomem, preserves_flags));
        }
        let orig_if = (rflags & (1 << 9)) != 0;
        // SAFETY: Enabling interrupts and halting the CPU core until the next hardware IRQ
        // (`IRQ1` keyboard or `IRQ0` timer) wakes the processor, preserving caller IF state.
        unsafe {
            core::arch::asm!("sti", "hlt", options(nomem, nostack));
            if !orig_if {
                core::arch::asm!("cli", options(nomem, nostack));
            }
        }
    }
}

/// Blocks efficiently using `wait_for_input_event()` until an ASCII character arrives.
pub fn read_char_blocking() -> u8 {
    wait_for_input_event()
}

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    // SAFETY: Caller guarantees valid I/O port.
    unsafe {
        core::arch::asm!(
            "in al, dx",
            out("al") value,
            in("dx") port,
            options(nomem, nostack, preserves_flags)
        );
    }
    value
}
