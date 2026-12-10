use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::sync::SpinLock;

/// Linux `<linux/input.h>` event types and axis/button codes.
pub const EV_SYN: u16 = 0;
pub const EV_KEY: u16 = 1;
pub const EV_REL: u16 = 2;
pub const SYN_REPORT: u16 = 0;
pub const REL_X: u16 = 0;
pub const REL_Y: u16 = 1;
pub const BTN_LEFT: u16 = 0x110;
pub const BTN_RIGHT: u16 = 0x111;
pub const BTN_MIDDLE: u16 = 0x112;

const RING_CAP: usize = 256;

/// Exact 24-byte Linux x86_64 `struct input_event` ABI layout.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RawInputEvent {
    pub tv_sec: i64,
    pub tv_usec: i64,
    pub ev_type: u16,
    pub code: u16,
    pub value: i32,
}

struct EvRing {
    buf: [RawInputEvent; RING_CAP],
    head: usize,
    tail: usize,
    len: usize,
    e0_pending: bool,
    pressed: [u8; 32],
}

impl EvRing {
    const fn new() -> Self {
        let empty = RawInputEvent {
            tv_sec: 0,
            tv_usec: 0,
            ev_type: 0,
            code: 0,
            value: 0,
        };
        Self {
            buf: [empty; RING_CAP],
            head: 0,
            tail: 0,
            len: 0,
            e0_pending: false,
            pressed: [0; 32],
        }
    }

    fn push(&mut self, ev: RawInputEvent) {
        if self.len == RING_CAP {
            self.head = (self.head + 1) % RING_CAP;
            self.len -= 1;
        }
        self.buf[self.tail] = ev;
        self.tail = (self.tail + 1) % RING_CAP;
        self.len += 1;
    }

    fn pop(&mut self) -> Option<RawInputEvent> {
        if self.len == 0 {
            return None;
        }
        let ev = self.buf[self.head];
        self.head = (self.head + 1) % RING_CAP;
        self.len -= 1;
        Some(ev)
    }

    fn update_pressed(&mut self, code: u16, down: bool) -> bool {
        let idx = code as usize;
        if idx >= 256 {
            return false;
        }
        let byte = idx >> 3;
        let bit = 1u8 << (idx & 7);
        let was = (self.pressed[byte] & bit) != 0;
        if down {
            self.pressed[byte] |= bit;
        } else {
            self.pressed[byte] &= !bit;
        }
        was
    }
}

static KBD_RING: SpinLock<EvRing> = SpinLock::new(EvRing::new());
static MOUSE_RING: SpinLock<EvRing> = SpinLock::new(EvRing::new());
static KBD_NONEMPTY: AtomicBool = AtomicBool::new(false);
static MOUSE_NONEMPTY: AtomicBool = AtomicBool::new(false);
static KBD_SEQ: AtomicU64 = AtomicU64::new(0);
static MOUSE_SEQ: AtomicU64 = AtomicU64::new(0);

/// USB HID Boot Keyboard usage codes `0x00..=0x52` mapped to Linux `KEY_*` codes.
static USB_HID_TO_LINUX: [u16; 83] = [
    0, 0, 0, 0,
    30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38, 50, // 0x04..0x10 (A..M)
    49, 24, 25, 16, 19, 31, 20, 22, 47, 17, 45, 21, 44, // 0x11..0x1D (N..Z)
    2,  3,  4,  5,  6,  7,  8,  9,  10, 11,             // 0x1E..0x27 (1..9, 0)
    28, 1,  14, 15, 57, 12, 13, 26, 27, 43, 43, 39, 40, // 0x28..0x34 (Enter..Apostrophe)
    41, 51, 52, 53, 58,                                 // 0x35..0x39 (Grave..CapsLock)
    59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 87, 88,     // 0x3A..0x45 (F1..F12)
    99, 70, 119, 110, 102, 104, 111, 107, 109,          // 0x46..0x4E (SysRq..PgDn)
    106, 105, 108, 103,                                 // 0x4F..0x52 (Arrows)
];

/// USB HID modifier bit indices `0..7` (`LCtrl..RMeta`) mapped to Linux `KEY_*` codes.
static USB_MOD_TO_LINUX: [u16; 8] = [29, 42, 56, 125, 97, 54, 100, 126];

fn ps2_set1_to_linux(extended: bool, make: u8) -> u16 {
    if extended {
        return match make {
            0x1C => 96,  // KEY_KPENTER
            0x1D => 97,  // KEY_RIGHTCTRL
            0x35 => 98,  // KEY_KPSLASH
            0x37 => 99,  // KEY_SYSRQ
            0x38 => 100, // KEY_RIGHTALT
            0x47 => 102, // KEY_HOME
            0x48 => 103, // KEY_UP
            0x49 => 104, // KEY_PAGEUP
            0x4B => 105, // KEY_LEFT
            0x4D => 106, // KEY_RIGHT
            0x4F => 107, // KEY_END
            0x50 => 108, // KEY_DOWN
            0x51 => 109, // KEY_PAGEDOWN
            0x52 => 110, // KEY_INSERT
            0x53 => 111, // KEY_DELETE
            0x5B => 125, // KEY_LEFTMETA
            0x5C => 126, // KEY_RIGHTMETA
            0x5D => 127, // KEY_COMPOSE
            _ => 0,
        };
    }
    match make {
        0x01..=0x53 | 0x56..=0x58 => make as u16,
        _ => 0,
    }
}

fn usb_hid_to_linux(usage: u8) -> u16 {
    if (usage as usize) < USB_HID_TO_LINUX.len() {
        return USB_HID_TO_LINUX[usage as usize];
    }
    match usage {
        0x53 => 69, // KEY_NUMLOCK
        0x54 => 98, // KEY_KPSLASH
        0x55 => 55, // KEY_KPASTERISK
        0x56 => 74, // KEY_KPMINUS
        0x57 => 78, // KEY_KPPLUS
        0x58 => 96, // KEY_KPENTER
        0x59..=0x5B => 79 + (usage - 0x59) as u16, // KP1..KP3
        0x5C..=0x5E => 75 + (usage - 0x5C) as u16, // KP4..KP6
        0x5F..=0x61 => 71 + (usage - 0x5F) as u16, // KP7..KP9
        0x62 => 82, // KEY_KP0
        0x63 => 83, // KEY_KPDOT
        0x65 => 127, // KEY_COMPOSE
        _ => 0,
    }
}

fn current_timeval() -> (i64, i64) {
    let ticks = crate::time::read_tsc();
    let hz = crate::time::tsc_hz().max(1);
    let sec = (ticks / hz) as i64;
    let rem = ticks % hz;
    let usec = ((rem as u128 * 1_000_000u128) / (hz as u128)) as i64;
    (sec, usec)
}

#[inline]
fn make_ev(ts: (i64, i64), ev_type: u16, code: u16, value: i32) -> RawInputEvent {
    RawInputEvent {
        tv_sec: ts.0,
        tv_usec: ts.1,
        ev_type,
        code,
        value,
    }
}

/// Records a raw PS/2 Set 1 scancode (make, break `0x80`, or `0xE0` extended) into `event0`.
pub(crate) fn push_ps2_scancode(scancode: u8) {
    if scancode == 0xE1 {
        return;
    }
    let ts = current_timeval();
    let mut ring = KBD_RING.lock();
    if scancode == 0xE0 {
        ring.e0_pending = true;
        return;
    }
    let ext = ring.e0_pending;
    ring.e0_pending = false;
    let is_break = (scancode & 0x80) != 0;
    let code = ps2_set1_to_linux(ext, scancode & 0x7F);
    if code == 0 {
        return;
    }
    let val = if is_break {
        ring.update_pressed(code, false);
        0
    } else if ring.update_pressed(code, true) {
        2
    } else {
        1
    };
    ring.push(make_ev(ts, EV_KEY, code, val));
    ring.push(make_ev(ts, EV_SYN, SYN_REPORT, 0));
    KBD_NONEMPTY.store(true, Ordering::Release);
    KBD_SEQ.fetch_add(1, Ordering::Release);
}

/// Diffs a USB HID boot keyboard report against the prior state and pushes `EV_KEY` transitions into `event0`.
pub(crate) fn push_usb_hid_report(prev_mod: u8, prev_keys: &[u8], cur_mod: u8, cur_keys: &[u8]) {
    let ts = current_timeval();
    let mut ring = KBD_RING.lock();
    let mut changed = false;

    for (bit, &code) in USB_MOD_TO_LINUX.iter().enumerate() {
        let was = (prev_mod & (1 << bit)) != 0;
        let now = (cur_mod & (1 << bit)) != 0;
        if was != now {
            ring.update_pressed(code, now);
            ring.push(make_ev(ts, EV_KEY, code, if now { 1 } else { 0 }));
            changed = true;
        }
    }
    for &pk in prev_keys {
        if pk != 0 && !(0xE0..=0xE7).contains(&pk) && !cur_keys.contains(&pk) {
            let code = usb_hid_to_linux(pk);
            if code != 0 {
                ring.update_pressed(code, false);
                ring.push(make_ev(ts, EV_KEY, code, 0));
                changed = true;
            }
        }
    }
    for (i, &ck) in cur_keys.iter().enumerate() {
        if ck != 0 && !(0xE0..=0xE7).contains(&ck) && !cur_keys[..i].contains(&ck) && !prev_keys.contains(&ck) {
            let code = usb_hid_to_linux(ck);
            if code != 0 {
                ring.update_pressed(code, true);
                ring.push(make_ev(ts, EV_KEY, code, 1));
                changed = true;
            }
        }
    }
    if changed {
        ring.push(make_ev(ts, EV_SYN, SYN_REPORT, 0));
        KBD_NONEMPTY.store(true, Ordering::Release);
        KBD_SEQ.fetch_add(1, Ordering::Release);
    }
}

/// Records relative pointer motion and button state transitions into `event1`.
pub(crate) fn push_mouse_event(dx: i32, dy: i32, prev_buttons: u8, buttons: u8) {
    if dx == 0 && dy == 0 && prev_buttons == buttons {
        return;
    }
    let ts = current_timeval();
    let mut ring = MOUSE_RING.lock();
    if dx != 0 {
        ring.push(make_ev(ts, EV_REL, REL_X, dx));
    }
    if dy != 0 {
        ring.push(make_ev(ts, EV_REL, REL_Y, dy));
    }
    let btns = [(0u8, BTN_LEFT), (1u8, BTN_RIGHT), (2u8, BTN_MIDDLE)];
    for (bit, code) in btns {
        let was = (prev_buttons & (1 << bit)) != 0;
        let now = (buttons & (1 << bit)) != 0;
        if was != now {
            ring.push(make_ev(ts, EV_KEY, code, if now { 1 } else { 0 }));
        }
    }
    ring.push(make_ev(ts, EV_SYN, SYN_REPORT, 0));
    MOUSE_NONEMPTY.store(true, Ordering::Release);
    MOUSE_SEQ.fetch_add(1, Ordering::Release);
}

/// Drains hardware USB HID / PS/2 queues into the evdev rings without stealing TTY bytes.
pub fn poll_hardware() {
    crate::bus::usb::xhci::poll_xhci_events();
    crate::arch::without_interrupts(|| {
        for _ in 0..8 {
            super::keyboard::on_irq1();
        }
    });
}

/// Returns `true` when unread events await in `/dev/input/event{dev_idx}`.
pub fn has_pending(dev_idx: usize) -> bool {
    match dev_idx {
        0 => KBD_NONEMPTY.load(Ordering::Acquire),
        1 => MOUSE_NONEMPTY.load(Ordering::Acquire),
        _ => false,
    }
}

/// Returns a monotonic event sequence counter for `/dev/input/event{dev_idx}`.
pub fn current_seq(dev_idx: usize) -> u64 {
    match dev_idx {
        0 => KBD_SEQ.load(Ordering::Acquire),
        1 => MOUSE_SEQ.load(Ordering::Acquire),
        _ => 0,
    }
}

/// Pops up to `out.len()` pending Linux `input_event` structures from `dev_idx` (`0`=kbd, `1`=mouse).
pub fn read_events(dev_idx: usize, out: &mut [RawInputEvent]) -> usize {
    if out.is_empty() {
        return 0;
    }
    poll_hardware();
    let (ring_lock, flag) = match dev_idx {
        0 => (&KBD_RING, &KBD_NONEMPTY),
        1 => (&MOUSE_RING, &MOUSE_NONEMPTY),
        _ => return 0,
    };
    let mut ring = ring_lock.lock();
    let mut count = 0;
    while count < out.len() {
        if let Some(ev) = ring.pop() {
            out[count] = ev;
            count += 1;
        } else {
            break;
        }
    }
    flag.store(ring.len > 0, Ordering::Release);
    count
}
