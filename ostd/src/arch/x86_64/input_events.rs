use crate::sync::SpinLock;

/// Linux `<linux/input.h>` event types and axis/button codes.
pub const EV_SYN: u16 = 0;
pub const EV_KEY: u16 = 1;
pub const EV_REL: u16 = 2;
pub const SYN_REPORT: u16 = 0;
pub const SYN_DROPPED: u16 = 3;
pub const REL_X: u16 = 0;
pub const REL_Y: u16 = 1;
pub const REL_WHEEL: u16 = 8;
pub const BTN_LEFT: u16 = 0x110;
pub const BTN_RIGHT: u16 = 0x111;
pub const BTN_MIDDLE: u16 = 0x112;

const RING_CAP: usize = 256;
const PS2_PAUSE_TAIL: [u8; 5] = [0x1D, 0x45, 0xE1, 0x9D, 0xC5];
pub const INPUT_EVENT_BYTES: usize = 24;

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

const _: () = {
    assert!(core::mem::size_of::<RawInputEvent>() == INPUT_EVENT_BYTES);
    assert!(core::mem::offset_of!(RawInputEvent, tv_sec) == 0);
    assert!(core::mem::offset_of!(RawInputEvent, tv_usec) == 8);
    assert!(core::mem::offset_of!(RawInputEvent, ev_type) == 16);
    assert!(core::mem::offset_of!(RawInputEvent, code) == 18);
    assert!(core::mem::offset_of!(RawInputEvent, value) == 20);
};

impl RawInputEvent {
    pub fn to_bytes(self) -> [u8; INPUT_EVENT_BYTES] {
        let mut wire = [0; INPUT_EVENT_BYTES];
        wire[0..8].copy_from_slice(&self.tv_sec.to_le_bytes());
        wire[8..16].copy_from_slice(&self.tv_usec.to_le_bytes());
        wire[16..18].copy_from_slice(&self.ev_type.to_le_bytes());
        wire[18..20].copy_from_slice(&self.code.to_le_bytes());
        wire[20..24].copy_from_slice(&self.value.to_le_bytes());
        wire
    }
}

struct EvRing {
    buf: [RawInputEvent; RING_CAP],
    owner: u64,
    recipients: [u64; RING_CAP],
    oldest: u64,
    next: u64,
    e0_pending: bool,
    pause_remaining: usize,
    pressed: [u8; BTN_MIDDLE as usize / 8 + 1],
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
            owner: 0,
            recipients: [0; RING_CAP],
            oldest: 0,
            next: 0,
            e0_pending: false,
            pause_remaining: 0,
            pressed: [0; BTN_MIDDLE as usize / 8 + 1],
        }
    }

    fn push(&mut self, ev: RawInputEvent) {
        if self.next.wrapping_sub(self.oldest) == RING_CAP as u64 {
            // Discard the entire oldest report so the retained history starts at a packet boundary.
            loop {
                let old = self.at(self.oldest);
                self.oldest = self.oldest.wrapping_add(1);
                if old.ev_type == EV_SYN && old.code == SYN_REPORT {
                    break;
                }
            }
        }
        self.recipients[self.next as usize % RING_CAP] = self.owner;
        self.buf[self.next as usize % RING_CAP] = ev;
        self.next = self.next.wrapping_add(1);
    }

    fn at(&self, seq: u64) -> RawInputEvent {
        self.buf[seq as usize % RING_CAP]
    }

    fn read(&self, mut cursor: u64, reader: u64) -> Option<(u64, RawInputEvent)> {
        let pending = self.next.wrapping_sub(cursor);
        if pending == 0 {
            return None;
        }
        if pending > self.next.wrapping_sub(self.oldest) {
            let first = self.at(self.oldest);
            let dropped = make_ev((first.tv_sec, first.tv_usec), EV_SYN, SYN_DROPPED, 0);
            return Some((self.oldest, dropped));
        }
        while cursor != self.next {
            let recipient = self.recipients[cursor as usize % RING_CAP];
            if recipient == 0 || recipient == reader {
                return Some((cursor.wrapping_add(1), self.at(cursor)));
            }
            cursor = cursor.wrapping_add(1);
        }
        None
    }

    fn update_pressed(&mut self, code: u16, down: bool) -> bool {
        let idx = code as usize;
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

const MICE_RING_CAP: usize = 256;

struct MiceRing {
    buf: [[u8; 3]; MICE_RING_CAP],
    oldest: u64,
    next: u64,
    last_buttons: u8,
}

impl MiceRing {
    const fn new() -> Self {
        Self {
            buf: [[0; 3]; MICE_RING_CAP],
            oldest: 0,
            next: 0,
            last_buttons: 0,
        }
    }

    fn push_delta(&mut self, dx: i32, dy: i32, buttons: u8) {
        let btns = buttons & 0x07;
        if dx == 0 && dy == 0 && btns == self.last_buttons {
            return;
        }
        self.last_buttons = btns;
        let dx_i = dx.clamp(-127, 127) as i8;
        // Linux /dev/input/mice uses PS/2 +Y up; invert FipSOs screen +Y down.
        let dy_ps2 = -dy.clamp(-127, 127) as i8;
        let mut b0 = 0x08u8 | btns;
        if dx_i < 0 {
            b0 |= 0x10;
        }
        if dy_ps2 < 0 {
            b0 |= 0x20;
        }
        if self.next.wrapping_sub(self.oldest) == MICE_RING_CAP as u64 {
            self.oldest = self.oldest.wrapping_add(1);
        }
        self.buf[self.next as usize % MICE_RING_CAP] = [b0, dx_i as u8, dy_ps2 as u8];
        self.next = self.next.wrapping_add(1);
    }

    fn read(&self, cursor: u64) -> Option<(u64, [u8; 3])> {
        let pending = self.next.wrapping_sub(cursor);
        if pending == 0 {
            return None;
        }
        let idx = if pending > self.next.wrapping_sub(self.oldest) {
            self.oldest
        } else {
            cursor
        };
        Some((idx.wrapping_add(1), self.buf[idx as usize % MICE_RING_CAP]))
    }
}

static MICE_RING: SpinLock<MiceRing> = SpinLock::new(MiceRing::new());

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
    let micros = crate::time::monotonic_ns_irq_safe() / 1000;
    ((micros / 1_000_000) as i64, (micros % 1_000_000) as i64)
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
    let mut ring = KBD_RING.lock();
    if ring.pause_remaining != 0 {
        if scancode == PS2_PAUSE_TAIL[PS2_PAUSE_TAIL.len() - ring.pause_remaining] {
            ring.pause_remaining -= 1;
            if ring.pause_remaining == 0 {
                let ts = current_timeval();
                ring.push(make_ev(ts, EV_KEY, 119, 1));
                ring.push(make_ev(ts, EV_SYN, SYN_REPORT, 0));
                ring.push(make_ev(ts, EV_KEY, 119, 0));
                ring.push(make_ev(ts, EV_SYN, SYN_REPORT, 0));
                drop(ring);
                crate::scheduler::wake_io_waiters();
            }
            return;
        }
        ring.pause_remaining = 0;
    }
    if scancode == 0xE1 {
        ring.e0_pending = false;
        ring.pause_remaining = PS2_PAUSE_TAIL.len();
        return;
    }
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
    let ts = current_timeval();
    ring.push(make_ev(ts, EV_KEY, code, val));
    ring.push(make_ev(ts, EV_SYN, SYN_REPORT, 0));
    drop(ring);
    crate::scheduler::wake_io_waiters();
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
    for (i, &pk) in prev_keys.iter().enumerate() {
        if pk != 0 && !prev_keys[..i].contains(&pk) && !cur_keys.contains(&pk) {
            let code = usb_hid_to_linux(pk);
            if code != 0 {
                ring.update_pressed(code, false);
                ring.push(make_ev(ts, EV_KEY, code, 0));
                changed = true;
            }
        }
    }
    for (i, &ck) in cur_keys.iter().enumerate() {
        if ck != 0 && !cur_keys[..i].contains(&ck) && !prev_keys.contains(&ck) {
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
        drop(ring);
        crate::scheduler::wake_io_waiters();
    }
}

/// Records relative pointer motion and button state transitions into `event1`.
pub(crate) fn push_mouse_event(dx: i32, dy: i32, wheel: i8, buttons: u8) -> bool {
    let ts = current_timeval();
    let mut ring = MOUSE_RING.lock();
    let previous = ring.next;
    if dx != 0 {
        ring.push(make_ev(ts, EV_REL, REL_X, dx));
    }
    if dy != 0 {
        ring.push(make_ev(ts, EV_REL, REL_Y, dy));
    }
    if wheel != 0 {
        ring.push(make_ev(ts, EV_REL, REL_WHEEL, i32::from(wheel)));
    }
    for (bit, code) in [BTN_LEFT, BTN_RIGHT, BTN_MIDDLE].into_iter().enumerate() {
        let now = (buttons & (1 << bit)) != 0;
        let was = ring.update_pressed(code, now);
        if was != now {
            ring.push(make_ev(ts, EV_KEY, code, if now { 1 } else { 0 }));
        }
    }
    if ring.next == previous {
        return false;
    }
    ring.push(make_ev(ts, EV_SYN, SYN_REPORT, 0));
    if ring.owner == 0 { MICE_RING.lock().push_delta(dx, dy, buttons); }
    true
}

/// Drains hardware USB HID / PS/2 queues into the evdev rings without stealing TTY bytes.
pub fn poll_hardware() {
    crate::bus::usb::xhci::poll_xhci_events();
    super::keyboard::drain_ps2(8);
}

fn device_ring(dev_idx: usize) -> Option<&'static SpinLock<EvRing>> {
    match dev_idx {
        0 => Some(&KBD_RING),
        1 => Some(&MOUSE_RING),
        _ => None,
    }
}

/// The cursor for a new open file, or the readiness generation for an existing file.
pub fn current_seq(dev_idx: usize) -> u64 {
    if dev_idx == 2 {
        return MICE_RING.lock().next;
    }
    device_ring(dev_idx).map_or(0, |ring| ring.lock().next)
}

/// Returns the event at a client's cursor and the proposed cursor after a successful copy.
pub fn read_event(dev_idx: usize, cursor: u64, reader: u64) -> Option<(u64, RawInputEvent)> {
    device_ring(dev_idx)?.lock().read(cursor, reader)
}

/// Serialize acquisition with event publication. Tags survive release and subsequent grabs.
pub fn set_grab(dev_idx: usize, reader: u64, enable: bool) -> Result<(), i64> {
    let mut ring = device_ring(dev_idx).ok_or(-25i64)?.lock();
    if enable {
        if ring.owner != 0 { return Err(-16); }
        ring.owner = reader;
    } else if ring.owner == reader {
        ring.owner = 0;
    }
    Ok(())
}

/// Returns the next 3-byte PS/2 packet from `/dev/input/mice` and the advanced cursor.
pub fn read_mice_packet(cursor: u64) -> Option<(u64, [u8; 3])> {
    MICE_RING.lock().read(cursor)
}

/// Returns the current key/button state for `EVIOCGKEY`, including after `SYN_DROPPED`.
pub fn copy_pressed(dev_idx: usize, bits: &mut [u8]) {
    if let Some(ring) = device_ring(dev_idx) {
        let ring = ring.lock();
        let count = bits.len().min(ring.pressed.len());
        bits[..count].copy_from_slice(&ring.pressed[..count]);
    }
}

/// Reports the actual translated Linux key codes rather than advertising every code in a range.
pub fn keyboard_codes() -> impl Iterator<Item = u16> {
    (1..=0x7f).flat_map(|scan| [ps2_set1_to_linux(false, scan), ps2_set1_to_linux(true, scan)])
        .chain((0..=0x65).map(usb_hid_to_linux))
        .chain(USB_MOD_TO_LINUX)
        .filter(|&code| code != 0)
}
