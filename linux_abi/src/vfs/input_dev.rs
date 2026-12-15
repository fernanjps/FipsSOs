#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::arch::x86_64::input_events::{
    self, BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, EV_KEY, EV_REL, EV_SYN, INPUT_EVENT_BYTES, REL_WHEEL,
    REL_X, REL_Y,
};
use ostd::sync::IoMutex;

use crate::syscall::epoll::{POLLERR, POLLIN};
use crate::syscall::fs::PIPE_RETRY_SENTINEL;

pub const PATH_EVENT0: &str = "/dev/input/event0";
pub const PATH_EVENT1: &str = "/dev/input/event1";
pub const PATH_MICE: &str = "/dev/input/mice";

/// Standard Linux `_IOW('E', 0x90, int)` and `_IOW('E', 0xA0, int)` evdev ioctls (`L12-22`).
pub const EVIOCGRAB: u32 = 0x4004_4590;
pub const EVIOCSCLOCKID: u32 = 0x4004_45A0;

const EV_VERSION: u32 = 0x0001_0001;
const BUS_I8042: u16 = 0x11;
const BUS_USB: u16 = 0x03;
const KEY_BITMAP_BYTES: usize = 96; // KEY_MAX = 0x2ff in the Linux UAPI
const MAX_READ_EVENTS: usize = 32;
const PS2_PACKET_BYTES: usize = 3;

struct MicePacket {
    bytes: [u8; PS2_PACKET_BYTES],
    offset: usize,
}

pub fn device_index(path: &str) -> Option<usize> {
    match path {
        PATH_EVENT0 => Some(0),
        PATH_EVENT1 => Some(1),
        PATH_MICE => Some(2),
        _ => None,
    }
}

/// Every open gets its own cursor. dup and fork hold the same open description.
static NEXT_READER: AtomicU64 = AtomicU64::new(1);

pub struct InputFile {
    device: usize,
    readable: bool,
    writable: bool,
    cursor: AtomicU64,
    reader: IoMutex<MicePacket>,
    mice_partial: AtomicBool,
    reader_id: u64,
    clock_id: AtomicU32,
}

impl InputFile {
    pub fn new(device: usize, flags: u64) -> Self {
        Self {
            device,
            readable: flags & 3 != 1,
            writable: flags & 3 != 0,
            cursor: AtomicU64::new(input_events::current_seq(device)),
            reader: IoMutex::new(MicePacket { bytes: [0; PS2_PACKET_BYTES], offset: PS2_PACKET_BYTES }),
            mice_partial: AtomicBool::new(false),
            reader_id: NEXT_READER.fetch_add(1, Ordering::Relaxed),
            clock_id: AtomicU32::new(1), // CLOCK_MONOTONIC default
        }
    }

    pub fn readiness(&self) -> (u32, [u64; 2]) {
        if !self.readable {
            return (0, [0; 2]);
        }
        let path = match self.device {
            0 => PATH_EVENT0,
            1 => PATH_EVENT1,
            _ => PATH_MICE,
        };
        if crate::syscall::sandbox::check_read_path_sandbox(path).is_err() {
            return (POLLERR, [0; 2]);
        }
        let cursor = self.cursor.load(Ordering::Acquire);
        let seq = input_events::current_seq(self.device);
        let ready = if self.device == 2 {
            cursor != seq || self.mice_partial.load(Ordering::Acquire)
        } else {
            input_events::read_event(self.device, cursor, self.reader_id).is_some()
        };
        (if ready { POLLIN } else { 0 }, [seq, 0])
    }

    pub fn read(&self, addr: u64, len: usize, nonblock: bool) -> isize {
        if !self.readable {
            return -9;
        }
        if len == 0 {
            return 0;
        }
        if self.device == 2 {
            return self.read_mice(addr, len, nonblock);
        }
        if len < INPUT_EVENT_BYTES {
            return -22;
        }
        input_events::poll_hardware();
        let _reader = self.reader.lock();
        let mut cursor = self.cursor.load(Ordering::Relaxed);
        let mut done = 0;
        for _ in 0..(len / INPUT_EVENT_BYTES).min(MAX_READ_EVENTS) {
            let Some((next, mut event)) = input_events::read_event(self.device, cursor, self.reader_id) else {
                break;
            };
            // No suspend offset on this platform. BOOTTIME and MONOTONIC coincide.
            if self.clock_id.load(Ordering::Acquire) == 0 {
                let offset = ostd::time::realtime_ns().saturating_sub(ostd::time::monotonic_ns());
                let us = event.tv_usec + (offset / 1000) as i64;
                event.tv_sec += us / 1_000_000;
                event.tv_usec = us % 1_000_000;
            }
            let written = addr.checked_add(done as u64)
                .is_some_and(|dst| write_user_bytes(dst, &event.to_bytes()).is_ok());
            if !written {
                return if done == 0 { -14 } else { done as isize };
            }
            cursor = next;
            self.cursor.store(cursor, Ordering::Release);
            done += INPUT_EVENT_BYTES;
        }
        match done {
            0 if nonblock => -11,
            0 => PIPE_RETRY_SENTINEL,
            _ => done as isize,
        }
    }

    fn read_mice(&self, addr: u64, len: usize, nonblock: bool) -> isize {
        input_events::poll_hardware();
        let mut reader = self.reader.lock();
        let mut cursor = self.cursor.load(Ordering::Relaxed);
        let limit = len.min(MAX_READ_EVENTS * PS2_PACKET_BYTES);
        let mut done = 0;
        while done < limit {
            let (next, packet, offset) = if reader.offset < PS2_PACKET_BYTES {
                (cursor, reader.bytes, reader.offset)
            } else {
                let Some((next, packet)) = input_events::read_mice_packet(cursor) else {
                    break;
                };
                (next, packet, 0)
            };
            let count = (PS2_PACKET_BYTES - offset).min(limit - done);
            let written = addr.checked_add(done as u64)
                .is_some_and(|dst| write_user_bytes(dst, &packet[offset..offset + count]).is_ok());
            if !written {
                return if done == 0 { -14 } else { done as isize };
            }
            reader.bytes = packet;
            reader.offset = offset + count;
            self.mice_partial.store(reader.offset < PS2_PACKET_BYTES, Ordering::Release);
            cursor = next;
            self.cursor.store(cursor, Ordering::Release);
            done += count;
        }
        match done {
            0 if nonblock => -11,
            0 => PIPE_RETRY_SENTINEL,
            _ => done as isize,
        }
    }

    pub fn write(&self, addr: u64, len: usize) -> isize {
        if !self.writable {
            return -9;
        }
        if self.device == 2 {
            let Ok(count) = isize::try_from(len) else { return -22; };
            return if ostd::mm::validate_user_buffer(addr, len, false).is_ok() { count } else { -14 };
        }
        -95
    }

    pub fn ioctl(&self, request: u64, arg: u64) -> Result<u64, i64> {
        if !self.readable {
            return Err(-9);
        }
        if self.device == 2 {
            return Err(-25);
        }
        let req = request as u32;
        if req == EVIOCGRAB {
            // Linux ABI passes EVIOCGRAB arg as a scalar integer (0 = ungrab, non-zero = grab).
            input_events::set_grab(self.device, self.reader_id, arg != 0)?;
            return Ok(0);
        }
        if req == EVIOCSCLOCKID {
            let mut raw = [0u8; 4];
            read_user_bytes(arg, &mut raw).map_err(|_| -14i64)?;
            let cid = i32::from_le_bytes(raw);
            if !matches!(cid, 0 | 1 | 7) {
                return Err(-22); // -EINVAL (CLOCK_REALTIME / CLOCK_MONOTONIC / CLOCK_BOOTTIME)
            }
            self.clock_id.store(cid as u32, Ordering::Release);
            return Ok(0);
        }
        let nr = req & 0xFF;
        let size = ((req >> 16) & 0x3FFF) as usize;

        match nr {
            0x01 if size == 4 => {
                copy_query(arg, &EV_VERSION.to_le_bytes(), size)?;
                Ok(0)
            }
            0x02 if size == 8 => {
                let bus = if self.device == 0 { BUS_I8042 } else { BUS_USB };
                let mut id = [0u8; 8];
                id[0..2].copy_from_slice(&bus.to_le_bytes());
                id[2..4].copy_from_slice(&0x1D6Bu16.to_le_bytes());
                id[4..6].copy_from_slice(&(1u16 + self.device as u16).to_le_bytes());
                id[6..8].copy_from_slice(&0x0100u16.to_le_bytes());
                copy_query(arg, &id, size)?;
                Ok(0)
            }
            0x06 | 0x07 => {
                let text: &[u8] = match (nr, self.device) {
                    (0x06, 0) => b"FipSOs Keyboard\0",
                    (0x06, _) => b"FipSOs Mouse\0",
                    (0x07, 0) => b"isa0060/serio0/input0\0",
                    _ => b"isa0060/serio1/input0\0",
                };
                copy_query(arg, text, size)
            }
            0x08 => Err(-2), // EVIOCGUNIQ: the virtual devices have no serial number
            0x09 | 0x19..=0x1B => copy_query(arg, &[0; 8], size),
            0x18 => {
                input_events::poll_hardware();
                let mut bits = [0; KEY_BITMAP_BYTES];
                input_events::copy_pressed(self.device, &mut bits);
                copy_query(arg, &bits, size)
            }
            0x20..=0x3F => self.event_bits((nr - 0x20) as u16, size, arg),
            _ => Err(-25),
        }
    }

    fn event_bits(&self, event: u16, size: usize, arg: u64) -> Result<u64, i64> {
        let mut bits = [0u8; KEY_BITMAP_BYTES];
        let bitmap_bytes = match event {
            EV_SYN => {
                set_bit(&mut bits, EV_SYN);
                set_bit(&mut bits, EV_KEY);
                if self.device == 1 {
                    set_bit(&mut bits, EV_REL);
                }
                8
            }
            EV_KEY => {
                if self.device == 0 {
                    for code in input_events::keyboard_codes() {
                        set_bit(&mut bits, code);
                    }
                } else {
                    for code in [BTN_LEFT, BTN_RIGHT, BTN_MIDDLE] {
                        set_bit(&mut bits, code);
                    }
                }
                KEY_BITMAP_BYTES
            }
            EV_REL => {
                if self.device == 1 {
                    for code in [REL_X, REL_Y, REL_WHEEL] {
                        set_bit(&mut bits, code);
                    }
                }
                8
            }
            0x03..=0x05 | 0x11..=0x12 => 8, // ABS, MSC, SW, LED, SND have empty bitmaps
            0x15 => 16, // FF_MAX = 0x7f
            _ => return Err(-22),
        };
        copy_query(arg, &bits[..bitmap_bytes], size)
    }
}

/// Linux encodes evdev query requests as `_IOR('E', ...)` and grab/clock controls as `_IOW('E', ...)` (`L12-22`).
pub fn is_evdev_ioctl(request: u64) -> bool {
    let req = request as u32;
    let ty = (req >> 8) & 0xFF;
    let dir = req >> 30;
    ty == 0x45 && (dir == 2 || req == EVIOCGRAB || req == EVIOCSCLOCKID)
}

fn set_bit(buf: &mut [u8], bit: u16) {
    let bit = usize::from(bit);
    buf[bit / 8] |= 1u8 << (bit % 8);
}

fn copy_query(dst: u64, data: &[u8], size: usize) -> Result<u64, i64> {
    let bytes = data.len().min(size);
    if bytes != 0 {
        write_user_bytes(dst, &data[..bytes]).map_err(|_| -14i64)?;
    }
    Ok(bytes as u64)
}

impl Drop for InputFile {
    fn drop(&mut self) {
        if self.device != 2 {
            let _ = input_events::set_grab(self.device, self.reader_id, false);
        }
    }
}
