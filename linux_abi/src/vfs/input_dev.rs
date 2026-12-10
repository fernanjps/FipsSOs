#![forbid(unsafe_code)]

use ostd::arch::syscall::write_user_bytes;
use ostd::arch::x86_64::input_events::{self, RawInputEvent, BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, EV_KEY, EV_REL, EV_SYN, REL_X, REL_Y};
use ostd::mm::validate_user_buffer;

pub const PATH_EVENT0: &str = "/dev/input/event0";
pub const PATH_EVENT1: &str = "/dev/input/event1";

const EV_VERSION: u32 = 0x0001_0001;
const BUS_I8042: u16 = 0x11;
const BUS_USB: u16 = 0x03;

/// Returns `Some(0)` for keyboard (`event0`), `Some(1)` for mouse (`event1`), or `None`.
pub fn device_index(path: &str) -> Option<usize> {
    match path {
        PATH_EVENT0 => Some(0),
        PATH_EVENT1 => Some(1),
        _ => None,
    }
}

/// Returns `true` when `request` targets the Linux `<linux/input.h>` `evdev` ioctl class (`'E'`).
pub fn is_evdev_ioctl(request: u64) -> bool {
    let req = (request & 0xFFFF_FFFF) as u32;
    let dir = (req >> 30) & 0x3;
    let magic = (req >> 8) & 0xFF;
    dir == 2 && magic == 0x45
}

#[inline]
fn set_bit(buf: &mut [u8], bit: usize) {
    let byte = bit >> 3;
    if byte < buf.len() {
        buf[byte] |= 1u8 << (bit & 7);
    }
}

/// Dispatches Linux `evdev` query ioctls (`EVIOCGVERSION`, `EVIOCGID`, `EVIOCGNAME`, `EVIOCGBIT`).
pub fn ioctl_evdev(dev_idx: usize, request: u64, arg: u64) -> Result<u64, i64> {
    if arg == 0 {
        return Err(-14); // -EFAULT
    }
    let req = (request & 0xFFFF_FFFF) as u32;
    let nr = req & 0xFF;
    let size = ((req >> 16) & 0x3FFF) as usize;

    match nr {
        0x01 => {
            if size < 4 {
                return Err(-22);
            }
            write_user_bytes(arg, &EV_VERSION.to_le_bytes()).map_err(|_| -14i64)?;
            Ok(0)
        }
        0x02 => {
            if size < 8 {
                return Err(-22);
            }
            let bus = if dev_idx == 0 { BUS_I8042 } else { BUS_USB };
            let mut id = [0u8; 8];
            id[0..2].copy_from_slice(&bus.to_le_bytes());
            id[2..4].copy_from_slice(&0x1D6Bu16.to_le_bytes());
            id[4..6].copy_from_slice(&(1u16 + dev_idx as u16).to_le_bytes());
            id[6..8].copy_from_slice(&0x0100u16.to_le_bytes());
            write_user_bytes(arg, &id).map_err(|_| -14i64)?;
            Ok(0)
        }
        0x06 | 0x07 | 0x08 => {
            let text: &[u8] = match (nr, dev_idx) {
                (0x06, 0) => b"FipSOs Keyboard\0",
                (0x06, _) => b"FipSOs Mouse\0",
                (0x07, 0) => b"isa0060/serio0/input0\0",
                (0x07, _) => b"isa0060/serio1/input0\0",
                _ => b"\0",
            };
            let n = text.len().min(size);
            if n > 0 {
                write_user_bytes(arg, &text[..n]).map_err(|_| -14i64)?;
            }
            Ok(n as u64)
        }
        0x18..=0x1A => {
            let buf = [0u8; 128];
            let n = size.min(buf.len());
            if n > 0 {
                write_user_bytes(arg, &buf[..n]).map_err(|_| -14i64)?;
            }
            Ok(n as u64)
        }
        0x20..=0x3F => {
            let ev = (nr - 0x20) as u16;
            let mut bits = [0u8; 128];
            let n = size.min(bits.len());
            if ev == EV_SYN {
                set_bit(&mut bits[..n], EV_SYN as usize);
                set_bit(&mut bits[..n], EV_KEY as usize);
                if dev_idx == 1 {
                    set_bit(&mut bits[..n], EV_REL as usize);
                }
            } else if ev == EV_KEY {
                if dev_idx == 0 {
                    for code in 1usize..=127usize {
                        set_bit(&mut bits[..n], code);
                    }
                } else {
                    set_bit(&mut bits[..n], BTN_LEFT as usize);
                    set_bit(&mut bits[..n], BTN_RIGHT as usize);
                    set_bit(&mut bits[..n], BTN_MIDDLE as usize);
                }
            } else if ev == EV_REL && dev_idx == 1 {
                set_bit(&mut bits[..n], REL_X as usize);
                set_bit(&mut bits[..n], REL_Y as usize);
            }
            if n > 0 {
                write_user_bytes(arg, &bits[..n]).map_err(|_| -14i64)?;
            }
            Ok(n as u64)
        }
        _ => Err(-25),
    }
}

/// Reads complete 24-byte `struct input_event` records from `/dev/input/event{dev_idx}`.
pub fn transfer_read(dev_idx: usize, user_buf_vaddr: u64, len: usize, nonblock: bool) -> isize {
    if len < 24 {
        return -22; // -EINVAL
    }
    let max_events = (len / 24).min(32);
    let max_bytes = max_events * 24;
    if validate_user_buffer(user_buf_vaddr, max_bytes, true).is_err() {
        return -14; // -EFAULT
    }
    let mut batch = [RawInputEvent::default(); 32];
    let count = input_events::read_events(dev_idx, &mut batch[..max_events]);
    if count == 0 {
        return if nonblock { -11 } else { crate::syscall::fs::PIPE_RETRY_SENTINEL };
    }
    for (i, ev) in batch[..count].iter().enumerate() {
        let mut wire = [0u8; 24];
        wire[0..8].copy_from_slice(&ev.tv_sec.to_le_bytes());
        wire[8..16].copy_from_slice(&ev.tv_usec.to_le_bytes());
        wire[16..18].copy_from_slice(&ev.ev_type.to_le_bytes());
        wire[18..20].copy_from_slice(&ev.code.to_le_bytes());
        wire[20..24].copy_from_slice(&ev.value.to_le_bytes());
        if write_user_bytes(user_buf_vaddr + (i * 24) as u64, &wire).is_err() {
            return if i > 0 { (i * 24) as isize } else { -14 };
        }
    }
    (count * 24) as isize
}
