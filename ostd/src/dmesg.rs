//! Zero-heap 16 KiB circular kernel log ring buffer (`ostd::dmesg`) backing `/proc/dmesg`.
//!
//! Uses a static BSS buffer and an IRQ-safe atomic spinlock so it works from the very first
//! instruction of early boot (before heap init) and when COM1 is physically absent.

use alloc::string::String;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

const DMESG_CAPACITY: usize = 16 * 1024;

struct DmesgInner {
    buf: [u8; DMESG_CAPACITY],
    write_pos: usize,
    len: usize,
}

struct DmesgCell(UnsafeCell<DmesgInner>);

// SAFETY: Access to `DmesgInner` is strictly serialized by `DMESG_LOCK` with interrupts disabled.
unsafe impl Sync for DmesgCell {}

static DMESG_LOCK: AtomicBool = AtomicBool::new(false);
static DMESG: DmesgCell = DmesgCell(UnsafeCell::new(DmesgInner {
    buf: [0; DMESG_CAPACITY],
    write_pos: 0,
    len: 0,
}));

fn with_dmesg<R>(f: impl FnOnce(&mut DmesgInner) -> R) -> R {
    crate::arch::without_interrupts(|| {
        while DMESG_LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        // SAFETY: `DMESG_LOCK` grants exclusive mutable access on this CPU with IRQs masked.
        let res = unsafe { f(&mut *DMESG.0.get()) };
        DMESG_LOCK.store(false, Ordering::Release);
        res
    })
}

/// Appends raw UTF-8/ASCII log bytes into the 16 KiB circular `dmesg` buffer (zero heap).
pub fn push_bytes(bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    with_dmesg(|ring| {
        for &b in bytes {
            if b == b'\r' {
                continue;
            }
            ring.buf[ring.write_pos] = b;
            ring.write_pos = (ring.write_pos + 1) % DMESG_CAPACITY;
            if ring.len < DMESG_CAPACITY {
                ring.len += 1;
            }
        }
    });
}

/// Returns a chronological snapshot of the kernel boot/runtime log buffer for `/proc/dmesg`.
pub fn snapshot_text() -> String {
    let mut tmp = [0u8; DMESG_CAPACITY];
    let copied = with_dmesg(|ring| {
        let len = ring.len;
        if len == 0 {
            return 0;
        }
        let start = if len == DMESG_CAPACITY {
            ring.write_pos
        } else {
            0
        };
        let first = (DMESG_CAPACITY - start).min(len);
        tmp[..first].copy_from_slice(&ring.buf[start..start + first]);
        if len > first {
            let rem = len - first;
            tmp[first..len].copy_from_slice(&ring.buf[..rem]);
        }
        len
    });
    let mut s = String::from_utf8_lossy(&tmp[..copied]).into_owned();
    if s.len() > DMESG_CAPACITY {
        let mut end = DMESG_CAPACITY;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// Returns `true` if a physical/emulated COM1 (`0x3F8`) UART 16550 was detected at boot.
#[inline]
pub fn com1_present() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        crate::arch::serial::com1_present()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}
