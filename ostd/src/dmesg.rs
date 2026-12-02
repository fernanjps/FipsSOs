//! Bounded, allocation-free logging before heap and per-CPU initialization.

use alloc::{string::String, vec::Vec};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

const CAPACITY: usize = 16 * 1024;

struct Ring {
    bytes: [u8; CAPACITY],
    start: usize,
    len: usize,
}

struct Log(UnsafeCell<Ring>);

// SAFETY: Access to the ring is exclusive while OWNER is held.
unsafe impl Sync for Log {}

static OWNER: AtomicBool = AtomicBool::new(false);
static LOG: Log = Log(UnsafeCell::new(Ring {
    bytes: [0; CAPACITY],
    start: 0,
    len: 0,
}));

struct Owner;

impl Drop for Owner {
    fn drop(&mut self) {
        OWNER.store(false, Ordering::Release);
    }
}

fn try_ring<R>(f: impl FnOnce(&mut Ring) -> R) -> Option<R> {
    crate::arch::without_interrupts(|| {
        OWNER.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).ok()?;
        let _owner = Owner;
        // SAFETY: The owner token grants exclusive access until the closure returns.
        Some(f(unsafe { &mut *LOG.0.get() }))
    })
}

impl Ring {
    fn push(&mut self, text: &str) {
        // Drop whole scalars at the head. The physical wrap may split a scalar, but
        // concatenating both spans of a snapshot always gives valid UTF-8.
        for ch in text.chars().filter(|&ch| ch != '\r') {
            let mut encoded = [0; 4];
            let bytes = ch.encode_utf8(&mut encoded).as_bytes();
            while self.len + bytes.len() > CAPACITY {
                self.start = (self.start + 1) % CAPACITY;
                self.len -= 1;
                while self.bytes[self.start] & 0xc0 == 0x80 {
                    self.start = (self.start + 1) % CAPACITY;
                    self.len -= 1;
                }
            }
            let end = (self.start + self.len) % CAPACITY;
            let first = bytes.len().min(CAPACITY - end);
            self.bytes[end..end + first].copy_from_slice(&bytes[..first]);
            self.bytes[..bytes.len() - first].copy_from_slice(&bytes[first..]);
            self.len += bytes.len();
        }
    }
}

/// Safe from traps and panics. Contended records are dropped instead of waiting on a CPU.
pub(crate) fn push_text(text: &str) {
    let _ = try_ring(|ring| ring.push(text));
}

/// Returns an ordered, UTF-8 snapshot with all allocation outside the ring lock.
pub fn snapshot_text() -> String {
    let mut out = Vec::with_capacity(CAPACITY);
    let captured = try_ring(|ring| {
        let first = ring.len.min(CAPACITY - ring.start);
        out.extend_from_slice(&ring.bytes[ring.start..ring.start + first]);
        out.extend_from_slice(&ring.bytes[..ring.len - first]);
    });
    if captured.is_none() {
        return String::from("[dmesg] Log ocupado\n");
    }
    String::from_utf8(out).unwrap_or_default()
}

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
