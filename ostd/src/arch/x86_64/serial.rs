use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};

/// Base I/O port for the primary UART 16550 serial controller (COM1).
pub const COM1_BASE_PORT: u16 = 0x3F8;

const RECORD_BYTES: usize = 256;
static PORT_BUSY: AtomicBool = AtomicBool::new(false);
static PORT_READY: AtomicBool = AtomicBool::new(false);
static COM1_PRESENT: AtomicBool = AtomicBool::new(false);
static EMERGENCY: AtomicBool = AtomicBool::new(false);

/// Returns `true` if a real or emulated 16550 UART was detected at COM1 (`0x3F8`).
#[inline]
pub fn com1_present() -> bool {
    COM1_PRESENT.load(Ordering::Acquire)
}

/// Probes an x86 I/O UART base port using LSR (`!= 0xFF`) and Scratch Register (`base + 7`)
/// read/write verification (`0x5A` and `0xA5`).
pub fn probe_uart_port(base_port: u16) -> bool {
    if base_port.checked_add(7).is_none() {
        return false;
    }
    // SAFETY: Probing standard legacy UART I/O registers (`base + 5` LSR, `base + 7` SCR) in Ring 0.
    unsafe {
        if inb(base_port + 5) == 0xFF {
            return false;
        }
        let saved = inb(base_port + 7);
        outb(base_port + 7, 0x5A);
        let r1 = inb(base_port + 7);
        outb(base_port + 7, 0xA5);
        let r2 = inb(base_port + 7);
        outb(base_port + 7, saved);
        r1 == 0x5A && r2 == 0xA5 && inb(base_port + 5) != 0xFF
    }
}

/// Safe wrapper around an x86_64 UART 16550 serial port.
pub struct SerialPort {
    base_port: u16,
}

impl SerialPort {
    /// Creates a handle for the COM1 (`0x3F8`) UART 16550 port.
    pub const fn new_com1() -> Self {
        Self {
            base_port: COM1_BASE_PORT,
        }
    }

    /// Probes and initializes the UART 16550 controller (38400 baud, 8N1, FIFO enabled).
    /// Returns `false` immediately when no physical/emulated UART is attached to COM1.
    pub fn init(&mut self) -> bool {
        if !probe_uart_port(self.base_port) {
            return false;
        }
        // SAFETY: Verified 16550 UART exists at `self.base_port` (0x3F8..0x3FF) in Ring 0.
        unsafe {
            // Disable all UART interrupts
            outb(self.base_port + 1, 0x00);
            // Enable DLAB (Divisor Latch Access Bit) to set baud rate divisor
            outb(self.base_port + 3, 0x80);
            // Set divisor to 3 (lo byte = 0x03, hi byte = 0x00) -> 38400 baud
            outb(self.base_port, 0x03);
            outb(self.base_port + 1, 0x00);
            // 8 bits, no parity, one stop bit (8N1), clear DLAB
            outb(self.base_port + 3, 0x03);
            // Enable FIFO, clear TX/RX queues, 14-byte interrupt threshold
            outb(self.base_port + 2, 0xC7);
            // Auxiliary output 2 (IRQ enable), RTS and DTR set
            outb(self.base_port + 4, 0x0B);
            inb(self.base_port + 5) != 0xFF
        }
    }

    fn send_byte(&self, byte: u8, emergency: bool) -> bool {
        if byte == b'\n' && !self.send_raw_byte(b'\r', emergency) {
            return false;
        }
        self.send_raw_byte(byte, emergency)
    }

    fn send_raw_byte(&self, byte: u8, emergency: bool) -> bool {
        let deadline = crate::time::tsc_deadline_ms(2);
        loop {
            if !emergency && EMERGENCY.load(Ordering::Acquire) {
                return false;
            }
            // SAFETY: Access to the initialized legacy UART LSR/THR.
            let status = unsafe { inb(self.base_port + 5) };
            if status == 0xff {
                COM1_PRESENT.store(false, Ordering::Release);
                return false;
            }
            if status & 0x20 != 0 {
                unsafe { outb(self.base_port, byte); }
                return true;
            }
            if crate::time::tsc_expired(deadline) {
                COM1_PRESENT.store(false, Ordering::Release);
                return false;
            }
            core::hint::spin_loop();
        }
    }

}

fn initialized_port() -> SerialPort {
    let mut port = SerialPort::new_com1();
    if !PORT_READY.load(Ordering::Acquire) {
        let present = port.init();
        COM1_PRESENT.store(present, Ordering::Release);
        PORT_READY.store(true, Ordering::Release);
    }
    port
}

fn with_port(write: impl FnOnce(SerialPort)) {
    // This lock is also used before an AP has installed its per-CPU GS base.
    crate::arch::without_interrupts(|| {
        // A trap can interrupt a writer even with maskable IRQs disabled.
        // Keep SMP records serialized without waiting indefinitely on that CPU.
        let deadline = crate::time::tsc_deadline_ms(100);
        while PORT_BUSY.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            if EMERGENCY.load(Ordering::Acquire) || crate::time::tsc_expired(deadline) {
                return;
            }
            core::hint::spin_loop();
        }
        write(initialized_port());
        PORT_BUSY.store(false, Ordering::Release);
    });
}

/// Initializes the global COM1 UART 16550 serial port (or disables COM1 I/O if absent).
pub fn init() {
    with_port(|_| {});
}

fn write_record(bytes: &[u8]) {
    if EMERGENCY.load(Ordering::Acquire) {
        return;
    }
    if PORT_READY.load(Ordering::Acquire) && !COM1_PRESENT.load(Ordering::Acquire) {
        return;
    }
    // IRQ-save keeps an interrupt logger from reentering while its CPU owns COM1.
    with_port(|port| {
        if !COM1_PRESENT.load(Ordering::Acquire) {
            return;
        }
        for &byte in bytes {
            if !port.send_byte(byte, false) {
                break;
            }
        }
    });
}

/// Emits complete lines up to 256 bytes and bounds longer records to 256-byte chunks.
pub fn write_bytes_atomic(mut bytes: &[u8]) {
    while !bytes.is_empty() {
        let limit = bytes.len().min(RECORD_BYTES);
        let len = bytes[..limit].iter().position(|&b| b == b'\n').map_or(limit, |i| i + 1);
        write_record(&bytes[..len]);
        bytes = &bytes[len..];
    }
}

struct RecordWriter {
    buf: [u8; RECORD_BYTES],
    len: usize,
    emergency: bool,
}

impl RecordWriter {
    fn flush(&mut self) {
        if self.len != 0 {
            let bytes = &self.buf[..self.len];
            if let Ok(text) = core::str::from_utf8(bytes) {
                crate::dmesg::push_text(text);
            }
            if self.emergency {
                if COM1_PRESENT.load(Ordering::Acquire) {
                    let port = SerialPort::new_com1();
                    for &byte in bytes {
                        if !port.send_byte(byte, true) {
                            break;
                        }
                    }
                }
            } else {
                write_record(bytes);
            }
            self.len = 0;
        }
    }
}

impl Write for RecordWriter {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for ch in text.chars() {
            if self.len + ch.len_utf8() > RECORD_BYTES {
                self.flush();
            }
            self.len += ch.encode_utf8(&mut self.buf[self.len..]).len();
            if ch == '\n' {
                self.flush();
            }
        }
        Ok(())
    }
}

/// Internal formatting entrypoint used by the early serial logging macros.
#[doc(hidden)]
pub fn _print(args: fmt::Arguments<'_>) {
    record_fmt(args, false);
}

fn record_fmt(args: fmt::Arguments<'_>, emergency: bool) {
    let mut writer = RecordWriter { buf: [0; RECORD_BYTES], len: 0, emergency };
    let _ = writer.write_fmt(args);
    writer.flush();
}

/// Fatal Ring 0 diagnostics bypass ownership and suspend normal writers.
pub fn write_emergency(args: fmt::Arguments<'_>) {
    if !EMERGENCY.swap(true, Ordering::AcqRel) {
        if !PORT_READY.load(Ordering::Acquire)
            && PORT_BUSY.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_ok()
        {
            initialized_port();
            PORT_BUSY.store(false, Ordering::Release);
        }
        record_fmt(args, true);
    }
}

/// Attempts a non-blocking read of a single byte from the COM1 (`0x3F8`) receive buffer.
pub fn try_read_byte() -> Option<u8> {
    if !PORT_READY.load(Ordering::Acquire) || !COM1_PRESENT.load(Ordering::Acquire) {
        return None;
    }
    // SAFETY: Reading Line Status Register (0x3FD) bit 0 (Data Ready) and Data Register (0x3F8).
    unsafe {
        let status = inb(COM1_BASE_PORT + 5);
        if status != 0xff && status & 0x01 != 0 {
            let b = inb(COM1_BASE_PORT);
            Some(match b {
                b'\r' => b'\n',
                0x7F => 0x08,
                other => other,
            })
        } else {
            None
        }
    }
}

#[inline]
unsafe fn outb(port: u16, value: u8) {
    // SAFETY: Caller guarantees the I/O port is valid for 8-bit output.
    unsafe {
        core::arch::asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nomem, nostack, preserves_flags)
        );
    }
}

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    // SAFETY: Caller guarantees the I/O port is valid for 8-bit input.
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
