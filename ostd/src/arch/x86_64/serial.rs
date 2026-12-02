use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

/// Base I/O port for the primary UART 16550 serial controller (COM1).
pub const COM1_BASE_PORT: u16 = 0x3F8;

const RECORD_BYTES: usize = 256;
const INITIALIZING: u8 = 1;
const READY: u8 = 2;
static SERIAL_STATE: AtomicU8 = AtomicU8::new(0);
static SERIAL_OWNER: AtomicUsize = AtomicUsize::new(0);
static EMERGENCY: AtomicBool = AtomicBool::new(false);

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

    /// Initializes the UART 16550 controller (38400 baud, 8N1, FIFO enabled).
    pub fn init(&mut self) {
        // SAFETY: Accessing standard x86_64 COM1 I/O ports (0x3F8..0x3FD) in Ring 0.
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
        }
    }

    /// Returns `true` if the UART Transmit Holding Register is empty (bit 5 of LSR).
    #[inline]
    fn is_transmit_empty(&self) -> bool {
        // SAFETY: Reading Line Status Register (base + 5) of COM1 is side-effect free.
        unsafe { (inb(self.base_port + 5) & 0x20) != 0 }
    }

    fn send_byte(&self, byte: u8, irq_window: bool, emergency: bool) -> bool {
        if byte == b'\n' && !self.send_raw_byte(b'\r', irq_window, emergency) {
            return false;
        }
        self.send_raw_byte(byte, irq_window, emergency)
    }

    fn send_raw_byte(&self, byte: u8, irq_window: bool, emergency: bool) -> bool {
        let deadline = crate::time::tsc_deadline_ms(2);
        loop {
            if !emergency && EMERGENCY.load(Ordering::Acquire) {
                return false;
            }
            if self.is_transmit_empty() {
                // SAFETY: THRE is set and normal writers hold the record owner token.
                unsafe { outb(self.base_port, byte); }
                return true;
            }
            if crate::time::tsc_expired(deadline) {
                return false;
            }
            wait_for_uart(irq_window);
        }
    }
}

fn wait_for_uart(irq_window: bool) {
    if irq_window {
        // SAFETY: The syscall can service maskable IRQs here without yielding its Ring 0 frame.
        // Close the window again before returning to the caller.
        unsafe { core::arch::asm!("sti", "nop", "cli", options(nostack, preserves_flags)); }
    }
    core::hint::spin_loop();
}

fn ensure_initialized() -> bool {
    if SERIAL_STATE.load(Ordering::Acquire) == READY {
        return true;
    }
    if SERIAL_STATE.compare_exchange(0, INITIALIZING, Ordering::Acquire, Ordering::Relaxed).is_ok() {
        SerialPort::new_com1().init();
        SERIAL_STATE.store(READY, Ordering::Release);
        return true;
    }
    false
}

/// Initializes the global COM1 UART 16550 serial port.
pub fn init() {
    ensure_initialized();
}

fn interrupts_enabled() -> bool {
    let flags: u64;
    // SAFETY: Reads this CPU's RFLAGS without changing the interrupt mask.
    unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(nomem, preserves_flags)); }
    flags & (1 << 9) != 0
}

fn write_record(bytes: &[u8], irq_window: bool) {
    if EMERGENCY.load(Ordering::Acquire) || !ensure_initialized() {
        return;
    }
    let owner = crate::arch::current_cpu_id() + 1;
    let deadline = crate::time::tsc_deadline_ms(if irq_window || interrupts_enabled() { 100 } else { 2 });
    loop {
        match SERIAL_OWNER.compare_exchange(0, owner, Ordering::Acquire, Ordering::Relaxed) {
            Ok(_) => break,
            // A logger interrupted by another logger on this CPU cannot wait for itself.
            Err(current) if current == owner => return,
            Err(_) => {
                if EMERGENCY.load(Ordering::Acquire) || crate::time::tsc_expired(deadline) {
                    return;
                }
                wait_for_uart(irq_window);
            }
        }
    }
    let port = SerialPort::new_com1();
    for &byte in bytes {
        if !port.send_byte(byte, irq_window, false) {
            break;
        }
        if irq_window {
            wait_for_uart(true);
        }
    }
    SERIAL_OWNER.store(0, Ordering::Release);
}

/// Emits complete lines up to 256 bytes and bounds longer records to 256-byte chunks.
pub fn write_bytes_atomic(mut bytes: &[u8]) {
    let irq_window = !interrupts_enabled() && crate::scheduler::is_boot_complete()
        && crate::sync::current_cpu_spinlock_depth() == 0;
    while !bytes.is_empty() {
        let limit = bytes.len().min(RECORD_BYTES);
        let len = bytes[..limit].iter().position(|&b| b == b'\n').map_or(limit, |i| i + 1);
        write_record(&bytes[..len], irq_window);
        bytes = &bytes[len..];
    }
}

struct RecordWriter {
    buf: [u8; RECORD_BYTES],
    len: usize,
}

impl RecordWriter {
    fn flush(&mut self) {
        if self.len != 0 {
            write_record(&self.buf[..self.len], false);
            self.len = 0;
        }
    }
}

impl Write for RecordWriter {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for byte in text.bytes() {
            self.buf[self.len] = byte;
            self.len += 1;
            if byte == b'\n' || self.len == RECORD_BYTES {
                self.flush();
            }
        }
        Ok(())
    }
}

/// Internal formatting entrypoint used by the early serial logging macros.
#[doc(hidden)]
pub fn _print(args: fmt::Arguments<'_>) {
    let mut writer = RecordWriter { buf: [0; RECORD_BYTES], len: 0 };
    let _ = writer.write_fmt(args);
    writer.flush();
}

struct EmergencyWriter(SerialPort);

impl Write for EmergencyWriter {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for byte in text.bytes() {
            if !self.0.send_byte(byte, false, true) {
                return Err(fmt::Error);
            }
        }
        Ok(())
    }
}

/// Fatal Ring 0 diagnostics bypass ownership and suspend normal writers.
pub fn write_emergency(args: fmt::Arguments<'_>) {
    if !EMERGENCY.swap(true, Ordering::AcqRel) && ensure_initialized() {
        let _ = EmergencyWriter(SerialPort::new_com1()).write_fmt(args);
    }
}

/// Attempts a non-blocking read of a single byte from the COM1 (`0x3F8`) receive buffer.
pub fn try_read_byte() -> Option<u8> {
    if !ensure_initialized() {
        return None;
    }
    // SAFETY: Reading Line Status Register (0x3FD) bit 0 (Data Ready) and Data Register (0x3F8).
    unsafe {
        if (inb(COM1_BASE_PORT + 5) & 0x01) != 0 {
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
