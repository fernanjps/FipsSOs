#![forbid(unsafe_code)]

//! POSIX / Linux x86_64 TTY Line Discipline (`termios`, canonical + raw modes, `winsize`).
//!
//! Zero-heap fixed-capacity ring buffers so PTY creation/teardown guarantees `UsedFr delta = +0`.

/// Linux x86_64 `c_iflag` bits.
pub const ISTRIP: u32 = 0x0020;
pub const INLCR: u32 = 0x0040;
pub const IGNCR: u32 = 0x0080;
pub const ICRNL: u32 = 0x0100;
pub const IXON: u32 = 0x0400;

/// Linux x86_64 `c_oflag` bits.
pub const OPOST: u32 = 0x0001;
pub const ONLCR: u32 = 0x0004;
pub const OCRNL: u32 = 0x0008;

/// Linux x86_64 `c_cflag` bits.
pub const B38400: u32 = 0x000F;
pub const CS8: u32 = 0x0030;
pub const CREAD: u32 = 0x0080;

/// Linux x86_64 `c_lflag` bits.
pub const ISIG: u32 = 0x0001;
pub const ICANON: u32 = 0x0002;
pub const ECHO: u32 = 0x0008;
pub const ECHOE: u32 = 0x0010;
pub const ECHOK: u32 = 0x0020;
pub const ECHONL: u32 = 0x0040;
pub const NOFLSH: u32 = 0x0080;
pub const IEXTEN: u32 = 0x8000;

/// Linux x86_64 `c_cc` control character indices.
pub const VINTR: usize = 0;
pub const VQUIT: usize = 1;
pub const VERASE: usize = 2;
pub const VKILL: usize = 3;
pub const VEOF: usize = 4;
pub const VTIME: usize = 5;
pub const VMIN: usize = 6;
pub const VSTART: usize = 8;
pub const VSTOP: usize = 9;
pub const VSUSP: usize = 10;
pub const VEOL: usize = 11;

/// Linux x86_64 `struct termios` (36 bytes) / `struct termios2` (44 bytes with speeds).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Termios {
    pub c_iflag: u32,
    pub c_oflag: u32,
    pub c_cflag: u32,
    pub c_lflag: u32,
    pub c_line: u8,
    pub c_cc: [u8; 19],
    pub c_ispeed: u32,
    pub c_ospeed: u32,
}

impl Termios {
    pub const fn default_pty() -> Self {
        let mut cc = [0u8; 19];
        cc[VINTR] = 0x03;  // ^C
        cc[VQUIT] = 0x1C;  // ^\
        cc[VERASE] = 0x7F; // DEL
        cc[VKILL] = 0x15;  // ^U
        cc[VEOF] = 0x04;   // ^D
        cc[VTIME] = 0;
        cc[VMIN] = 1;
        cc[VSTART] = 0x11; // ^Q
        cc[VSTOP] = 0x13;  // ^S
        cc[VSUSP] = 0x1A;  // ^Z
        Self {
            c_iflag: ICRNL | IXON,
            c_oflag: OPOST | ONLCR,
            c_cflag: B38400 | CS8 | CREAD,
            c_lflag: ISIG | ICANON | ECHO | ECHOE | ECHOK | IEXTEN,
            c_line: 0,
            c_cc: cc,
            c_ispeed: 38400,
            c_ospeed: 38400,
        }
    }

    pub const fn default_console() -> Self {
        let mut cc = [0u8; 19];
        cc[VMIN] = 1;
        Self {
            c_iflag: 0,
            c_oflag: 0,
            c_cflag: CS8,
            c_lflag: 0,
            c_line: 0,
            c_cc: cc,
            c_ispeed: 38400,
            c_ospeed: 38400,
        }
    }

    pub fn to_bytes(&self) -> [u8; 36] {
        let mut out = [0u8; 36];
        out[0..4].copy_from_slice(&self.c_iflag.to_le_bytes());
        out[4..8].copy_from_slice(&self.c_oflag.to_le_bytes());
        out[8..12].copy_from_slice(&self.c_cflag.to_le_bytes());
        out[12..16].copy_from_slice(&self.c_lflag.to_le_bytes());
        out[16] = self.c_line;
        out[17..36].copy_from_slice(&self.c_cc);
        out
    }

    pub fn to_bytes2(&self) -> [u8; 44] {
        let mut out = [0u8; 44];
        out[0..36].copy_from_slice(&self.to_bytes());
        out[36..40].copy_from_slice(&self.c_ispeed.to_le_bytes());
        out[40..44].copy_from_slice(&self.c_ospeed.to_le_bytes());
        out
    }

    pub fn from_bytes(raw: &[u8; 36]) -> Self {
        let mut c_cc = [0u8; 19];
        c_cc.copy_from_slice(&raw[17..36]);
        Self {
            c_iflag: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            c_oflag: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            c_cflag: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            c_lflag: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            c_line: raw[16],
            c_cc,
            c_ispeed: 38400,
            c_ospeed: 38400,
        }
    }

    pub fn from_bytes2(raw: &[u8; 44]) -> Self {
        let mut t = Self::from_bytes(raw[0..36].try_into().unwrap());
        t.c_ispeed = u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]);
        t.c_ospeed = u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]);
        t
    }

    #[inline]
    pub const fn is_canonical(&self) -> bool {
        (self.c_lflag & ICANON) != 0
    }

    #[inline]
    pub const fn is_isig(&self) -> bool {
        (self.c_lflag & ISIG) != 0
    }

    #[inline]
    pub const fn is_echo(&self) -> bool {
        (self.c_lflag & ECHO) != 0
    }
}

/// Linux `struct winsize` (8 bytes).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Winsize {
    pub ws_row: u16,
    pub ws_col: u16,
    pub ws_xpixel: u16,
    pub ws_ypixel: u16,
}

impl Winsize {
    pub const fn default_pty() -> Self {
        Self { ws_row: 24, ws_col: 80, ws_xpixel: 0, ws_ypixel: 0 }
    }

    pub fn to_bytes(&self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..2].copy_from_slice(&self.ws_row.to_le_bytes());
        out[2..4].copy_from_slice(&self.ws_col.to_le_bytes());
        out[4..6].copy_from_slice(&self.ws_xpixel.to_le_bytes());
        out[6..8].copy_from_slice(&self.ws_ypixel.to_le_bytes());
        out
    }

    pub fn from_bytes(raw: &[u8; 8]) -> Self {
        Self {
            ws_row: u16::from_le_bytes([raw[0], raw[1]]),
            ws_col: u16::from_le_bytes([raw[2], raw[3]]),
            ws_xpixel: u16::from_le_bytes([raw[4], raw[5]]),
            ws_ypixel: u16::from_le_bytes([raw[6], raw[7]]),
        }
    }
}

/// Fixed-capacity ring buffer with zero heap allocation.
pub struct RingBuf<const N: usize> {
    buf: [u8; N],
    head: usize,
    tail: usize,
    len: usize,
}

impl<const N: usize> RingBuf<N> {
    pub const fn new() -> Self {
        Self { buf: [0u8; N], head: 0, tail: 0, len: 0 }
    }

    #[inline]
    pub fn clear(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.len = 0;
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub const fn free_space(&self) -> usize {
        N - self.len
    }

    #[inline]
    pub fn push(&mut self, b: u8) -> bool {
        if self.len >= N {
            return false;
        }
        self.buf[self.tail] = b;
        self.tail = (self.tail + 1) % N;
        self.len += 1;
        true
    }

    #[inline]
    pub fn pop(&mut self) -> Option<u8> {
        if self.len == 0 {
            return None;
        }
        let b = self.buf[self.head];
        self.head = (self.head + 1) % N;
        self.len -= 1;
        Some(b)
    }

    pub fn push_slice(&mut self, src: &[u8]) -> usize {
        let mut n = 0;
        for &b in src {
            if !self.push(b) {
                break;
            }
            n += 1;
        }
        n
    }

    pub fn pop_into(&mut self, dst: &mut [u8], stop_after_nl: bool) -> usize {
        let mut n = 0;
        while n < dst.len() {
            let Some(b) = self.pop() else { break; };
            dst[n] = b;
            n += 1;
            if stop_after_nl && b == b'\n' {
                break;
            }
        }
        n
    }
}

/// Complete POSIX line discipline state embedded in each PTY slot.
pub struct LineDiscipline {
    pub termios: Termios,
    pub winsize: Winsize,
    pub in_queue: RingBuf<4096>,
    pub out_queue: RingBuf<4096>,
    canon_buf: [u8; 1024],
    canon_len: usize,
    pub eof_pending: u16,
}

impl LineDiscipline {
    pub const fn new() -> Self {
        Self {
            termios: Termios::default_pty(),
            winsize: Winsize::default_pty(),
            in_queue: RingBuf::new(),
            out_queue: RingBuf::new(),
            canon_buf: [0u8; 1024],
            canon_len: 0,
            eof_pending: 0,
        }
    }

    pub fn reset(&mut self) {
        self.termios = Termios::default_pty();
        self.winsize = Winsize::default_pty();
        self.in_queue.clear();
        self.out_queue.clear();
        self.canon_len = 0;
        self.eof_pending = 0;
    }

    pub fn flush_input(&mut self) {
        self.in_queue.clear();
        self.canon_len = 0;
        self.eof_pending = 0;
    }

    /// Transitions from canonical to raw mode by flushing any partial canonical line to `in_queue`.
    pub fn on_termios_update(&mut self, next: Termios, flush_in: bool) {
        let was_canon = self.termios.is_canonical();
        self.termios = next;
        if flush_in {
            self.flush_input();
        } else if was_canon && !next.is_canonical() && self.canon_len > 0 {
            let len = self.canon_len;
            self.in_queue.push_slice(&self.canon_buf[..len]);
            self.canon_len = 0;
        }
    }

    fn echo_byte(&mut self, b: u8) {
        if b == b'\n' {
            if (self.termios.c_oflag & (OPOST | ONLCR)) == (OPOST | ONLCR) {
                let _ = self.out_queue.push(b'\r');
            }
            let _ = self.out_queue.push(b'\n');
        } else if b < 0x20 && b != b'\t' && b != b'\r' {
            let _ = self.out_queue.push(b'^');
            let _ = self.out_queue.push(b + 0x40);
        } else {
            let _ = self.out_queue.push(b);
        }
    }

    /// Feeds bytes written to the PTY master through the input line discipline.
    /// Returns `(bytes_consumed, optional_signal_for_fg_pgrp)`.
    pub fn feed_from_master(&mut self, src: &[u8]) -> (usize, Option<u8>) {
        let mut sig: Option<u8> = None;
        let mut consumed = 0usize;

        for &raw_b in src {
            let mut b = raw_b;
            if (self.termios.c_iflag & ISTRIP) != 0 {
                b &= 0x7F;
            }
            if b == b'\r' {
                if (self.termios.c_iflag & IGNCR) != 0 {
                    consumed += 1;
                    continue;
                }
                if (self.termios.c_iflag & ICRNL) != 0 {
                    b = b'\n';
                }
            } else if b == b'\n' && (self.termios.c_iflag & INLCR) != 0 {
                b = b'\r';
            }

            if self.termios.is_isig() {
                let vintr = self.termios.c_cc[VINTR];
                let vquit = self.termios.c_cc[VQUIT];
                let vsusp = self.termios.c_cc[VSUSP];
                if vintr != 0 && b == vintr {
                    if self.termios.is_echo() {
                        let _ = self.out_queue.push_slice(b"^C");
                        self.echo_byte(b'\n');
                    }
                    if (self.termios.c_lflag & NOFLSH) == 0 {
                        self.flush_input();
                    }
                    sig = Some(2); // SIGINT
                    consumed += 1;
                    break;
                }
                if vquit != 0 && b == vquit {
                    if self.termios.is_echo() {
                        let _ = self.out_queue.push_slice(b"^\\");
                        self.echo_byte(b'\n');
                    }
                    if (self.termios.c_lflag & NOFLSH) == 0 {
                        self.flush_input();
                    }
                    sig = Some(3); // SIGQUIT
                    consumed += 1;
                    break;
                }
                if vsusp != 0 && b == vsusp {
                    if self.termios.is_echo() {
                        let _ = self.out_queue.push_slice(b"^Z");
                        self.echo_byte(b'\n');
                    }
                    if (self.termios.c_lflag & NOFLSH) == 0 {
                        self.flush_input();
                    }
                    sig = Some(20); // SIGTSTP
                    consumed += 1;
                    break;
                }
            }

            if self.termios.is_canonical() {
                let verase = self.termios.c_cc[VERASE];
                let vkill = self.termios.c_cc[VKILL];
                let veof = self.termios.c_cc[VEOF];
                let veol = self.termios.c_cc[VEOL];

                if (verase != 0 && b == verase) || b == 0x7F || b == 0x08 {
                    if self.canon_len > 0 {
                        self.canon_len -= 1;
                        if self.termios.is_echo() {
                            if (self.termios.c_lflag & ECHOE) != 0 {
                                let _ = self.out_queue.push_slice(b"\x08 \x08");
                            } else {
                                let _ = self.out_queue.push(b);
                            }
                        }
                    }
                    consumed += 1;
                    continue;
                }
                if vkill != 0 && b == vkill {
                    while self.canon_len > 0 {
                        self.canon_len -= 1;
                        if self.termios.is_echo() && (self.termios.c_lflag & ECHOE) != 0 {
                            let _ = self.out_queue.push_slice(b"\x08 \x08");
                        }
                    }
                    consumed += 1;
                    continue;
                }
                if veof != 0 && b == veof {
                    if self.canon_len > 0 {
                        let len = self.canon_len;
                        if self.in_queue.free_space() < len { break; }
                        self.in_queue.push_slice(&self.canon_buf[..len]);
                        self.canon_len = 0;
                    } else {
                        self.eof_pending = self.eof_pending.saturating_add(1);
                    }
                    consumed += 1;
                    continue;
                }
                if b == b'\n' || (veol != 0 && b == veol) {
                    if self.in_queue.free_space() <= self.canon_len { break; }
                    self.canon_buf[self.canon_len] = b;
                    self.canon_len += 1;
                    if self.termios.is_echo() || (b == b'\n' && (self.termios.c_lflag & ECHONL) != 0) {
                        self.echo_byte(b);
                    }
                    let len = self.canon_len;
                    self.in_queue.push_slice(&self.canon_buf[..len]);
                    self.canon_len = 0;
                    consumed += 1;
                    continue;
                }
                if self.canon_len + 1 < self.canon_buf.len() {
                    self.canon_buf[self.canon_len] = b;
                    self.canon_len += 1;
                    if self.termios.is_echo() {
                        self.echo_byte(b);
                    }
                }
                consumed += 1;
            } else {
                if !self.in_queue.push(b) {
                    break;
                }
                if self.termios.is_echo() {
                    self.echo_byte(b);
                }
                consumed += 1;
            }
        }
        (consumed, sig)
    }

    /// Processes output bytes written to the PTY slave into `out_queue` (for master reads).
    pub fn write_from_slave(&mut self, src: &[u8]) -> usize {
        let opost = (self.termios.c_oflag & OPOST) != 0;
        let onlcr = (self.termios.c_oflag & ONLCR) != 0;
        let ocrnl = (self.termios.c_oflag & OCRNL) != 0;
        let mut written = 0usize;
        for &b in src {
            if opost && b == b'\n' && onlcr {
                if self.out_queue.free_space() < 2 {
                    break;
                }
                let _ = self.out_queue.push(b'\r');
                let _ = self.out_queue.push(b'\n');
            } else if opost && b == b'\r' && ocrnl {
                if !self.out_queue.push(b'\n') {
                    break;
                }
            } else if !self.out_queue.push(b) {
                break;
            }
            written += 1;
        }
        written
    }

    #[inline]
    pub fn slave_has_readable(&self) -> bool {
        if self.termios.is_canonical() {
            !self.in_queue.is_empty() || self.eof_pending > 0
        } else {
            let vmin = self.termios.c_cc[VMIN] as usize;
            let threshold = if self.termios.c_cc[VTIME] == 0 { vmin.max(1) } else { 1 };
            self.in_queue.len() >= threshold
        }
    }
}
