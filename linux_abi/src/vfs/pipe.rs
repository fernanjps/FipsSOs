#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU64, Ordering};

pub const PIPE_CAPACITY: usize = 16384;

/// Circular memory buffer representing an anonymous POSIX pipe between processes.
pub struct KernelPipe {
    pub buffer: alloc::vec::Vec<u8>,
    pub read_pos: usize,
    pub write_pos: usize,
    pub count: usize,
    pub readers_count: usize,
    pub writers_count: usize,
    pub rx_epoch: AtomicU64,
    pub tx_epoch: AtomicU64,
}

impl KernelPipe {
    pub fn new() -> Self {
        Self {
            buffer: alloc::vec![0u8; PIPE_CAPACITY],
            read_pos: 0,
            write_pos: 0,
            count: 0,
            readers_count: 1,
            writers_count: 1,
            rx_epoch: AtomicU64::new(0),
            tx_epoch: AtomicU64::new(0),
        }
    }

    pub fn write(&mut self, src: &[u8]) -> Result<usize, i64> {
        if self.readers_count == 0 {
            return Err(-32); // -EPIPE
        }
        let cap = self.buffer.len();
        let space = cap.saturating_sub(self.count);
        if space == 0 {
            return Ok(0);
        }
        let to_write = src.len().min(space);
        for &b in &src[..to_write] {
            self.buffer[self.write_pos] = b;
            self.write_pos = (self.write_pos + 1) % cap;
        }
        self.count += to_write;
        if to_write > 0 {
            self.rx_epoch.fetch_add(1, Ordering::Release);
        }
        Ok(to_write)
    }

    pub fn read(&mut self, dst: &mut [u8]) -> usize {
        if self.count == 0 {
            return 0;
        }
        let cap = self.buffer.len();
        let to_read = dst.len().min(self.count);
        for byte in &mut dst[..to_read] {
            *byte = self.buffer[self.read_pos];
            self.read_pos = (self.read_pos + 1) % cap;
        }
        self.count -= to_read;
        if to_read > 0 {
            self.tx_epoch.fetch_add(1, Ordering::Release);
        }
        to_read
    }

    pub fn on_end_closed(&mut self, is_write: bool) {
        if is_write {
            self.writers_count = self.writers_count.saturating_sub(1);
            if self.writers_count == 0 {
                self.rx_epoch.fetch_add(1, Ordering::Release);
            }
        } else {
            self.readers_count = self.readers_count.saturating_sub(1);
            if self.readers_count == 0 {
                self.tx_epoch.fetch_add(1, Ordering::Release);
            }
        }
    }

    #[inline]
    pub fn epochs(&self) -> [u64; 2] {
        [
            self.rx_epoch.load(Ordering::Acquire),
            self.tx_epoch.load(Ordering::Acquire),
        ]
    }

    pub fn is_eof(&self) -> bool {
        self.count == 0 && self.writers_count == 0
    }
}
