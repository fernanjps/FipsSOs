#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU64, Ordering};

pub const PIPE_CAPACITY: usize = 16384;
const PIPE_PAGE_SIZE: usize = 4096;
const PIPE_PAGES: usize = PIPE_CAPACITY / PIPE_PAGE_SIZE;

#[cfg(not(test))]
struct PipePage(ostd::mm::VmFrame);

#[cfg(not(test))]
impl PipePage {
    fn allocate() -> Option<Self> {
        ostd::mm::VmFrame::allocate().ok().map(Self)
    }

    fn write_at(&mut self, offset: usize, src: &[u8]) {
        let _ = self.0.write_bytes(offset, src);
    }

    fn read_at(&self, offset: usize, dst: &mut [u8]) {
        let _ = self.0.read_bytes(offset, dst);
    }
}

#[cfg(test)]
struct PipePage(alloc::vec::Vec<u8>);

#[cfg(test)]
impl PipePage {
    fn allocate() -> Option<Self> {
        let mut buf = alloc::vec::Vec::new();
        buf.try_reserve_exact(PIPE_PAGE_SIZE).ok()?;
        buf.resize(PIPE_PAGE_SIZE, 0);
        Some(Self(buf))
    }

    fn write_at(&mut self, offset: usize, src: &[u8]) {
        self.0[offset..offset + src.len()].copy_from_slice(src);
    }

    fn read_at(&self, offset: usize, dst: &mut [u8]) {
        dst.copy_from_slice(&self.0[offset..offset + dst.len()]);
    }
}

/// Circular memory buffer representing an anonymous POSIX pipe between processes.
///
/// Backed by lazily allocated 4 KiB physical `VmFrame`s (up to `PIPE_CAPACITY`) instead of an
/// eager kernel-heap `Vec`, preventing unprivileged `pipe()` floods from permanently expanding
/// the kernel heap and ensuring all frames return immediately on drain/close (`UsedFr delta = +0`).
pub struct KernelPipe {
    pages: [Option<PipePage>; PIPE_PAGES],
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
            pages: [None, None, None, None],
            read_pos: 0,
            write_pos: 0,
            count: 0,
            readers_count: 1,
            writers_count: 1,
            rx_epoch: AtomicU64::new(0),
            tx_epoch: AtomicU64::new(0),
        }
    }

    #[cfg(test)]
    pub fn allocated_pages(&self) -> usize {
        self.pages.iter().filter(|p| p.is_some()).count()
    }

    pub fn write(&mut self, src: &[u8]) -> Result<usize, i64> {
        self.write_with(src, PipePage::allocate)
    }

    #[cfg(test)]
    pub fn write_limited(&mut self, src: &[u8], mut pages: usize) -> Result<usize, i64> {
        self.write_with(src, || {
            pages = pages.checked_sub(1)?;
            PipePage::allocate()
        })
    }

    fn write_with(&mut self, src: &[u8], mut allocate: impl FnMut() -> Option<PipePage>) -> Result<usize, i64> {
        if src.is_empty() { return Ok(0); }
        if self.readers_count == 0 {
            return Err(-32); // -EPIPE
        }
        let space = PIPE_CAPACITY.saturating_sub(self.count);
        if space == 0 {
            return Ok(0);
        }
        let to_write = src.len().min(space);
        let mut written = 0usize;
        while written < to_write {
            let page_idx = self.write_pos / PIPE_PAGE_SIZE;
            let page_off = self.write_pos % PIPE_PAGE_SIZE;
            let chunk = (PIPE_PAGE_SIZE - page_off).min(to_write - written);
            if self.pages[page_idx].is_none() {
                match allocate() {
                    Some(page) => self.pages[page_idx] = Some(page),
                    None => {
                        if written > 0 {
                            break;
                        }
                        return Err(-12); // -ENOMEM
                    }
                }
            }
            if let Some(ref mut page) = self.pages[page_idx] {
                page.write_at(page_off, &src[written..written + chunk]);
            }
            self.write_pos = (self.write_pos + chunk) % PIPE_CAPACITY;
            written += chunk;
        }
        self.count += written;
        if written > 0 {
            self.rx_epoch.fetch_add(1, Ordering::Release);
        }
        Ok(written)
    }

    pub fn read(&mut self, dst: &mut [u8]) -> usize {
        if self.count == 0 || dst.is_empty() {
            return 0;
        }
        let to_read = dst.len().min(self.count);
        let mut done = 0usize;
        while done < to_read {
            let page_idx = self.read_pos / PIPE_PAGE_SIZE;
            let page_off = self.read_pos % PIPE_PAGE_SIZE;
            let chunk = (PIPE_PAGE_SIZE - page_off).min(to_read - done);
            if let Some(ref page) = self.pages[page_idx] {
                page.read_at(page_off, &mut dst[done..done + chunk]);
            } else {
                dst[done..done + chunk].fill(0);
            }
            self.read_pos = (self.read_pos + chunk) % PIPE_CAPACITY;
            done += chunk;
        }
        self.count -= done;
        if self.count == 0 {
            self.clear();
        }
        if done > 0 {
            self.tx_epoch.fetch_add(1, Ordering::Release);
        }
        done
    }

    fn clear(&mut self) {
        self.pages = core::array::from_fn(|_| None);
        self.count = 0;
        self.read_pos = 0;
        self.write_pos = 0;
    }

    pub fn retain_end(&mut self, is_write: bool) {
        if is_write { self.writers_count += 1; } else { self.readers_count += 1; }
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
        // Once the last installed reader is gone, no writer can publish more data.
        if self.readers_count == 0 {
            self.clear();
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
