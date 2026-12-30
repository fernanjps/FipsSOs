use core::sync::atomic::{fence, Ordering};

use super::{
    frame::{allocate_dma_frames, allocate_frame, deallocate_contiguous_frames},
    phys_to_virt, PhysAddr, VirtAddr, PAGE_SIZE,
};

/// Errors that can occur when allocating or accessing a `DmaBuffer` or `VmFrame`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaError {
    /// Requested size was zero.
    ZeroSize,
    /// Not enough contiguous physical frames available in the `FrameAllocator`.
    OutOfContiguousMemory,
    /// Read/write offset and length exceed the bounds of the buffer.
    OutOfBounds {
        offset: usize,
        len: usize,
        capacity: usize,
    },
}

/// Copies `dst.len()` bytes from DMA memory at `src` using aligned `u64` word transfers
/// preceded by an `Acquire` memory barrier (`L0-10`).
#[inline]
unsafe fn copy_from_dma_aligned(mut src: *const u8, dst: &mut [u8]) {
    fence(Ordering::Acquire);
    let len = dst.len();
    let mut off = 0usize;
    while off < len && ((src as usize) & 7) != 0 {
        dst[off] = core::ptr::read_volatile(src);
        src = src.add(1);
        off += 1;
    }
    while len - off >= 8 {
        let word = core::ptr::read_volatile(src as *const u64);
        dst[off..off + 8].copy_from_slice(&word.to_ne_bytes());
        src = src.add(8);
        off += 8;
    }
    while off < len {
        dst[off] = core::ptr::read_volatile(src);
        src = src.add(1);
        off += 1;
    }
}

/// Copies `src.len()` bytes into DMA memory at `dst` using aligned `u64` word transfers
/// followed by a `Release` memory barrier (`L0-10`).
#[inline]
unsafe fn copy_to_dma_aligned(mut dst: *mut u8, src: &[u8]) {
    let len = src.len();
    let mut off = 0usize;
    while off < len && ((dst as usize) & 7) != 0 {
        core::ptr::write_volatile(dst, src[off]);
        dst = dst.add(1);
        off += 1;
    }
    while len - off >= 8 {
        let word = u64::from_ne_bytes([
            src[off],
            src[off + 1],
            src[off + 2],
            src[off + 3],
            src[off + 4],
            src[off + 5],
            src[off + 6],
            src[off + 7],
        ]);
        core::ptr::write_volatile(dst as *mut u64, word);
        dst = dst.add(8);
        off += 8;
    }
    while off < len {
        core::ptr::write_volatile(dst, src[off]);
        dst = dst.add(1);
        off += 1;
    }
    fence(Ordering::Release);
}

/// Safe RAII handle to a single 4 KiB physical memory frame (`PAGE_SIZE`).
#[derive(Debug)]
pub struct VmFrame {
    paddr: PhysAddr,
}

impl VmFrame {
    /// Allocates a single zero-initialized 4 KiB physical frame.
    pub fn allocate() -> Result<Self, DmaError> {
        let paddr = allocate_frame().ok_or(DmaError::OutOfContiguousMemory)?;
        Ok(Self { paddr })
    }

    pub fn allocate_user() -> Result<Self, DmaError> {
        let paddr = super::frame::allocate_user_frame().ok_or(DmaError::OutOfContiguousMemory)?;
        Ok(Self { paddr })
    }

    pub(crate) fn allocate_below(limit: u64) -> Result<Self, DmaError> {
        let paddr = allocate_dma_frames(1, limit, 1).ok_or(DmaError::OutOfContiguousMemory)?;
        Ok(Self { paddr })
    }

    #[inline]
    pub const fn paddr(&self) -> PhysAddr {
        self.paddr
    }

    #[inline]
    pub fn vaddr(&self) -> VirtAddr {
        phys_to_virt(self.paddr)
    }

    #[inline]
    pub const fn size_bytes(&self) -> usize {
        PAGE_SIZE
    }

    /// Reads bytes from the frame at `offset` into `dst` using aligned `u64` DMA block transfers.
    pub fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<(), DmaError> {
        let end = offset.checked_add(dst.len()).ok_or(DmaError::OutOfBounds {
            offset,
            len: dst.len(),
            capacity: PAGE_SIZE,
        })?;
        if end > PAGE_SIZE {
            return Err(DmaError::OutOfBounds {
                offset,
                len: dst.len(),
                capacity: PAGE_SIZE,
            });
        }
        let src_ptr = (self.vaddr() as *const u8).wrapping_add(offset);
        // SAFETY: Bounds checked against `PAGE_SIZE` and mapped via HHDM.
        unsafe { copy_from_dma_aligned(src_ptr, dst) };
        Ok(())
    }

    /// Writes bytes from `src` into the frame at `offset` using aligned `u64` DMA block transfers.
    pub fn write_bytes(&self, offset: usize, src: &[u8]) -> Result<(), DmaError> {
        let end = offset.checked_add(src.len()).ok_or(DmaError::OutOfBounds {
            offset,
            len: src.len(),
            capacity: PAGE_SIZE,
        })?;
        if end > PAGE_SIZE {
            return Err(DmaError::OutOfBounds {
                offset,
                len: src.len(),
                capacity: PAGE_SIZE,
            });
        }
        let dst_ptr = (self.vaddr() as *mut u8).wrapping_add(offset);
        // SAFETY: Bounds checked against `PAGE_SIZE` and mapped via HHDM.
        unsafe { copy_to_dma_aligned(dst_ptr, src) };
        Ok(())
    }
}

impl Drop for VmFrame {
    fn drop(&mut self) {
        deallocate_contiguous_frames(self.paddr, 1);
    }
}

/// Safe RAII contiguous physical memory buffer for Zero-Copy sharing across CPU, GPU (DRM),
/// and NPU (`/dev/accel`) DMA engines.
#[derive(Debug)]
pub struct DmaBuffer {
    paddr: PhysAddr,
    frame_count: usize,
    size_bytes: usize,
}

impl DmaBuffer {
    /// Allocates a zero-initialized, physically contiguous buffer of at least `requested_bytes`
    /// (rounded up to a multiple of `PAGE_SIZE` = 4 KiB).
    pub fn allocate(requested_bytes: usize) -> Result<Self, DmaError> {
        Self::allocate_below(requested_bytes, u64::MAX, 1)
    }

    /// The alignment is expressed in pages and the physical limit is exclusive.
    pub(crate) fn allocate_below(
        requested_bytes: usize,
        limit: u64,
        alignment_pages: usize,
    ) -> Result<Self, DmaError> {
        if requested_bytes == 0 {
            return Err(DmaError::ZeroSize);
        }

        let frame_count = requested_bytes.div_ceil(PAGE_SIZE);
        let size_bytes = frame_count
            .checked_mul(PAGE_SIZE)
            .ok_or(DmaError::OutOfContiguousMemory)?;
        let paddr = allocate_dma_frames(frame_count, limit, alignment_pages.max(1))
            .ok_or(DmaError::OutOfContiguousMemory)?;

        Ok(Self {
            paddr,
            frame_count,
            size_bytes,
        })
    }

    #[inline]
    pub const fn paddr(&self) -> PhysAddr {
        self.paddr
    }

    #[inline]
    pub fn vaddr(&self) -> VirtAddr {
        phys_to_virt(self.paddr)
    }

    #[inline]
    pub const fn frame_count(&self) -> usize {
        self.frame_count
    }

    #[inline]
    pub const fn size_bytes(&self) -> usize {
        self.size_bytes
    }

    /// Safely copies `dst.len()` bytes starting from `offset` inside the DMA buffer into `dst`
    /// using aligned `u64` word transfers with `fence(Acquire)`.
    pub fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<(), DmaError> {
        let end = offset.checked_add(dst.len()).ok_or(DmaError::OutOfBounds {
            offset,
            len: dst.len(),
            capacity: self.size_bytes,
        })?;
        if end > self.size_bytes {
            return Err(DmaError::OutOfBounds {
                offset,
                len: dst.len(),
                capacity: self.size_bytes,
            });
        }
        let src_ptr = (self.vaddr() as *const u8).wrapping_add(offset);
        // SAFETY: `offset + dst.len() <= self.size_bytes` and memory is mapped in HHDM.
        unsafe { copy_from_dma_aligned(src_ptr, dst) };
        Ok(())
    }

    /// Safely writes `src.len()` bytes from `src` into the DMA buffer starting at `offset`
    /// using aligned `u64` word transfers with `fence(Release)`.
    pub fn write_bytes(&self, offset: usize, src: &[u8]) -> Result<(), DmaError> {
        let end = offset.checked_add(src.len()).ok_or(DmaError::OutOfBounds {
            offset,
            len: src.len(),
            capacity: self.size_bytes,
        })?;
        if end > self.size_bytes {
            return Err(DmaError::OutOfBounds {
                offset,
                len: src.len(),
                capacity: self.size_bytes,
            });
        }
        let dst_ptr = (self.vaddr() as *mut u8).wrapping_add(offset);
        // SAFETY: `offset + src.len() <= self.size_bytes` and memory is mapped in HHDM.
        unsafe { copy_to_dma_aligned(dst_ptr, src) };
        Ok(())
    }
}

impl Drop for DmaBuffer {
    fn drop(&mut self) {
        deallocate_contiguous_frames(self.paddr, self.frame_count);
    }
}
