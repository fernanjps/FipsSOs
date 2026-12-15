#![forbid(unsafe_code)]

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use ostd::mm::{memory_stats, virt_to_phys, DmaBuffer, DmaError, PhysAddr, VirtAddr, VmFrame, PAGE_SIZE};
use ostd::sync::SpinLock;

use crate::object::{KernelObject, Koid, ObjectType};

/// Intended usage profile of a Virtual Memory Object (`Vmo`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmoUsage {
    /// Standard process memory (stacks, heaps, anonymous mappings).
    ProcessMemory,
    /// Zero-Copy physically contiguous buffer shared between CPU, GPU (Vulkan/DRM), and NPU (`/dev/accel`).
    ZeroCopyAccel,
    /// File or AI model payload loaded from `initramfs.tar` (`TarFs`).
    InitramfsFile,
    /// Zero-Syscall lock-free circular Submission Queue / Completion Queue Ring.
    SharedRing,
}

impl fmt::Display for VmoUsage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProcessMemory => f.write_str("ProcessMemory"),
            Self::ZeroCopyAccel => f.write_str("ZeroCopyAccel (CPU/GPU/NPU)"),
            Self::InitramfsFile => f.write_str("InitramfsFile (TarFs)"),
            Self::SharedRing => f.write_str("SharedRing (Zero-Syscall SQ/CQ)"),
        }
    }
}

/// Magic identifier for Zero-Syscall VMO I/O Rings (`'VMOR'`).
pub const VMO_RING_MAGIC: u32 = 0x564D_4F52;
/// Protocol version for Zero-Syscall VMO I/O Rings.
pub const VMO_RING_VERSION: u32 = 1;
/// Queue capacity (depth) of the ring buffers (32 entries).
pub const VMO_RING_QUEUE_DEPTH: usize = 32;

/// Operation codes for Zero-Syscall Submission Queue Entries (SQEs).
pub const VMO_RING_OP_NOP: u32 = 0;
pub const VMO_RING_OP_ECHO: u32 = 1;
pub const VMO_RING_OP_3D_TRANSFORM: u32 = 2;
pub const VMO_RING_OP_NET_POLL: u32 = 3;
pub const VMO_RING_OP_MEM_CRC: u32 = 4;

/// Submission Queue Entry (SQE) produced by Ring 3 userland, consumed by Ring 0 kernel.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VmoSqEntry {
    pub opcode: u32,
    pub flags: u32,
    pub user_data: u64,
    pub buffer_offset: u64,
    pub len: u32,
    pub reserved: u32,
}

/// Completion Queue Entry (CQE) produced by Ring 0 kernel, consumed by Ring 3 userland.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VmoCqEntry {
    pub user_data: u64,
    pub result: i32,
    pub flags: u32,
}

/// Fixed header layout residing at byte 0 of the Shared Ring VMO.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmoRingHeader {
    pub magic: u32,
    pub version: u32,
    pub queue_depth: u32,
    pub flags: u32,
    pub sq_head: u32,
    pub sq_tail: u32,
    pub cq_head: u32,
    pub cq_tail: u32,
    pub sq_dropped: u32,
    pub cq_overflow: u32,
    pub reserved: [u32; 6],
}

impl VmoRingHeader {
    /// Creates a default initialized ring header.
    pub const fn new() -> Self {
        Self {
            magic: VMO_RING_MAGIC,
            version: VMO_RING_VERSION,
            queue_depth: VMO_RING_QUEUE_DEPTH as u32,
            flags: 0,
            sq_head: 0,
            sq_tail: 0,
            cq_head: 0,
            cq_tail: 0,
            sq_dropped: 0,
            cq_overflow: 0,
            reserved: [0; 6],
        }
    }

    /// Serializes header into bytes.
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut buf = [0u8; 64];
        buf[0..4].copy_from_slice(&self.magic.to_le_bytes());
        buf[4..8].copy_from_slice(&self.version.to_le_bytes());
        buf[8..12].copy_from_slice(&self.queue_depth.to_le_bytes());
        buf[12..16].copy_from_slice(&self.flags.to_le_bytes());
        buf[16..20].copy_from_slice(&self.sq_head.to_le_bytes());
        buf[20..24].copy_from_slice(&self.sq_tail.to_le_bytes());
        buf[24..28].copy_from_slice(&self.cq_head.to_le_bytes());
        buf[28..32].copy_from_slice(&self.cq_tail.to_le_bytes());
        buf[32..36].copy_from_slice(&self.sq_dropped.to_le_bytes());
        buf[36..40].copy_from_slice(&self.cq_overflow.to_le_bytes());
        buf
    }
}

/// Errors returned by `Vmo` operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmoError {
    /// Underlying physical frame / DMA allocation error.
    AllocationFailed(DmaError),
    /// Attempted write to a read-only Zero-Copy static VMO.
    ReadOnly,
    /// Out-of-bounds read or write on the VMO.
    OutOfBounds {
        offset: usize,
        len: usize,
        size: usize,
    },
}

impl From<DmaError> for VmoError {
    fn from(err: DmaError) -> Self {
        match err {
            DmaError::OutOfBounds {
                offset,
                len,
                capacity,
            } => Self::OutOfBounds {
                offset,
                len,
                size: capacity,
            },
            other => Self::AllocationFailed(other),
        }
    }
}

/// Defensive lower bound for dynamic paged-frame VMO limit (16 MiB).
pub const MIN_PAGED_VMO_BYTES: usize = 16 * 1024 * 1024;
/// Defensive upper cap per single paged-frame VMO allocation (256 MiB).
pub const MAX_PAGED_VMO_BYTES: usize = 256 * 1024 * 1024;

/// Computes the dynamic paged-frame VMO byte cap scaled to available physical RAM (`L0-10`).
pub fn max_paged_vmo_bytes() -> usize {
    let total_ram = memory_stats().total_bytes();
    if total_ram == 0 {
        return MIN_PAGED_VMO_BYTES;
    }
    (total_ram / 2).clamp(MIN_PAGED_VMO_BYTES, MAX_PAGED_VMO_BYTES)
}

/// Virtual Memory Object (`Vmo`) wrapping physical frames from `ostd::mm` via `Arc`.
///
/// Supports Zero-Copy sharing across user processes, GPU DRM buffers (Vulkan textures),
/// and NPU accelerator tensors (`/dev/accel`).
enum VmoBacking {
    Contiguous(Arc<DmaBuffer>),
    PagedFrames(Arc<Vec<Arc<VmFrame>>>),
    StaticSlice(&'static [u8]),
    Paged(Arc<SpinLock<Vec<u8>>>),
}

/// Virtual Memory Object (`Vmo`) wrapping physical frames or Zero-Copy slices via `Arc`.
///
/// Supports Zero-Copy sharing across user processes, GPU DRM buffers (Vulkan textures),
/// NPU accelerator tensors (`/dev/accel`), and Zero-Copy `initramfs` payloads.
pub struct Vmo {
    koid: Koid,
    requested_size: usize,
    usage: VmoUsage,
    backing: VmoBacking,
    quota: Arc<crate::vmo_quota::VmoQuota>,
}

impl fmt::Debug for Vmo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vmo")
            .field("koid", &self.koid)
            .field("requested_size", &self.requested_size)
            .field("usage", &self.usage)
            .finish()
    }
}

impl Vmo {
    pub fn record_charge(&self, cid: u32, first: usize, release: fn(u32, usize)) {
        self.quota.record(cid, first, self.size_bytes().div_ceil(PAGE_SIZE), release);
    }

    /// Allocates a new `Vmo`. `ZeroCopyAccel`, `SharedRing`, and `ProcessMemory` use physically
    /// contiguous `DmaBuffer` frames; `InitramfsFile` uses paged heap memory to avoid exhausting
    /// contiguous physical frames.
    pub fn new(requested_size: usize, usage: VmoUsage) -> Result<Arc<Self>, VmoError> {
        let backing = match usage {
            VmoUsage::InitramfsFile => {
                let len = requested_size.max(1);
                let mut buf = Vec::new();
                buf.try_reserve_exact(len)
                    .map_err(|_| VmoError::AllocationFailed(DmaError::OutOfContiguousMemory))?;
                buf.resize(len, 0);
                VmoBacking::Paged(Arc::new(SpinLock::new(buf)))
            }
            _ => VmoBacking::Contiguous(Arc::new(DmaBuffer::allocate(requested_size)?)),
        };
        Ok(Arc::new(Self {
            koid: Koid::allocate(),
            quota: Arc::new(crate::vmo_quota::VmoQuota::new()),
            requested_size,
            usage,
            backing,
        }))
    }

    /// Creates a Zero-Copy read-only `Vmo` backed directly by a `'static` slice (e.g. Limine
    /// `initramfs.tar` in HHDM) without allocating or copying any extra physical frames.
    pub fn from_static_slice(slice: &'static [u8], usage: VmoUsage) -> Arc<Self> {
        Arc::new(Self {
            koid: Koid::allocate(),
            quota: Arc::new(crate::vmo_quota::VmoQuota::new()),
            requested_size: slice.len(),
            usage,
            backing: VmoBacking::StaticSlice(slice),
        })
    }

    /// Allocates a non-contiguous Zero-Copy `Vmo` backed by individual reference-counted 4 KiB
    /// `VmFrame`s, avoiding physical memory fragmentation for multi-window surfaces.
    pub fn new_paged_frames(requested_size: usize, usage: VmoUsage) -> Result<Arc<Self>, VmoError> {
        if requested_size == 0 {
            return Err(VmoError::AllocationFailed(DmaError::ZeroSize));
        }
        if requested_size > max_paged_vmo_bytes() {
            return Err(VmoError::AllocationFailed(DmaError::OutOfContiguousMemory));
        }
        let frame_count = requested_size.div_ceil(PAGE_SIZE);
        let mut frames = Vec::new();
        frames
            .try_reserve_exact(frame_count)
            .map_err(|_| VmoError::AllocationFailed(DmaError::OutOfContiguousMemory))?;
        for _ in 0..frame_count {
            frames.push(Arc::new(VmFrame::allocate()?));
        }
        Ok(Arc::new(Self {
            koid: Koid::allocate(),
            quota: Arc::new(crate::vmo_quota::VmoQuota::new()),
            requested_size,
            usage,
            backing: VmoBacking::PagedFrames(Arc::new(frames)),
        }))
    }

    /// Creates a child/shared `Vmo` that shares the exact same underlying backing
    /// (Zero-Copy) with a new `Koid`.
    pub fn clone_shared(&self) -> Arc<Self> {
        let backing = match &self.backing {
            VmoBacking::Contiguous(buf) => VmoBacking::Contiguous(Arc::clone(buf)),
            VmoBacking::PagedFrames(frames) => VmoBacking::PagedFrames(Arc::clone(frames)),
            VmoBacking::StaticSlice(s) => VmoBacking::StaticSlice(*s),
            VmoBacking::Paged(v) => VmoBacking::Paged(Arc::clone(v)),
        };
        Arc::new(Self {
            koid: Koid::allocate(),
            quota: Arc::clone(&self.quota),
            requested_size: self.requested_size,
            usage: self.usage,
            backing,
        })
    }

    /// Requested size in bytes when this `Vmo` was created.
    #[inline]
    pub fn requested_size(&self) -> usize {
        self.requested_size
    }

    /// Actual capacity in bytes.
    #[inline]
    pub fn size_bytes(&self) -> usize {
        match &self.backing {
            VmoBacking::Contiguous(buf) => buf.size_bytes(),
            VmoBacking::PagedFrames(frames) => frames.len() * PAGE_SIZE,
            VmoBacking::StaticSlice(s) => s.len(),
            VmoBacking::Paged(v) => v.lock().len(),
        }
    }

    /// Number of 4 KiB physical frames backing this `Vmo`.
    #[inline]
    pub fn frame_count(&self) -> usize {
        match &self.backing {
            VmoBacking::Contiguous(buf) => buf.frame_count(),
            VmoBacking::PagedFrames(frames) => frames.len(),
            VmoBacking::StaticSlice(s) => s.len().div_ceil(PAGE_SIZE),
            VmoBacking::Paged(v) => v.lock().len().div_ceil(PAGE_SIZE),
        }
    }

    /// Base physical address ONLY if this `Vmo` is physically contiguous (`None` for non-contiguous VMOs).
    #[inline]
    pub fn phys_addr(&self) -> Option<PhysAddr> {
        match &self.backing {
            VmoBacking::Contiguous(buf) => Some(buf.paddr()),
            VmoBacking::StaticSlice(s) => virt_to_phys(s.as_ptr() as VirtAddr),
            VmoBacking::PagedFrames(_) | VmoBacking::Paged(_) => None,
        }
    }

    /// Base HHDM virtual address ONLY if this `Vmo` is contiguous/static (`None` for non-contiguous VMOs).
    #[inline]
    pub fn virt_addr(&self) -> Option<VirtAddr> {
        match &self.backing {
            VmoBacking::Contiguous(buf) => Some(buf.vaddr()),
            VmoBacking::StaticSlice(s) => Some(s.as_ptr() as VirtAddr),
            VmoBacking::PagedFrames(_) | VmoBacking::Paged(_) => None,
        }
    }

    /// Returns the physical address of the `page_idx`-th 4 KiB page of this `Vmo` (contiguous or paged).
    #[inline]
    pub fn frame_phys(&self, page_idx: usize) -> Option<PhysAddr> {
        match &self.backing {
            VmoBacking::Contiguous(buf) => {
                if page_idx < buf.frame_count() {
                    buf.paddr().checked_add((page_idx * PAGE_SIZE) as u64)
                } else {
                    None
                }
            }
            VmoBacking::PagedFrames(frames) => frames.get(page_idx).map(|f| f.paddr()),
            VmoBacking::StaticSlice(s) => {
                let byte_off = page_idx.checked_mul(PAGE_SIZE)?;
                if byte_off < s.len() {
                    virt_to_phys((s.as_ptr() as VirtAddr).checked_add(byte_off as u64)?)
                } else {
                    None
                }
            }
            VmoBacking::Paged(_) => None,
        }
    }

    /// Usage profile of this `Vmo`.
    #[inline]
    pub fn usage(&self) -> VmoUsage {
        self.usage
    }

    /// Number of active `Arc` references to the underlying backing.
    #[inline]
    pub fn shared_ref_count(&self) -> usize {
        match &self.backing {
            VmoBacking::Contiguous(buf) => Arc::strong_count(buf),
            VmoBacking::PagedFrames(frames) => Arc::strong_count(frames),
            VmoBacking::StaticSlice(_) => 1,
            VmoBacking::Paged(v) => Arc::strong_count(v),
        }
    }

    /// Returns the backing `VmFrame` slice if this `Vmo` uses non-contiguous `PagedFrames`.
    #[inline]
    pub fn paged_frames(&self) -> Option<&[Arc<VmFrame>]> {
        match &self.backing {
            VmoBacking::PagedFrames(frames) => Some(frames.as_slice()),
            _ => None,
        }
    }

    /// Reference to the underlying contiguous `DmaBuffer`, if contiguous.
    #[inline]
    pub fn try_dma_buffer(&self) -> Option<&DmaBuffer> {
        match &self.backing {
            VmoBacking::Contiguous(buf) => Some(buf),
            _ => None,
        }
    }

    /// Clones an owning `Arc<DmaBuffer>` handle if this `Vmo` uses contiguous physical frames.
    #[inline]
    pub fn try_dma_buffer_arc(&self) -> Option<Arc<DmaBuffer>> {
        match &self.backing {
            VmoBacking::Contiguous(buf) => Some(Arc::clone(buf)),
            _ => None,
        }
    }

    /// Reference to the underlying contiguous `DmaBuffer`.
    #[inline]
    pub fn dma_buffer(&self) -> &DmaBuffer {
        self.try_dma_buffer()
            .expect("dma_buffer() invocado sobre un Vmo no contiguo")
    }

    /// Page size constant (`4096` bytes).
    #[inline]
    pub const fn page_size(&self) -> usize {
        PAGE_SIZE
    }

    /// Safely reads bytes from the `Vmo` at `offset` into `dst`.
    pub fn read(&self, offset: usize, dst: &mut [u8]) -> Result<(), VmoError> {
        match &self.backing {
            VmoBacking::Contiguous(buf) => buf.read_bytes(offset, dst).map_err(VmoError::from),
            VmoBacking::PagedFrames(frames) => {
                let cap = frames.len() * PAGE_SIZE;
                let end = offset.checked_add(dst.len()).ok_or(VmoError::OutOfBounds { offset, len: dst.len(), size: cap })?;
                if end > cap {
                    return Err(VmoError::OutOfBounds { offset, len: dst.len(), size: cap });
                }
                let mut done = 0usize;
                while done < dst.len() {
                    let cur = offset + done;
                    let pg = cur / PAGE_SIZE;
                    let pg_off = cur % PAGE_SIZE;
                    let chunk = (PAGE_SIZE - pg_off).min(dst.len() - done);
                    frames[pg].read_bytes(pg_off, &mut dst[done..done + chunk])?;
                    done += chunk;
                }
                Ok(())
            }
            VmoBacking::StaticSlice(s) => {
                let end = offset.checked_add(dst.len()).ok_or(VmoError::OutOfBounds {
                    offset,
                    len: dst.len(),
                    size: s.len(),
                })?;
                if end > s.len() {
                    return Err(VmoError::OutOfBounds {
                        offset,
                        len: dst.len(),
                        size: s.len(),
                    });
                }
                dst.copy_from_slice(&s[offset..end]);
                Ok(())
            }
            VmoBacking::Paged(v) => {
                let g = v.lock();
                let end = offset.checked_add(dst.len()).ok_or(VmoError::OutOfBounds {
                    offset,
                    len: dst.len(),
                    size: g.len(),
                })?;
                if end > g.len() {
                    return Err(VmoError::OutOfBounds {
                        offset,
                        len: dst.len(),
                        size: g.len(),
                    });
                }
                dst.copy_from_slice(&g[offset..end]);
                Ok(())
            }
        }
    }

    /// Safely writes bytes from `src` into the `Vmo` at `offset`.
    pub fn write(&self, offset: usize, src: &[u8]) -> Result<(), VmoError> {
        match &self.backing {
            VmoBacking::Contiguous(buf) => buf.write_bytes(offset, src).map_err(VmoError::from),
            VmoBacking::PagedFrames(frames) => {
                let cap = frames.len() * PAGE_SIZE;
                let end = offset.checked_add(src.len()).ok_or(VmoError::OutOfBounds { offset, len: src.len(), size: cap })?;
                if end > cap {
                    return Err(VmoError::OutOfBounds { offset, len: src.len(), size: cap });
                }
                let mut done = 0usize;
                while done < src.len() {
                    let cur = offset + done;
                    let pg = cur / PAGE_SIZE;
                    let pg_off = cur % PAGE_SIZE;
                    let chunk = (PAGE_SIZE - pg_off).min(src.len() - done);
                    frames[pg].write_bytes(pg_off, &src[done..done + chunk])?;
                    done += chunk;
                }
                Ok(())
            }
            VmoBacking::StaticSlice(_) => Err(VmoError::ReadOnly),
            VmoBacking::Paged(v) => {
                let mut g = v.lock();
                let end = offset.checked_add(src.len()).ok_or(VmoError::OutOfBounds {
                    offset,
                    len: src.len(),
                    size: g.len(),
                })?;
                if end > g.len() {
                    return Err(VmoError::OutOfBounds {
                        offset,
                        len: src.len(),
                        size: g.len(),
                    });
                }
                g[offset..end].copy_from_slice(src);
                Ok(())
            }
        }
    }

    /// Computes the target capacity in bytes that `ensure_paged_len(min_len)` will allocate.
    pub fn planned_paged_len(&self, min_len: usize) -> usize {
        const MAX_GROW_BYTES: usize = 32 * 1024 * 1024;
        let cur_len = self.size_bytes();
        if min_len <= cur_len { return cur_len; }
        (min_len.div_ceil(PAGE_SIZE) * PAGE_SIZE).max(cur_len.saturating_mul(2).min(MAX_GROW_BYTES))
    }

    /// Grows a paged RAM/tmpfs `Vmo` on demand (doubling to amortize sequential writes).
    pub fn ensure_paged_len(&self, min_len: usize) -> Result<(), VmoError> {
        self.grow_paged(min_len, true)
    }

    /// Grows a paged RAM/tmpfs `Vmo` to exact page-aligned `min_len` without doubling past cgroup quota.
    pub fn ensure_paged_len_exact(&self, min_len: usize) -> Result<(), VmoError> {
        self.grow_paged(min_len, false)
    }

    fn grow_paged(&self, min_len: usize, allow_double: bool) -> Result<(), VmoError> {
        let VmoBacking::Paged(v) = &self.backing else {
            return if min_len <= self.size_bytes() { Ok(()) } else {
                Err(VmoError::OutOfBounds { offset: 0, len: min_len, size: self.size_bytes() })
            };
        };
        const MAX_GROW_BYTES: usize = 32 * 1024 * 1024;
        if min_len > MAX_GROW_BYTES {
            return Err(VmoError::OutOfBounds { offset: 0, len: min_len, size: MAX_GROW_BYTES });
        }
        let cur_len = v.lock().len();
        if min_len <= cur_len { return Ok(()); }
        let aligned = min_len.div_ceil(PAGE_SIZE) * PAGE_SIZE;
        let target = if allow_double {
            aligned.max(cur_len.saturating_mul(2).min(MAX_GROW_BYTES))
        } else {
            aligned
        };
        let mut grown = Vec::new();
        grown.try_reserve_exact(target)
            .map_err(|_| VmoError::AllocationFailed(DmaError::OutOfContiguousMemory))?;
        grown.resize(target, 0);
        let old = {
            let mut g = v.lock();
            if g.len() >= target { return Ok(()); }
            grown[..g.len()].copy_from_slice(&g);
            core::mem::replace(&mut *g, grown)
        };
        drop(old);
        Ok(())
    }

    /// Shrinks a paged RAM/tmpfs `Vmo` back down to `min_len` (page-aligned, min 4 KiB) outside `SpinLock`.
    pub fn shrink_paged_len(&self, min_len: usize) {
        let VmoBacking::Paged(v) = &self.backing else { return; };
        let cur_len = v.lock().len();
        if min_len >= cur_len { return; }
        let target = min_len.max(PAGE_SIZE).div_ceil(PAGE_SIZE).saturating_mul(PAGE_SIZE);
        if cur_len <= target { return; }
        let mut shrunk = Vec::new();
        if shrunk.try_reserve_exact(target).is_err() { return; }
        shrunk.resize(target, 0);
        let old = {
            let mut g = v.lock();
            if g.len() != cur_len { return; }
            let copy = target.min(g.len());
            shrunk[..copy].copy_from_slice(&g[..copy]);
            core::mem::replace(&mut *g, shrunk)
        };
        drop(old);
        self.quota.shrink(target / PAGE_SIZE);
    }
}

impl KernelObject for Vmo {
    fn koid(&self) -> Koid { self.koid }
    fn object_type(&self) -> ObjectType { ObjectType::Vmo }
    fn as_vmo(&self) -> Option<&Vmo> { Some(self) }
}
