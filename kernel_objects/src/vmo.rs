#![forbid(unsafe_code)]

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use ostd::mm::{memory_stats, virt_to_phys, DmaBuffer, DmaError, PhysAddr, VirtAddr, VmFrame, PAGE_SIZE};
use ostd::sync::SpinLock;

use crate::object::{KernelObject, Koid, ObjectType};
use crate::vmo_paged::{
    clone_frame_range, grow_dynamic_frames, read_frame_slice, shrink_dynamic_frames,
    write_frame_slice,
};
pub use crate::vmo_paged::PreparedGrowth;
pub use crate::vmo_ring::{
    VmoCqEntry, VmoRingHeader, VmoSqEntry, VMO_RING_MAGIC, VMO_RING_OP_3D_TRANSFORM,
    VMO_RING_OP_ECHO, VMO_RING_OP_MEM_CRC, VMO_RING_OP_NET_POLL, VMO_RING_OP_NOP,
    VMO_RING_QUEUE_DEPTH, VMO_RING_VERSION,
};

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
/// Defensive upper cap per single paged-frame VMO allocation (512 MiB; still clamped by RAM/2).
pub const MAX_PAGED_VMO_BYTES: usize = 512 * 1024 * 1024;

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
    DynamicFrames(Arc<SpinLock<Vec<Arc<VmFrame>>>>),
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

    /// Creates a growable/shrinkable Zero-Copy `Vmo` backed by individual 4 KiB `VmFrame`s
    /// (for `memfd_create` and `/dev/shm` shared mappings across processes).
    pub fn new_dynamic_paged(usage: VmoUsage) -> Arc<Self> {
        Arc::new(Self {
            koid: Koid::allocate(),
            quota: Arc::new(crate::vmo_quota::VmoQuota::new()),
            requested_size: 0,
            usage,
            backing: VmoBacking::DynamicFrames(Arc::new(SpinLock::new(Vec::new()))),
        })
    }

    /// Creates a child/shared `Vmo` that shares the exact same underlying backing
    /// (Zero-Copy) with a new `Koid`.
    pub fn clone_shared(&self) -> Arc<Self> {
        let backing = match &self.backing {
            VmoBacking::Contiguous(buf) => VmoBacking::Contiguous(Arc::clone(buf)),
            VmoBacking::PagedFrames(frames) => VmoBacking::PagedFrames(Arc::clone(frames)),
            VmoBacking::DynamicFrames(frames) => VmoBacking::DynamicFrames(Arc::clone(frames)),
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
            VmoBacking::DynamicFrames(frames) => frames.lock().len() * PAGE_SIZE,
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
            VmoBacking::DynamicFrames(frames) => frames.lock().len(),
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
            VmoBacking::PagedFrames(_) | VmoBacking::DynamicFrames(_) | VmoBacking::Paged(_) => None,
        }
    }

    /// Base HHDM virtual address ONLY if this `Vmo` is contiguous/static (`None` for non-contiguous VMOs).
    #[inline]
    pub fn virt_addr(&self) -> Option<VirtAddr> {
        match &self.backing {
            VmoBacking::Contiguous(buf) => Some(buf.vaddr()),
            VmoBacking::StaticSlice(s) => Some(s.as_ptr() as VirtAddr),
            VmoBacking::PagedFrames(_) | VmoBacking::DynamicFrames(_) | VmoBacking::Paged(_) => None,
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
            VmoBacking::DynamicFrames(frames) => frames.lock().get(page_idx).map(|f| f.paddr()),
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
            VmoBacking::DynamicFrames(frames) => Arc::strong_count(frames),
            VmoBacking::StaticSlice(_) => 1,
            VmoBacking::Paged(v) => Arc::strong_count(v),
        }
    }

    /// Clones `Arc<VmFrame>` references for `[start_page .. start_page + page_count]` if paged-frame backed.
    pub fn clone_dynamic_frames(
        &self,
        start_page: usize,
        page_count: usize,
    ) -> Option<Result<Vec<Arc<VmFrame>>, VmoError>> {
        match &self.backing {
            VmoBacking::DynamicFrames(frames) => Some(clone_frame_range(&frames.lock(), start_page, page_count)),
            VmoBacking::PagedFrames(frames) => Some(clone_frame_range(frames, start_page, page_count)),
            _ => None,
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
            VmoBacking::PagedFrames(frames) => read_frame_slice(frames, offset, dst),
            VmoBacking::DynamicFrames(frames) => read_frame_slice(&frames.lock(), offset, dst),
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
            VmoBacking::PagedFrames(frames) => write_frame_slice(frames, offset, src),
            VmoBacking::DynamicFrames(frames) => write_frame_slice(&frames.lock(), offset, src),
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

    /// Stage only the missing dynamic suffix, without publishing or zeroing
    /// any existing byte while the caller has dropped its file lock.
    pub fn prepare_growth(&self, old_pages: usize, end: usize) -> Result<Option<PreparedGrowth>, VmoError> {
        if !matches!(self.backing, VmoBacking::DynamicFrames(_)) { return Ok(None); }
        crate::vmo_paged::prepare_growth(old_pages, end).map(Some)
    }

    pub fn publish_growth(&self, plan: PreparedGrowth) -> Result<(), VmoError> {
        let VmoBacking::DynamicFrames(frames) = &self.backing else { return Err(VmoError::ReadOnly); };
        crate::vmo_paged::publish_growth(frames, plan)
    }

    /// Computes the target capacity in bytes that `ensure_paged_len(min_len)` will allocate.
    pub fn planned_paged_len(&self, min_len: usize) -> usize {
        if matches!(self.backing, VmoBacking::DynamicFrames(_)) {
            let cur_len = self.size_bytes();
            return if min_len <= cur_len { cur_len } else { min_len.div_ceil(PAGE_SIZE).saturating_mul(PAGE_SIZE) };
        }
        const MAX_GROW_BYTES: usize = 32 * 1024 * 1024;
        let cur_len = self.size_bytes();
        if min_len <= cur_len { return cur_len; }
        (min_len.div_ceil(PAGE_SIZE).saturating_mul(PAGE_SIZE)).max(cur_len.saturating_mul(2).min(MAX_GROW_BYTES))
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
        if let VmoBacking::DynamicFrames(frames) = &self.backing {
            return grow_dynamic_frames(frames, min_len);
        }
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
        let aligned = min_len.div_ceil(PAGE_SIZE).saturating_mul(PAGE_SIZE);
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

    /// Shrinks a paged RAM/tmpfs or dynamic-frame `Vmo` back down to `min_len`, releasing excess frames outside locks.
    pub fn shrink_paged_len(&self, min_len: usize) {
        if let VmoBacking::DynamicFrames(frames) = &self.backing {
            let target_pages = shrink_dynamic_frames(frames, min_len);
            self.quota.shrink(target_pages);
            return;
        }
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
