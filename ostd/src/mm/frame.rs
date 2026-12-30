use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use limine::memory_map::{Entry, EntryType};

use super::{phys_to_virt, PhysAddr, PAGE_SIZE};

/// Protect low physical memory (< 1 MiB) including IVT/BIOS areas and the 0x8000 SMP AP trampoline.
const MIN_ALLOCATABLE_PHYS: u64 = 1024 * 1024;
const MIN_ALLOCATABLE_FRAME: usize = (MIN_ALLOCATABLE_PHYS as usize) / PAGE_SIZE;

#[inline]
const fn align_up_u64(addr: u64, align: u64) -> u64 {
    addr.saturating_add(align - 1) & !(align - 1)
}

fn e820_type_label(entry_type: EntryType) -> &'static str {
    if entry_type == EntryType::USABLE {
        "USABLE"
    } else if entry_type == EntryType::RESERVED {
        "RESERVED"
    } else if entry_type == EntryType::ACPI_RECLAIMABLE {
        "ACPI_RECLAIMABLE"
    } else if entry_type == EntryType::ACPI_NVS {
        "ACPI_NVS"
    } else if entry_type == EntryType::BOOTLOADER_RECLAIMABLE {
        "BOOTLOADER_RECLAIMABLE"
    } else if entry_type == EntryType::FRAMEBUFFER {
        "FRAMEBUFFER"
    } else {
        "FIRMWARE/KERNEL"
    }
}

/// Snapshot of physical frame allocator statistics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryStats {
    pub total_usable_frames: usize,
    pub free_frames: usize,
    pub used_frames: usize,
}

impl MemoryStats {
    pub const fn total_bytes(&self) -> usize {
        self.total_usable_frames * PAGE_SIZE
    }

    pub const fn free_bytes(&self) -> usize {
        self.free_frames * PAGE_SIZE
    }

    pub const fn used_bytes(&self) -> usize {
        self.used_frames * PAGE_SIZE
    }
}

/// Bitmap-based physical 4 KiB frame allocator.
///
/// A bit value of `0` indicates a FREE frame; `1` indicates an ALLOCATED/RESERVED frame.
struct FrameAllocator {
    bitmap: &'static mut [u64],
    refcounts: &'static [AtomicU32],
    max_frames: usize,
    total_usable_frames: usize,
    free_frames: usize,
    search_hint_word: usize,
}

impl FrameAllocator {
    const fn empty() -> Self {
        Self {
            bitmap: &mut [],
            refcounts: &[],
            max_frames: 0,
            total_usable_frames: 0,
            free_frames: 0,
            search_hint_word: 0,
        }
    }

    #[inline]
    fn is_frame_allocated(&self, frame_idx: usize) -> bool {
        let word = frame_idx / 64;
        let bit = frame_idx % 64;
        (self.bitmap[word] & (1u64 << bit)) != 0
    }

    #[inline]
    fn set_frame_allocated(&mut self, frame_idx: usize) {
        let word = frame_idx / 64;
        let bit = frame_idx % 64;
        self.bitmap[word] |= 1u64 << bit;
    }

    #[inline]
    fn set_frame_free(&mut self, frame_idx: usize) {
        let word = frame_idx / 64;
        let bit = frame_idx % 64;
        self.bitmap[word] &= !(1u64 << bit);
    }

    /// Initializes the bitmap frame allocator using Limine's physical memory map.
    fn init_from_memory_map(&mut self, memory_map: &[&Entry]) {
        let mut max_phys_addr: u64 = 0;
        let mut total_e820_usable: u64 = 0;
        for (idx, entry) in memory_map.iter().enumerate() {
            let end = entry.base.saturating_add(entry.length);
            crate::early_println!(
                "[ostd::mm::e820] #{:02} base={:#012x} end={:#012x} ({} KiB) type={}",
                idx,
                entry.base,
                end,
                entry.length / 1024,
                e820_type_label(entry.entry_type)
            );
            if entry.entry_type == EntryType::USABLE {
                total_e820_usable = total_e820_usable.saturating_add(entry.length);
                if end > max_phys_addr {
                    max_phys_addr = end;
                }
            }
        }
        crate::early_println!(
            "[ostd::mm::e820] Tope fisico dinamico={:#x} (usable={} MiB)",
            max_phys_addr,
            total_e820_usable / (1024 * 1024)
        );

        let max_frames = (max_phys_addr as usize).div_ceil(PAGE_SIZE);
        let bitmap_words = max_frames.div_ceil(64);
        let bitmap_bytes = bitmap_words * core::mem::size_of::<u64>();
        let bitmap_frames = bitmap_bytes.div_ceil(PAGE_SIZE);
        let refcount_bytes = max_frames * core::mem::size_of::<AtomicU32>();
        let refcount_frames = refcount_bytes.div_ceil(PAGE_SIZE);
        let total_meta_frames = bitmap_frames + refcount_frames;
        let meta_size_aligned = (total_meta_frames * PAGE_SIZE) as u64;

        // Locate a page-aligned USABLE region strictly >= 1 MiB (never touching BIOS/IVT or 0x8000 AP trampoline).
        let mut meta_phys_base: Option<u64> = None;
        for entry in memory_map {
            if entry.entry_type == EntryType::USABLE && entry.base < max_phys_addr {
                let aligned_base = align_up_u64(entry.base, PAGE_SIZE as u64);
                let start = aligned_base.max(MIN_ALLOCATABLE_PHYS);
                let raw_end = entry.base.saturating_add(entry.length).min(max_phys_addr);
                let end = raw_end & !((PAGE_SIZE as u64) - 1);
                if end > start && (end - start) >= meta_size_aligned {
                    meta_phys_base = Some(start);
                    break;
                }
            }
        }

        let bitmap_phys = meta_phys_base
            .expect("No se encontro una region USABLE >= 1 MiB para bitmap+refcounts del FrameAllocator.");
        let bitmap_virt = phys_to_virt(bitmap_phys) as *mut u64;
        let refcount_phys = bitmap_phys + (bitmap_frames * PAGE_SIZE) as u64;
        let refcount_virt = phys_to_virt(refcount_phys) as *mut AtomicU32;

        // SAFETY: `bitmap_virt` and `refcount_virt` point to contiguous page-aligned USABLE memory in HHDM.
        let (bitmap_slice, refcount_slice) = unsafe {
            core::ptr::write_bytes(refcount_virt as *mut u8, 0, refcount_frames * PAGE_SIZE);
            (
                core::slice::from_raw_parts_mut(bitmap_virt, bitmap_words),
                core::slice::from_raw_parts(refcount_virt as *const AtomicU32, max_frames),
            )
        };

        // Mark all frames as allocated/reserved (all bits = 1) initially
        for word in bitmap_slice.iter_mut() {
            *word = u64::MAX;
        }

        self.bitmap = bitmap_slice;
        self.refcounts = refcount_slice;
        self.max_frames = max_frames;
        self.total_usable_frames = 0;
        self.free_frames = 0;
        self.search_hint_word = MIN_ALLOCATABLE_FRAME / 64;

        // Free frames belonging to USABLE memory regions (>= 1 MiB to preserve trampoline/IVT)
        for entry in memory_map {
            if entry.entry_type == EntryType::USABLE && entry.base < max_phys_addr {
                let aligned_base = align_up_u64(entry.base, PAGE_SIZE as u64);
                let start_frame = ((aligned_base as usize) / PAGE_SIZE).max(MIN_ALLOCATABLE_FRAME);
                let capped_end = entry.base.saturating_add(entry.length).min(max_phys_addr);
                let end_frame = ((capped_end as usize) / PAGE_SIZE).min(self.max_frames);
                for frame_idx in start_frame..end_frame {
                    if self.is_frame_allocated(frame_idx) {
                        self.set_frame_free(frame_idx);
                        self.total_usable_frames += 1;
                        self.free_frames += 1;
                    }
                }
            }
        }

        // Reserve the frames occupied by the bitmap and refcount table
        let meta_start_frame = (bitmap_phys as usize) / PAGE_SIZE;
        for frame_idx in meta_start_frame..(meta_start_frame + total_meta_frames) {
            if frame_idx < self.max_frames && !self.is_frame_allocated(frame_idx) {
                self.set_frame_allocated(frame_idx);
                self.free_frames -= 1;
            }
        }
    }

    /// Allocates `count` physically contiguous 4 KiB frames and zeroes their contents.
    pub fn allocate_contiguous(&mut self, count: usize) -> Option<PhysAddr> {
        self.allocate_contiguous_below(count, u64::MAX, 1)
    }

    fn allocate_contiguous_below(&mut self, count: usize, limit: u64, alignment: usize) -> Option<PhysAddr> {
        if count == 0 || count > self.free_frames {
            return None;
        }

        let end = self.max_frames.min((limit / PAGE_SIZE as u64) as usize);
        let start_frame = self.find_contiguous_free_frames(count, end, alignment)?;
        for idx in start_frame..(start_frame + count) {
            self.set_frame_allocated(idx);
            self.refcounts[idx].store(1, Ordering::Release);
        }
        self.free_frames -= count;
        self.search_hint_word = (start_frame + count) / 64;

        let paddr = (start_frame * PAGE_SIZE) as PhysAddr;
        let vaddr = phys_to_virt(paddr) as *mut u8;

        // SAFETY: The newly allocated physical frames are mapped in HHDM and exclusively owned.
        unsafe {
            core::ptr::write_bytes(vaddr, 0, count * PAGE_SIZE);
        }

        Some(paddr)
    }

    fn find_contiguous_free_frames(&self, count: usize, end: usize, alignment: usize) -> Option<usize> {
        let hint = (self.search_hint_word * 64).min(end);
        self.scan_range(hint, end, count, alignment).or_else(|| {
            self.scan_range(MIN_ALLOCATABLE_FRAME, hint.saturating_add(count).min(end), count, alignment)
        })
    }

    fn scan_range(&self, start: usize, end: usize, count: usize, alignment: usize) -> Option<usize> {
        let mut run_start = start;
        let mut run_len = 0;
        let mut idx = start;

        while idx < end {
            if run_len == 0 && idx % alignment != 0 {
                idx = idx.next_multiple_of(alignment);
                continue;
            }
            if run_len == 0 && idx % 64 == 0 && self.bitmap[idx / 64] == u64::MAX {
                idx += 64;
                continue;
            }
            if !self.is_frame_allocated(idx) {
                if run_len == 0 {
                    run_start = idx;
                }
                run_len += 1;
                if run_len == count {
                    return Some(run_start);
                }
            } else {
                run_len = 0;
            }
            idx += 1;
        }
        None
    }

    /// Decrements reference count for `count` frames starting at `base_paddr`, freeing frames whose refcount reaches 0.
    /// Defensively rejects reserved/kernel frames (`refcount == 0`) or already-free frames without corrupting the bitmap.
    pub fn deallocate_contiguous(&mut self, base_paddr: PhysAddr, count: usize) {
        let start_frame = (base_paddr as usize) / PAGE_SIZE;
        if base_paddr as usize % PAGE_SIZE != 0 || start_frame < MIN_ALLOCATABLE_FRAME
            || start_frame.checked_add(count).is_none_or(|end| end > self.max_frames)
        {
            crate::early_println!("[ostd::mm::frame] ERROR: rango invalido {:#x} x {}", base_paddr, count);
            return;
        }
        let mut freed_any = false;
        for idx in start_frame..start_frame + count {
            if !self.is_frame_allocated(idx) {
                crate::early_println!(
                    "[ostd::mm::frame] ERROR: double-free ignorado en marco libre paddr={:#x}",
                    (idx as u64) * (PAGE_SIZE as u64)
                );
                continue;
            }
            let cur = self.refcounts[idx].load(Ordering::Acquire);
            if cur == 0 {
                crate::early_println!(
                    "[ostd::mm::frame] ERROR: rechazo de liberacion en marco reservado/kernel (refcount=0) paddr={:#x}",
                    (idx as u64) * (PAGE_SIZE as u64)
                );
                continue;
            }
            if cur > 1 {
                self.refcounts[idx].store(cur - 1, Ordering::Release);
            } else {
                self.refcounts[idx].store(0, Ordering::Release);
                self.set_frame_free(idx);
                self.free_frames += 1;
                freed_any = true;
            }
        }
        if freed_any {
            let word = start_frame / 64;
            if word < self.search_hint_word {
                self.search_hint_word = word;
            }
        }
    }

    pub fn inc_ref(&self, paddr: PhysAddr) -> u32 {
        let idx = (paddr as usize) / PAGE_SIZE;
        if idx < MIN_ALLOCATABLE_FRAME || idx >= self.max_frames || !self.is_frame_allocated(idx) {
            return 0;
        }
        let slot = &self.refcounts[idx];
        let mut cur = slot.load(Ordering::Acquire);
        loop {
            if cur == 0 || cur == u32::MAX {
                crate::early_println!(
                    "[ostd::mm::frame] ERROR: inc_ref rechazado paddr={:#x} refcount={}",
                    paddr,
                    cur
                );
                return 0;
            }
            match slot.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return cur + 1,
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn get_ref(&self, paddr: PhysAddr) -> u32 {
        let idx = (paddr as usize) / PAGE_SIZE;
        if idx >= MIN_ALLOCATABLE_FRAME && idx < self.max_frames && self.is_frame_allocated(idx) {
            self.refcounts[idx].load(Ordering::Acquire)
        } else {
            0
        }
    }

    pub fn stats(&self) -> MemoryStats {
        MemoryStats {
            total_usable_frames: self.total_usable_frames,
            free_frames: self.free_frames,
            used_frames: self.total_usable_frames.saturating_sub(self.free_frames),
        }
    }
}

static FRAME_LOCK: AtomicBool = AtomicBool::new(false);
static mut GLOBAL_FRAME_ALLOCATOR: FrameAllocator = FrameAllocator::empty();

struct FrameLockGuard;

impl Drop for FrameLockGuard {
    #[inline]
    fn drop(&mut self) {
        FRAME_LOCK.store(false, Ordering::Release);
    }
}

fn with_allocator<R>(f: impl FnOnce(&mut FrameAllocator) -> R) -> R {
    crate::arch::without_interrupts(|| {
        while FRAME_LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            super::vm_space::service_pending_tlb_shootdown();
            core::hint::spin_loop();
        }
        let _guard = FrameLockGuard;

        // SAFETY: Protected by `FRAME_LOCK` atomic spinlock with local IRQs masked.
        unsafe { f(&mut *(&raw mut GLOBAL_FRAME_ALLOCATOR)) }
    })
}

pub(crate) fn init(memory_map: &[&Entry]) {
    with_allocator(|alloc| alloc.init_from_memory_map(memory_map));
}

/// Test and consume under the same IRQ-safe allocator lock. A stats
/// snapshot alone lets simultaneous faults/grows consume the safety floor.
pub(crate) fn allocate_user_frame() -> Option<PhysAddr> {
    with_allocator(|alloc| {
        if !super::dynamic_grow_allowed(alloc.total_usable_frames, alloc.free_frames, 1) {
            return None;
        }
        alloc.allocate_contiguous(1)
    })
}

/// Allocates a single zeroed 4 KiB physical frame.
pub(crate) fn allocate_frame() -> Option<PhysAddr> {
    allocate_contiguous_frames(1)
}

/// Allocates `count` physically contiguous zeroed 4 KiB frames.
pub(crate) fn allocate_contiguous_frames(count: usize) -> Option<PhysAddr> {
    with_allocator(|alloc| alloc.allocate_contiguous(count))
}

/// Allocates zeroed frames whose entire extent is below the exclusive DMA limit.
pub(crate) fn allocate_dma_frames(count: usize, limit: u64, alignment: usize) -> Option<PhysAddr> {
    with_allocator(|alloc| alloc.allocate_contiguous_below(count, limit, alignment))
}

/// Deallocates `count` physically contiguous 4 KiB frames starting at `base_paddr`.
pub(crate) fn deallocate_contiguous_frames(base_paddr: PhysAddr, count: usize) {
    with_allocator(|alloc| alloc.deallocate_contiguous(base_paddr, count));
}

/// Deallocates a single 4 KiB physical frame starting at `paddr`.
#[inline]
pub(crate) fn deallocate_frame(paddr: PhysAddr) {
    deallocate_contiguous_frames(paddr, 1);
}

/// Alias explícito para liberar un marco físico de 4 KiB hacia el bitmap global.
#[inline]
fn dealloc_frame(paddr: PhysAddr) {
    deallocate_frame(paddr);
}

/// Increments the atomic share refcount of a 4 KiB physical frame (`CoW`).
#[inline]
pub(crate) fn inc_frame_ref(paddr: PhysAddr) -> u32 {
    with_allocator(|alloc| alloc.inc_ref(paddr))
}

/// Returns the current atomic refcount of a 4 KiB physical frame.
#[inline]
pub fn frame_refcount(paddr: PhysAddr) -> u32 {
    with_allocator(|alloc| alloc.get_ref(paddr))
}

/// Returns current physical memory allocation statistics.
pub fn stats() -> MemoryStats {
    with_allocator(|alloc| alloc.stats())
}

/// Resultado de una sonda en vivo de lectura/escritura directa en RAM física (HHDM).
#[derive(Debug, Clone, Copy)]
pub struct RamProbeStats {
    pub pages_tested: u32,
    pub bytes_tested: u64,
    pub tsc_cycles: u64,
    pub mbps: u32,
}

static LAST_RAM_RW_MBPS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static LAST_RAM_RW_PAGES_OK: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Devuelve `(ultimo_mbps, ultimas_paginas_verificadas)` de la sonda RAM R/W más reciente.
#[inline]
pub fn last_ram_probe_stats() -> (u32, u32) {
    (
        LAST_RAM_RW_MBPS.load(Ordering::Acquire),
        LAST_RAM_RW_PAGES_OK.load(Ordering::Acquire),
    )
}

#[inline]
fn ram_probe_word_pattern(paddr: PhysAddr, page_idx: usize, word_idx: usize) -> u64 {
    let salt = paddr
        .wrapping_mul(0xBF58_476D_1CE4_E5B9)
        ^ (page_idx as u64).wrapping_mul(0x94D0_49BB_1331_11EB);
    salt ^ ((word_idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)) ^ 0xA55A_5AA5_F00D_CAFE
}

/// Asigna `num_pages` marcos físicos reales de 4 KiB, escribe y verifica patrones de 64 bits
/// directamente vía HHDM midiendo ciclos TSC reales, y libera cada marco sin fugas.
pub fn live_ram_rw_probe(num_pages: usize) -> Result<RamProbeStats, &'static str> {
    if num_pages == 0 || num_pages > 2048 {
        return Err("live_ram_rw_probe: num_pages fuera de rango (1..=2048)");
    }

    let mut frames: alloc::vec::Vec<PhysAddr> = alloc::vec::Vec::with_capacity(num_pages);
    for _ in 0..num_pages {
        if let Some(pa) = allocate_frame() {
            frames.push(pa);
        } else {
            for &pa in frames.iter().rev() {
                dealloc_frame(pa);
            }
            return Err("live_ram_rw_probe: sin marcos fisicos libres suficientes");
        }
    }

    let t0 = crate::time::read_tsc();
    for (page_idx, &pa) in frames.iter().enumerate() {
        let virt = super::phys_to_virt(pa) as *mut u64;
        // SAFETY: `pa` es un marco físico de 4 KiB recién asignado y de propiedad exclusiva,
        // mapeado linealmente en el HHDM; escribimos exactamente 512 u64 (4096 bytes).
        unsafe {
            for w in 0..(PAGE_SIZE / 8) {
                virt.add(w).write_volatile(ram_probe_word_pattern(pa, page_idx, w));
            }
        }
    }
    core::sync::atomic::fence(Ordering::SeqCst);

    let mut mismatch = false;
    for (page_idx, &pa) in frames.iter().enumerate() {
        let virt = super::phys_to_virt(pa) as *const u64;
        // SAFETY: `pa` sigue siendo de propiedad exclusiva hasta liberar al final de esta función;
        // leemos exactamente 512 u64 dentro del marco de 4096 bytes.
        unsafe {
            for w in 0..(PAGE_SIZE / 8) {
                let got = virt.add(w).read_volatile();
                if got != ram_probe_word_pattern(pa, page_idx, w) {
                    mismatch = true;
                    break;
                }
            }
        }
        if mismatch {
            break;
        }
    }
    let t1 = crate::time::read_tsc();

    for &pa in frames.iter().rev() {
        dealloc_frame(pa);
    }

    if mismatch {
        return Err("live_ram_rw_probe: discrepancia de datos al verificar RAM fisica");
    }

    let cycles = t1.saturating_sub(t0).max(1);
    let bytes_tested = (num_pages as u64) * (PAGE_SIZE as u64);
    let rw_bytes = bytes_tested.saturating_mul(2);
    let hz = crate::time::tsc_hz().max(1_000_000);
    let bytes_per_sec = ((rw_bytes as u128).saturating_mul(hz as u128)) / (cycles as u128);
    let mbps = ((bytes_per_sec / (1024 * 1024)).clamp(1, u32::MAX as u128)) as u32;

    LAST_RAM_RW_MBPS.store(mbps, Ordering::Release);
    LAST_RAM_RW_PAGES_OK.store(num_pages as u32, Ordering::Release);

    Ok(RamProbeStats {
        pages_tested: num_pages as u32,
        bytes_tested,
        tsc_cycles: cycles,
        mbps,
    })
}
