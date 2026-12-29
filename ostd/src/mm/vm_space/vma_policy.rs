#![forbid(unsafe_code)]
//! Pure Virtual Memory Area (VMA) compatibility, splitting, unmapping, and coalescing rules
//! (`ostd::mm::vm_space::vma_policy`). Never merges incompatible backing types, flags, or offsets.

use alloc::vec::Vec;

/// Semantic backing classification of a tracked Lower-Half User Space VMA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmaKind {
    AnonPrivate,
    AnonShared,
    FilePrivate,
    FileShared,
    VmoDma,
    Mmio,
    Stack,
    BrkHeap,
    ElfSegment,
    Trampoline,
}

/// Tracked virtual memory region mapped in Lower-Half User Space for a process `PML4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserVmRegion {
    pub start_vaddr: u64,
    pub size_bytes: usize,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
    pub kind: VmaKind,
    pub backing_id: u64,
    pub file_offset: u64,
}

impl UserVmRegion {
    #[inline]
    pub const fn end_vaddr(&self) -> u64 {
        self.start_vaddr.saturating_add(self.size_bytes as u64)
    }

    #[inline]
    pub fn slice_from(&self, new_start: u64, new_size: usize) -> Self {
        let delta = new_start.saturating_sub(self.start_vaddr);
        let next_off = match self.kind {
            VmaKind::AnonShared | VmaKind::FilePrivate | VmaKind::FileShared | VmaKind::VmoDma => {
                self.file_offset.saturating_add(delta)
            }
            _ => self.file_offset,
        };
        Self {
            start_vaddr: new_start,
            size_bytes: new_size,
            file_offset: next_off,
            ..*self
        }
    }
}

/// Returns `true` iff two adjacent VMAs are strictly compatible for coalescing:
/// identical permissions, identical `VmaKind`, compatible backing identity, and contiguous offset.
pub fn can_coalesce(prev: &UserVmRegion, next: &UserVmRegion) -> bool {
    if prev.size_bytes == 0 || next.size_bytes == 0 {
        return false;
    }
    if prev.start_vaddr.checked_add(prev.size_bytes as u64) != Some(next.start_vaddr) {
        return false;
    }
    if prev.readable != next.readable
        || prev.writable != next.writable
        || prev.executable != next.executable
        || prev.kind != next.kind
    {
        return false;
    }
    match prev.kind {
        VmaKind::Mmio | VmaKind::Trampoline => false,
        VmaKind::AnonPrivate | VmaKind::Stack | VmaKind::BrkHeap | VmaKind::ElfSegment => {
            prev.backing_id == 0 && next.backing_id == 0
        }
        VmaKind::AnonShared | VmaKind::FilePrivate | VmaKind::FileShared | VmaKind::VmoDma => {
            prev.backing_id != 0
                && prev.backing_id == next.backing_id
                && prev.file_offset.checked_add(prev.size_bytes as u64) == Some(next.file_offset)
        }
    }
}

/// Removes `[start_vaddr, start_vaddr + size_bytes)` from a sorted VMA vector, cleanly splitting
/// any partially overlapped region and advancing the right tail's `file_offset`.
pub fn unmap_vma_sorted(regions: &mut Vec<UserVmRegion>, start_vaddr: u64, size_bytes: usize) {
    if size_bytes == 0 {
        return;
    }
    let end_vaddr = start_vaddr.saturating_add(size_bytes as u64);
    let mut right = None;
    regions.retain_mut(|region| {
        let end = region.end_vaddr();
        if end <= start_vaddr || region.start_vaddr >= end_vaddr {
            return true;
        }
        if end > end_vaddr {
            right = Some(region.slice_from(end_vaddr, (end - end_vaddr) as usize));
        }
        if region.start_vaddr >= start_vaddr {
            return false;
        }
        region.size_bytes = (start_vaddr - region.start_vaddr) as usize;
        true
    });
    if let Some(tail) = right {
        let pos = regions.partition_point(|r| r.start_vaddr < tail.start_vaddr);
        regions.insert(pos, tail);
    }
}

/// Inserts a VMA into a sorted vector, replacing any overlapped range and coalescing with
/// adjacent neighbors ONLY when `can_coalesce` holds.
pub fn upsert_vma_sorted(regions: &mut Vec<UserVmRegion>, mut region: UserVmRegion) {
    if region.size_bytes == 0 {
        return;
    }
    unmap_vma_sorted(regions, region.start_vaddr, region.size_bytes);
    let mut pos = regions.partition_point(|r| r.start_vaddr < region.start_vaddr);
    if pos > 0 && can_coalesce(&regions[pos - 1], &region) {
        let prev = regions.remove(pos - 1);
        pos -= 1;
        region = UserVmRegion {
            start_vaddr: prev.start_vaddr,
            size_bytes: prev.size_bytes + region.size_bytes,
            file_offset: prev.file_offset,
            ..region
        };
    }
    if pos < regions.len() && can_coalesce(&region, &regions[pos]) {
        let next = regions.remove(pos);
        region.size_bytes += next.size_bytes;
    }
    regions.insert(pos, region);
}

/// Updates `(readable, writable, executable)` over `[start_vaddr, start_vaddr + size_bytes)`
/// while preserving each underlying region's `kind`, `backing_id`, and split `file_offset`.
/// Splits partially overlapped regions and coalesces adjacent compatible slices cleanly.
pub fn protect_vma_sorted(
    regions: &mut Vec<UserVmRegion>,
    start_vaddr: u64,
    size_bytes: usize,
    readable: bool,
    writable: bool,
    executable: bool,
) {
    if size_bytes == 0 {
        return;
    }
    let end_vaddr = start_vaddr.saturating_add(size_bytes as u64);
    let mut i = regions.partition_point(|r| r.end_vaddr() <= start_vaddr);
    if i >= regions.len() || regions[i].start_vaddr >= end_vaddr {
        return;
    }

    while i < regions.len() && regions[i].start_vaddr < end_vaddr {
        let reg = regions[i];
        let r_end = reg.end_vaddr();
        let cov_start = reg.start_vaddr.max(start_vaddr);
        let cov_end = r_end.min(end_vaddr);
        if cov_start >= cov_end {
            i += 1;
            continue;
        }
        if reg.readable == readable && reg.writable == writable && reg.executable == executable {
            i += 1;
            continue;
        }
        regions.remove(i);
        if reg.start_vaddr < cov_start {
            regions.insert(i, reg.slice_from(reg.start_vaddr, (cov_start - reg.start_vaddr) as usize));
            i += 1;
        }
        let mut mid = reg.slice_from(cov_start, (cov_end - cov_start) as usize);
        mid.readable = readable;
        mid.writable = writable;
        mid.executable = executable;
        regions.insert(i, mid);
        i += 1;
        if cov_end < r_end {
            regions.insert(i, reg.slice_from(cov_end, (r_end - cov_end) as usize));
            i += 1;
        }
    }

    // Coalesce compatible adjacent neighbors across the modified boundary window.
    let mut scan = regions
        .partition_point(|r| r.end_vaddr() <= start_vaddr)
        .saturating_sub(1);
    while scan + 1 < regions.len() {
        if regions[scan].start_vaddr > end_vaddr {
            break;
        }
        if can_coalesce(&regions[scan], &regions[scan + 1]) {
            let next_sz = regions[scan + 1].size_bytes;
            regions[scan].size_bytes += next_sz;
            regions.remove(scan + 1);
        } else {
            scan += 1;
        }
    }
}

/// Returns `true` if any VMA overlapping `[start_vaddr, end_vaddr)` is `PROT_NONE`.
pub fn range_has_prot_none(regions: &[UserVmRegion], start_vaddr: u64, end_vaddr: u64) -> bool {
    let idx = regions.partition_point(|r| r.end_vaddr() <= start_vaddr);
    for r in &regions[idx..] {
        if r.start_vaddr >= end_vaddr {
            break;
        }
        if !r.readable && !r.writable && !r.executable {
            return true;
        }
    }
    false
}

/// Finds the lowest free virtual gap `[base, base + aligned_size)` inside
/// `[mmap_base, max_vaddr]` in a single O(N) scan over sorted `regions`, recycling gaps freed
/// by `munmap` without monotonic virtual-address drift (`v10.14.0`).
pub fn find_free_mmap_gap_in(
    regions: &[UserVmRegion],
    aligned_size: usize,
    mmap_base: u64,
    max_vaddr: u64,
    page_size: u64,
) -> Result<u64, &'static str> {
    let size_u64 = aligned_size as u64;
    if size_u64 == 0 || page_size == 0 || (page_size & (page_size - 1)) != 0 {
        return Err("Tamano virtual cero en find_free_mmap_gap");
    }
    let mut candidate = mmap_base;
    let start_idx = regions.partition_point(|r| r.end_vaddr() <= candidate);
    for r in &regions[start_idx..] {
        let end = candidate
            .checked_add(size_u64)
            .filter(|&e| e <= max_vaddr)
            .ok_or("Sin hueco virtual libre en espacio mmap")?;
        if r.start_vaddr >= end {
            return Ok(candidate);
        }
        let r_end = r.end_vaddr();
        if r_end > candidate {
            let aligned_next =
                r_end.saturating_add(page_size - 1) & !(page_size - 1);
            if aligned_next <= candidate {
                return Err("Overflow buscando hueco virtual mmap");
            }
            candidate = aligned_next;
        }
    }
    let _end = candidate
        .checked_add(size_u64)
        .filter(|&e| e <= max_vaddr)
        .ok_or("Sin hueco virtual libre en espacio mmap")?;
    Ok(candidate)
}
