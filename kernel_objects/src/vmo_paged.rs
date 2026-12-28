#![forbid(unsafe_code)]

//! Paged-frame `Vmo` helpers (range cloning, read/write, and dynamic grow/shrink outside SpinLocks).

use alloc::sync::Arc;
use alloc::vec::Vec;
use ostd::mm::{DmaError, VmFrame, PAGE_SIZE};
use ostd::sync::SpinLock;

use crate::vmo::{max_paged_vmo_bytes, VmoError};
use crate::vmo_paged_policy::{
    dynamic_grow_allowed, shrink_page_count, shrink_tail_zero_offset,
};

pub(crate) fn clone_frame_range(
    frames: &[Arc<VmFrame>],
    start_page: usize,
    page_count: usize,
) -> Result<Vec<Arc<VmFrame>>, VmoError> {
    let cap = frames.len() * PAGE_SIZE;
    let end = start_page
        .checked_add(page_count)
        .filter(|&e| e <= frames.len())
        .ok_or(VmoError::OutOfBounds {
            offset: start_page.saturating_mul(PAGE_SIZE),
            len: page_count.saturating_mul(PAGE_SIZE),
            size: cap,
        })?;
    let mut out = Vec::new();
    out.try_reserve_exact(page_count)
        .map_err(|_| VmoError::AllocationFailed(DmaError::OutOfContiguousMemory))?;
    for f in &frames[start_page..end] {
        out.push(Arc::clone(f));
    }
    Ok(out)
}

pub(crate) fn read_frame_slice(
    frames: &[Arc<VmFrame>],
    offset: usize,
    dst: &mut [u8],
) -> Result<(), VmoError> {
    let cap = frames.len() * PAGE_SIZE;
    let _end = offset.checked_add(dst.len()).filter(|&e| e <= cap).ok_or(VmoError::OutOfBounds {
        offset,
        len: dst.len(),
        size: cap,
    })?;
    let mut done = 0usize;
    while done < dst.len() {
        let cur = offset + done;
        let chunk = (PAGE_SIZE - (cur % PAGE_SIZE)).min(dst.len() - done);
        frames[cur / PAGE_SIZE].read_bytes(cur % PAGE_SIZE, &mut dst[done..done + chunk])?;
        done += chunk;
    }
    Ok(())
}

pub(crate) fn write_frame_slice(
    frames: &[Arc<VmFrame>],
    offset: usize,
    src: &[u8],
) -> Result<(), VmoError> {
    let cap = frames.len() * PAGE_SIZE;
    let _end = offset.checked_add(src.len()).filter(|&e| e <= cap).ok_or(VmoError::OutOfBounds {
        offset,
        len: src.len(),
        size: cap,
    })?;
    let mut done = 0usize;
    while done < src.len() {
        let cur = offset + done;
        let chunk = (PAGE_SIZE - (cur % PAGE_SIZE)).min(src.len() - done);
        frames[cur / PAGE_SIZE].write_bytes(cur % PAGE_SIZE, &src[done..done + chunk])?;
        done += chunk;
    }
    Ok(())
}

pub(crate) fn grow_dynamic_frames(
    frames: &SpinLock<Vec<Arc<VmFrame>>>,
    min_len: usize,
) -> Result<(), VmoError> {
    let max_bytes = max_paged_vmo_bytes();
    if min_len > max_bytes {
        return Err(VmoError::OutOfBounds {
            offset: 0,
            len: min_len,
            size: max_bytes,
        });
    }
    let target_pages = min_len.div_ceil(PAGE_SIZE);
    let cur_pages = frames.lock().len();
    if target_pages <= cur_pages {
        return Ok(());
    }
    let need = target_pages - cur_pages;
    // Preserve a physical-frame safety floor for Ring 0 page tables, heap, and teardown so
    // `/tmp` pressure returns clean `-ENOMEM` without ever panicking or deadlocking the VM.
    let mem = ostd::mm::memory_stats();
    if !dynamic_grow_allowed(mem.total_usable_frames, mem.free_frames, need) {
        return Err(VmoError::AllocationFailed(DmaError::OutOfContiguousMemory));
    }
    let mut extra = Vec::new();
    extra
        .try_reserve_exact(need)
        .map_err(|_| VmoError::AllocationFailed(DmaError::OutOfContiguousMemory))?;
    for _ in 0..need {
        extra.push(Arc::new(VmFrame::allocate()?));
    }
    let surplus = {
        let mut g = frames.lock();
        let still_need = target_pages.saturating_sub(g.len());
        if still_need > 0 {
            if g.try_reserve(still_need).is_err() {
                drop(g);
                drop(extra);
                return Err(VmoError::AllocationFailed(DmaError::OutOfContiguousMemory));
            }
            let take = still_need.min(extra.len());
            g.extend(extra.drain(..take));
        }
        extra
    };
    drop(surplus);
    Ok(())
}

pub(crate) fn shrink_dynamic_frames(frames: &SpinLock<Vec<Arc<VmFrame>>>, min_len: usize) -> usize {
    let target_pages = shrink_page_count(min_len, PAGE_SIZE);
    let dropped: Vec<Arc<VmFrame>> = {
        let mut g = frames.lock();
        if let Some(tail_off) = shrink_tail_zero_offset(min_len, g.len(), PAGE_SIZE) {
            let zeros = [0u8; PAGE_SIZE];
            let _ = g[target_pages - 1].write_bytes(tail_off, &zeros[..PAGE_SIZE - tail_off]);
        }
        if target_pages < g.len() {
            g.split_off(target_pages)
        } else {
            Vec::new()
        }
    };
    drop(dropped);
    target_pages
}
