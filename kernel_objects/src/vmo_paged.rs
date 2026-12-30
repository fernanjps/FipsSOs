#![forbid(unsafe_code)]

//! Paged-frame `Vmo` helpers (range cloning, read/write, and dynamic grow/shrink outside SpinLocks).

use alloc::sync::Arc;
use alloc::vec::Vec;
use ostd::mm::{DmaError, VmFrame, PAGE_SIZE};
use ostd::sync::SpinLock;

use crate::vmo::{max_paged_vmo_bytes, VmoError};
use crate::vmo_paged_policy::{
    dynamic_grow_allowed, growth_delta, retained_pages, shrink_page_count, shrink_tail_zero_offset,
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

/// Unpublished, zeroed pages. Dropping the plan cancels it without changing EOF.
pub struct PreparedGrowth {
    target: usize,
    extra: Vec<Arc<VmFrame>>,
}

pub(crate) fn prepare_growth(
    cur_pages: usize, min_len: usize,
) -> Result<PreparedGrowth, VmoError> {
    let max_bytes = max_paged_vmo_bytes();
    if min_len > max_bytes {
        return Err(VmoError::OutOfBounds {
            offset: 0,
            len: min_len,
            size: max_bytes,
        });
    }
    let target_pages = min_len.div_ceil(PAGE_SIZE);
    let need = target_pages.saturating_sub(cur_pages);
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
        extra.push(Arc::new(VmFrame::allocate_user()?));
    }
    Ok(PreparedGrowth { target: target_pages, extra })
}

pub(crate) fn publish_growth(
    frames: &SpinLock<Vec<Arc<VmFrame>>>, mut plan: PreparedGrowth,
) -> Result<(), VmoError> {
    let mut g = frames.lock();
    let need = growth_delta(g.len(), plan.target, plan.extra.len())
        .ok_or(VmoError::AllocationFailed(DmaError::OutOfContiguousMemory))?;
    g.try_reserve(need)
        .map_err(|_| VmoError::AllocationFailed(DmaError::OutOfContiguousMemory))?;
    g.extend(plan.extra.drain(..need));
    Ok(())
}

pub(crate) fn grow_dynamic_frames(
    frames: &SpinLock<Vec<Arc<VmFrame>>>, min_len: usize,
) -> Result<(), VmoError> {
    let current = frames.lock().len();
    if min_len.div_ceil(PAGE_SIZE) <= current { return Ok(()); }
    publish_growth(frames, prepare_growth(current, min_len)?)
}

pub(crate) fn shrink_dynamic_frames(frames: &SpinLock<Vec<Arc<VmFrame>>>, min_len: usize) -> usize {
    let target_pages = shrink_page_count(min_len, PAGE_SIZE);
    let mut dropped = Vec::new();
    let retained = {
        let mut g = frames.lock();
        if let Some(tail_off) = shrink_tail_zero_offset(min_len, g.len(), PAGE_SIZE) {
            let zeros = [0u8; PAGE_SIZE];
            let _ = g[target_pages - 1].write_bytes(tail_off, &zeros[..PAGE_SIZE - tail_off]);
        }
        let keep = retained_pages(target_pages, g.len(), |i| {
            Arc::strong_count(&g[i]) > 1 || ostd::mm::frame_refcount(g[i].paddr()) > 1
        });
        if dropped.try_reserve_exact(g.len() - keep).is_ok() {
            dropped.extend(g.drain(keep..));
        } else {
            // Shrinking must also succeed when the heap cannot stage a drop list.
            g.truncate(keep);
        }
        keep
    };
    drop(dropped);
    retained
}
