#![forbid(unsafe_code)]

//! Pure physical-frame safety floor and shrink geometry helpers for dynamic paged VMOs.

#[cfg(not(test))]
pub use ostd::mm::{dynamic_grow_allowed, kernel_frame_reserve};
#[cfg(test)]
#[path = "../../ostd/src/mm/frame_policy.rs"]
mod frame_policy;
#[cfg(test)]
pub use frame_policy::{dynamic_grow_allowed, kernel_frame_reserve};

/// Computes the retained page count after shrinking a dynamic paged VMO to `min_len` bytes.
#[inline]
pub const fn shrink_page_count(min_len: usize, page_size: usize) -> usize {
    min_len.div_ceil(page_size)
}

/// Returns the byte offset within the last retained page that must be zeroed after a sub-page
/// shrink (`ftruncate`), or `None` if `min_len` is page-aligned or zero.
#[inline]
pub const fn shrink_tail_zero_offset(
    min_len: usize,
    current_pages: usize,
    page_size: usize,
) -> Option<usize> {
    let target_pages = shrink_page_count(min_len, page_size);
    let tail = min_len % page_size;
    if target_pages > 0 && target_pages <= current_pages && tail != 0 {
        Some(tail)
    } else {
        None
    }
}

/// A staged suffix may be committed only if it covers the latest gap.
/// An intervening shrink requires a fresh grow, never a short success.
pub fn growth_delta(current: usize, target: usize, staged: usize) -> Option<usize> {
    let need = target.saturating_sub(current);
    (need <= staged).then_some(need)
}

/// A live shared PTE (or an in-flight mmap snapshot) must keep the same
/// backing on regrowth. Release the unpinned suffix after the last alias.
pub fn retained_pages(target: usize, current: usize, pinned: impl Fn(usize) -> bool) -> usize {
    (target..current).rev().find(|&i| pinned(i)).map_or(target.min(current), |i| i + 1)
}
