#![forbid(unsafe_code)]

//! Pure physical-frame safety floor and shrink geometry helpers for dynamic paged VMOs.

/// Reserves up to 4096 physical frames (16 MiB) or 1/16 of usable RAM for Ring 0 page tables,
/// kernel heap, and process teardown so `/tmp` pressure yields clean `-ENOMEM` without panic.
#[inline]
pub const fn kernel_frame_reserve(total_usable_frames: usize) -> usize {
    let sixteenth = total_usable_frames / 16;
    if sixteenth < 4096 { sixteenth } else { 4096 }
}

/// Returns `true` iff allocating `need_pages` preserves the Ring 0 physical-frame safety floor.
#[inline]
pub const fn dynamic_grow_allowed(
    total_usable_frames: usize,
    free_frames: usize,
    need_pages: usize,
) -> bool {
    if total_usable_frames == 0 {
        return true;
    }
    let reserve = kernel_frame_reserve(total_usable_frames);
    free_frames.saturating_sub(reserve) >= need_pages
}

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
