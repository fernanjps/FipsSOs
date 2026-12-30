#![forbid(unsafe_code)]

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
