pub const FUTEX_BUCKET_COUNT: usize = 64;

/// Pure hash mixer mapping a resolved futex key into `0..FUTEX_BUCKET_COUNT`.
#[inline]
pub const fn futex_bucket_index(key_a: u64, key_b: u64) -> usize {
    let mut h = key_a ^ key_b.rotate_left(27) ^ 0x9E37_79B9_7F4A_7C15u64;
    h ^= h >> 30;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9u64);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94D0_49BB_1331_11EBu64);
    h ^= h >> 31;
    (h as usize) & (FUTEX_BUCKET_COUNT - 1)
}

/// Distinct buckets are always acquired in this order, in either direction.
pub const fn bucket_order(from: usize, to: usize) -> (usize, usize) {
    if from < to { (from, to) } else { (to, from) }
}
