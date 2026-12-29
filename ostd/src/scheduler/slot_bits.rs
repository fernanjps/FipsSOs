/// Maximum number of concurrent processes/threads tracked by the dynamic scheduler.
pub const MAX_PROCESSES: usize = 512;
/// Public alias consumed by Layer 1/2 (`linux_abi`) for per-slot arrays without hardcoded `32`.
pub const MAX_PROCESS_SLOTS: usize = MAX_PROCESSES;
/// Number of 64-bit bitset words covering all scheduler slots (`512 / 64 = 8`).
pub const SLOT_BITSET_WORDS: usize = MAX_PROCESSES.div_ceil(64);
/// Bitset covering all `MAX_PROCESSES` scheduler slots (`[u64; SLOT_BITSET_WORDS]`).
pub type SlotBitset = [u64; SLOT_BITSET_WORDS];

/// Tests whether `slot` bit is set in a `SlotBitset`.
#[inline]
pub const fn slot_bitset_contains(mask: &SlotBitset, slot: u64) -> bool {
    match slot_word_and_bit(slot) {
        Some((word, bit)) => mask[word] & bit != 0,
        None => false,
    }
}

/// Returns `true` if every bit in `mask` is zero.
#[inline]
pub const fn slot_bitset_is_empty(mask: &SlotBitset) -> bool {
    let mut acc = 0u64;
    let mut i = 0usize;
    while i < SLOT_BITSET_WORDS {
        acc |= mask[i];
        i += 1;
    }
    acc == 0
}

#[inline]
pub(crate) const fn slot_word_and_bit(slot: u64) -> Option<(usize, u64)> {
    let idx = slot as usize;
    if idx < MAX_PROCESSES {
        Some((idx >> 6, 1u64 << (idx & 63)))
    } else {
        None
    }
}
