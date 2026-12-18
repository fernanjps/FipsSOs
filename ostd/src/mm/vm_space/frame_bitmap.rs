/// Untracked high frames (e.g. a racing CoW) are charged conservatively.
pub fn duplicate(seen: &mut [u64], frame_number: u64) -> bool {
    let Ok(index) = usize::try_from(frame_number / 64) else { return false };
    let Some(word) = seen.get_mut(index) else { return false };
    let mask = 1u64 << (frame_number % 64);
    let duplicate = *word & mask != 0;
    *word |= mask;
    duplicate
}
