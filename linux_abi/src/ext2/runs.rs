#![forbid(unsafe_code)]

pub const READ_BYTES: usize = 64 * 1024;

/// Extend only across mapped, consecutive physical blocks. Neither a hole
/// nor an overflowing block number may join the current transfer.
pub fn contiguous_run(
    logical: u32, physical: u32, remaining: usize, block_size: usize,
    mut resolve: impl FnMut(u32) -> Result<Option<u32>, i64>,
) -> Result<usize, i64> {
    if block_size == 0 || remaining < block_size || block_size > READ_BYTES {
        return Err(-22);
    }
    let mut count = 1;
    while count < remaining.min(READ_BYTES) / block_size {
        let Some(next) = logical.checked_add(count as u32) else { break };
        let Some(expected) = physical.checked_add(count as u32) else { break };
        if resolve(next)? != Some(expected) { break; }
        count += 1;
    }
    Ok(count)
}
