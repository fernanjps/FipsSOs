#![forbid(unsafe_code)]

/// Bound one stream copy, not the logical length of the caller's write.
pub const MAX_MSG_TOTAL: usize = 128 * 1024;

/// None denotes a byte stream. Packets must fit atomically, including
/// when the sum of user-provided iovec lengths would overflow usize.
pub fn send_len(iovs: &[(u64, usize)], packet_limit: Option<usize>) -> Result<usize, i64> {
    let limit = packet_limit.unwrap_or(MAX_MSG_TOTAL);
    let mut total = 0;
    for &(_, len) in iovs {
        if len > limit - total {
            return if packet_limit.is_some() { Err(-90) } else { Ok(limit) };
        }
        total += len;
    }
    Ok(total)
}
