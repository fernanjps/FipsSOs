//! The signal frame belongs to Ring 3. Never restore its segment selectors.
use super::user_address::is_canonical_user_addr;

pub(super) fn user_flags(raw: u64) -> u64 {
    // Only arithmetic flags, DF and ID survive. Force IF and the fixed bit.
    (raw & 0x0020_0cd5) | 0x202
}

pub(super) fn signal_return(rip: u64, rsp: u64, flags: u64, low: u64) -> Option<(u64, u64, u64)> {
    if [rip, rsp].iter().all(|&p| p >= low && is_canonical_user_addr(p)) {
        Some((0x23, 0x1b, user_flags(flags)))
    } else {
        None
    }
}
