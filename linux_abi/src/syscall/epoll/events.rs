#![forbid(unsafe_code)]

pub const POLLIN: u32 = 0x0001;
pub const POLLPRI: u32 = 0x0002;
pub const POLLOUT: u32 = 0x0004;
pub const POLLERR: u32 = 0x0008;
pub const POLLHUP: u32 = 0x0010;
pub const POLLNVAL: u32 = 0x0020;
pub const POLLRDHUP: u32 = 0x2000;

/// A FIN is a transition, independent of further RX/TX epochs. Re-report
/// readable data on a new RX epoch even when IN was already set before FIN.
pub(super) fn edge_report(ready: u32, last: u32, now: [u64; 2], prev: [u64; 2]) -> u32 {
    let rx = if now[0] != prev[0] { POLLIN } else { 0 };
    let tx = if now[1] != prev[1] { POLLOUT } else { 0 };
    // Keep the complete readiness snapshot (including pending IN) for
    // a genuine edge. Only the already-delivered half-close is sticky.
    if ready & (!last | rx | tx) == 0 { 0 } else { ready & !(last & POLLRDHUP) }
}
