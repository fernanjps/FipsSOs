#![forbid(unsafe_code)]

pub const WNOHANG: u64 = 1;
pub const WEXITED: u64 = 4;
pub const WNOWAIT: u64 = 0x0100_0000;

/// Only exit reports are implemented. Never consume a zombie on a
/// stop/continue-only request. A process group is distinct from P_ALL.
pub fn selector(kind: u64, id: u64, options: u64, pgid: u64) -> Result<(i64, Option<u64>), i64> {
    if options & !(WNOHANG | 2 | WEXITED | 8 | WNOWAIT) != 0 || options & WEXITED == 0 {
        return Err(-22);
    }
    match kind {
        0 => Ok((-1, None)),
        1 if id != 0 && id <= i32::MAX as u64 => Ok((id as i64, None)),
        2 if id <= i32::MAX as u64 => Ok((-1, Some(if id == 0 { pgid } else { id }))),
        _ => Err(-22),
    }
}

pub fn siginfo(pid: u64, status: i32) -> [u8; 128] {
    let mut si = [0u8; 128];
    let signal = status & 0x7f;
    let (code, result): (i32, i32) = if signal == 0 {
        (1, (status >> 8) & 0xff)
    } else if status & 0x80 != 0 {
        (3, signal)
    } else {
        (2, signal)
    };
    si[0..4].copy_from_slice(&17i32.to_le_bytes());
    si[8..12].copy_from_slice(&code.to_le_bytes());
    si[16..20].copy_from_slice(&(pid as i32).to_le_bytes());
    si[24..28].copy_from_slice(&result.to_le_bytes());
    si
}
