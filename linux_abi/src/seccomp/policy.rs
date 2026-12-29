#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU64, Ordering};

/// x32 and oversized numbers have no native dispatch entry. Never alias a low syscall.
pub fn syscall_nr(raw: u64) -> i32 {
    if raw < 0x4000_0000 { raw as i32 } else { -1 }
}

/// No scheduler lock under the filter lock. Starting tasks are visible before
/// inheritance. A child not yet scanned inherits under the same publication lock.
pub(super) fn stable_snapshot<S, G>(
    epoch: &AtomicU64, scan: impl Fn() -> S, lock: impl Fn() -> G,
) -> Result<(S, G), i64> {
    for _ in 0..32 {
        let before = epoch.load(Ordering::Acquire);
        let siblings = scan();
        let guard = lock();
        if before == epoch.load(Ordering::Acquire) { return Ok((siblings, guard)); }
    }
    Err(-11)
}

pub const CAP_SYS_ADMIN: u32 = 21;
pub const CAP_SYS_BOOT: u32 = 22;

pub(crate) fn host_scope(user_ns: bool, container_id: u32, root: &str) -> bool {
    !user_ns && container_id == 0 && root == "/"
}

/// A new user namespace inherits its bounding set. It cannot administer a UTS
/// namespace owned by its parent, even if the same capability bit is present.
pub(super) fn can_set_hostname(user_ns: u64, uts_owner: u64, effective: u64) -> bool {
    user_ns == uts_owner && effective & (1 << CAP_SYS_ADMIN) != 0
}
