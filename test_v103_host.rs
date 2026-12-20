#![forbid(unsafe_code)]

extern crate alloc;
extern crate self as ostd;
mod scheduler {
    use core::sync::atomic::{AtomicUsize, Ordering};
    pub static ONLINE: AtomicUsize = AtomicUsize::new(1);
    pub fn online_cpu_count() -> usize { ONLINE.load(Ordering::Acquire) }
}
#[path = "linux_abi/src/vfs/cpu_range.rs"]
mod cpu_range;

#[test]
fn cpu_list_changes_after_ap_startup() {
    for (n, expected) in [(1, "0\n"), (4, "0-3\n"), (16, "0-15\n")] {
        scheduler::ONLINE.store(n, core::sync::atomic::Ordering::Release);
        assert_eq!(cpu_range::online_list(), expected);
    }
}
