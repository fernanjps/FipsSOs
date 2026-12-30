#![forbid(unsafe_code)]
//! A zombie leader has no wait status visible to its parent until group exit.
use core::sync::atomic::{AtomicU64, Ordering};

static CHILD_EPOCH: AtomicU64 = AtomicU64::new(0);

pub fn child_exit_epoch() -> u64 {
    CHILD_EPOCH.load(Ordering::Acquire)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Publication {
    Pending,
    Closing { discard: bool },
    Waitable,
    Discard,
}

impl Publication {
    /// Freeze the disposition at the last exit, before unlocked FD teardown.
    pub fn begin_close(&mut self, workers: bool, auto_reap: impl FnOnce() -> bool) -> bool {
        if workers || *self != Self::Pending {
            return false;
        }
        *self = Self::Closing { discard: auto_reap() };
        true
    }

    /// Only the CPU completing teardown may wake waiters and send SIGCHLD.
    pub fn publish(&mut self) -> bool {
        let Self::Closing { discard } = *self else { return false; };
        *self = if discard { Self::Discard } else { Self::Waitable };
        CHILD_EPOCH.fetch_add(1, Ordering::Release);
        true
    }
}
