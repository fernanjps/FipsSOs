#![forbid(unsafe_code)]
//! FIFO arbitration for COM1 records. No buffer allocation or IRQ masking.
use core::sync::atomic::{AtomicUsize, Ordering};

pub struct TxGate {
    next: AtomicUsize,
    serving: AtomicUsize,
}

pub struct Owner<'a>(&'a TxGate);

impl TxGate {
    pub const fn new() -> Self {
        Self { next: AtomicUsize::new(0), serving: AtomicUsize::new(0) }
    }

    // An IRQ must never queue behind the task it interrupted.
    pub fn try_acquire(&self) -> Option<Owner<'_>> {
        let n = self.serving.load(Ordering::Acquire);
        self.next.compare_exchange(n, n.wrapping_add(1), Ordering::Relaxed, Ordering::Relaxed)
            .ok().map(|_| Owner(self))
    }

    pub fn acquire(&self, mut progress: impl FnMut()) -> Owner<'_> {
        let ticket = self.next.fetch_add(1, Ordering::Relaxed);
        while self.serving.load(Ordering::Acquire) != ticket {
            progress();
            core::hint::spin_loop();
        }
        Owner(self)
    }
}

impl Drop for Owner<'_> {
    fn drop(&mut self) {
        self.0.serving.fetch_add(1, Ordering::Release);
    }
}
