use super::{AtomicU64, Ordering, E1000_MMIO_VIRT, REG_ICR, E1000_RX_PENDING, E1000_IRQ_EPOCH, E1000_MSI_IRQS};

/// Lock-free hardware MSI interrupt handler invoked on IDT vector `0x41`.
pub fn on_msi_irq() {
    let mmio = E1000_MMIO_VIRT.load(Ordering::Acquire);
    if mmio != 0 {
        // SAFETY: Reading `REG_ICR` clears asserted e1000e interrupt causes in MMIO.
        let icr = unsafe { core::ptr::read_volatile((mmio + REG_ICR as u64) as *const u32) };
        if (icr & ((1 << 7) | (1 << 6) | (1 << 4) | (1 << 0))) != 0 {
            E1000_RX_PENDING.store(true, Ordering::Release);
            crate::scheduler::bump_io_wake_epoch_irq_safe();
        }
    } else {
        E1000_RX_PENDING.store(true, Ordering::Release);
        crate::scheduler::bump_io_wake_epoch_irq_safe();
    }
    E1000_IRQ_EPOCH.fetch_add(1, Ordering::Release);
    E1000_MSI_IRQS.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn msi_irq_count() -> u64 {
    E1000_MSI_IRQS.load(Ordering::Relaxed)
}

#[inline]
pub fn irq_epoch() -> u64 {
    E1000_IRQ_EPOCH.load(Ordering::Acquire)
}

#[inline]
pub fn irq_epoch_ref() -> &'static AtomicU64 {
    &E1000_IRQ_EPOCH
}

#[inline]
pub fn has_rx_pending() -> bool {
    E1000_RX_PENDING.load(Ordering::Acquire)
}

#[inline]
pub fn take_rx_pending() -> bool {
    E1000_RX_PENDING.swap(false, Ordering::AcqRel)
}
