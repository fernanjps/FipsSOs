use super::{Ordering, AHCI_ABAR_VIRT, AHCI_PORT_VIRT, AHCI_PORT_IDX, PORT_REG_IS, PORT_IS_TFES, REG_IS,
            AHCI_IRQ_EPOCH, AHCI_MSI_IRQS, AHCI_IRQ_WAKEUPS};

/// Lock-free hardware MSI interrupt handler invoked on IDT vector `0x42`.
pub fn on_msi_irq() {
    let abar = AHCI_ABAR_VIRT.load(Ordering::Acquire);
    let port_mmio = AHCI_PORT_VIRT.load(Ordering::Acquire);
    let port_idx = AHCI_PORT_IDX.load(Ordering::Acquire);
    if abar != 0 && port_mmio != 0 {
        // SAFETY: Clearing W1C interrupt status bits without touching TFES or AHCI_STATE lock.
        unsafe {
            let px_is = core::ptr::read_volatile((port_mmio + PORT_REG_IS as u64) as *const u32);
            core::ptr::write_volatile((port_mmio + PORT_REG_IS as u64) as *mut u32, px_is & !PORT_IS_TFES);
            core::ptr::write_volatile((abar + REG_IS as u64) as *mut u32, 1u32 << (port_idx as u32));
        }
    }
    AHCI_IRQ_EPOCH.fetch_add(1, Ordering::Release);
    AHCI_MSI_IRQS.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn msi_irq_count() -> u64 {
    AHCI_MSI_IRQS.load(Ordering::Relaxed)
}

#[inline]
pub fn irq_wakeup_count() -> u64 {
    AHCI_IRQ_WAKEUPS.load(Ordering::Relaxed)
}
