//! AHCI Port Start/Stop, DMA Reprogramming, and Error Recovery (`ST=0 -> COMRESET -> ST=1`).

use core::sync::atomic::Ordering;

use crate::mm::VirtAddr;

use super::{
    AHCI_CMD_TIMEOUT_MS, AHCI_RECOVERIES, ATA_DEV_BUSY, ATA_DEV_DRQ, PORT_CMD_CR, PORT_CMD_FR,
    PORT_CMD_FRE, PORT_CMD_ST, PORT_REG_CLB, PORT_REG_CLBU, PORT_REG_CMD, PORT_REG_FB,
    PORT_REG_FBU, PORT_REG_IS, PORT_REG_SCTL, PORT_REG_SERR, PORT_REG_SSTS, PORT_REG_TFD,
};

pub(super) unsafe fn stop_port(port_mmio: VirtAddr) -> Result<(), &'static str> {
    let ptr = (port_mmio + PORT_REG_CMD as u64) as *mut u32;
    for (enable, running) in [(PORT_CMD_ST, PORT_CMD_CR), (PORT_CMD_FRE, PORT_CMD_FR)] {
        core::ptr::write_volatile(ptr, core::ptr::read_volatile(ptr) & !enable);
        let deadline = crate::time::tsc_deadline_ms(AHCI_CMD_TIMEOUT_MS);
        while core::ptr::read_volatile(ptr) & running != 0 {
            if crate::time::tsc_expired(deadline) {
                return Err("AHCI: motor DMA activo tras parada");
            }
            core::hint::spin_loop();
        }
    }
    Ok(())
}

// Caller owns a stopped port with valid CLB and FB.
pub(super) unsafe fn enable_fis(port_mmio: VirtAddr) {
    let ptr = (port_mmio + PORT_REG_CMD as u64) as *mut u32;
    core::ptr::write_volatile(ptr, core::ptr::read_volatile(ptr) | PORT_CMD_FRE);
}

pub(super) unsafe fn start_port(port_mmio: VirtAddr) {
    enable_fis(port_mmio);
    let ptr = (port_mmio + PORT_REG_CMD as u64) as *mut u32;
    core::ptr::write_volatile(ptr, core::ptr::read_volatile(ptr) | PORT_CMD_ST);
}

pub(super) unsafe fn program_port_dma(port_mmio: VirtAddr, frame_vaddr: VirtAddr, frame_paddr: u64) {
    let fis_paddr = frame_paddr + 1024;
    core::ptr::write_bytes(frame_vaddr as *mut u8, 0, 4096);
    core::ptr::write_volatile((port_mmio + PORT_REG_CLB as u64) as *mut u32, frame_paddr as u32);
    core::ptr::write_volatile((port_mmio + PORT_REG_CLBU as u64) as *mut u32, (frame_paddr >> 32) as u32);
    core::ptr::write_volatile((port_mmio + PORT_REG_FB as u64) as *mut u32, fis_paddr as u32);
    core::ptr::write_volatile((port_mmio + PORT_REG_FBU as u64) as *mut u32, (fis_paddr >> 32) as u32);
    core::ptr::write_volatile((port_mmio + PORT_REG_SERR as u64) as *mut u32, 0xFFFF_FFFF);
    core::ptr::write_volatile((port_mmio + PORT_REG_IS as u64) as *mut u32, 0xFFFF_FFFF);
}

/// Recovers a wedged or faulted AHCI port (`PxIS.TFES` / timeout / stuck `PxCI`) using
/// the SATA AHCI specification sequence: `ST=0 -> COMRESET -> wait DET=3 -> ST=1`.
pub(super) unsafe fn recover_port(
    port_mmio: VirtAddr,
    frame_vaddr: VirtAddr,
    frame_paddr: u64,
) -> Result<(), &'static str> {
    AHCI_RECOVERIES.fetch_add(1, Ordering::Relaxed);

    // 1. Stop command engine (ST=0, FRE=0) and wait for CR/FR clear.
    super::AHCI_READY.store(false, Ordering::Release);
    stop_port(port_mmio)?;
    program_port_dma(port_mmio, frame_vaddr, frame_paddr);
    // Receive the D2H register FIS following COMRESET before checking BSY.
    enable_fis(port_mmio);

    // 2. Clear pending error and interrupt status.
    core::ptr::write_volatile((port_mmio + PORT_REG_SERR as u64) as *mut u32, 0xFFFF_FFFF);
    core::ptr::write_volatile((port_mmio + PORT_REG_IS as u64) as *mut u32, 0xFFFF_FFFF);

    // 3. Issue COMRESET via PxSCTL.DET = 1 for >= 2 ms, then clear DET = 0.
    let sctl_ptr = (port_mmio + PORT_REG_SCTL as u64) as *mut u32;
    let sctl = core::ptr::read_volatile(sctl_ptr);
    core::ptr::write_volatile(sctl_ptr, (sctl & !0x0F) | 0x01);
    let comreset_dl = crate::time::tsc_deadline_ms(2);
    while !crate::time::tsc_expired(comreset_dl) {
        core::hint::spin_loop();
    }
    core::ptr::write_volatile(sctl_ptr, sctl & !0x0F);

    // 4. Wait for SATA PHY link re-establishment (PxSSTS.DET == 3).
    let link_dl = crate::time::tsc_deadline_ms(AHCI_CMD_TIMEOUT_MS);
    let mut linked = false;
    while !crate::time::tsc_expired(link_dl) {
        let ssts = core::ptr::read_volatile((port_mmio + PORT_REG_SSTS as u64) as *const u32);
        if (ssts & 0x0F) == 3 {
            linked = true;
            break;
        }
        core::hint::spin_loop();
    }
    if !linked {
        return Err("SATA AHCI: Fallo en COMRESET (sin enlace PHY)");
    }

    // 5. Only resume commands once the device is ready.

    let ready_dl = crate::time::tsc_deadline_ms(AHCI_CMD_TIMEOUT_MS);
    while !crate::time::tsc_expired(ready_dl) {
        let tfd = core::ptr::read_volatile((port_mmio + PORT_REG_TFD as u64) as *const u32);
        if (tfd & (ATA_DEV_BUSY | ATA_DEV_DRQ)) == 0 {
            start_port(port_mmio);
            super::AHCI_READY.store(true, Ordering::Release);
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err("AHCI: dispositivo ocupado tras COMRESET")
}
