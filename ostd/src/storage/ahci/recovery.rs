//! AHCI Port Start/Stop, DMA Reprogramming, and Error Recovery (`ST=0 -> COMRESET -> ST=1`).

use core::sync::atomic::Ordering;

use crate::mm::VirtAddr;

use super::{
    AHCI_CMD_TIMEOUT_MS, AHCI_RECOVERIES, ATA_DEV_BUSY, ATA_DEV_DRQ, PORT_CMD_CR, PORT_CMD_FR,
    PORT_CMD_FRE, PORT_CMD_ST, PORT_REG_CLB, PORT_REG_CLBU, PORT_REG_CMD, PORT_REG_FB,
    PORT_REG_FBU, PORT_REG_IS, PORT_REG_SCTL, PORT_REG_SERR, PORT_REG_SSTS, PORT_REG_TFD,
};

pub(super) unsafe fn stop_port(port_mmio: VirtAddr) {
    let cmd_ptr = (port_mmio + PORT_REG_CMD as u64) as *mut u32;
    let mut cmd = core::ptr::read_volatile(cmd_ptr);
    cmd &= !(PORT_CMD_ST | PORT_CMD_FRE);
    core::ptr::write_volatile(cmd_ptr, cmd);

    let deadline = crate::time::tsc_deadline_ms(AHCI_CMD_TIMEOUT_MS);
    while !crate::time::tsc_expired(deadline) {
        let cur = core::ptr::read_volatile(cmd_ptr);
        if (cur & (PORT_CMD_CR | PORT_CMD_FR)) == 0 {
            break;
        }
        core::hint::spin_loop();
    }
}

pub(super) unsafe fn start_port(port_mmio: VirtAddr) {
    let cmd_ptr = (port_mmio + PORT_REG_CMD as u64) as *mut u32;
    let deadline = crate::time::tsc_deadline_ms(AHCI_CMD_TIMEOUT_MS);
    while !crate::time::tsc_expired(deadline) {
        let cur = core::ptr::read_volatile(cmd_ptr);
        if (cur & PORT_CMD_CR) == 0 {
            break;
        }
        core::hint::spin_loop();
    }

    let cur = core::ptr::read_volatile(cmd_ptr);
    core::ptr::write_volatile(cmd_ptr, cur | PORT_CMD_FRE);
    let cur2 = core::ptr::read_volatile(cmd_ptr);
    core::ptr::write_volatile(cmd_ptr, cur2 | PORT_CMD_ST);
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
    stop_port(port_mmio);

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

    // 5. Reprogram clean DMA structures and wait for BSY/DRQ clear before restarting ST=1.
    program_port_dma(port_mmio, frame_vaddr, frame_paddr);

    let ready_dl = crate::time::tsc_deadline_ms(AHCI_CMD_TIMEOUT_MS);
    while !crate::time::tsc_expired(ready_dl) {
        let tfd = core::ptr::read_volatile((port_mmio + PORT_REG_TFD as u64) as *const u32);
        if (tfd & (ATA_DEV_BUSY | ATA_DEV_DRQ)) == 0 {
            break;
        }
        core::hint::spin_loop();
    }

    start_port(port_mmio);
    Ok(())
}
