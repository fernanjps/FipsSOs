//! AHCI Controller Discovery, BIOS/OS Handoff (`BOHC`), `CAP.S64A` DMA Allocation,
//! and Multi-Port SATA Enumeration (`ostd::storage::ahci::init`).

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::bus::pcie::{enable_bus_master, enable_mmio_space, probe_ahci_controller};
use crate::mm::dma::{DmaBuffer, VmFrame};
use crate::mm::{map_kernel_mmio, VirtAddr};

use super::cmd::identify_ata_device;
use super::recovery::{enable_fis, program_port_dma, start_port, stop_port};
use super::{
    AhciDriverState, AhciPortSummary, AHCI_ABAR_VIRT, AHCI_DMA_BUF_SIZE, AHCI_MMIO_SIZE,
    AHCI_PORT_IDX, AHCI_PORT_VIRT, AHCI_READY, AHCI_SIG_ATA, AHCI_SIG_ATAPI, AHCI_STATE,
    BOHC_BB, BOHC_BOS, BOHC_OOS, CAP2_BOH, CAP_S64A, GHC_AE, GHC_IE, PORT_REG_IE, PORT_REG_IS,
    PORT_REG_SERR, PORT_REG_SIG, PORT_REG_SSTS, REG_BOHC, REG_CAP, REG_CAP2, REG_GHC, REG_IS,
    REG_PI,
};

/// Performs the AHCI 1.3+ BIOS/OS Handoff protocol when `CAP2.BOH` is advertised.
unsafe fn perform_bios_handoff(abar_mmio: VirtAddr) -> Option<bool> {
    let cap2 = core::ptr::read_volatile((abar_mmio + REG_CAP2 as u64) as *const u32);
    if (cap2 & CAP2_BOH) == 0 {
        return Some(false);
    }
    let bohc_ptr = (abar_mmio + REG_BOHC as u64) as *mut u32;
    let bohc = core::ptr::read_volatile(bohc_ptr);
    core::ptr::write_volatile(bohc_ptr, bohc | BOHC_OOS);

    let deadline = crate::time::tsc_deadline_ms(2_025);
    while !crate::time::tsc_expired(deadline) {
        let cur = core::ptr::read_volatile(bohc_ptr);
        if cur & (BOHC_BOS | BOHC_BB | BOHC_OOS) == BOHC_OOS {
            return Some(true);
        }
        core::hint::spin_loop();
    }
    None
}

/// Probes and initializes the Intel ICH9 / standard PCIe SATA AHCI controller.
pub fn init() {
    let Some((dev, bar5_phys, _pre_cmd)) = probe_ahci_controller() else {
        crate::early_println!("[ostd::storage::ahci] No se detecto controladora SATA AHCI en el bus PCIe.");
        crate::fb_println!("[ostd::storage::ahci] No se detecto controladora SATA AHCI en el bus PCIe.");
        return;
    };

    // Enable MMIO Space while keeping Bus Master off until BOHC handoff and ports are stopped.
    if enable_mmio_space(dev) & 6 != 2 { return; }
    let abar_mmio = map_kernel_mmio(bar5_phys, AHCI_MMIO_SIZE);

    // SAFETY: Accessing mapped ABAR MMIO registers in Ring 0.
    unsafe {
        // 1. Perform BIOS/OS Handoff (BOHC) if supported before touching GHC/ports.
        let Some(bohc_done) = perform_bios_handoff(abar_mmio) else {
            crate::early_println!("[AHCI] Timeout BOHC");
            return;
        };

        // 2. Enable AHCI mode in GHC and inspect CAP.S64A + PI.
        let ghc_ptr = (abar_mmio + REG_GHC as u64) as *mut u32;
        core::ptr::write_volatile(ghc_ptr, GHC_AE);
        core::ptr::write_volatile(ghc_ptr, GHC_AE | 1); // GHC.HR
        let deadline = crate::time::tsc_deadline_ms(1_000);
        while core::ptr::read_volatile(ghc_ptr) & 1 != 0 {
            if crate::time::tsc_expired(deadline) { return; }
            core::hint::spin_loop();
        }
        core::ptr::write_volatile(ghc_ptr, GHC_AE);

        let cap = core::ptr::read_volatile((abar_mmio + REG_CAP as u64) as *const u32);
        let s64a = (cap & CAP_S64A) != 0;
        let dma_limit = if s64a { u64::MAX } else { 0x1_0000_0000u64 };

        let pi = core::ptr::read_volatile((abar_mmio + REG_PI as u64) as *const u32);

        // Stop any residual firmware DMA on all implemented ports before enabling PCIe Bus Master.
        for p in 0..32u8 {
            if (pi & (1u32 << p)) != 0 {
                let port_mmio = abar_mmio + 0x100 + (p as u64) * 0x80;
                if stop_port(port_mmio).is_err() { return; }
            }
        }
        let pci_cmd = enable_bus_master(dev);
        if pci_cmd & 6 != 6 { return; }

        let Ok(dma_structs_frame) = VmFrame::allocate_below(dma_limit) else {
            crate::early_println!("[ostd::storage::ahci] Sin memoria DMA compatible (S64A={}).", s64a as u8);
            return;
        };
        let Ok(bounce_buffer) = DmaBuffer::allocate_below(AHCI_DMA_BUF_SIZE, dma_limit, 1) else {
            crate::early_println!("[ostd::storage::ahci] Sin buffer DMA de 16 KiB (S64A={}).", s64a as u8);
            return;
        };
        let frame_paddr = dma_structs_frame.paddr();
        let frame_vaddr = dma_structs_frame.vaddr();

        // 3. Enumerate ALL implemented SATA ports (no premature break on first disk).
        let mut discovered: Vec<AhciPortSummary> = Vec::new();
        for p in 0..32u8 {
            if (pi & (1u32 << p)) == 0 {
                continue;
            }
            let port_mmio = abar_mmio + 0x100 + (p as u64) * 0x80;
            let ssts = core::ptr::read_volatile((port_mmio + PORT_REG_SSTS as u64) as *const u32);
            let det = ssts & 0x0F;
            let ipm = (ssts >> 8) & 0x0F;
            if det != 3 || ipm != 1 { continue; }

            // GHC.HR invalidates PxSIG. Enable reception into our own FB
            // before sampling the first device-to-host register FIS.
            program_port_dma(port_mmio, frame_vaddr, frame_paddr);
            enable_fis(port_mmio);
            let sig_ptr = (port_mmio + PORT_REG_SIG as u64) as *const u32;
            let deadline = crate::time::tsc_deadline_ms(500);
            let sig = loop {
                let value = core::ptr::read_volatile(sig_ptr);
                if (value != u32::MAX && value != 0) || crate::time::tsc_expired(deadline) {
                    break value;
                }
                core::hint::spin_loop();
            };
            if sig != AHCI_SIG_ATA {
                if stop_port(port_mmio).is_err() {
                    *super::STALLED_DMA.lock() = Some((dma_structs_frame, bounce_buffer));
                    return;
                }
                let kind = if sig == AHCI_SIG_ATAPI { "SATAPI" } else { "sin firma ATA" };
                crate::early_println!("[ostd::storage::ahci] Puerto {} {} (SIG={:#x}), omitido.", p, kind, sig);
                continue;
            }
            start_port(port_mmio);

            match identify_ata_device(port_mmio, frame_vaddr, frame_paddr, &bounce_buffer) {
                Ok(sectors) => {
                    discovered.push(AhciPortSummary {
                        port_idx: p,
                        total_sectors: sectors,
                        ssts,
                        sig,
                    });
                }
                Err(err) => {
                    crate::early_println!(
                        "[ostd::storage::ahci] Puerto {} fallo IDENTIFY ({}), omitido.",
                        p, err
                    );
                }
            }
            // Stop candidate port cleanly before probing subsequent ports with the shared CLB/FB.
            if stop_port(port_mmio).is_err() {
                // Hardware may still own both allocations. Keep them pinned.
                *super::STALLED_DMA.lock() = Some((dma_structs_frame, bounce_buffer));
                crate::early_println!("[AHCI] Timeout al detener DMA en P{}", p);
                return;
            }
        }

        let Some(primary) = discovered.first().copied() else {
            crate::early_println!(
                "[ostd::storage::ahci] AHCI {:02x}:{:02x}.{} activo pero ningun puerto SATA tiene disco valido (PI={:#x}).",
                dev.bus, dev.device, dev.function, pi
            );
            crate::fb_println!("[ostd::storage::ahci] AHCI activo (PI={:#x}, sin disco SATA).", pi);
            return;
        };

        // 4. Arm the selected primary port with exclusive ownership of the DMA structs frame.
        let active_port = primary.port_idx;
        let port_mmio = abar_mmio + 0x100 + (active_port as u64) * 0x80;
        let total_sectors = primary.total_sectors;
        program_port_dma(port_mmio, frame_vaddr, frame_paddr);
        start_port(port_mmio);

        let mib = (total_sectors.saturating_mul(512)) / (1024 * 1024);
        crate::early_println!(
            "[ostd::storage::ahci] SATA AHCI {:02x}:{:02x}.{} (Vendor={:#06x} Device={:#06x}, CMD={:#06x}) S64A={} BOHC={} Discos={} | Primario P{} ({} sect / {} MiB) | DMA CmdList={:#x} Buf={:#x}",
            dev.bus, dev.device, dev.function, dev.vendor_id, dev.device_id, pci_cmd,
            s64a as u8, bohc_done as u8, discovered.len(), active_port, total_sectors, mib,
            frame_paddr, bounce_buffer.paddr()
        );
        for extra in discovered.iter().skip(1) {
            crate::early_println!(
                "[ostd::storage::ahci] Puerto SATA adicional detectado: P{} ({} sect / {} MiB)",
                extra.port_idx, extra.total_sectors, extra.total_sectors.saturating_mul(512) / (1024 * 1024)
            );
        }
        crate::fb_println!(
            "[ostd::storage::ahci] SATA AHCI (Port {}, {} disk) {} MiB ({} sect) | S64A={} | Link=UP",
            active_port, discovered.len(), mib, total_sectors, s64a as u8
        );

        AHCI_ABAR_VIRT.store(abar_mmio, Ordering::Release);
        AHCI_PORT_VIRT.store(port_mmio, Ordering::Release);
        AHCI_PORT_IDX.store(active_port as u64, Ordering::Release);

        #[cfg(target_arch = "x86_64")]
        let dest_apic = crate::arch::x86_64::ioapic::bsp_apic_id();
        #[cfg(not(target_arch = "x86_64"))]
        let dest_apic = 0u8;
        if crate::bus::msi::enable_msi_or_msix(dev, 0x42, dest_apic, false, "ahci-sata").is_some() {
            core::ptr::write_volatile((port_mmio + PORT_REG_SERR as u64) as *mut u32, 0xFFFF_FFFF);
            core::ptr::write_volatile((port_mmio + PORT_REG_IS as u64) as *mut u32, 0xFFFF_FFFF);
            core::ptr::write_volatile((abar_mmio + REG_IS as u64) as *mut u32, 1u32 << active_port);
            core::ptr::write_volatile((port_mmio + PORT_REG_IE as u64) as *mut u32, 0x0000_002F);
            let cur_ghc = core::ptr::read_volatile((abar_mmio + REG_GHC as u64) as *const u32);
            core::ptr::write_volatile((abar_mmio + REG_GHC as u64) as *mut u32, cur_ghc | GHC_AE | GHC_IE);
        }

        *AHCI_STATE.lock() = Some(AhciDriverState {
            pci_dev: dev,
            pci_cmd,
            bar5_phys,
            abar_mmio,
            s64a,
            active_port,
            port_mmio,
            total_sectors,
            discovered_ports: discovered,
            dma_structs_frame,
            bounce_buffer,
        });

        AHCI_READY.store(true, Ordering::Release);
    }
}
