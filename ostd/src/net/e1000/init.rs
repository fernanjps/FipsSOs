//! Intel 82540EM / 82574L (`e1000` / `e1000e`) PCIe & DMA Initialization (`ostd::net::e1000::init`).

use super::{
    is_valid_unicast_mac, E1000Controller, E1000RxDesc, E1000TxDesc, CTRL_ILOS, CTRL_LRST,
    CTRL_PHY_RST, CTRL_RST, CTRL_SLU, CTRL_VME, DESC_STATUS_DD, E1000_MMIO_SIZE, E1000_MMIO_VIRT,
    PKT_BUF_SIZE, RAH_AV, RCTL_BAM, RCTL_EN, RCTL_SECRC, REG_CTRL, REG_EERD, REG_ICR, REG_IMC,
    REG_IMS, REG_MTA_BASE, REG_RAH0, REG_RAL0, REG_RCTL, REG_RDBAH, REG_RDBAL, REG_RDH, REG_RDLEN,
    REG_RDT, REG_STATUS, REG_TCTL, REG_TDBAH, REG_TDBAL, REG_TDH, REG_TDLEN, REG_TDT, REG_TIPG,
    REG_TXDCTL, RX_RING_LEN, TCTL_COLD_SHIFT, TCTL_CT_SHIFT, TCTL_EN, TCTL_PSP,
    TX_RING_LEN,
};
use crate::bus::pcie::{enable_bus_master, enable_mmio_space, probe_e1000_nic};
use crate::mm::frame::allocate_frame;
use crate::mm::{map_kernel_mmio, phys_to_virt};
use core::sync::atomic::Ordering;

#[inline]
pub(super) fn is_e1000e_device(device_id: u16) -> bool {
    matches!(
        device_id,
        0x10d3 | 0x10ea | 0x153a | 0x1502 | 0x1503 | 0x15b7 | 0x15b8 | 0x10f5 | 0x10bd | 0x10de
    )
}

impl E1000Controller {
    /// Probes PCIe (`0x8086`), verifies Bus Master + Memory Space, resets controller,
    /// detects MAC, allocates DMA rings (`64` RX / `32` TX), and enables MSI `0x41`.
    pub fn init_hardware(&mut self) {
        let Some((dev, bar0_phys, _pre_cmd)) = probe_e1000_nic() else {
            crate::early_println!(
                "[ostd::net::e1000] No se detecto controlador PCIe Intel e1000/e1000e en el bus."
            );
            return;
        };

        // Enable MMIO Space while keeping Bus Master DMA off until CTRL.RST completes (`L0-23`).
        let mmio_cmd = enable_mmio_space(dev);
        if (mmio_cmd & 0x06) != 2 {
            crate::early_println!(
                "[ostd::net::e1000] PCI CMD={:#06x} sin MemorySpace habilitado.",
                mmio_cmd
            );
            return;
        }

        let mmio_virt = map_kernel_mmio(bar0_phys, E1000_MMIO_SIZE);
        self.pci_dev = Some(dev);
        self.pci_cmd = mmio_cmd;
        self.mmio_phys = bar0_phys;
        self.mmio_virt = mmio_virt;

        // 1. Read MAC address before reset (RAL0/RAH0 or EEPROM)
        let mut mac = self.detect_mac_address(dev.device_id);

        // 2. Clean controller reset: mask IRQs, disable RX/TX, assert CTRL.RST, wait auto-clear
        self.write_reg(REG_IMC, 0xFFFF_FFFF);
        self.write_reg(REG_RCTL, 0);
        self.write_reg(REG_TCTL, 0);
        let _ = self.read_reg(REG_STATUS); // Flush posted writes before reset.
        let ctrl_before = self.read_reg(REG_CTRL);
        self.write_reg(REG_CTRL, ctrl_before | CTRL_RST);
        let rst_dl = crate::time::tsc_deadline_ms(50);
        while !crate::time::tsc_expired(rst_dl) {
            if (self.read_reg(REG_CTRL) & CTRL_RST) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        if self.read_reg(REG_CTRL) & CTRL_RST != 0 {
            crate::early_println!("[ostd::net::e1000] Timeout esperando CTRL.RST.");
            return;
        }
        let settle_dl = crate::time::tsc_deadline_ms(5);
        while !crate::time::tsc_expired(settle_dl) {
            core::hint::spin_loop();
        }
        self.write_reg(REG_IMC, 0xFFFF_FFFF);
        let _ = self.read_reg(REG_ICR);

        // Enable Bus Master DMA strictly after CTRL.RST has quiesced any firmware DMA.
        let pci_cmd = enable_bus_master(dev);
        if (pci_cmd & 0x06) != 0x06 {
            crate::early_println!(
                "[ostd::net::e1000] PCI CMD={:#06x} sin BusMaster habilitado tras reset.",
                pci_cmd
            );
            return;
        }
        self.pci_cmd = pci_cmd;

        // Retry MAC detection after reset if pre-reset read fell back to default
        if mac == [0x52, 0x54, 0x00, 0x12, 0x34, 0x56] {
            mac = self.detect_mac_address(dev.device_id);
        }
        self.mac = mac;

        // 3. Configure CTRL: Set Link Up, clear LRST / PHY_RST / VME / ILOS
        let ctrl = (self.read_reg(REG_CTRL) | CTRL_SLU)
            & !(CTRL_LRST | CTRL_PHY_RST | CTRL_VME | CTRL_ILOS);
        self.write_reg(REG_CTRL, ctrl);
        let _ = self.read_reg(REG_STATUS); // Flush SLU; STATUS.LU can settle asynchronously.

        // 4. Clear Multicast Table Array (`0x5200..0x5400`) and program `RAL0`/`RAH0` (`AV = 1`)
        for i in 0..128usize {
            self.write_reg(REG_MTA_BASE + i * 4, 0);
        }
        let ral0 = (self.mac[0] as u32)
            | ((self.mac[1] as u32) << 8)
            | ((self.mac[2] as u32) << 16)
            | ((self.mac[3] as u32) << 24);
        let rah0 = (self.mac[4] as u32) | ((self.mac[5] as u32) << 8) | RAH_AV;
        self.write_reg(REG_RAL0, ral0);
        self.write_reg(REG_RAH0, rah0);

        // 5. Allocate physical 4 KiB frames for `RxDesc` (128*16=2048 B) & `TxDesc` (32*16=512 B) rings + 2 KiB buffers
        let rx_ring_paddr = allocate_frame().expect("Sin frames fisicos para anillo DMA RxDesc e1000");
        let tx_ring_paddr = allocate_frame().expect("Sin frames fisicos para anillo DMA TxDesc e1000");
        self.rx_ring_phys = rx_ring_paddr;
        self.rx_ring_virt = phys_to_virt(rx_ring_paddr);
        self.tx_ring_phys = tx_ring_paddr;
        self.tx_ring_virt = phys_to_virt(tx_ring_paddr);

        for pair in 0..(RX_RING_LEN / 2) {
            let frame_rx = allocate_frame().expect("Sin frames fisicos para buffers RX DMA e1000");
            for sub in 0..2usize {
                let idx = pair * 2 + sub;
                let off = (sub * PKT_BUF_SIZE) as u64;
                self.rx_buf_phys[idx] = frame_rx + off;
                self.rx_buf_virt[idx] = phys_to_virt(frame_rx + off);
            }
        }
        for pair in 0..(TX_RING_LEN / 2) {
            let frame_tx = allocate_frame().expect("Sin frames fisicos para buffers TX DMA e1000");
            for sub in 0..2usize {
                let idx = pair * 2 + sub;
                let off = (sub * PKT_BUF_SIZE) as u64;
                self.tx_buf_phys[idx] = frame_tx + off;
                self.tx_buf_virt[idx] = phys_to_virt(frame_tx + off);
            }
        }

        // 6. Populate `RxDesc` ring (`0x2800`) and enable hardware Receiver (`RCTL`) without promiscuous flood
        let rx_descs = self.rx_ring_virt as *mut E1000RxDesc;
        for i in 0..RX_RING_LEN {
            let desc = E1000RxDesc {
                buffer_addr: self.rx_buf_phys[i],
                length: 0,
                checksum: 0,
                status: 0,
                errors: 0,
                special: 0,
            };
            // SAFETY: `rx_descs` points to a dedicated 4 KiB physical frame mapped in HHDM.
            unsafe {
                core::ptr::write_volatile(rx_descs.add(i), desc);
            }
        }
        self.rx_tail = RX_RING_LEN - 1;
        self.write_reg(REG_RDBAL, (self.rx_ring_phys & 0xFFFF_FFFF) as u32);
        self.write_reg(REG_RDBAH, (self.rx_ring_phys >> 32) as u32);
        self.write_reg(REG_RDLEN, (RX_RING_LEN * core::mem::size_of::<E1000RxDesc>()) as u32);
        self.write_reg(REG_RDH, 0);
        self.write_reg(REG_RDT, self.rx_tail as u32);
        self.write_reg(REG_RCTL, RCTL_EN | RCTL_BAM | RCTL_SECRC);

        // 7. Populate `TxDesc` ring (`0x3800`) and enable hardware Transmitter (`TCTL`)
        let tx_descs = self.tx_ring_virt as *mut E1000TxDesc;
        for i in 0..TX_RING_LEN {
            let desc = E1000TxDesc {
                buffer_addr: self.tx_buf_phys[i],
                length: 0,
                cso: 0,
                cmd: 0,
                status: DESC_STATUS_DD,
                css: 0,
                special: 0,
            };
            // SAFETY: `tx_descs` points to a dedicated 4 KiB physical frame mapped in HHDM.
            unsafe {
                core::ptr::write_volatile(tx_descs.add(i), desc);
            }
        }
        self.tx_tail = 0;
        self.write_reg(REG_TDBAL, (self.tx_ring_phys & 0xFFFF_FFFF) as u32);
        self.write_reg(REG_TDBAH, (self.tx_ring_phys >> 32) as u32);
        self.write_reg(REG_TDLEN, (TX_RING_LEN * core::mem::size_of::<E1000TxDesc>()) as u32);
        self.write_reg(REG_TDH, 0);
        self.write_reg(REG_TDT, 0);
        self.write_reg(REG_TIPG, 0x0060_200A);
        if is_e1000e_device(dev.device_id) {
            self.write_reg(REG_TXDCTL, 0x0101_0000);
        }
        self.write_reg(
            REG_TCTL,
            TCTL_EN | TCTL_PSP | (0x0F << TCTL_CT_SHIFT) | (0x40 << TCTL_COLD_SHIFT),
        );

        self.present = true;
        E1000_MMIO_VIRT.store(mmio_virt, Ordering::Release);

        #[cfg(target_arch = "x86_64")]
        let dest_apic = crate::arch::x86_64::ioapic::bsp_apic_id();
        #[cfg(not(target_arch = "x86_64"))]
        let dest_apic = 0u8;
        if crate::bus::msi::enable_msi_or_msix(dev, 0x41, dest_apic, false, self.driver_name()).is_some() {
            let _ = self.read_reg(REG_ICR);
            self.write_reg(REG_IMS, (1 << 0) | (1 << 2) | (1 << 7)); // TXDW | LSC | RXT0
        }

        crate::early_println!(
            "[ostd::net::e1000] NIC PCIe {:02x}:{:02x}.{} ({:#06x}:{:#06x}, CMD={:#06x}) BAR0={:#x} -> MMIO={:#x} | MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} | Link={} | DMA RX={:#x}({}) TX={:#x}({})",
            dev.bus, dev.device, dev.function, dev.vendor_id, dev.device_id, pci_cmd,
            bar0_phys, mmio_virt,
            self.mac[0], self.mac[1], self.mac[2], self.mac[3], self.mac[4], self.mac[5],
            if self.link_up() { "UP" } else { "DOWN (inicial)" },
            self.rx_ring_phys, RX_RING_LEN, self.tx_ring_phys, TX_RING_LEN
        );
        crate::fb_println!(
            "[ostd::net::e1000] NIC {:02x}:{:02x}.{} ({:#06x}:{:#06x}) MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} Link={}",
            dev.bus, dev.device, dev.function, dev.vendor_id, dev.device_id,
            self.mac[0], self.mac[1], self.mac[2], self.mac[3], self.mac[4], self.mac[5],
            if self.link_up() { "UP" } else { "DOWN (inicial)" }
        );
    }

    fn detect_mac_address(&self, device_id: u16) -> [u8; 6] {
        let ral0 = self.read_reg(REG_RAL0);
        let rah0 = self.read_reg(REG_RAH0);
        let from_ral = [
            (ral0 & 0xFF) as u8,
            ((ral0 >> 8) & 0xFF) as u8,
            ((ral0 >> 16) & 0xFF) as u8,
            ((ral0 >> 24) & 0xFF) as u8,
            (rah0 & 0xFF) as u8,
            ((rah0 >> 8) & 0xFF) as u8,
        ];
        if is_valid_unicast_mac(&from_ral) {
            return from_ral;
        }

        if let (Some(w0), Some(w1), Some(w2)) = (
            self.read_eeprom_word(0, device_id),
            self.read_eeprom_word(1, device_id),
            self.read_eeprom_word(2, device_id),
        ) {
            let from_eep = [
                (w0 & 0xFF) as u8,
                (w0 >> 8) as u8,
                (w1 & 0xFF) as u8,
                (w1 >> 8) as u8,
                (w2 & 0xFF) as u8,
                (w2 >> 8) as u8,
            ];
            if is_valid_unicast_mac(&from_eep) {
                return from_eep;
            }
        }

        [0x52, 0x54, 0x00, 0x12, 0x34, 0x56]
    }

    fn read_eeprom_word(&self, word_addr: u8, device_id: u16) -> Option<u16> {
        let (cmd, done_mask) = if is_e1000e_device(device_id) {
            (((word_addr as u32) << 2) | 1, 1u32 << 1)
        } else {
            (((word_addr as u32) << 8) | 1, 1u32 << 4)
        };
        self.write_reg(REG_EERD, cmd);
        let eep_dl = crate::time::tsc_deadline_ms(20);
        while !crate::time::tsc_expired(eep_dl) {
            let val = self.read_reg(REG_EERD);
            if (val & done_mask) != 0 {
                return Some(((val >> 16) & 0xFFFF) as u16);
            }
            core::hint::spin_loop();
        }
        None
    }
}
