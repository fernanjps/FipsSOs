//! PCIe MSI (Capability `0x05`) and MSI-X (Capability `0x11`) Hardware Engine (`ostd::bus::msi`).

use alloc::vec::Vec;

use super::ecam::{cfg_read_u16, cfg_read_u32, cfg_read_u8, cfg_write_u16, cfg_write_u32, read_mmio_bar};
use super::pcie::PciDevice;
use crate::sync::SpinLock;

const PCI_CAP_ID_MSI: u8 = 0x05;
const PCI_CAP_ID_MSIX: u8 = 0x11;

const PCI_STATUS_CAP_LIST: u16 = 1 << 4;
const PCI_CMD_INTX_DISABLE: u16 = 1 << 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsiMode {
    Msi,
    MsiX,
}

#[derive(Clone, Copy, Debug)]
pub struct MsiBinding {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub vector: u8,
    pub dest_apic_id: u8,
    pub mode: MsiMode,
    pub label: &'static str,
}

const MAX_BINDINGS: usize = 8;
static MSI_BINDINGS: SpinLock<[Option<MsiBinding>; MAX_BINDINGS]> = SpinLock::new([None; MAX_BINDINGS]);

fn record_binding(binding: MsiBinding) {
    let mut table = MSI_BINDINGS.lock();
    for slot in table.iter_mut() {
        if let Some(existing) = slot {
            if existing.bus == binding.bus
                && existing.device == binding.device
                && existing.function == binding.function
            {
                *slot = Some(binding);
                return;
            }
        }
    }
    for slot in table.iter_mut() {
        if slot.is_none() {
            *slot = Some(binding);
            return;
        }
    }
}

pub fn active_bindings() -> Vec<MsiBinding> {
    let table = MSI_BINDINGS.lock();
    let mut out = Vec::new();
    for slot in table.iter() {
        if let Some(b) = *slot {
            out.push(b);
        }
    }
    out
}

fn find_msi_caps(bus: u8, dev: u8, func: u8) -> (Option<u16>, Option<u16>) {
    let status = cfg_read_u16(bus, dev, func, 0x06);
    if (status & PCI_STATUS_CAP_LIST) == 0 {
        return (None, None);
    }
    let mut msi_cap = None;
    let mut msix_cap = None;
    let mut ptr = (cfg_read_u8(bus, dev, func, 0x34) & 0xFC) as u16;
    for _ in 0..48 {
        if ptr < 0x40 {
            break;
        }
        let id = cfg_read_u8(bus, dev, func, ptr);
        let next = (cfg_read_u8(bus, dev, func, ptr + 1) & 0xFC) as u16;
        if id == PCI_CAP_ID_MSI && msi_cap.is_none() {
            msi_cap = Some(ptr);
        } else if id == PCI_CAP_ID_MSIX && msix_cap.is_none() {
            msix_cap = Some(ptr);
        }
        if next == 0 || next == ptr {
            break;
        }
        ptr = next;
    }
    (msi_cap, msix_cap)
}

fn disable_intx_enable_busmaster(bus: u8, dev: u8, func: u8) {
    let cmd = cfg_read_u16(bus, dev, func, 0x04);
    let next_cmd = cmd | (1 << 1) | (1 << 2) | PCI_CMD_INTX_DISABLE;
    cfg_write_u16(bus, dev, func, 0x04, next_cmd);
}

fn configure_msix(dev: PciDevice, cap: u16, msi_cap: Option<u16>, vector: u8, dest_apic_id: u8) -> bool {
    let table_info = cfg_read_u32(dev.bus, dev.device, dev.function, cap + 4);
    let bir = (table_info & 0x07) as u8;
    let table_off = (table_info & 0xFFFF_FFF8) as u64;
    let Some(bar_phys) = read_mmio_bar(dev.bus, dev.device, dev.function, bir) else {
        return false;
    };
    let Some(table_phys) = bar_phys.checked_add(table_off) else {
        return false;
    };

    let msg_addr_lo: u32 = 0xFEE0_0000u32 | ((dest_apic_id as u32) << 12);
    let msg_addr_hi: u32 = 0;
    let msg_data: u32 = vector as u32;

    let entry0_virt = crate::mm::map_kernel_mmio(table_phys, 4096);
    // SAFETY: `entry0_virt` maps Entry 0 (16 bytes) of the device's MSI-X table in BAR MMIO.
    unsafe {
        core::ptr::write_volatile((entry0_virt + 0x00) as *mut u32, msg_addr_lo);
        core::ptr::write_volatile((entry0_virt + 0x04) as *mut u32, msg_addr_hi);
        core::ptr::write_volatile((entry0_virt + 0x08) as *mut u32, msg_data);
        core::ptr::write_volatile((entry0_virt + 0x0C) as *mut u32, 0u32); // Vector Ctrl: unmasked
    }

    if let Some(mcap) = msi_cap {
        let mctrl = cfg_read_u16(dev.bus, dev.device, dev.function, mcap + 2);
        cfg_write_u16(dev.bus, dev.device, dev.function, mcap + 2, mctrl & !1);
    }

    disable_intx_enable_busmaster(dev.bus, dev.device, dev.function);
    let ctrl = cfg_read_u16(dev.bus, dev.device, dev.function, cap + 2);
    let new_ctrl = (ctrl | (1 << 15)) & !(1 << 14); // MSIX_ENABLE=1, FUNCTION_MASK=0
    cfg_write_u16(dev.bus, dev.device, dev.function, cap + 2, new_ctrl);

    let verify = cfg_read_u16(dev.bus, dev.device, dev.function, cap + 2);
    (verify & (1 << 15)) != 0
}

fn configure_msi(dev: PciDevice, cap: u16, msix_cap: Option<u16>, vector: u8, dest_apic_id: u8) -> bool {
    if let Some(xcap) = msix_cap {
        let xctrl = cfg_read_u16(dev.bus, dev.device, dev.function, xcap + 2);
        cfg_write_u16(dev.bus, dev.device, dev.function, xcap + 2, xctrl & !(1 << 15));
    }

    let ctrl = cfg_read_u16(dev.bus, dev.device, dev.function, cap + 2);
    let is_64 = (ctrl & (1 << 7)) != 0;
    let msg_addr_lo: u32 = 0xFEE0_0000u32 | ((dest_apic_id as u32) << 12);

    cfg_write_u32(dev.bus, dev.device, dev.function, cap + 4, msg_addr_lo);
    if is_64 {
        cfg_write_u32(dev.bus, dev.device, dev.function, cap + 8, 0);
        cfg_write_u16(dev.bus, dev.device, dev.function, cap + 12, vector as u16);
    } else {
        cfg_write_u16(dev.bus, dev.device, dev.function, cap + 8, vector as u16);
    }

    disable_intx_enable_busmaster(dev.bus, dev.device, dev.function);
    // Clear Multiple Message Enable (bits 4..6 = 0 => 1 vector) and set MSI Enable (bit 0 = 1).
    let new_ctrl = (ctrl & !(0b111 << 4)) | 0x0001;
    cfg_write_u16(dev.bus, dev.device, dev.function, cap + 2, new_ctrl);

    let verify = cfg_read_u16(dev.bus, dev.device, dev.function, cap + 2);
    (verify & 0x0001) != 0
}

/// Programs PCIe MSI (`0x05`) or MSI-X (`0x11`) on `dev` targeting `dest_apic_id` and `vector`,
/// disabling legacy INTx in PCI Command.
pub fn enable_msi_or_msix(
    dev: PciDevice,
    vector: u8,
    dest_apic_id: u8,
    prefer_msix: bool,
    label: &'static str,
) -> Option<MsiMode> {
    let (msi_cap, msix_cap) = find_msi_caps(dev.bus, dev.device, dev.function);
    let mode = if prefer_msix {
        if let Some(xcap) = msix_cap {
            if configure_msix(dev, xcap, msi_cap, vector, dest_apic_id) {
                Some(MsiMode::MsiX)
            } else {
                msi_cap.and_then(|mcap| configure_msi(dev, mcap, msix_cap, vector, dest_apic_id).then_some(MsiMode::Msi))
            }
        } else {
            msi_cap.and_then(|mcap| configure_msi(dev, mcap, msix_cap, vector, dest_apic_id).then_some(MsiMode::Msi))
        }
    } else if let Some(mcap) = msi_cap {
        if configure_msi(dev, mcap, msix_cap, vector, dest_apic_id) {
            Some(MsiMode::Msi)
        } else {
            msix_cap.and_then(|xcap| configure_msix(dev, xcap, msi_cap, vector, dest_apic_id).then_some(MsiMode::MsiX))
        }
    } else {
        msix_cap.and_then(|xcap| configure_msix(dev, xcap, msi_cap, vector, dest_apic_id).then_some(MsiMode::MsiX))
    };

    if let Some(m) = mode {
        record_binding(MsiBinding {
            bus: dev.bus,
            device: dev.device,
            function: dev.function,
            vector,
            dest_apic_id,
            mode: m,
            label,
        });
        let ext_caps = super::ecam::count_pcie_ext_caps(dev.bus, dev.device, dev.function);
        crate::early_println!(
            "[ostd::bus::msi] {:02x}:{:02x}.{} ({}) -> {:?} vector={:#x} LAPIC={} (ext_caps={})",
            dev.bus, dev.device, dev.function, label, m, vector, dest_apic_id, ext_caps
        );
    }
    mode
}
