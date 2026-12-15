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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsiError {
    NoCapability,
    InvalidBar,
    MmioOom,
    EnableFailed,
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

const MAX_BINDINGS: usize = 32;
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
    if out.try_reserve_exact(table.len()).is_err() { return out; }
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

fn disable_intx(bus: u8, dev: u8, func: u8) {
    let cmd = cfg_read_u16(bus, dev, func, 0x04);
    let next_cmd = cmd | PCI_CMD_INTX_DISABLE;
    cfg_write_u16(bus, dev, func, 0x04, next_cmd);
}

fn configure_msix(
    dev: PciDevice,
    cap: u16,
    msi_cap: Option<u16>,
    vector: u8,
    dest_apic_id: u8,
) -> Result<(), MsiError> {
    let ctrl = cfg_read_u16(dev.bus, dev.device, dev.function, cap + 2);
    let table_entries = (usize::from(ctrl & 0x07FF) + 1).min(2048);
    let table_bytes = table_entries * 16;

    let table_info = cfg_read_u32(dev.bus, dev.device, dev.function, cap + 4);
    let bir = (table_info & 0x07) as u8;
    let table_off = (table_info & 0xFFFF_FFF8) as u64;
    let bar_phys = read_mmio_bar(dev.bus, dev.device, dev.function, bir).ok_or(MsiError::InvalidBar)?;
    let table_phys = bar_phys.checked_add(table_off).ok_or(MsiError::InvalidBar)?;

    table_phys.checked_add(table_bytes as u64).ok_or(MsiError::InvalidBar)?;
    let table_virt = crate::mm::vm_space::mmio::try_map_kernel_mmio(table_phys, table_bytes)
        .ok_or(MsiError::MmioOom)?;

    // Mask the entire MSI-X function while programming Entry 0 and masking Entries 1..N.
    cfg_write_u16(dev.bus, dev.device, dev.function, cap + 2, ctrl | (1 << 15) | (1 << 14));

    let msg_addr_lo: u32 = 0xFEE0_0000u32 | ((dest_apic_id as u32) << 12);
    let msg_addr_hi: u32 = 0;
    let msg_data: u32 = vector as u32;

    // SAFETY: `table_virt` maps `table_entries * 16` bytes of the device's MSI-X table in BAR MMIO.
    unsafe {
        // Explicitly mask every unused entry 1..table_entries first so stray vectors cannot fire.
        for idx in 1..table_entries {
            let entry_ctrl = (table_virt + (idx as u64) * 16 + 0x0C) as *mut u32;
            core::ptr::write_volatile(entry_ctrl, 1u32);
        }
        core::ptr::write_volatile((table_virt + 0x00) as *mut u32, msg_addr_lo);
        core::ptr::write_volatile((table_virt + 0x04) as *mut u32, msg_addr_hi);
        core::ptr::write_volatile((table_virt + 0x08) as *mut u32, msg_data);
        core::ptr::write_volatile((table_virt + 0x0C) as *mut u32, 0u32); // Entry 0 unmasked
    }

    if let Some(mcap) = msi_cap {
        let mctrl = cfg_read_u16(dev.bus, dev.device, dev.function, mcap + 2);
        cfg_write_u16(dev.bus, dev.device, dev.function, mcap + 2, mctrl & !1);
    }

    disable_intx(dev.bus, dev.device, dev.function);
    let cur_ctrl = cfg_read_u16(dev.bus, dev.device, dev.function, cap + 2);
    let new_ctrl = (cur_ctrl | (1 << 15)) & !(1 << 14); // MSIX_ENABLE=1, FUNCTION_MASK=0
    cfg_write_u16(dev.bus, dev.device, dev.function, cap + 2, new_ctrl);

    let verify = cfg_read_u16(dev.bus, dev.device, dev.function, cap + 2);
    if (verify & (1 << 15)) != 0 {
        Ok(())
    } else {
        Err(MsiError::EnableFailed)
    }
}

fn configure_msi(
    dev: PciDevice,
    cap: u16,
    msix_cap: Option<u16>,
    vector: u8,
    dest_apic_id: u8,
) -> Result<(), MsiError> {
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

    disable_intx(dev.bus, dev.device, dev.function);
    let new_ctrl = (ctrl & !(0b111 << 4)) | 0x0001;
    cfg_write_u16(dev.bus, dev.device, dev.function, cap + 2, new_ctrl);

    let verify = cfg_read_u16(dev.bus, dev.device, dev.function, cap + 2);
    if (verify & 0x0001) != 0 {
        Ok(())
    } else {
        Err(MsiError::EnableFailed)
    }
}

/// Programs PCIe MSI (`0x05`) or MSI-X (`0x11`) cleanly without panicking on MMIO OOM.
pub fn try_enable_msi_or_msix(
    dev: PciDevice,
    vector: u8,
    dest_apic_id: u8,
    prefer_msix: bool,
    label: &'static str,
) -> Result<MsiMode, MsiError> {
    // Physical MSI without interrupt remapping has an 8-bit destination.
    if dest_apic_id == u8::MAX { return Err(MsiError::EnableFailed); }
    let (msi_cap, msix_cap) = find_msi_caps(dev.bus, dev.device, dev.function);
    let mut last_err = MsiError::NoCapability;
    let mode = if prefer_msix {
        if let Some(xcap) = msix_cap {
            match configure_msix(dev, xcap, msi_cap, vector, dest_apic_id) {
                Ok(()) => Some(MsiMode::MsiX),
                Err(e) => {
                    last_err = e;
                    match msi_cap {
                        Some(mcap) => match configure_msi(dev, mcap, msix_cap, vector, dest_apic_id) {
                            Ok(()) => Some(MsiMode::Msi),
                            Err(e2) => { last_err = e2; None }
                        },
                        None => None,
                    }
                }
            }
        } else if let Some(mcap) = msi_cap {
            match configure_msi(dev, mcap, msix_cap, vector, dest_apic_id) {
                Ok(()) => Some(MsiMode::Msi),
                Err(e) => { last_err = e; None }
            }
        } else {
            None
        }
    } else if let Some(mcap) = msi_cap {
        match configure_msi(dev, mcap, msix_cap, vector, dest_apic_id) {
            Ok(()) => Some(MsiMode::Msi),
            Err(e) => {
                last_err = e;
                match msix_cap {
                    Some(xcap) => match configure_msix(dev, xcap, msi_cap, vector, dest_apic_id) {
                        Ok(()) => Some(MsiMode::MsiX),
                        Err(e2) => { last_err = e2; None }
                    },
                    None => None,
                }
            }
        }
    } else if let Some(xcap) = msix_cap {
        match configure_msix(dev, xcap, msi_cap, vector, dest_apic_id) {
            Ok(()) => Some(MsiMode::MsiX),
            Err(e) => { last_err = e; None }
        }
    } else {
        None
    };

    let Some(m) = mode else {
        return Err(last_err);
    };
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
    Ok(m)
}

/// Programs PCIe MSI (`0x05`) or MSI-X (`0x11`) on `dev`, returning `Option<MsiMode>`.
pub fn enable_msi_or_msix(
    dev: PciDevice,
    vector: u8,
    dest_apic_id: u8,
    prefer_msix: bool,
    label: &'static str,
) -> Option<MsiMode> {
    try_enable_msi_or_msix(dev, vector, dest_apic_id, prefer_msix, label).ok()
}
