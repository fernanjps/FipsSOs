use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicBool, Ordering};

static NPU_PRESENT_CACHED: AtomicBool = AtomicBool::new(false);
static PCI_DEVICES_CACHE: crate::sync::SpinLock<Option<Vec<PciDevice>>> =
    crate::sync::SpinLock::new(None);

/// Returns whether a PCIe NPU accelerator was detected during bus scan.
pub fn is_npu_present() -> bool {
    NPU_PRESENT_CACHED.load(Ordering::Acquire)
}

/// Canonical PCI Base Class Codes of primary interest to FipSOs.
pub const PCI_CLASS_MASS_STORAGE: u8 = 0x01;
pub const PCI_CLASS_NETWORK_CONTROLLER: u8 = 0x02;
pub const PCI_CLASS_DISPLAY_CONTROLLER: u8 = 0x03;
pub const PCI_CLASS_SERIAL_BUS: u8 = 0x0C;
pub const PCI_CLASS_PROCESSING_ACCELERATOR: u8 = 0x12;

/// Storage Subclasses and Programming Interfaces.
pub const PCI_SUBCLASS_SATA: u8 = 0x06;
pub const PCI_SUBCLASS_NVME: u8 = 0x08;
pub const PCI_PROGIF_NVME: u8 = 0x02;

/// USB Subclasses and Programming Interfaces.
pub const PCI_SUBCLASS_USB: u8 = 0x03;
pub const PCI_PROGIF_UHCI: u8 = 0x00;
pub const PCI_PROGIF_OHCI: u8 = 0x10;
pub const PCI_PROGIF_EHCI: u8 = 0x20;
pub const PCI_PROGIF_XHCI: u8 = 0x30;

/// High-level hardware classification for discovered PCI/PCIe devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PciDeviceClass {
    MassStorageController,
    NvmeController,
    NetworkController,
    GpuDisplayController,
    UsbController { prog_if: u8 },
    NpuProcessingAccelerator,
    Other(u8),
}

impl fmt::Display for PciDeviceClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MassStorageController => f.write_str("Mass Storage / SATA AHCI Controller (Class 0x01)"),
            Self::NvmeController => f.write_str("PCIe NVMe Storage Controller (Class 0x01:0x08:0x02)"),
            Self::NetworkController => f.write_str("NIC / Network Controller (Class 0x02)"),
            Self::GpuDisplayController => f.write_str("GPU / Display Controller (Class 0x03)"),
            Self::UsbController { prog_if } => match *prog_if {
                PCI_PROGIF_XHCI => f.write_str("USB 3.0 xHCI Controller (Class 0x0C:0x03:0x30)"),
                PCI_PROGIF_EHCI => f.write_str("USB 2.0 EHCI Controller (Class 0x0C:0x03:0x20)"),
                PCI_PROGIF_OHCI => f.write_str("USB 1.1 OHCI Controller (Class 0x0C:0x03:0x10)"),
                PCI_PROGIF_UHCI => f.write_str("USB 1.1 UHCI Controller (Class 0x0C:0x03:0x00)"),
                _ => f.write_str("USB Host Controller (Class 0x0C:0x03)"),
            },
            Self::NpuProcessingAccelerator => f.write_str("NPU / Processing Accelerator (Class 0x12)"),
            Self::Other(code) => write!(f, "{} (Class {:#04x})", class_code_name(*code), code),
        }
    }
}

/// Metadata for a discovered PCI/PCIe function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciDevice {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub class_code: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub revision_id: u8,
    pub bar0: u32,
}

impl PciDevice {
    pub const fn classification(&self) -> PciDeviceClass {
        match self.class_code {
            PCI_CLASS_MASS_STORAGE => {
                if self.subclass == PCI_SUBCLASS_NVME {
                    PciDeviceClass::NvmeController
                } else {
                    PciDeviceClass::MassStorageController
                }
            }
            PCI_CLASS_NETWORK_CONTROLLER => PciDeviceClass::NetworkController,
            PCI_CLASS_DISPLAY_CONTROLLER => PciDeviceClass::GpuDisplayController,
            PCI_CLASS_SERIAL_BUS if self.subclass == PCI_SUBCLASS_USB => {
                PciDeviceClass::UsbController { prog_if: self.prog_if }
            }
            PCI_CLASS_PROCESSING_ACCELERATOR => PciDeviceClass::NpuProcessingAccelerator,
            other => PciDeviceClass::Other(other),
        }
    }

    #[inline]
    pub const fn is_accelerator_or_gpu(&self) -> bool {
        self.class_code == PCI_CLASS_DISPLAY_CONTROLLER
            || self.class_code == PCI_CLASS_PROCESSING_ACCELERATOR
    }
}

pub use super::pcie_ids::{decode_bar, is_supported_e1000_device};

pub(crate) const fn decode_mmio_bar(low: u32, high: u32) -> Option<u64> {
    decode_bar(0, low, Some(high))
}

use super::pcie_ids::BusWalk;

fn scan_bus_recursive(segment: u16, root: u8, visited: &mut BusWalk, out: &mut Vec<PciDevice>) {
    visited.push(root, root);
    while let Some(bus) = visited.pop() {
        scan_one_bus(segment, bus, visited, out);
    }
}

fn scan_one_bus(segment: u16, bus: u8, visited: &mut BusWalk, out: &mut Vec<PciDevice>) {
    for device in 0u8..32 {
        let vendor_f0 = super::ecam::cfg_read_u16_seg(segment, bus, device, 0, 0x00);
        if !super::pci_policy::valid_vendor(vendor_f0) {
            continue;
        }
        let header_f0 = super::ecam::cfg_read_u8_seg(segment, bus, device, 0, 0x0E);
        let max_functions = if (header_f0 & 0x80) != 0 { 8 } else { 1 };
        for function in 0u8..max_functions {
            let vendor_id = super::ecam::cfg_read_u16_seg(segment, bus, device, function, 0x00);
            if !super::pci_policy::valid_vendor(vendor_id) {
                continue;
            }
            let device_id = super::ecam::cfg_read_u16_seg(segment, bus, device, function, 0x02);
            let class_rev = super::ecam::cfg_read_u32_seg(segment, bus, device, function, 0x08);
            let header_type = super::ecam::cfg_read_u8_seg(segment, bus, device, function, 0x0E) & 0x7F;
            let class_code = ((class_rev >> 24) & 0xFF) as u8;
            let subclass = ((class_rev >> 16) & 0xFF) as u8;
            let prog_if = ((class_rev >> 8) & 0xFF) as u8;
            let revision_id = (class_rev & 0xFF) as u8;
            let bar0 = super::ecam::cfg_read_u32_seg(segment, bus, device, function, 0x10);
            if segment == 0 {
                out.push(PciDevice {
                    bus, device, function, vendor_id, device_id,
                    class_code, subclass, prog_if, revision_id, bar0,
                });
            }
            // Traverse PCI-to-PCI bridges recursively across buses 0..=255.
            if (class_code == 0x06 && subclass == 0x04) || header_type == 0x01 {
                let sec_bus = super::ecam::cfg_read_u8_seg(segment, bus, device, function, 0x19);
                let sub_bus = super::ecam::cfg_read_u8_seg(segment, bus, device, function, 0x1A);
                if sec_bus != 0 && sec_bus != bus {
                    visited.push(sec_bus, sub_bus.max(sec_bus));
                }
            }
        }
    }
}

/// Recursively enumerates all reachable PCI/PCIe buses (`0..=255`) across MCFG segments and caches them.
fn cached_pci_devices() -> Vec<PciDevice> {
    if let Some(ref cached) = *PCI_DEVICES_CACHE.lock() {
        return cached.clone();
    }
    let mut devices = Vec::new();
    let (segments, seg_count) = super::ecam::mcfg_segments();
    if seg_count != 0 {
        let mut walks: [_; super::ecam::MAX_MCFG_SEGMENTS] = core::array::from_fn(|_| BusWalk::new());
        for seg in &segments[..seg_count] {
            let index = segments[..seg_count].iter().position(|s| s.segment == seg.segment).unwrap();
            let visited = &mut walks[index];
            let root_hdr = super::ecam::cfg_read_u8_seg(seg.segment, seg.start_bus, 0, 0, 0x0E);
            if seg.start_bus == 0 && (root_hdr & 0x80) != 0 {
                for func in 0u8..8 {
                    if super::ecam::cfg_read_u16_seg(seg.segment, 0, 0, func, 0x00) != 0xFFFF {
                        scan_bus_recursive(seg.segment, func, visited, &mut devices);
                    }
                }
            } else {
                scan_bus_recursive(seg.segment, seg.start_bus, visited, &mut devices);
            }
        }
    }
    if super::pci_policy::needs_legacy(seg_count, devices.len()) {
        if seg_count != 0 {
            crate::early_println!("[ostd::pcie] ECAM sin dispositivos, reintentando PCI CF8/CFC");
            super::ecam::disable_ecam();
        }
        let mut visited = BusWalk::new();
        scan_bus_recursive(0, 0, &mut visited, &mut devices);
        if pci_read_u8(0, 0, 0, 0x0E) & 0x80 != 0 {
            for func in 1u8..8 {
                if super::pci_policy::valid_vendor(pci_read_u16(0, 0, func, 0x00)) {
                    scan_bus_recursive(0, func, &mut visited, &mut devices);
                }
            }
        }
    }
    *PCI_DEVICES_CACHE.lock() = Some(devices.clone());
    devices
}

fn for_each_pci_func<F: FnMut(PciDevice) -> bool>(mut callback: F) {
    for dev in cached_pci_devices() {
        if callback(dev) {
            return;
        }
    }
}

/// Scans the PCI/PCIe hierarchy, logging discovered devices.
pub fn scan_bus() -> Vec<PciDevice> {
    let mut devices = Vec::new();
    for_each_pci_func(|dev| {
        match dev.classification() {
            PciDeviceClass::NvmeController => {
                crate::early_println!(
                    "[ostd::bus::pcie] >>> [NVMe DETECTADO] {:02x}:{:02x}.{} | Vendor={:#06x} Device={:#06x} | Class={:#04x}:{:#04x}:{:#02x} (NVMe Storage) BAR0={:#010x}",
                    dev.bus, dev.device, dev.function, dev.vendor_id, dev.device_id, dev.class_code, dev.subclass, dev.prog_if, dev.bar0
                );
            }
            PciDeviceClass::MassStorageController => {
                let abar = pci_read_u32(dev.bus, dev.device, dev.function, 0x24);
                crate::early_println!(
                    "[ostd::bus::pcie] >>> [SATA/AHCI DETECTADO] {:02x}:{:02x}.{} | Vendor={:#06x} Device={:#06x} | Class={:#04x}:{:#04x} (SATA AHCI) BAR5={:#010x}",
                    dev.bus, dev.device, dev.function, dev.vendor_id, dev.device_id, dev.class_code, dev.subclass, abar
                );
            }
            PciDeviceClass::NetworkController => {
                let tag = if dev.vendor_id == 0x10EC && dev.device_id == 0x8139 {
                    "Realtek RTL8139"
                } else if let Some(lbl) = realtek_gbe_pending_label(dev.vendor_id, dev.device_id) {
                    lbl
                } else if is_supported_e1000_device(dev.vendor_id, dev.device_id) {
                    "Intel e1000/e1000e"
                } else if dev.vendor_id == 0x8086 {
                    "Intel NIC (no-e1000)"
                } else {
                    "/dev/net/eth0"
                };
                crate::early_println!(
                    "[ostd::bus::pcie] >>> [NIC DETECTADA] {:02x}:{:02x}.{} | Vendor={:#06x} Device={:#06x} | Class={:#04x}:{:#04x} ({}) BAR0={:#010x}",
                    dev.bus, dev.device, dev.function, dev.vendor_id, dev.device_id, dev.class_code, dev.subclass, tag, dev.bar0
                );
            }
            PciDeviceClass::GpuDisplayController => {
                crate::early_println!(
                    "[ostd::bus::pcie] >>> [GPU DETECTADA] {:02x}:{:02x}.{} | Vendor={:#06x} Device={:#06x} | Class={:#04x}:{:#04x} (DRM/Display) BAR0={:#010x}",
                    dev.bus, dev.device, dev.function, dev.vendor_id, dev.device_id, dev.class_code, dev.subclass, dev.bar0
                );
            }
            PciDeviceClass::NpuProcessingAccelerator => {
                NPU_PRESENT_CACHED.store(true, Ordering::Release);
                crate::early_println!(
                    "[ostd::bus::pcie] >>> [NPU DETECTADA] {:02x}:{:02x}.{} | Vendor={:#06x} Device={:#06x} | Class={:#04x}:{:#04x} (/dev/accel) BAR0={:#010x}",
                    dev.bus, dev.device, dev.function, dev.vendor_id, dev.device_id, dev.class_code, dev.subclass, dev.bar0
                );
            }
            PciDeviceClass::UsbController { prog_if } => {
                let name = match prog_if {
                    PCI_PROGIF_XHCI => "xHCI USB 3.0",
                    PCI_PROGIF_EHCI => "EHCI USB 2.0",
                    PCI_PROGIF_OHCI => "OHCI USB 1.1",
                    PCI_PROGIF_UHCI => "UHCI USB 1.1",
                    _ => "USB Controller",
                };
                crate::early_println!(
                    "[ostd::bus::pcie] >>> [USB DETECTADO] {:02x}:{:02x}.{} | Vendor={:#06x} Device={:#06x} | Class={:#04x}:{:#04x}:{:02x} ({}) BAR0={:#010x}",
                    dev.bus, dev.device, dev.function, dev.vendor_id, dev.device_id, dev.class_code, dev.subclass, dev.prog_if, name, dev.bar0
                );
            }
            PciDeviceClass::Other(_) => {
                crate::early_println!(
                    "[ostd::bus::pcie]     [PCI Device]    {:02x}:{:02x}.{} | Vendor={:#06x} Device={:#06x} | Class={:#04x}:{:#04x} ({})",
                    dev.bus, dev.device, dev.function, dev.vendor_id, dev.device_id, dev.class_code, dev.subclass, class_code_name(dev.class_code)
                );
            }
        }
        devices.push(dev);
        false
    });
    devices
}

/// Reads the full 32-bit or 64-bit physical MMIO `BAR0` address (`offset 0x10` / `0x14`).
pub fn read_mmio_bar0(bus: u8, device: u8, function: u8) -> Option<u64> {
    let low = pci_read_u32(bus, device, function, 0x10);
    let high = if (low & 0x7) == 0x4 { Some(pci_read_u32(bus, device, function, 0x14)) } else { None };
    decode_bar(0, low, high)
}

/// Reads the 32-bit physical MMIO `BAR5` (`ABAR`) address (`offset 0x24`), strictly rejecting 64-bit BAR5.
pub fn read_mmio_bar5(bus: u8, device: u8, function: u8) -> Option<u64> {
    let low = pci_read_u32(bus, device, function, 0x24);
    decode_bar(5, low, None)
}

/// Probes the hardware MMIO aperture size of BAR `bar_idx` (`0..=5`) safely while decoding is masked.
pub fn probe_mmio_bar_size(bus: u8, device: u8, function: u8, bar_idx: u8) -> Option<usize> {
    if bar_idx > 5 {
        return None;
    }
    let off = 0x10u8 + bar_idx * 4;
    let orig_lo = pci_read_u32(bus, device, function, off);
    if orig_lo == u32::MAX || (orig_lo & 1) != 0 {
        return None;
    }
    let is_64 = ((orig_lo >> 1) & 3) == 2;
    if is_64 && bar_idx >= 5 {
        return None;
    }
    let orig_hi = if is_64 { pci_read_u32(bus, device, function, off + 4) } else { 0 };
    let orig_cmd = pci_read_u16(bus, device, function, 0x04);
    // Temporarily disable I/O, Memory, and Bus Master decode during BAR size probe.
    pci_write_u32(bus, device, function, 0x04, u32::from(orig_cmd & !0x07));
    pci_write_u32(bus, device, function, off, u32::MAX);
    let mask_lo = pci_read_u32(bus, device, function, off);
    let size = if is_64 {
        pci_write_u32(bus, device, function, off + 4, u32::MAX);
        let mask_hi = pci_read_u32(bus, device, function, off + 4);
        pci_write_u32(bus, device, function, off, orig_lo);
        pci_write_u32(bus, device, function, off + 4, orig_hi);
        let mask64 = ((u64::from(mask_hi)) << 32) | u64::from(mask_lo & !0xF);
        if mask64 == 0 { 0 } else { (!mask64).wrapping_add(1) }
    } else {
        pci_write_u32(bus, device, function, off, orig_lo);
        let mask32 = mask_lo & !0xF;
        if mask32 == 0 { 0 } else { u64::from((!mask32).wrapping_add(1)) }
    };
    pci_write_u32(bus, device, function, 0x04, u32::from(orig_cmd));
    if !size.is_power_of_two() || size > usize::MAX as u64 {
        None
    } else {
        Some(size as usize)
    }
}

/// Enables `Memory Space` (bit 1) while clearing `Bus Master DMA` (bit 2) so residual UEFI DMA stops pre-reset.
pub fn enable_mmio_space(dev: PciDevice) -> u16 {
    pci_set_command(dev, 1 << 1, 1 << 2)
}

/// Enables `Memory Space` (bit 1) and `Bus Master DMA` (bit 2) — call strictly AFTER hardware reset.
pub fn enable_bus_master(dev: PciDevice) -> u16 {
    pci_set_command(dev, (1 << 1) | (1 << 2), 0)
}

/// Legacy helper enabling Memory Space and Bus Master DMA on a BDF coordinate.
pub fn enable_bus_master_and_mmio(bus: u8, device: u8, function: u8) -> u16 {
    let cmd_status = pci_read_u32(bus, device, function, 0x04);
    let updated_cmd = (cmd_status & 0x0000_FFFF) | (1 << 1) | (1 << 2);
    pci_write_u32(bus, device, function, 0x04, updated_cmd);
    pci_read_u16(bus, device, function, 0x04)
}

/// Updates command bits without acknowledging write-one-to-clear PCI status bits.
pub(crate) fn pci_set_command(dev: PciDevice, set: u16, clear: u16) -> u16 {
    let command = pci_read_u16(dev.bus, dev.device, dev.function, 0x04);
    let command = (command | set) & !clear;
    pci_write_u32(dev.bus, dev.device, dev.function, 0x04, u32::from(command));
    pci_read_u16(dev.bus, dev.device, dev.function, 0x04)
}

/// Probes the PCI/PCIe bus for a supported Intel `e1000` / `e1000e` NIC without enabling Bus Master pre-reset.
pub fn probe_e1000_nic() -> Option<(PciDevice, u64, u16)> {
    let mut found = None;
    for_each_pci_func(|dev| {
        if dev.class_code == PCI_CLASS_NETWORK_CONTROLLER
            && dev.subclass == 0x00
            && is_supported_e1000_device(dev.vendor_id, dev.device_id)
        {
            if let Some(bar0_phys) = read_mmio_bar0(dev.bus, dev.device, dev.function) {
                let pci_cmd = pci_read_u16(dev.bus, dev.device, dev.function, 0x04);
                found = Some((dev, bar0_phys, pci_cmd));
                return true;
            }
        }
        false
    });
    found
}

/// Identifies bare-metal Realtek Gigabit/2.5GbE PCIe NICs (`0x10EC:0x8168/0x8111/0x8136/0x8125/0x8169`).
pub const fn realtek_gbe_pending_label(vendor_id: u16, device_id: u16) -> Option<&'static str> {
    if vendor_id != 0x10EC {
        return None;
    }
    match device_id {
        0x8168 => Some("Realtek RTL8168/8111 GbE (r8169)"),
        0x8111 => Some("Realtek RTL8111 GbE (r8169)"),
        0x8136 => Some("Realtek RTL810xE FE (r8169)"),
        0x8125 => Some("Realtek RTL8125 2.5GbE (r8169)"),
        0x8169 => Some("Realtek RTL8169 GbE (r8169)"),
        _ => None,
    }
}

fn realtek_mmio_bar(dev: PciDevice) -> Option<u64> {
    let mut bars = [None; 3];
    let read = |offset| pci_read_u32(dev.bus, dev.device, dev.function, offset);
    let mut index = 0;
    while index < bars.len() {
        let offset = 0x10 + (index as u8) * 4;
        let low = read(offset);
        let wide = low & 7 == 4;
        bars[index] = decode_bar(index as u8, low, if wide { Some(read(offset + 4)) } else { None });
        index += if wide { 2 } else { 1 };
    }
    bars[2].or(bars[1]).or(bars[0])
}

/// Finds a supported Realtek `r8169`/`rtl8125` PCI NIC without changing PCI command or MMIO registers.
pub(crate) fn probe_r8169_nic() -> Option<(PciDevice, u64)> {
    let mut found = None;
    for_each_pci_func(|dev| {
        if dev.class_code == 2 && dev.subclass == 0
            && dev.vendor_id == 0x10ec
            && (r8169_legacy_device(dev.device_id) || dev.device_id == 0x8125)
        {
            if let Some(phys) = realtek_mmio_bar(dev) {
                found = Some((dev, phys));
                return true;
            }
        }
        false
    });
    found
}

pub(crate) const fn r8169_legacy_device(device: u16) -> bool {
    matches!(device, 0x8168 | 0x8111 | 0x8136 | 0x8169)
}

/// Finds a Realtek RTL8139 with a usable I/O aperture. DMA is enabled by the driver after reset.
pub fn probe_rtl8139_nic() -> Option<(PciDevice, u16)> {
    let mut found = None;
    for_each_pci_func(|dev| {
        if dev.vendor_id != 0x10EC || dev.device_id != 0x8139
            || dev.class_code != PCI_CLASS_NETWORK_CONTROLLER || dev.subclass != 0
        {
            return false;
        }
        let bar0 = dev.bar0;
        let base = bar0 & !3;
        if bar0 & 1 != 0 && (1..=u32::from(u16::MAX) - 0xff).contains(&base) {
            found = Some((dev, base as u16));
            return true;
        }
        false
    });
    found
}

pub fn probe_realtek_gbe_pending() -> Option<(PciDevice, &'static str)> {
    let mut found = None;
    for_each_pci_func(|dev| {
        if dev.vendor_id == 0x10ec && dev.device_id == 0x8125 {
            found = realtek_gbe_pending_label(dev.vendor_id, dev.device_id).map(|label| (dev, label));
            return found.is_some();
        }
        false
    });
    found
}

/// Probes PCI/PCIe for a SATA AHCI controller without enabling Bus Master pre-reset.
pub fn probe_ahci_controller() -> Option<(PciDevice, u64, u16)> {
    let mut found = None;
    for_each_pci_func(|dev| {
        let is_ahci = (dev.class_code == PCI_CLASS_MASS_STORAGE && dev.subclass == PCI_SUBCLASS_SATA)
            || (dev.vendor_id == 0x8086 && dev.device_id == 0x2922);
        if is_ahci {
            if let Some(bar5_phys) = read_mmio_bar5(dev.bus, dev.device, dev.function) {
                let pci_cmd = pci_read_u16(dev.bus, dev.device, dev.function, 0x04);
                found = Some((dev, bar5_phys, pci_cmd));
                return true;
            }
        }
        false
    });
    found
}

/// Probes PCIe for an Intel HDA controller (Class `0x04:0x03`) without enabling Bus Master pre-reset.
pub fn probe_intel_hda() -> Option<(PciDevice, u64, u16)> {
    let mut found = None;
    for_each_pci_func(|dev| {
        if dev.class_code == 0x04 && dev.subclass == 0x03 {
            if let Some(bar0_phys) = read_mmio_bar0(dev.bus, dev.device, dev.function) {
                let pci_cmd = pci_read_u16(dev.bus, dev.device, dev.function, 0x04);
                found = Some((dev, bar0_phys, pci_cmd));
                return true;
            }
        }
        false
    });
    found
}

/// Probes PCIe for a Wireless Network Controller (Class `0x02:0x80`).
pub fn probe_wifi_controller() -> Option<(PciDevice, u64, u16)> {
    let mut found = None;
    for_each_pci_func(|dev| {
        if dev.class_code == 0x02 && dev.subclass == 0x80 {
            if let Some(bar0_phys) = read_mmio_bar0(dev.bus, dev.device, dev.function) {
                let pci_cmd = pci_read_u16(dev.bus, dev.device, dev.function, 0x04);
                found = Some((dev, bar0_phys, pci_cmd));
                return true;
            }
        }
        false
    });
    found
}

/// Probes PCI/PCIe for an NVMe controller without enabling Bus Master pre-reset.
pub fn probe_nvme_controller() -> Option<(PciDevice, u64, u16)> {
    let mut found = None;
    for_each_pci_func(|dev| {
        if dev.class_code == PCI_CLASS_MASS_STORAGE && dev.subclass == PCI_SUBCLASS_NVME {
            if let Some(bar0_phys) = read_mmio_bar0(dev.bus, dev.device, dev.function) {
                let pci_cmd = pci_read_u16(dev.bus, dev.device, dev.function, 0x04);
                found = Some((dev, bar0_phys, pci_cmd));
                return true;
            }
        }
        false
    });
    found
}

#[derive(Debug, Clone, Copy)]
pub struct DiscoveredUsbDevice {
    pub dev: PciDevice,
    pub bar0_phys: u64,
    pub bar0_size: usize,
    pub pci_cmd: u16,
    pub prog_if: u8,
}

/// Discovers all standard USB host controllers (xHCI, EHCI, OHCI, UHCI) without enabling Bus Master pre-reset.
pub fn probe_all_usb_controllers() -> Vec<DiscoveredUsbDevice> {
    let mut list = Vec::new();
    for_each_pci_func(|dev| {
        if dev.class_code == PCI_CLASS_SERIAL_BUS && dev.subclass == PCI_SUBCLASS_USB {
            if let Some(bar0_phys) = read_mmio_bar0(dev.bus, dev.device, dev.function) {
                if enable_mmio_space(dev) & 6 != 2 { return false; }
                let Some(bar0_size) = probe_mmio_bar_size(dev.bus, dev.device, dev.function, 0) else {
                    return false;
                };
                let pci_cmd = pci_read_u16(dev.bus, dev.device, dev.function, 0x04);
                list.push(DiscoveredUsbDevice {
                    dev,
                    bar0_phys,
                    bar0_size,
                    pci_cmd,
                    prog_if: dev.prog_if,
                });
            }
        }
        false
    });
    list
}

/// Probes the PCI/PCIe bus for a USB xHCI Controller (`Class 0x0C:0x03:0x30`).
pub fn probe_xhci_controller() -> Option<(PciDevice, u64, u16)> {
    for d in probe_all_usb_controllers() {
        if d.prog_if == PCI_PROGIF_XHCI {
            return Some((d.dev, d.bar0_phys, d.pci_cmd));
        }
    }
    None
}

const fn class_code_name(class_code: u8) -> &'static str {
    match class_code {
        0x00 => "Unclassified", 0x01 => "Mass Storage Controller",
        0x02 => "Network Controller", 0x03 => "Display Controller (GPU)",
        0x04 => "Multimedia Controller", 0x05 => "Memory Controller",
        0x06 => "Bridge Device", 0x07 => "Simple Communication Controller",
        0x08 => "Base System Peripheral", 0x09 => "Input Device Controller",
        0x0C => "Serial Bus Controller", 0x12 => "Processing Accelerator (NPU)",
        _ => "Generic PCI Device",
    }
}

#[inline]
pub(crate) fn pci_read_u32(bus: u8, device: u8, function: u8, offset: u8) -> u32 {
    super::ecam::cfg_read_u32(bus, device, function, offset as u16)
}

#[inline]
pub(crate) fn pci_write_u32(bus: u8, device: u8, function: u8, offset: u8, value: u32) {
    super::ecam::cfg_write_u32(bus, device, function, offset as u16, value);
}

#[inline]
pub(crate) fn pci_read_u16(bus: u8, device: u8, function: u8, offset: u8) -> u16 {
    super::ecam::cfg_read_u16(bus, device, function, offset as u16)
}

#[inline]
pub(crate) fn pci_read_u8(bus: u8, device: u8, function: u8, offset: u8) -> u8 {
    super::ecam::cfg_read_u8(bus, device, function, offset as u16)
}
