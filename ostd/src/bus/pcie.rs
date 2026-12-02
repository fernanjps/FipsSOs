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
    /// Class `0x01`: Mass Storage Controller / SATA AHCI (`00:1f.2` target).
    MassStorageController,
    /// Class `0x01:0x08:0x02`: NVM Express (NVMe) PCIe Storage Controller.
    NvmeController,
    /// Class `0x02`: Network Controller / Ethernet NIC (`/dev/net/eth0` target).
    NetworkController,
    /// Class `0x03`: Display Controller / GPU (VGA, 3D Controller, DRM target).
    GpuDisplayController,
    /// Class `0x0C`: USB Host Controller (UHCI/OHCI/EHCI/xHCI).
    UsbController { prog_if: u8 },
    /// Class `0x12`: Processing Accelerator / NPU (`/dev/accel` target).
    NpuProcessingAccelerator,
    /// Other standard PCI/PCIe peripheral or bridge.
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
    /// Returns the high-level classification of this PCI/PCIe device.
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

    /// Returns `true` if this device is a GPU (`0x03`) or NPU (`0x12`) accelerator.
    #[inline]
    pub const fn is_accelerator_or_gpu(&self) -> bool {
        self.class_code == PCI_CLASS_DISPLAY_CONTROLLER
            || self.class_code == PCI_CLASS_PROCESSING_ACCELERATOR
    }
}

/// Enumerates PCIe devices on buses `0..=3` once and caches the result for fast post-boot queries.
fn cached_pci_devices() -> Vec<PciDevice> {
    if let Some(ref cached) = *PCI_DEVICES_CACHE.lock() {
        return cached.clone();
    }
    let mut devices = Vec::new();
    for bus in 0u8..=3 {
        for device in 0u8..32 {
            let vendor_f0 = pci_read_u16(bus, device, 0, 0x00);
            if vendor_f0 == 0xFFFF {
                continue;
            }
            let header_type = pci_read_u8(bus, device, 0, 0x0E);
            let max_functions = if (header_type & 0x80) != 0 { 8 } else { 1 };

            for function in 0u8..max_functions {
                let vendor_id = pci_read_u16(bus, device, function, 0x00);
                if vendor_id == 0xFFFF {
                    continue;
                }
                let device_id = pci_read_u16(bus, device, function, 0x02);
                let class_rev = pci_read_u32(bus, device, function, 0x08);
                devices.push(PciDevice {
                    bus,
                    device,
                    function,
                    vendor_id,
                    device_id,
                    class_code: ((class_rev >> 24) & 0xFF) as u8,
                    subclass: ((class_rev >> 16) & 0xFF) as u8,
                    prog_if: ((class_rev >> 8) & 0xFF) as u8,
                    revision_id: (class_rev & 0xFF) as u8,
                    bar0: pci_read_u32(bus, device, function, 0x10),
                });
            }
        }
    }
    *PCI_DEVICES_CACHE.lock() = Some(devices.clone());
    devices
}

/// Internal iterator across cached PCI devices discovered on buses `0..=3`.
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
                } else if dev.vendor_id == 0x8086 {
                    "Intel e1000/e1000e"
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
    let bar0_low = pci_read_u32(bus, device, function, 0x10);
    if bar0_low == 0xFFFF_FFFF || (bar0_low & 0x1) != 0 {
        return None;
    }

    let bar_type = (bar0_low >> 1) & 0x3;
    let phys_addr = if bar_type == 0x2 {
        let bar0_high = pci_read_u32(bus, device, function, 0x14);
        ((bar0_high as u64) << 32) | ((bar0_low & 0xFFFF_FFF0) as u64)
    } else {
        (bar0_low & 0xFFFF_FFF0) as u64
    };

    if phys_addr == 0 { None } else { Some(phys_addr) }
}

/// Reads the full 32-bit or 64-bit physical MMIO `BAR5` (`ABAR`) address (`offset 0x24` / `0x28`).
pub fn read_mmio_bar5(bus: u8, device: u8, function: u8) -> Option<u64> {
    let bar5_low = pci_read_u32(bus, device, function, 0x24);
    if bar5_low == 0xFFFF_FFFF || (bar5_low & 0x1) != 0 {
        return None;
    }

    let bar_type = (bar5_low >> 1) & 0x3;
    let phys_addr = if bar_type == 0x2 {
        let bar5_high = pci_read_u32(bus, device, function, 0x28);
        ((bar5_high as u64) << 32) | ((bar5_low & 0xFFFF_FFF0) as u64)
    } else {
        (bar5_low & 0xFFFF_FFF0) as u64
    };

    if phys_addr == 0 { None } else { Some(phys_addr) }
}

/// Enables `Memory Space` (bit 1) and `Bus Master DMA` (bit 2) in the PCI Command register (`0x04`).
pub fn enable_bus_master_and_mmio(bus: u8, device: u8, function: u8) -> u16 {
    let cmd_status = pci_read_u32(bus, device, function, 0x04);
    let updated_cmd = (cmd_status & 0x0000_FFFF) | (1 << 1) | (1 << 2);
    pci_write_u32(bus, device, function, 0x04, updated_cmd);
    pci_read_u16(bus, device, function, 0x04)
}

/// Attempts to program `fallback_mmio` into an unassigned MMIO BAR (`bit 0 == 0 && base == 0`).
/// Never touches I/O port BARs (`bit 0 == 1`) or unimplemented `0xFFFF_FFFF` BARs.
fn try_assign_unassigned_mmio_bar(
    bus: u8,
    device: u8,
    function: u8,
    bar_offset: u8,
    fallback_mmio: u32,
) -> Option<u64> {
    let raw = pci_read_u32(bus, device, function, bar_offset);
    if raw != 0xFFFF_FFFF && (raw & 0x1) == 0 && (raw & 0xFFFF_FFF0) == 0 {
        pci_write_u32(bus, device, function, bar_offset, fallback_mmio);
        let after = pci_read_u32(bus, device, function, bar_offset);
        if after != 0xFFFF_FFFF && (after & 0x1) == 0 && (after & 0xFFFF_FFF0) != 0 {
            return Some((after & 0xFFFF_FFF0) as u64);
        }
    }
    None
}

/// Probes the PCI/PCIe bus for an Intel `e1000` / `e1000e` Gigabit Ethernet controller.
pub fn probe_e1000_nic() -> Option<(PciDevice, u64, u16)> {
    let mut found = None;
    for_each_pci_func(|dev| {
        let is_intel_eth = dev.vendor_id == 0x8086
            && dev.class_code == PCI_CLASS_NETWORK_CONTROLLER
            && dev.subclass == 0x00;
        if is_intel_eth {
            let pci_cmd = enable_bus_master_and_mmio(dev.bus, dev.device, dev.function);
            let bar0_phys = match read_mmio_bar0(dev.bus, dev.device, dev.function)
                .or_else(|| try_assign_unassigned_mmio_bar(dev.bus, dev.device, dev.function, 0x10, 0xFEBC_0000))
            {
                Some(addr) => addr,
                None => return false,
            };
            found = Some((dev, bar0_phys, pci_cmd));
            return true;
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

pub(crate) const fn decode_mmio_bar(low: u32, high: u32) -> Option<u64> {
    if low == u32::MAX || low & 1 != 0 {
        return None;
    }
    let low_addr = (low & !0xf) as u64;
    let phys = match (low >> 1) & 3 {
        0 => low_addr,
        2 if high != u32::MAX => ((high as u64) << 32) | low_addr,
        _ => return None,
    };
    if phys == 0 { None } else { Some(phys) }
}

/// Walks complete BAR entries so a 64-bit BAR's upper half cannot be selected as its own BAR.
fn realtek_mmio_bar(dev: PciDevice) -> Option<u64> {
    let mut bars = [None; 3];
    let read = |offset| pci_read_u32(dev.bus, dev.device, dev.function, offset);
    let mut index = 0;
    while index < bars.len() {
        let offset = 0x10 + (index as u8) * 4;
        let low = read(offset);
        let wide = low & 7 == 4;
        bars[index] = decode_mmio_bar(low, if wide { read(offset + 4) } else { 0 });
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

/// Updates command bits without acknowledging write-one-to-clear PCI status bits.
pub(crate) fn pci_set_command(dev: PciDevice, set: u16, clear: u16) -> u16 {
    let command = pci_read_u16(dev.bus, dev.device, dev.function, 0x04);
    let command = (command | set) & !clear;
    pci_write_u32(dev.bus, dev.device, dev.function, 0x04, u32::from(command));
    pci_read_u16(dev.bus, dev.device, dev.function, 0x04)
}

/// Finds a Realtek RTL8139 with a usable I/O aperture. DMA is enabled by the driver.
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

/// Probes the PCI/PCIe bus for bare-metal Realtek Gigabit controllers marked `r8169-pending`.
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

/// Probes the PCI/PCIe bus for a SATA AHCI controller (`Class 0x01:0x06` or `0x8086:0x2922`).
pub fn probe_ahci_controller() -> Option<(PciDevice, u64, u16)> {
    let mut found = None;
    for_each_pci_func(|dev| {
        let is_ahci = (dev.class_code == PCI_CLASS_MASS_STORAGE && dev.subclass == PCI_SUBCLASS_SATA)
            || (dev.vendor_id == 0x8086 && dev.device_id == 0x2922);
        if is_ahci {
            let pci_cmd = enable_bus_master_and_mmio(dev.bus, dev.device, dev.function);
            let bar5_phys = match read_mmio_bar5(dev.bus, dev.device, dev.function)
                .or_else(|| try_assign_unassigned_mmio_bar(dev.bus, dev.device, dev.function, 0x24, 0xFEB9_0000))
            {
                Some(addr) => addr,
                None => return false,
            };
            found = Some((dev, bar5_phys, pci_cmd));
            return true;
        }
        false
    });
    found
}

/// Probes PCIe for an Intel High Definition Audio controller (Class `0x04`, Subclass `0x03`).
pub fn probe_intel_hda() -> Option<(PciDevice, u64, u16)> {
    let mut found = None;
    for_each_pci_func(|dev| {
        if dev.class_code == 0x04 && dev.subclass == 0x03 {
            let pci_cmd = enable_bus_master_and_mmio(dev.bus, dev.device, dev.function);
            if let Some(bar0_phys) = read_mmio_bar0(dev.bus, dev.device, dev.function) {
                found = Some((dev, bar0_phys, pci_cmd));
                return true;
            }
        }
        false
    });
    found
}

/// Probes PCIe for a Wireless Network Controller (Class `0x02`, Subclass `0x80`).
pub fn probe_wifi_controller() -> Option<(PciDevice, u64, u16)> {
    let mut found = None;
    for_each_pci_func(|dev| {
        if dev.class_code == 0x02 && dev.subclass == 0x80 {
            let pci_cmd = enable_bus_master_and_mmio(dev.bus, dev.device, dev.function);
            if let Some(bar0_phys) = read_mmio_bar0(dev.bus, dev.device, dev.function) {
                found = Some((dev, bar0_phys, pci_cmd));
                return true;
            }
        }
        false
    });
    found
}

/// Probes the PCI/PCIe bus for a PCIe NVMe Controller (`Class 0x01:0x08:0x02` or Subclass `0x08`).
pub fn probe_nvme_controller() -> Option<(PciDevice, u64, u16)> {
    let mut found = None;
    for_each_pci_func(|dev| {
        let is_nvme = dev.class_code == PCI_CLASS_MASS_STORAGE && dev.subclass == PCI_SUBCLASS_NVME;
        if is_nvme {
            let pci_cmd = enable_bus_master_and_mmio(dev.bus, dev.device, dev.function);
            let bar0_phys = match read_mmio_bar0(dev.bus, dev.device, dev.function)
                .or_else(|| try_assign_unassigned_mmio_bar(dev.bus, dev.device, dev.function, 0x10, 0xFEBA_0000))
            {
                Some(addr) => addr,
                None => return false,
            };
            found = Some((dev, bar0_phys, pci_cmd));
            return true;
        }
        false
    });
    found
}

#[derive(Debug, Clone, Copy)]
pub struct DiscoveredUsbDevice {
    pub dev: PciDevice,
    pub bar0_phys: u64,
    pub pci_cmd: u16,
    pub prog_if: u8,
}

/// Discovers all standard USB host controllers (xHCI, EHCI, OHCI, UHCI) on the PCI/PCIe bus.
pub fn probe_all_usb_controllers() -> alloc::vec::Vec<DiscoveredUsbDevice> {
    let mut list = alloc::vec::Vec::new();
    for_each_pci_func(|dev| {
        let is_usb = dev.class_code == PCI_CLASS_SERIAL_BUS && dev.subclass == PCI_SUBCLASS_USB;
        if is_usb {
            let pci_cmd = enable_bus_master_and_mmio(dev.bus, dev.device, dev.function);
            let fallback = 0xFEB8_0000u32 + ((dev.device as u32) << 12);
            if let Some(bar0_phys) = read_mmio_bar0(dev.bus, dev.device, dev.function)
                .or_else(|| try_assign_unassigned_mmio_bar(dev.bus, dev.device, dev.function, 0x10, fallback))
            {
                list.push(DiscoveredUsbDevice {
                    dev,
                    bar0_phys,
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
