//! PCI Express Enhanced Configuration Access Mechanism (ECAM via ACPI MCFG)
//! with transparent fallback to Legacy Mechanism #1 (`0xCF8`/`0xCFC`).

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};

use crate::sync::SpinLock;

const PCI_CONFIG_ADDRESS: u16 = 0x0CF8;
const PCI_CONFIG_DATA: u16 = 0x0CFC;

const ZERO_U64: AtomicU64 = AtomicU64::new(0);
static BUS_ECAM_VIRT: [AtomicU64; 256] = [ZERO_U64; 256];
static ECAM_LOCK: SpinLock<()> = SpinLock::new(());
#[cfg(target_arch = "x86_64")]
static LEGACY_CONFIG_LOCK: SpinLock<()> = SpinLock::new(());
static ECAM_PROBED: AtomicBool = AtomicBool::new(false);
static ECAM_ACTIVE: AtomicBool = AtomicBool::new(false);
static ECAM_PHYS_BASE: AtomicU64 = AtomicU64::new(0);
static ECAM_START_BUS: AtomicU8 = AtomicU8::new(0);
static ECAM_END_BUS: AtomicU8 = AtomicU8::new(0);

#[derive(Clone, Copy, Debug)]
pub struct EcamSnapshot {
    pub active: bool,
    pub phys_base: u64,
    pub start_bus: u8,
    pub end_bus: u8,
}

fn ensure_mcfg_metadata() -> bool {
    if ECAM_PROBED.load(Ordering::Acquire) {
        return ECAM_ACTIVE.load(Ordering::Acquire);
    }
    let _g = ECAM_LOCK.lock();
    if ECAM_PROBED.load(Ordering::Acquire) {
        return ECAM_ACTIVE.load(Ordering::Acquire);
    }
    #[cfg(target_arch = "x86_64")]
    {
        let acpi = crate::arch::x86_64::acpi_tables::info();
        if acpi.valid && acpi.mcfg_ecam_base != 0 && acpi.mcfg_end_bus >= acpi.mcfg_start_bus {
            ECAM_PHYS_BASE.store(acpi.mcfg_ecam_base, Ordering::Release);
            ECAM_START_BUS.store(acpi.mcfg_start_bus, Ordering::Release);
            ECAM_END_BUS.store(acpi.mcfg_end_bus, Ordering::Release);
            ECAM_ACTIVE.store(true, Ordering::Release);
            crate::early_println!(
                "[ostd::bus::ecam] PCIe ECAM (MCFG) activo@{:#x} (buses={}..={}) | Espacio 4096B MMIO habilitado",
                acpi.mcfg_ecam_base,
                acpi.mcfg_start_bus,
                acpi.mcfg_end_bus
            );
        }
    }
    ECAM_PROBED.store(true, Ordering::Release);
    ECAM_ACTIVE.load(Ordering::Acquire)
}

fn bus_ecam_virt(bus: u8) -> u64 {
    let cached = BUS_ECAM_VIRT[bus as usize].load(Ordering::Acquire);
    if cached != 0 {
        return cached;
    }
    if !ensure_mcfg_metadata() {
        return 0;
    }
    let start_bus = ECAM_START_BUS.load(Ordering::Acquire);
    let end_bus = ECAM_END_BUS.load(Ordering::Acquire);
    if bus < start_bus || bus > end_bus {
        return 0;
    }
    let _g = ECAM_LOCK.lock();
    let again = BUS_ECAM_VIRT[bus as usize].load(Ordering::Acquire);
    if again != 0 {
        return again;
    }
    let base_phys = ECAM_PHYS_BASE.load(Ordering::Acquire);
    let Some(bus_phys) = base_phys.checked_add(u64::from(bus - start_bus) << 20) else {
        return 0;
    };
    // 1 MiB covers all 32 devices x 8 functions x 4096 bytes on this PCIe bus
    let Some(virt) = crate::mm::vm_space::mmio::try_map_kernel_mmio(bus_phys, 1 << 20) else {
        return 0;
    };
    BUS_ECAM_VIRT[bus as usize].store(virt, Ordering::Release);
    virt
}

#[inline]
fn legacy_cfg_read_u32(bus: u8, device: u8, function: u8, offset: u16) -> u32 {
    if offset >= 0x100 {
        return 0xFFFF_FFFF;
    }
    let address: u32 = (1u32 << 31)
        | ((bus as u32) << 16)
        | ((device as u32) << 11)
        | ((function as u32) << 8)
        | ((offset as u32) & 0xFC);

    #[cfg(target_arch = "x86_64")]
    // SAFETY: Standard x86 PCI Configuration Mechanism #1 ports (0xCF8/0xCFC) in Ring 0.
    unsafe {
        let _guard = LEGACY_CONFIG_LOCK.lock();
        let value: u32;
        core::arch::asm!("out dx, eax", in("dx") PCI_CONFIG_ADDRESS, in("eax") address, options(nomem, nostack, preserves_flags));
        core::arch::asm!("in eax, dx", out("eax") value, in("dx") PCI_CONFIG_DATA, options(nomem, nostack, preserves_flags));
        value
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (PCI_CONFIG_ADDRESS, PCI_CONFIG_DATA, address);
        0xFFFF_FFFF
    }
}

#[inline]
fn legacy_cfg_write_u32(bus: u8, device: u8, function: u8, offset: u16, value: u32) {
    if offset >= 0x100 {
        return;
    }
    let address: u32 = (1u32 << 31)
        | ((bus as u32) << 16)
        | ((device as u32) << 11)
        | ((function as u32) << 8)
        | ((offset as u32) & 0xFC);

    #[cfg(target_arch = "x86_64")]
    // SAFETY: Standard x86 PCI Configuration Mechanism #1 ports (0xCF8/0xCFC) in Ring 0.
    unsafe {
        let _guard = LEGACY_CONFIG_LOCK.lock();
        core::arch::asm!("out dx, eax", in("dx") PCI_CONFIG_ADDRESS, in("eax") address, options(nomem, nostack, preserves_flags));
        core::arch::asm!("out dx, eax", in("dx") PCI_CONFIG_DATA, in("eax") value, options(nomem, nostack, preserves_flags));
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (PCI_CONFIG_ADDRESS, PCI_CONFIG_DATA, address, value);
    }
}

/// Reads an aligned 32-bit word from the 4096-byte PCIe configuration space (`offset` 0..4095).
#[inline]
pub fn cfg_read_u32(bus: u8, device: u8, function: u8, offset: u16) -> u32 {
    if device >= 32 || function >= 8 || offset >= 4096 {
        return 0xFFFF_FFFF;
    }
    let bus_virt = bus_ecam_virt(bus);
    if bus_virt != 0 {
        let addr = bus_virt + ((device as u64) << 15) + ((function as u64) << 12) + ((offset & 0xFFC) as u64);
        // SAFETY: Reading mapped ECAM configuration MMIO in Ring 0.
        return unsafe { core::ptr::read_volatile(addr as *const u32) };
    }
    legacy_cfg_read_u32(bus, device, function, offset)
}

/// Writes an aligned 32-bit word to the 4096-byte PCIe configuration space (`offset` 0..4095).
#[inline]
pub fn cfg_write_u32(bus: u8, device: u8, function: u8, offset: u16, value: u32) {
    if device >= 32 || function >= 8 || offset >= 4096 {
        return;
    }
    let bus_virt = bus_ecam_virt(bus);
    if bus_virt != 0 {
        let addr = bus_virt + ((device as u64) << 15) + ((function as u64) << 12) + ((offset & 0xFFC) as u64);
        // SAFETY: Writing mapped ECAM configuration MMIO in Ring 0.
        unsafe { core::ptr::write_volatile(addr as *mut u32, value) };
        return;
    }
    legacy_cfg_write_u32(bus, device, function, offset, value);
}

#[inline]
pub fn cfg_read_u16(bus: u8, device: u8, function: u8, offset: u16) -> u16 {
    let dword = cfg_read_u32(bus, device, function, offset);
    let shift = ((offset & 2) * 8) as u32;
    ((dword >> shift) & 0xFFFF) as u16
}

#[inline]
pub fn cfg_read_u8(bus: u8, device: u8, function: u8, offset: u16) -> u8 {
    let dword = cfg_read_u32(bus, device, function, offset);
    let shift = ((offset & 3) * 8) as u32;
    ((dword >> shift) & 0xFF) as u8
}

#[inline]
pub fn cfg_write_u16(bus: u8, device: u8, function: u8, offset: u16, value: u16) {
    if device >= 32 || function >= 8 || offset >= 4096 {
        return;
    }
    let bus_virt = bus_ecam_virt(bus);
    if bus_virt != 0 {
        let addr = bus_virt + ((device as u64) << 15) + ((function as u64) << 12) + ((offset & 0xFFE) as u64);
        // SAFETY: Writing 16-bit ECAM configuration field in Ring 0.
        unsafe { core::ptr::write_volatile(addr as *mut u16, value) };
        return;
    }
    let aligned = offset & 0xFFC;
    let cur = cfg_read_u32(bus, device, function, aligned);
    let shift = ((offset & 2) * 8) as u32;
    let mask = !(0xFFFFu32 << shift);
    let mut updated = (cur & mask) | ((value as u32) << shift);
    if aligned == 0x04 && (offset & 2) == 0 {
        // Never write 1s into PCI Status (W1C bits 16..31) when updating Command.
        updated &= 0x0000_FFFF;
    }
    cfg_write_u32(bus, device, function, aligned, updated);
}

/// Reads any 32-bit or 64-bit MMIO BAR (`bar_idx` in `0..=5`) for a PCIe device.
pub fn read_mmio_bar(bus: u8, device: u8, function: u8, bar_idx: u8) -> Option<u64> {
    if bar_idx > 5 {
        return None;
    }
    let bar_off = 0x10u16 + (bar_idx as u16) * 4;
    let bar_lo = cfg_read_u32(bus, device, function, bar_off);
    if bar_lo == 0xFFFF_FFFF || (bar_lo & 0x1) != 0 {
        return None;
    }
    let bar_type = (bar_lo >> 1) & 0x3;
    let phys = if bar_type == 0x2 && bar_idx < 5 {
        let bar_hi = cfg_read_u32(bus, device, function, bar_off + 4);
        ((bar_hi as u64) << 32) | ((bar_lo & 0xFFFF_FFF0) as u64)
    } else {
        (bar_lo & 0xFFFF_FFF0) as u64
    };
    if phys == 0 { None } else { Some(phys) }
}

/// Counts PCIe Extended Capabilities starting at `0x100` (requires active ECAM MMIO).
pub fn count_pcie_ext_caps(bus: u8, device: u8, function: u8) -> u8 {
    if !ensure_mcfg_metadata() {
        return 0;
    }
    let mut offset: u16 = 0x100;
    let mut count = 0u8;
    for _ in 0..16 {
        let hdr = cfg_read_u32(bus, device, function, offset);
        if hdr == 0 || hdr == 0xFFFF_FFFF || (hdr & 0xFFFF) == 0 {
            break;
        }
        count = count.saturating_add(1);
        let next = ((hdr >> 20) & 0xFFC) as u16;
        if next < 0x100 || next == offset {
            break;
        }
        offset = next;
    }
    count
}

pub fn snapshot() -> EcamSnapshot {
    let _ = ensure_mcfg_metadata();
    EcamSnapshot {
        active: ECAM_ACTIVE.load(Ordering::Acquire),
        phys_base: ECAM_PHYS_BASE.load(Ordering::Acquire),
        start_bus: ECAM_START_BUS.load(Ordering::Acquire),
        end_bus: ECAM_END_BUS.load(Ordering::Acquire),
    }
}
