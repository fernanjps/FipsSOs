//! PCI Express Enhanced Configuration Access Mechanism (ECAM via ACPI MCFG, multi-segment)
//! with transparent fallback to Legacy Mechanism #1 (`0xCF8`/`0xCFC`).

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};

use crate::sync::SpinLock;

const PCI_CONFIG_ADDRESS: u16 = 0x0CF8;
const PCI_CONFIG_DATA: u16 = 0x0CFC;
const MAX_MCFG_SEGMENTS: usize = 8;
const MAX_EXTRA_BUS_MAPS: usize = 32;

#[derive(Clone, Copy, Default)]
pub struct EcamSegment {
    pub base_addr: u64,
    pub segment: u16,
    pub start_bus: u8,
    pub end_bus: u8,
}

#[derive(Clone, Copy, Default)]
struct ExtraBusMap {
    segment: u16,
    bus: u8,
    virt: u64,
}

struct EcamTables {
    segments: [EcamSegment; MAX_MCFG_SEGMENTS],
    seg_count: usize,
    extra_maps: [ExtraBusMap; MAX_EXTRA_BUS_MAPS],
    extra_count: usize,
}

impl EcamTables {
    const fn empty() -> Self {
        Self {
            segments: [EcamSegment { base_addr: 0, segment: 0, start_bus: 0, end_bus: 0 }; MAX_MCFG_SEGMENTS],
            seg_count: 0,
            extra_maps: [ExtraBusMap { segment: 0, bus: 0, virt: 0 }; MAX_EXTRA_BUS_MAPS],
            extra_count: 0,
        }
    }
}

const ZERO_U64: AtomicU64 = AtomicU64::new(0);
static BUS_ECAM_VIRT: [AtomicU64; 256] = [ZERO_U64; 256];
static ECAM_TABLES: SpinLock<EcamTables> = SpinLock::new(EcamTables::empty());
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
    let mut tables = ECAM_TABLES.lock();
    if ECAM_PROBED.load(Ordering::Acquire) {
        return ECAM_ACTIVE.load(Ordering::Acquire);
    }
    #[cfg(target_arch = "x86_64")]
    {
        let acpi = crate::arch::x86_64::acpi_tables::info();
        let count = (acpi.mcfg_count as usize).min(MAX_MCFG_SEGMENTS);
        if acpi.valid && count > 0 {
            for i in 0..count {
                let s = acpi.mcfg_segments[i];
                tables.segments[i] = EcamSegment {
                    base_addr: s.base_addr,
                    segment: s.segment,
                    start_bus: s.start_bus,
                    end_bus: s.end_bus,
                };
            }
            tables.seg_count = count;
            let first = tables.segments[0];
            ECAM_PHYS_BASE.store(first.base_addr, Ordering::Release);
            ECAM_START_BUS.store(first.start_bus, Ordering::Release);
            ECAM_END_BUS.store(first.end_bus, Ordering::Release);
            ECAM_ACTIVE.store(true, Ordering::Release);
            crate::early_println!(
                "[ostd::bus::ecam] PCIe ECAM (MCFG) activo@{:#x} (segs={}, seg0 buses={}..={}) | Espacio 4096B MMIO habilitado",
                first.base_addr,
                count,
                first.start_bus,
                first.end_bus
            );
        }
    }
    let _ = &tables;
    ECAM_PROBED.store(true, Ordering::Release);
    ECAM_ACTIVE.load(Ordering::Acquire)
}

/// Returns all discovered ACPI MCFG ECAM segments (used by recursive PCIe bus enumeration).
pub fn mcfg_segments() -> ([EcamSegment; MAX_MCFG_SEGMENTS], usize) {
    let _ = ensure_mcfg_metadata();
    let t = ECAM_TABLES.lock();
    (t.segments, t.seg_count)
}

fn bus_ecam_virt_seg(segment: u16, bus: u8) -> u64 {
    if segment == 0 {
        let cached = BUS_ECAM_VIRT[bus as usize].load(Ordering::Acquire);
        if cached != 0 {
            return cached;
        }
    }
    if !ensure_mcfg_metadata() {
        return 0;
    }
    let mut tables = ECAM_TABLES.lock();
    if segment == 0 {
        let again = BUS_ECAM_VIRT[bus as usize].load(Ordering::Acquire);
        if again != 0 {
            return again;
        }
    } else {
        for m in &tables.extra_maps[..tables.extra_count] {
            if m.segment == segment && m.bus == bus {
                return m.virt;
            }
        }
    }
    let Some(seg) = tables.segments[..tables.seg_count]
        .iter()
        .copied()
        .find(|s| s.segment == segment && bus >= s.start_bus && bus <= s.end_bus)
    else {
        return 0;
    };
    // PCI Firmware Spec: MCFG base_addr corresponds to bus 0 of the segment group.
    let Some(bus_phys) = seg.base_addr.checked_add(u64::from(bus) << 20) else {
        return 0;
    };
    let Some(virt) = crate::mm::vm_space::mmio::try_map_kernel_mmio(bus_phys, 1 << 20) else {
        return 0;
    };
    if segment == 0 {
        BUS_ECAM_VIRT[bus as usize].store(virt, Ordering::Release);
    } else if tables.extra_count < MAX_EXTRA_BUS_MAPS {
        let idx = tables.extra_count;
        tables.extra_maps[idx] = ExtraBusMap { segment, bus, virt };
        tables.extra_count += 1;
    }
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

/// Reads an aligned 32-bit word from PCIe config space for `segment` (`0` supports legacy `0xCF8`/`0xCFC`).
#[inline]
pub fn cfg_read_u32_seg(segment: u16, bus: u8, device: u8, function: u8, offset: u16) -> u32 {
    if device >= 32 || function >= 8 || offset >= 4096 {
        return 0xFFFF_FFFF;
    }
    let bus_virt = bus_ecam_virt_seg(segment, bus);
    if bus_virt != 0 {
        let addr = bus_virt + ((device as u64) << 15) + ((function as u64) << 12) + ((offset & 0xFFC) as u64);
        // SAFETY: Reading mapped ECAM configuration MMIO in Ring 0.
        return unsafe { core::ptr::read_volatile(addr as *const u32) };
    }
    if segment == 0 {
        legacy_cfg_read_u32(bus, device, function, offset)
    } else {
        0xFFFF_FFFF
    }
}

/// Writes an aligned 32-bit word to PCIe config space for `segment`.
#[inline]
pub fn cfg_write_u32_seg(segment: u16, bus: u8, device: u8, function: u8, offset: u16, value: u32) {
    if device >= 32 || function >= 8 || offset >= 4096 {
        return;
    }
    let bus_virt = bus_ecam_virt_seg(segment, bus);
    if bus_virt != 0 {
        let addr = bus_virt + ((device as u64) << 15) + ((function as u64) << 12) + ((offset & 0xFFC) as u64);
        // SAFETY: Writing mapped ECAM configuration MMIO in Ring 0.
        unsafe { core::ptr::write_volatile(addr as *mut u32, value) };
        return;
    }
    if segment == 0 {
        legacy_cfg_write_u32(bus, device, function, offset, value);
    }
}

#[inline]
pub fn cfg_read_u32(bus: u8, device: u8, function: u8, offset: u16) -> u32 {
    cfg_read_u32_seg(0, bus, device, function, offset)
}

#[inline]
pub fn cfg_write_u32(bus: u8, device: u8, function: u8, offset: u16, value: u32) {
    cfg_write_u32_seg(0, bus, device, function, offset, value);
}

#[inline]
pub fn cfg_read_u16_seg(segment: u16, bus: u8, device: u8, function: u8, offset: u16) -> u16 {
    let dword = cfg_read_u32_seg(segment, bus, device, function, offset);
    let shift = ((offset & 2) * 8) as u32;
    ((dword >> shift) & 0xFFFF) as u16
}

#[inline]
pub fn cfg_read_u8_seg(segment: u16, bus: u8, device: u8, function: u8, offset: u16) -> u8 {
    let dword = cfg_read_u32_seg(segment, bus, device, function, offset);
    let shift = ((offset & 3) * 8) as u32;
    ((dword >> shift) & 0xFF) as u8
}

#[inline]
pub fn cfg_read_u16(bus: u8, device: u8, function: u8, offset: u16) -> u16 {
    cfg_read_u16_seg(0, bus, device, function, offset)
}

#[inline]
pub fn cfg_read_u8(bus: u8, device: u8, function: u8, offset: u16) -> u8 {
    cfg_read_u8_seg(0, bus, device, function, offset)
}

#[inline]
pub fn cfg_write_u16(bus: u8, device: u8, function: u8, offset: u16, value: u16) {
    if device >= 32 || function >= 8 || offset >= 4096 {
        return;
    }
    let bus_virt = bus_ecam_virt_seg(0, bus);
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
        updated &= 0x0000_FFFF;
    }
    cfg_write_u32(bus, device, function, aligned, updated);
}

/// Reads any 32-bit or 64-bit MMIO BAR (`bar_idx` in `0..=5`) for a PCIe device.
/// Rejects 64-bit `BAR5` (offset `0x28` is CardBus CIS Pointer, never a BAR upper half).
pub fn read_mmio_bar(bus: u8, device: u8, function: u8, bar_idx: u8) -> Option<u64> {
    if bar_idx > 5 {
        return None;
    }
    let bar_off = 0x10u16 + (bar_idx as u16) * 4;
    let bar_lo = cfg_read_u32(bus, device, function, bar_off);
    let bar_hi = if bar_idx < 5 && (bar_lo & 0x7) == 0x4 {
        Some(cfg_read_u32(bus, device, function, bar_off + 4))
    } else {
        None
    };
    super::pcie::decode_bar(bar_idx, bar_lo, bar_hi)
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
