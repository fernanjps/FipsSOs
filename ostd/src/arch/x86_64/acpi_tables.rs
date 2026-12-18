//! Real ACPI Table Parser (RSDP, RSDT/XSDT, MADT/APIC, FADT/FACP) via Limine `RsdpRequest`.
//!
//! Zero hardcoded fallbacks: if ACPI tables are absent or fail checksum validation,
//! `AcpiInfo::valid` remains `false` and callers must handle absence explicitly.

use core::ptr::read_unaligned;
use limine::memory_map::EntryType;
use crate::mm::{hhdm_offset, vm_space::mmio::map_kernel_firmware};
use crate::sync::SpinLock;

mod aml;
use aml::parse_s5;

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct RsdpV1 {
    signature: [u8; 8],
    checksum: u8,
    oem_id: [u8; 6],
    revision: u8,
    rsdt_address: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct RsdpV2 {
    v1: RsdpV1,
    length: u32,
    xsdt_address: u64,
    extended_checksum: u8,
    reserved: [u8; 3],
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct SdtHeader {
    signature: [u8; 4],
    length: u32,
    revision: u8,
    checksum: u8,
    oem_id: [u8; 6],
    oem_table_id: [u8; 8],
    oem_revision: u32,
    creator_id: u32,
    creator_revision: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct GenericAddress {
    pub address_space: u8,
    pub bit_width: u8,
    pub bit_offset: u8,
    pub access_size: u8,
    pub address: u64,
}

/// Discovered I/O APIC entry from ACPI MADT.
#[derive(Clone, Copy, Debug, Default)]
pub struct IoApicInfo {
    pub id: u8,
    pub mmio_addr: u32,
    pub gsi_base: u32,
}

/// Discovered MADT Interrupt Source Override (Type 2) mapping legacy ISA IRQ to GSI.
#[derive(Clone, Copy, Debug, Default)]
pub struct IsoEntry {
    pub bus: u8,
    pub irq_source: u8,
    pub gsi: u32,
    pub flags: u16,
}

/// Discovered PCIe MCFG ECAM allocation entry (ACPI PCI Firmware Spec).
#[derive(Clone, Copy, Debug, Default)]
pub struct McfgSegment {
    pub base_addr: u64,
    pub segment: u16,
    pub start_bus: u8,
    pub end_bus: u8,
}

/// Parsed hardware facts from ACPI RSDP -> XSDT/RSDT -> MADT, FADT, MCFG, and HPET.
#[derive(Clone, Copy, Debug)]
pub struct AcpiInfo {
    pub valid: bool,
    pub revision: u8,
    pub rsdp_phys: u64,
    pub madt_phys: u64,
    pub fadt_phys: u64,
    pub mcfg_phys: u64,
    pub hpet_phys: u64,
    pub local_apic_addr: u64,
    pub cpu_count: u8,
    pub has_x2apic_madt: bool,
    pub local_apic_ids: [u32; 64],
    pub ioapic_count: u8,
    pub ioapics: [IoApicInfo; 8],
    pub iso_count: u8,
    pub isos: [IsoEntry; 16],
    pub mcfg_ecam_base: u64,
    pub mcfg_segment: u16,
    pub mcfg_start_bus: u8,
    pub mcfg_end_bus: u8,
    pub mcfg_count: u8,
    pub mcfg_segments: [McfgSegment; 8],
    pub hpet_mmio_base: u64,
    pub pm1a_cnt_blk: u32,
    pub pm1b_cnt_blk: u32,
    pub dsdt_phys: u64,
    pub s5_slp_typa: Option<u8>,
    pub s5_slp_typb: Option<u8>,
    pub reset_reg_space: u8,
    pub reset_reg_addr: u64,
    pub reset_value: u8,
}

impl AcpiInfo {
    const fn empty() -> Self {
        const EMPTY_IOAPIC: IoApicInfo = IoApicInfo { id: 0, mmio_addr: 0, gsi_base: 0 };
        const EMPTY_ISO: IsoEntry = IsoEntry { bus: 0, irq_source: 0, gsi: 0, flags: 0 };
        const EMPTY_MCFG: McfgSegment = McfgSegment { base_addr: 0, segment: 0, start_bus: 0, end_bus: 0 };
        Self {
            valid: false,
            revision: 0,
            rsdp_phys: 0,
            madt_phys: 0,
            fadt_phys: 0,
            mcfg_phys: 0,
            hpet_phys: 0,
            local_apic_addr: 0,
            cpu_count: 0,
            has_x2apic_madt: false,
            local_apic_ids: [0; 64],
            ioapic_count: 0,
            ioapics: [EMPTY_IOAPIC; 8],
            iso_count: 0,
            isos: [EMPTY_ISO; 16],
            mcfg_ecam_base: 0,
            mcfg_segment: 0,
            mcfg_start_bus: 0,
            mcfg_end_bus: 0,
            mcfg_count: 0,
            mcfg_segments: [EMPTY_MCFG; 8],
            hpet_mmio_base: 0,
            pm1a_cnt_blk: 0,
            pm1b_cnt_blk: 0,
            dsdt_phys: 0,
            s5_slp_typa: None,
            s5_slp_typb: None,
            reset_reg_space: 0,
            reset_reg_addr: 0,
            reset_value: 0,
        }
    }
}

static ACPI_INFO: SpinLock<AcpiInfo> = SpinLock::new(AcpiInfo::empty());

const SDT_HEADER_LEN: usize = core::mem::size_of::<SdtHeader>();

fn firmware_bytes(phys: u64, len: usize) -> Option<&'static [u8]> {
    let end = phys.checked_add(len as u64)?;
    // Limine revision 3 leaves ACPI pages unmapped. SeaBIOS can mark them RESERVED.
    if phys == 0 || !crate::boot::memory_map()?.iter().any(|entry| {
        matches!(entry.entry_type, EntryType::ACPI_RECLAIMABLE | EntryType::ACPI_NVS
            | EntryType::RESERVED | EntryType::BOOTLOADER_RECLAIMABLE)
            && phys >= entry.base
            && entry.base.checked_add(entry.length).is_some_and(|limit| end <= limit)
    }) {
        return None;
    }
    let vaddr = map_kernel_firmware(phys, len)?;
    // SAFETY: the entire byte range is contained in firmware memory and mapped by the kernel.
    Some(unsafe { core::slice::from_raw_parts(vaddr as *const u8, len) })
}

fn checksum_ok(bytes: &[u8]) -> bool {
    bytes.iter().copied().fold(0u8, u8::wrapping_add) == 0
}

fn sdt(phys: u64, signature: &[u8; 4], min: usize, max: usize) -> Option<&'static [u8]> {
    let header = firmware_bytes(phys, SDT_HEADER_LEN)?;
    let len = u32::from_le_bytes(header[4..8].try_into().ok()?) as usize;
    if &header[..4] != signature || !(min..=max).contains(&len) {
        return None;
    }
    let table = firmware_bytes(phys, len)?;
    checksum_ok(table).then_some(table)
}

unsafe fn parse_madt(phys: u64, info: &mut AcpiInfo) {
    let Some(table) = sdt(phys, b"APIC", 44, 65536) else { return; };
    let (base, len) = (table.as_ptr(), table.len());
    info.madt_phys = phys;
    info.local_apic_addr = read_unaligned(base.add(36) as *const u32) as u64;

    let mut off = 44usize;
    while off + 2 <= len {
        let rec_type = *base.add(off);
        let rec_len = *base.add(off + 1) as usize;
        if rec_len < 2 || off + rec_len > len {
            break;
        }
        match rec_type {
            0 if rec_len >= 8 => {
                let apic_id = u32::from(*base.add(off + 3));
                let flags = read_unaligned(base.add(off + 4) as *const u32);
                let count = info.cpu_count as usize;
                let duplicate = info.local_apic_ids[..count].contains(&apic_id);
                if (flags & 0x03) != 0 && !duplicate && count < info.local_apic_ids.len() {
                    info.local_apic_ids[count] = apic_id;
                    info.cpu_count += 1;
                }
            }
            1 if rec_len >= 12 => {
                let id = *base.add(off + 2);
                let mmio_addr = read_unaligned(base.add(off + 4) as *const u32);
                let gsi_base = read_unaligned(base.add(off + 8) as *const u32);
                if (info.ioapic_count as usize) < info.ioapics.len() {
                    let idx = info.ioapic_count as usize;
                    info.ioapics[idx] = IoApicInfo { id, mmio_addr, gsi_base };
                    info.ioapic_count += 1;
                }
            }
            2 if rec_len >= 10 => {
                let bus = *base.add(off + 2);
                let irq_source = *base.add(off + 3);
                let gsi = read_unaligned(base.add(off + 4) as *const u32);
                let flags = read_unaligned(base.add(off + 8) as *const u16);
                let idx = info.iso_count as usize;
                if idx < info.isos.len() {
                    info.isos[idx] = IsoEntry { bus, irq_source, gsi, flags };
                }
                info.iso_count = info.iso_count.saturating_add(1);
            }
            5 if rec_len >= 12 => {
                info.local_apic_addr = read_unaligned(base.add(off + 4) as *const u64);
            }
            9 if rec_len >= 16 => {
                // ACPI MADT Type 9: Processor Local x2APIC (32-bit x2APIC ID)
                let x2apic_id = read_unaligned(base.add(off + 4) as *const u32);
                let flags = read_unaligned(base.add(off + 8) as *const u32);
                if (flags & 0x03) != 0 {
                    info.has_x2apic_madt = true;
                    let count = info.cpu_count as usize;
                    if !info.local_apic_ids[..count].contains(&x2apic_id)
                        && count < info.local_apic_ids.len()
                    {
                        info.local_apic_ids[count] = x2apic_id;
                        info.cpu_count += 1;
                    }
                }
            }
            _ => {}
        }
        off += rec_len;
    }
}

unsafe fn parse_fadt(phys: u64, info: &mut AcpiInfo) {
    let Some(table) = sdt(phys, b"FACP", 116, 65536) else { return; };
    let base = table.as_ptr();
    let flags = read_unaligned(base.add(112) as *const u32);
    info.fadt_phys = phys;
    if flags & (1 << 20) == 0 && table[89] == 2 {
        info.pm1a_cnt_blk = pm1_port(table, 196, 64);
        info.pm1b_cnt_blk = pm1_port(table, 208, 68);
    }
    if table.len() >= 129 && flags & (1 << 10) != 0 {
        let gas = read_unaligned(base.add(116) as *const GenericAddress);
        if gas.bit_width == 8 && gas.bit_offset == 0 && matches!(gas.access_size, 0 | 1) {
            info.reset_reg_space = gas.address_space;
            info.reset_reg_addr = gas.address;
            info.reset_value = table[128];
        }
    }
    let dsdt = read_unaligned(base.add(40) as *const u32) as u64;
    let x_dsdt = table.get(140..148)
        .map(|bytes| u64::from_le_bytes(bytes.try_into().unwrap_or_default()))
        .unwrap_or(0);
    // Support modern large UEFI DSDT tables without truncating at 512 KiB (up to 16 MiB).
    for addr in [x_dsdt, dsdt] {
        if let Some(dsdt_table) = sdt(addr, b"DSDT", SDT_HEADER_LEN, 16 * 1024 * 1024) {
            info.dsdt_phys = addr;
            if let Some((a, b)) = parse_s5(&dsdt_table[SDT_HEADER_LEN..]) {
                info.s5_slp_typa = Some(a);
                info.s5_slp_typb = Some(b);
            }
            break;
        }
    }
}

fn pm1_port(table: &[u8], extended: usize, legacy: usize) -> u32 {
    if let Some(gas) = table.get(extended..extended + 12) {
        let address = u64::from_le_bytes(gas[4..].try_into().unwrap_or_default());
        if gas[0] == 1 && gas[1] == 16 && gas[2] == 0 && matches!(gas[3], 0 | 2)
            && (1..u16::MAX as u64).contains(&address)
        {
            return address as u32;
        }
    }
    let address = u32::from_le_bytes(table[legacy..legacy + 4].try_into().unwrap_or_default());
    if address < u16::MAX as u32 { address } else { 0 }
}

unsafe fn parse_mcfg(phys: u64, info: &mut AcpiInfo) {
    let Some(table) = sdt(phys, b"MCFG", 60, 65536) else { return; };
    let base = table.as_ptr();
    info.mcfg_phys = phys;
    let mut off = 44usize;
    while off + 16 <= table.len() {
        let base_addr = read_unaligned(base.add(off) as *const u64);
        let segment = read_unaligned(base.add(off + 8) as *const u16);
        let start_bus = *base.add(off + 10);
        let end_bus = *base.add(off + 11);
        if base_addr != 0 && base_addr & 0xfffff == 0 && end_bus >= start_bus
            && base_addr.checked_add((u64::from(end_bus) + 1) << 20).is_some()
        {
            let idx = info.mcfg_count as usize;
            if idx < info.mcfg_segments.len() {
                info.mcfg_segments[idx] = McfgSegment {
                    base_addr,
                    segment,
                    start_bus,
                    end_bus,
                };
                info.mcfg_count += 1;
            }
            if info.mcfg_ecam_base == 0 {
                info.mcfg_ecam_base = base_addr;
                info.mcfg_segment = segment;
                info.mcfg_start_bus = start_bus;
                info.mcfg_end_bus = end_bus;
            }
        }
        off += 16;
    }
}

unsafe fn parse_hpet(phys: u64, info: &mut AcpiInfo) {
    let Some(table) = sdt(phys, b"HPET", 56, 65536) else { return; };
    let base = table.as_ptr();
    info.hpet_phys = phys;
    let ga = read_unaligned(base.add(40) as *const GenericAddress);
    if ga.address_space == 0 && ga.address != 0 {
        info.hpet_mmio_base = ga.address;
    }
}

// Legacy BIOS may omit the ROM window from E820. Accept only the small
// Limine-supplied RSDP there, and never alias RAM or bootloader allocations.
// Referenced SDTs still go through the full memory map and checksum checks.
fn rsdp_bytes(phys: u64, len: usize) -> Option<&'static [u8]> {
    if let Some(bytes) = firmware_bytes(phys, len) { return Some(bytes); }
    let end = phys.checked_add(len as u64)?;
    if len > 64 || phys < 0xe0000 || end > 0x100000 || phys % 16 != 0
        || crate::boot::memory_map()?.iter().any(|entry|
            entry.base < end && phys < entry.base.saturating_add(entry.length))
    {
        return None;
    }
    let vaddr = map_kernel_firmware(phys, len)?;
    // SAFETY: bounded read-only firmware mapping within the PC BIOS ROM window.
    Some(unsafe { core::slice::from_raw_parts(vaddr as *const u8, len) })
}

/// Discovers and parses ACPI RSDP, XSDT/RSDT, MADT, FADT, MCFG, and HPET tables from Limine.
pub fn init() {
    let Some(raw_addr) = crate::boot::rsdp_addr() else {
        crate::early_println!("[ostd::acpi] Limine RsdpRequest sin respuesta (ACPI no disponible)");
        return;
    };
    let rsdp_phys = raw_addr.checked_sub(hhdm_offset()).unwrap_or(raw_addr);
    let Some(rsdp) = rsdp_bytes(rsdp_phys, core::mem::size_of::<RsdpV1>()) else { return; };
    if !rsdp.starts_with(b"RSD PTR ") || !checksum_ok(rsdp) {
        crate::early_println!("[ostd::acpi] RSDP invalido o checksum v1 fallido en {:#x}", rsdp_phys);
        return;
    }

    let mut info = AcpiInfo::empty();
    info.rsdp_phys = rsdp_phys;
    // SAFETY: validated slices below cover each unaligned field accessed by the parsers.
    unsafe {
        let v1 = read_unaligned(rsdp.as_ptr() as *const RsdpV1);
        info.revision = v1.revision;
        let xsdt = if v1.revision >= 2 {
            let min = core::mem::size_of::<RsdpV2>();
            rsdp_bytes(rsdp_phys, min).and_then(|head| {
                let v2 = read_unaligned(head.as_ptr() as *const RsdpV2);
                let len = v2.length as usize;
                if !(min..=64).contains(&len) || !checksum_ok(rsdp_bytes(rsdp_phys, len)?) {
                    return None;
                }
                sdt(v2.xsdt_address, b"XSDT", SDT_HEADER_LEN, 65536)
                    .filter(|table| (table.len() - SDT_HEADER_LEN) % 8 == 0)
            })
        } else {
            None
        };
        let (root, entry_sz) = if let Some(xsdt) = xsdt {
            (xsdt, 8)
        } else if let Some(rsdt) = sdt(u64::from(v1.rsdt_address), b"RSDT", SDT_HEADER_LEN, 65536)
            .filter(|table| (table.len() - SDT_HEADER_LEN) % 4 == 0)
        {
            (rsdt, 4)
        } else {
            crate::early_println!("[ostd::acpi] XSDT/RSDT ausente o invalida");
            return;
        };
        let sdt_ptr = root.as_ptr();
        let count = (root.len() - SDT_HEADER_LEN) / entry_sz;
        for i in 0..count {
            let tbl_phys = if entry_sz == 8 {
                read_unaligned(sdt_ptr.add(36 + i * 8) as *const u64)
            } else {
                read_unaligned(sdt_ptr.add(36 + i * 4) as *const u32) as u64
            };
            match firmware_bytes(tbl_phys, 4) {
                Some(b"APIC") => parse_madt(tbl_phys, &mut info),
                Some(b"FACP") => parse_fadt(tbl_phys, &mut info),
                Some(b"MCFG") => parse_mcfg(tbl_phys, &mut info),
                Some(b"HPET") => parse_hpet(tbl_phys, &mut info),
                _ => {}
            }
        }
        // Some firmware publishes an incomplete XSDT but a working legacy
        // root. Retry only the MADT, without duplicating CPUs or overrides.
        if entry_sz == 8 && info.ioapic_count == 0 {
            if let Some(rsdt) = sdt(u64::from(v1.rsdt_address), b"RSDT", SDT_HEADER_LEN, 65536) {
                for raw in rsdt[SDT_HEADER_LEN..].chunks_exact(4) {
                    let mut alt = AcpiInfo::empty();
                    parse_madt(u64::from(u32::from_le_bytes(raw.try_into().unwrap())), &mut alt);
                    if alt.ioapic_count != 0 {
                        info.madt_phys = alt.madt_phys;
                        info.local_apic_addr = alt.local_apic_addr;
                        info.local_apic_ids = alt.local_apic_ids;
                        info.cpu_count = alt.cpu_count;
                        info.has_x2apic_madt = alt.has_x2apic_madt;
                        info.ioapics = alt.ioapics;
                        info.ioapic_count = alt.ioapic_count;
                        info.isos = alt.isos;
                        info.iso_count = alt.iso_count;
                        break;
                    }
                }
            }
        }
        info.valid = true;
    }

    *ACPI_INFO.lock() = info;
    crate::early_println!(
        "[ostd::acpi] RSDP@{:#x} (rev={}) | MADT@{:#x} LAPIC={:#x} CPUs={} IOAPICs={} ISO={}",
        info.rsdp_phys, info.revision, info.madt_phys, info.local_apic_addr,
        info.cpu_count, info.ioapic_count, info.iso_count
    );
    crate::early_println!(
        "[ostd::acpi] FADT@{:#x} PM1a_CNT={:#x} | MCFG@{:#x} ECAM={:#x} (seg={}, buses={}..={}) | HPET@{:#x} MMIO={:#x}",
        info.fadt_phys, info.pm1a_cnt_blk, info.mcfg_phys, info.mcfg_ecam_base,
        info.mcfg_segment, info.mcfg_start_bus, info.mcfg_end_bus,
        info.hpet_phys, info.hpet_mmio_base
    );
}

/// Returns the parsed ACPI hardware table snapshot.
pub fn info() -> AcpiInfo {
    *ACPI_INFO.lock()
}

/// Returns the FADT `PM1a_CNT_BLK` I/O port if discovered.
pub fn pm1a_cnt_port() -> Option<u16> {
    let i = *ACPI_INFO.lock();
    if i.valid && i.pm1a_cnt_blk != 0 && i.pm1a_cnt_blk <= u16::MAX as u32 {
        Some(i.pm1a_cnt_blk as u16)
    } else {
        None
    }
}

/// Returns the FADT `PM1b_CNT_BLK` I/O port if discovered.
pub fn pm1b_cnt_port() -> Option<u16> {
    let i = *ACPI_INFO.lock();
    if i.valid && i.pm1b_cnt_blk != 0 && i.pm1b_cnt_blk <= u16::MAX as u32 {
        Some(i.pm1b_cnt_blk as u16)
    } else {
        None
    }
}

/// Returns `(SLP_TYPa, SLP_TYPb)` decoded from the DSDT `_S5` package if discovered.
pub fn s5_sleep_types() -> Option<(u8, u8)> {
    let i = *ACPI_INFO.lock();
    if i.valid {
        Some((i.s5_slp_typa?, i.s5_slp_typb?))
    } else {
        None
    }
}

/// Returns the FADT `RESET_REG` `(address_space, address, reset_value)` if discovered.
pub fn reset_reg() -> Option<(u8, u64, u8)> {
    let i = *ACPI_INFO.lock();
    if i.valid && i.reset_reg_addr != 0 {
        Some((i.reset_reg_space, i.reset_reg_addr, i.reset_value))
    } else {
        None
    }
}
