//! I/O APIC, Legacy 8259 PIC Masking, 8254 PIT & HPET Hardware Controller (`ostd::arch::x86_64::ioapic`).

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};

use super::acpi_tables::AcpiInfo;
use crate::sync::SpinLock;

const IOREGSEL_OFFSET: usize = 0x00;
const IOWIN_OFFSET: usize = 0x10;

const IOAPIC_REG_ID: u32 = 0x00;
const IOAPIC_REG_VER: u32 = 0x01;
const IOAPIC_REG_REDTBL_BASE: u32 = 0x10;

const REDTBL_MASK: u32 = 1 << 16;
const REDTBL_ACTIVE_LOW: u32 = 1 << 13;
const REDTBL_LEVEL_TRIG: u32 = 1 << 15;

// HPET MMIO register offsets
const HPET_REG_GCAP_ID: u64 = 0x00;
const HPET_REG_GEN_CONF: u64 = 0x10;
const HPET_REG_MAIN_CNT: u64 = 0x0F0;

static IOAPIC_ACTIVE: AtomicBool = AtomicBool::new(false);
static PIC8259_MASKED: AtomicBool = AtomicBool::new(false);
static BSP_APIC_ID: AtomicU8 = AtomicU8::new(0);
static IOAPIC_ID: AtomicU8 = AtomicU8::new(0);
static IOAPIC_VER: AtomicU8 = AtomicU8::new(0);
static IOAPIC_MAX_REDIRS: AtomicU8 = AtomicU8::new(0);
static IOAPIC_COUNT: AtomicU8 = AtomicU8::new(0);
static IOAPIC_MMIO_PHYS: AtomicU64 = AtomicU64::new(0);
static TIMER_GSI: AtomicU32 = AtomicU32::new(0);
static KB_GSI: AtomicU32 = AtomicU32::new(1);
static MOUSE_GSI: AtomicU32 = AtomicU32::new(12);

#[derive(Clone, Copy, Default)]
struct ActiveIoApic {
    id: u8,
    ver: u8,
    max_redirs: u8,
    gsi_base: u32,
    mmio_phys: u64,
    mmio_virt: u64,
}

static ACTIVE_IOAPICS: SpinLock<([ActiveIoApic; 8], usize)> = SpinLock::new((
    [ActiveIoApic { id: 0, ver: 0, max_redirs: 0, gsi_base: 0, mmio_phys: 0, mmio_virt: 0 }; 8],
    0,
));

static HPET_ACTIVE: AtomicBool = AtomicBool::new(false);
static HPET_VIRT: AtomicU64 = AtomicU64::new(0);
static HPET_PHYS: AtomicU64 = AtomicU64::new(0);
static HPET_PERIOD_FS: AtomicU32 = AtomicU32::new(0);
static HPET_FREQ_HZ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug)]
pub struct IoApicSnapshot {
    pub active: bool,
    pub pic8259_masked: bool,
    pub ioapic_id: u8,
    pub ioapic_ver: u8,
    pub max_redirs: u8,
    pub mmio_phys: u64,
    pub bsp_lapic_id: u8,
    pub timer_gsi: u32,
    pub kb_gsi: u32,
    pub mouse_gsi: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct HpetSnapshot {
    pub active: bool,
    pub mmio_phys: u64,
    pub period_fs: u32,
    pub freq_hz: u64,
    pub counter: u64,
}

#[inline]
unsafe fn outb(port: u16, value: u8) {
    core::arch::asm!(
        "out dx, al",
        in("dx") port,
        in("al") value,
        options(nomem, nostack, preserves_flags)
    );
}

#[inline]
unsafe fn ioapic_read(mmio_virt: u64, reg: u32) -> u32 {
    core::ptr::write_volatile((mmio_virt + IOREGSEL_OFFSET as u64) as *mut u32, reg);
    core::ptr::read_volatile((mmio_virt + IOWIN_OFFSET as u64) as *const u32)
}

#[inline]
unsafe fn ioapic_write(mmio_virt: u64, reg: u32, val: u32) {
    core::ptr::write_volatile((mmio_virt + IOREGSEL_OFFSET as u64) as *mut u32, reg);
    core::ptr::write_volatile((mmio_virt + IOWIN_OFFSET as u64) as *mut u32, val);
}

fn resolve_isa_iso(acpi: &AcpiInfo, isa_irq: u8) -> (u32, u16) {
    let count = (acpi.iso_count as usize).min(acpi.isos.len());
    for entry in &acpi.isos[..count] {
        if entry.bus == 0 && entry.irq_source == isa_irq {
            return (entry.gsi, entry.flags);
        }
    }
    (isa_irq as u32, 0)
}

unsafe fn route_ioapic_isa(
    mmio_virt: u64,
    gsi_base: u32,
    max_redirs: u8,
    gsi: u32,
    flags: u16,
    vector: u8,
    dest_apic_id: u8,
) {
    if gsi < gsi_base {
        return;
    }
    let idx = gsi - gsi_base;
    if idx >= max_redirs as u32 {
        return;
    }
    let polarity = flags & 0x03;
    let trigger = (flags >> 2) & 0x03;
    let mut low: u32 = vector as u32;
    if polarity == 0x03 {
        low |= REDTBL_ACTIVE_LOW;
    }
    if trigger == 0x03 {
        low |= REDTBL_LEVEL_TRIG;
    }
    let high: u32 = (dest_apic_id as u32) << 24;
    let reg_lo = IOAPIC_REG_REDTBL_BASE + idx * 2;
    ioapic_write(mmio_virt, reg_lo + 1, high);
    ioapic_write(mmio_virt, reg_lo, low);
}

unsafe fn init_hpet(acpi: &AcpiInfo) {
    if !acpi.valid || acpi.hpet_mmio_base == 0 {
        return;
    }
    let virt = crate::mm::map_kernel_mmio(acpi.hpet_mmio_base, 4096);
    let gcap = core::ptr::read_volatile((virt + HPET_REG_GCAP_ID) as *const u64);
    let period_fs = (gcap >> 32) as u32;
    if period_fs == 0 || period_fs > 100_000_000 {
        return;
    }
    let freq_hz = 1_000_000_000_000_000u64 / (period_fs as u64);

    // Enable main counter (ENABLE_CNF bit 0 = 1) while explicitly keeping LEG_RT_CNF (bit 1) = 0
    // so the 8254 PIT continues firing GSI 2 via the I/O APIC.
    let gen_conf_ptr = (virt + HPET_REG_GEN_CONF) as *mut u64;
    let cur_conf = core::ptr::read_volatile(gen_conf_ptr);
    core::ptr::write_volatile(gen_conf_ptr, (cur_conf | 1u64) & !(1u64 << 1));

    HPET_VIRT.store(virt, Ordering::Release);
    HPET_PHYS.store(acpi.hpet_mmio_base, Ordering::Release);
    HPET_PERIOD_FS.store(period_fs, Ordering::Release);
    HPET_FREQ_HZ.store(freq_hz, Ordering::Release);
    HPET_ACTIVE.store(true, Ordering::Release);

    crate::early_println!(
        "[ostd::hpet] HPET activo@{:#x} | clk_period={} fs ({} Hz) | LEG_RT_CNF=0 (PIT->GSI preservado)",
        acpi.hpet_mmio_base,
        period_fs,
        freq_hz
    );
}

unsafe fn route_gsi_across_ioapics(
    ioapics: &[ActiveIoApic],
    gsi: u32,
    flags: u16,
    vector: u8,
    dest_apic_id: u8,
) -> bool {
    for ioa in ioapics {
        if gsi >= ioa.gsi_base && gsi < ioa.gsi_base.saturating_add(u32::from(ioa.max_redirs)) {
            route_ioapic_isa(ioa.mmio_virt, ioa.gsi_base, ioa.max_redirs, gsi, flags, vector, dest_apic_id);
            return true;
        }
    }
    false
}

/// Initializes the 8254 PIT, remaps & masks the legacy 8259 PICs when ACPI I/O APIC is available,
/// initializes ALL MADT I/O APICs, routes Timer (`0x20`), PS/2 Keyboard (`0x21`) and PS/2 Mouse (`0x2C`)
/// via MADT ISO + matching I/O APIC, and enables the HPET monotonic hardware counter.
pub unsafe fn init_interrupt_controllers(bsp_apic: u8) {
    // 1. Remap Master & Slave 8259 PIC out of exception vectors (0x20..0x2F)
    outb(0x20, 0x11);
    outb(0xA0, 0x11);
    outb(0x21, 0x20);
    outb(0xA1, 0x28);
    outb(0x21, 0x04);
    outb(0xA1, 0x02);
    outb(0x21, 0x01);
    outb(0xA1, 0x01);

    // Configure 8254 PIT Channel 0: rate generator (mode 2), ~100 Hz (divisor = 11931 = 0x2E9B)
    outb(0x43, 0x34);
    outb(0x40, 0x9B);
    outb(0x40, 0x2E);

    let acpi = super::acpi_tables::info();
    let madt_ioapic_count = if acpi.valid {
        (acpi.ioapic_count as usize).min(acpi.ioapics.len())
    } else {
        0
    };

    let mut active = [ActiveIoApic::default(); 8];
    let mut active_count = 0usize;
    for i in 0..madt_ioapic_count {
        let ioa = acpi.ioapics[i];
        if ioa.mmio_addr == 0 {
            continue;
        }
        let mmio_phys = u64::from(ioa.mmio_addr);
        let Some(virt) = crate::mm::vm_space::mmio::try_map_kernel_mmio(mmio_phys, 4096) else {
            continue;
        };
        let id_reg = ioapic_read(virt, IOAPIC_REG_ID);
        let ver_reg = ioapic_read(virt, IOAPIC_REG_VER);
        let hw_id = ((id_reg >> 24) & 0x0F) as u8;
        let hw_ver = (ver_reg & 0xFF) as u8;
        if hw_ver == 0 || hw_ver == 0xff || id_reg == u32::MAX { continue; }
        let max_redirs = (((ver_reg >> 16) & 0xFF) + 1).min(120) as u8;
        for r in 0..u32::from(max_redirs) {
            let reg_lo = IOAPIC_REG_REDTBL_BASE + r * 2;
            ioapic_write(virt, reg_lo, REDTBL_MASK);
            ioapic_write(virt, reg_lo + 1, 0);
        }
        if active_count < active.len() {
            active[active_count] = ActiveIoApic {
                id: hw_id,
                ver: hw_ver,
                max_redirs,
                gsi_base: ioa.gsi_base,
                mmio_phys,
                mmio_virt: virt,
            };
            active_count += 1;
        }
    }

    BSP_APIC_ID.store(bsp_apic, Ordering::Release);
    // Never alias a high x2APIC ID to another CPU or use broadcast ID 255.
    let covered = [0, 1, 12].iter().all(|&irq| {
        let (gsi, _) = resolve_isa_iso(&acpi, irq);
        active[..active_count].iter().any(|ioa|
            gsi >= ioa.gsi_base && gsi - ioa.gsi_base < u32::from(ioa.max_redirs))
    });
    if covered && bsp_apic != u8::MAX {
        // Mask ALL legacy 8259 PIC IRQs cleanly so delivery runs exclusively through APIC.
        outb(0x21, 0xFF);
        outb(0xA1, 0xFF);
        PIC8259_MASKED.store(true, Ordering::Release);

        let (timer_gsi, timer_flags) = resolve_isa_iso(&acpi, 0);
        let (kb_gsi, kb_flags) = resolve_isa_iso(&acpi, 1);
        let (mouse_gsi, mouse_flags) = resolve_isa_iso(&acpi, 12);

        let slice = &active[..active_count];
        let _ = route_gsi_across_ioapics(
            slice, timer_gsi, timer_flags, super::irq::TIMER_INTERRUPT_VECTOR as u8, bsp_apic,
        );
        let _ = route_gsi_across_ioapics(
            slice, kb_gsi, kb_flags, super::irq::KEYBOARD_INTERRUPT_VECTOR as u8, bsp_apic,
        );
        let _ = route_gsi_across_ioapics(
            slice, mouse_gsi, mouse_flags, super::irq::MOUSE_INTERRUPT_VECTOR as u8, bsp_apic,
        );

        let primary = active[0];
        *ACTIVE_IOAPICS.lock() = (active, active_count);
        IOAPIC_ID.store(primary.id, Ordering::Release);
        IOAPIC_VER.store(primary.ver, Ordering::Release);
        IOAPIC_MAX_REDIRS.store(primary.max_redirs, Ordering::Release);
        IOAPIC_COUNT.store(active_count as u8, Ordering::Release);
        IOAPIC_MMIO_PHYS.store(primary.mmio_phys, Ordering::Release);
        TIMER_GSI.store(timer_gsi, Ordering::Release);
        KB_GSI.store(kb_gsi, Ordering::Release);
        MOUSE_GSI.store(mouse_gsi, Ordering::Release);
        IOAPIC_ACTIVE.store(true, Ordering::Release);

        crate::early_println!(
            "[ostd::ioapic] {} I/O APIC(s) activos | Primario@{:#x} (ID={}, Ver={:#x}, Redirs={}, 8259_PIC=MASKED) -> BSP_LAPIC={} | PIT:GSI {}->0x20, KB:GSI {}->0x21, Mouse:GSI {}->0x2C",
            active_count, primary.mmio_phys, primary.id, primary.ver, primary.max_redirs,
            bsp_apic, timer_gsi, kb_gsi, mouse_gsi
        );
    } else {
        outb(0x21, 0xF8);
        outb(0xA1, 0xEF);
        PIC8259_MASKED.store(false, Ordering::Release);
        IOAPIC_ACTIVE.store(false, Ordering::Release);
        crate::early_println!("[ostd::ioapic] IOAPIC sin destino valido; usando fallback 8259 PIC (0xF8/0xEF)");
    }

    init_hpet(&acpi);
}

#[inline]
pub fn ioapic_count() -> u8 {
    IOAPIC_COUNT.load(Ordering::Acquire)
}

#[inline]
pub fn is_active() -> bool {
    IOAPIC_ACTIVE.load(Ordering::Acquire)
}

#[inline]
pub fn bsp_apic_id() -> u8 {
    BSP_APIC_ID.load(Ordering::Acquire)
}

pub fn snapshot() -> IoApicSnapshot {
    IoApicSnapshot {
        active: IOAPIC_ACTIVE.load(Ordering::Acquire),
        pic8259_masked: PIC8259_MASKED.load(Ordering::Acquire),
        ioapic_id: IOAPIC_ID.load(Ordering::Acquire),
        ioapic_ver: IOAPIC_VER.load(Ordering::Acquire),
        max_redirs: IOAPIC_MAX_REDIRS.load(Ordering::Acquire),
        mmio_phys: IOAPIC_MMIO_PHYS.load(Ordering::Acquire),
        bsp_lapic_id: BSP_APIC_ID.load(Ordering::Acquire),
        timer_gsi: TIMER_GSI.load(Ordering::Acquire),
        kb_gsi: KB_GSI.load(Ordering::Acquire),
        mouse_gsi: MOUSE_GSI.load(Ordering::Acquire),
    }
}

#[inline]
pub fn hpet_counter() -> u64 {
    let virt = HPET_VIRT.load(Ordering::Acquire);
    if virt == 0 {
        return 0;
    }
    // SAFETY: Mapped 64-bit HPET MMIO counter in Ring 0.
    unsafe { core::ptr::read_volatile((virt + HPET_REG_MAIN_CNT) as *const u64) }
}

pub fn hpet_snapshot() -> HpetSnapshot {
    HpetSnapshot {
        active: HPET_ACTIVE.load(Ordering::Acquire),
        mmio_phys: HPET_PHYS.load(Ordering::Acquire),
        period_fs: HPET_PERIOD_FS.load(Ordering::Acquire),
        freq_hz: HPET_FREQ_HZ.load(Ordering::Acquire),
        counter: hpet_counter(),
    }
}
