//! Real Hardware Sensor Telemetry (RDTSC, SMT Cores/Threads, MSR Thermal Status, Driver Health).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

static CALIBRATED_MHZ: AtomicU32 = AtomicU32::new(0);
static LAST_SAMPLE_TSC: AtomicU64 = AtomicU64::new(0);
static LAST_SAMPLE_TICK: AtomicU64 = AtomicU64::new(0);

/// Snapshot of hardware telemetry sensors and driver health.
#[derive(Debug, Clone, Copy)]
pub struct HardwareSensorsSnapshot {
    pub cpu_mhz: u32,
    pub temp_celsius: u32,
    pub physical_cores: u16,
    pub logical_threads: u16,
    pub tsc: u64,
    pub e1000e_ok: bool,
    pub ahci_ok: bool,
    pub fb0_ok: bool,
    pub npu_ok: bool,
}

/// Reads the x86_64 Time Stamp Counter (`RDTSC`).
#[inline(always)]
pub fn read_tsc() -> u64 {
    let low: u32;
    let high: u32;
    // SAFETY: Standard architectural RDTSC instruction.
    unsafe {
        core::arch::asm!(
            "rdtsc",
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((high as u64) << 32) | (low as u64)
}

/// Estimates CPU frequency in MHz using PIT-calibrated TSC immediately, refined by IRQ0 ticks.
pub fn cpu_mhz() -> u32 {
    let cur_tsc = read_tsc();
    let cur_tick = crate::arch::idt::timer_ticks();

    let mut cached = CALIBRATED_MHZ.load(Ordering::Relaxed);
    if cached == 0 {
        let hz = crate::time::tsc_hz();
        if hz >= 100_000_000 {
            cached = ((hz / 1_000_000) as u32).clamp(400, 6000);
            CALIBRATED_MHZ.store(cached, Ordering::Relaxed);
        }
    }

    let last_tsc = LAST_SAMPLE_TSC.load(Ordering::Relaxed);
    let last_tick = LAST_SAMPLE_TICK.load(Ordering::Relaxed);

    if last_tick == 0 {
        LAST_SAMPLE_TSC.store(cur_tsc, Ordering::Relaxed);
        LAST_SAMPLE_TICK.store(cur_tick, Ordering::Relaxed);
        return cached;
    }

    let delta_ticks = cur_tick.saturating_sub(last_tick);
    if delta_ticks >= 20 {
        let delta_tsc = cur_tsc.saturating_sub(last_tsc);
        let mhz = (delta_tsc / (delta_ticks * 10_000)).clamp(400, 6000) as u32;
        CALIBRATED_MHZ.store(mhz, Ordering::Relaxed);
        LAST_SAMPLE_TSC.store(cur_tsc, Ordering::Relaxed);
        LAST_SAMPLE_TICK.store(cur_tick, Ordering::Relaxed);
        mhz
    } else {
        cached
    }
}

/// Detailed thermal sensor status. Intel DTS reads use `#GP` trap recovery.
#[derive(Debug, Clone, Copy)]
pub struct ThermalSnapshot {
    pub available: bool,
    pub celsius: u32,
    pub tj_max: u32,
    pub label: &'static str,
}

/// Reads bare-metal CPU thermal telemetry:
/// - Hypervisor (`CPUID.1:ECX[31] == 1`) -> `N/A (VM Hypervisor)`.
/// - Bare-metal Intel (`GenuineIntel` + DTS) -> `MSR_TEMPERATURE_TARGET` (`0x1A2`) + `IA32_THERM_STATUS` (`0x19C`).
/// - Bare-metal AMD Zen -> System Management Network temperature control value (Tctl).
pub fn cpu_thermal_status() -> ThermalSnapshot {
    let topo = super::topology::detect();
    let is_hypervisor = (core::arch::x86_64::__cpuid(1).ecx & (1 << 31)) != 0;
    if is_hypervisor {
        return ThermalSnapshot {
            available: false,
            celsius: 0,
            tj_max: 0,
            label: "N/A (VM Hypervisor)",
        };
    }

    let (result, label) = match topo.vendor() {
        "GenuineIntel" => (intel_dts(), "N/A (Intel DTS no disponible)"),
        "AuthenticAMD" => (
            amd_zen_tctl(topo.family),
            "N/A (AMD bare-metal)",
        ),
        _ => (None, "N/A"),
    };
    result.unwrap_or(ThermalSnapshot { available: false, celsius: 0, tj_max: 0, label })
}

fn intel_dts() -> Option<ThermalSnapshot> {
    if core::arch::x86_64::__cpuid(0).eax < 6 || core::arch::x86_64::__cpuid(6).eax & 1 == 0 {
        return None;
    }
    let tj_max = ((super::msr::rdmsr_safe(0x1A2)? >> 16) & 0xff) as u32;
    let status = super::msr::rdmsr_safe(0x19C)?;
    if !(70..=125).contains(&tj_max) || status & (1 << 31) == 0 {
        return None;
    }
    let delta = ((status >> 16) & 0x7f) as u32;
    Some(ThermalSnapshot {
        available: true,
        celsius: tj_max.checked_sub(delta)?,
        tj_max,
        label: "Intel DTS MSR",
    })
}

fn amd_zen_tctl(family: u8) -> Option<ThermalSnapshot> {
    use crate::bus::pcie::{pci_read_u32, pci_write_u32};
    static SMN: crate::sync::SpinLock<()> = crate::sync::SpinLock::new(());
    if !matches!(family, 0x17 | 0x19 | 0x1a) {
        return None;
    }
    // Sample the primary host bridge on platforms with a known SMN configuration window.
    let id = pci_read_u32(0, 0, 0, 0);
    if id as u16 != 0x1022 || !matches!(
        id >> 16, 0x1450 | 0x15d0 | 0x1480 | 0x1630 | 0x14b5 | 0x14a4 |
        0x14d8 | 0x14e8 | 0x153a | 0x1507
    ) {
        return None;
    }
    let reg = {
        let _guard = SMN.lock();
        let previous = pci_read_u32(0, 0, 0, 0x60);
        pci_write_u32(0, 0, 0, 0x60, 0x0005_9800);
        let value = pci_read_u32(0, 0, 0, 0x64);
        pci_write_u32(0, 0, 0, 0x60, previous);
        value
    };
    if matches!(reg, 0 | u32::MAX) {
        return None;
    }
    let mut millicelsius = ((reg >> 21) as i32) * 125;
    if reg & (1 << 19) != 0 || reg & (3 << 16) == (3 << 16) {
        millicelsius -= 49_000;
    }
    if !(0..=125_000).contains(&millicelsius) {
        return None;
    }
    Some(ThermalSnapshot {
        available: true,
        celsius: (millicelsius / 1000) as u32,
        tj_max: 0,
        label: "AMD Zen Tctl (SMN)",
    })
}

/// Returns the CPU temperature reading in Celsius when available.
pub fn cpu_temperature_celsius() -> u32 {
    let t = cpu_thermal_status();
    if t.available { t.celsius } else { 0 }
}

/// Takes a consolidated snapshot of hardware sensors and all 4 PCIe/platform drivers.
pub fn snapshot() -> HardwareSensorsSnapshot {
    let topo = super::topology::detect();
    let net = crate::net::snapshot();
    let ahci = crate::storage::ahci_snapshot();
    let fb_active = crate::fb_console::is_active();

    let online_cpus = crate::scheduler::online_cpu_count() as u16;
    let threads = if online_cpus > 1 { online_cpus } else { topo.logical_cores as u16 }.max(1);
    let cores = threads;

    let npu_present = crate::bus::pcie::is_npu_present();

    HardwareSensorsSnapshot {
        cpu_mhz: cpu_mhz(),
        temp_celsius: cpu_temperature_celsius(),
        physical_cores: cores,
        logical_threads: threads,
        tsc: read_tsc(),
        e1000e_ok: net.link_up,
        ahci_ok: ahci.present,
        fb0_ok: fb_active,
        npu_ok: npu_present,
    }
}
