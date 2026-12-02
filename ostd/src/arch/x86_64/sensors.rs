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

/// Detailed thermal sensor status under `#GP Trap Recovery` (Intel DTS + AMD safe fallback).
#[derive(Debug, Clone, Copy)]
pub struct ThermalSnapshot {
    pub available: bool,
    pub celsius: u32,
    pub tj_max: u32,
    pub label: &'static str,
}

/// Reads bare-metal CPU package temperature safely under `#GP Trap Recovery`:
/// - Hypervisor (`CPUID.1:ECX[31] == 1`) -> `N/A (VM Hypervisor)`.
/// - Bare-metal Intel (`GenuineIntel` + DTS) -> `MSR_TEMPERATURE_TARGET` (`0x1A2`) + `IA32_THERM_STATUS` (`0x19C`).
/// - Bare-metal AMD (`AuthenticAMD`) -> safe k10/Zen MSR probe with clean fallback.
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

    if topo.vendor() == "GenuineIntel" {
        let dts_supported = (core::arch::x86_64::__cpuid(6).eax & 0x01) != 0;
        if dts_supported {
            let tj_max = super::msr::rdmsr_safe(0x1A2)
                .map(|v| ((v >> 16) & 0xFF) as u32)
                .filter(|&t| (70..=115).contains(&t))
                .unwrap_or(100);
            if let Some(val) = super::msr::rdmsr_safe(0x19C) {
                if (val & (1 << 31)) != 0 {
                    let delta = ((val >> 16) & 0x7F) as u32;
                    let c = tj_max.saturating_sub(delta).clamp(20, 110);
                    return ThermalSnapshot {
                        available: true,
                        celsius: c,
                        tj_max,
                        label: "Intel DTS MSR",
                    };
                }
            }
        }
        return ThermalSnapshot {
            available: false,
            celsius: 0,
            tj_max: 0,
            label: "N/A (Intel DTS no disponible)",
        };
    }

    if topo.vendor() == "AuthenticAMD" {
        // Safe probe of AMD k10/Zen hardware P-state MSR; thermal diode lives in SMN/PCI on Zen.
        let _ = super::msr::rdmsr_safe(0xC001_0064);
        return ThermalSnapshot {
            available: false,
            celsius: 0,
            tj_max: 0,
            label: "N/A (AMD bare-metal)",
        };
    }

    ThermalSnapshot {
        available: false,
        celsius: 0,
        tj_max: 0,
        label: "N/A",
    }
}

/// Detects package temperature in Celsius via MSR `IA32_THERM_STATUS` (`0x19C`) with `#GP` trap guard.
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
