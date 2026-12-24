//! Fixed IPIs with physical unicast or all-excluding-self shorthand.

use super::{is_x2apic_active, AP_LAPIC_MAP, LAPIC_VIRT, X2APIC_MSR_ICR};
use super::super::{apic_ids, without_interrupts};
use core::sync::atomic::Ordering;

/// Sends a Fixed hardware IPI to all online remote cores (excluding self) via x2APIC or xAPIC.
pub fn send_ipi_all_excluding_self(vector: u8) -> bool {
    send_fixed_ipi(0, (0b11 << 18) | (1 << 14) | u32::from(vector))
}

/// Physical destination, no shorthand. Limine IDs need not equal CPU indices.
pub(crate) fn send_ipi_to_cpu(cpu_idx: usize, vector: u8) -> bool {
    let Some(entry) = AP_LAPIC_MAP.get(cpu_idx) else {
        return false;
    };
    let lapic_id = entry.load(Ordering::Acquire);
    if lapic_id == u32::MAX || !crate::scheduler::is_ap_online(cpu_idx as u32) {
        return false;
    }
    send_fixed_ipi(lapic_id, (1 << 14) | u32::from(vector))
}

fn send_fixed_ipi(lapic_id: u32, cmd: u32) -> bool {
    let x2 = is_x2apic_active();
    let Some(icr) = apic_ids::icr(lapic_id, cmd, x2) else { return false; };
    if x2 {
        // SAFETY: x2APIC is enabled. WRMSR to ICR is weakly ordered. Keep
        // both fences and the write together with a compiler memory clobber
        // so remote CPUs observe the published PTEs/request before the IPI.
        unsafe {
            core::arch::asm!(
                "mfence", "lfence", "wrmsr",
                in("ecx") X2APIC_MSR_ICR, in("eax") icr as u32, in("edx") (icr >> 32) as u32,
                options(nostack, preserves_flags)
            );
        }
        return true;
    }
    let base = LAPIC_VIRT.load(Ordering::Acquire);
    if base == 0 {
        return false;
    }
    // Serialize both ICR halves against nested IPIs (including TLB shootdowns).
    // SAFETY: local xAPIC MMIO mapping initialized by the BSP.
    without_interrupts(|| unsafe {
        let icr_lo = (base + 0x300) as *mut u32;
        let icr_hi = (base + 0x310) as *mut u32;
        let dl = crate::time::tsc_deadline_ms(1);
        let idle = || apic_ids::wait_idle(
            || core::ptr::read_volatile(icr_lo), || crate::time::tsc_expired(dl),
        );
        if !idle() { return false; }
        core::ptr::write_volatile(icr_hi, (icr >> 32) as u32);
        core::ptr::write_volatile(icr_lo, icr as u32);
        idle()
    })
}
