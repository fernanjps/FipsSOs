//! CMOS Real-Time Clock (RTC) and ACPI Hardware Power Management (Shutdown / Reboot).

const CMOS_ADDR: u16 = 0x70;
const CMOS_DATA: u16 = 0x71;

const REG_SEC: u8 = 0x00;
const REG_MIN: u8 = 0x02;
const REG_HOUR: u8 = 0x04;
const REG_DAY: u8 = 0x07;
const REG_MONTH: u8 = 0x08;
const REG_YEAR: u8 = 0x09;
const REG_STATUS_A: u8 = 0x0A;
const REG_STATUS_B: u8 = 0x0B;

/// Real-Time Clock (RTC) timestamp representing wall-clock date and time.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RtcDateTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

#[derive(Clone, Copy)]
struct RtcCache {
    valid: bool,
    last_tick: u64,
    dt: RtcDateTime,
}

static RTC_CACHE: crate::sync::SpinLock<RtcCache> = crate::sync::SpinLock::new(RtcCache {
    valid: false,
    last_tick: 0,
    dt: RtcDateTime {
        year: 2026,
        month: 1,
        day: 1,
        hour: 0,
        minute: 0,
        second: 0,
    },
});

#[inline]
unsafe fn cmos_read(reg: u8) -> u8 {
    // Bit 7 disables NMI; we keep NMI disabled during the brief read
    core::arch::asm!(
        "out dx, al",
        in("dx") CMOS_ADDR,
        in("al") reg | 0x80,
        options(nomem, nostack, preserves_flags)
    );
    let val: u8;
    core::arch::asm!(
        "in al, dx",
        in("dx") CMOS_DATA,
        out("al") val,
        options(nomem, nostack, preserves_flags)
    );
    val
}

#[inline]
fn bcd_to_bin(val: u8) -> u8 {
    (val & 0x0F) + ((val / 16) * 10)
}

/// Reads the current date and time from the CMOS RTC hardware registers (`0x70` / `0x71`)
/// with a 50-tick (0.5 s) RAM cache held under `RTC_CACHE` to prevent SMP port races and VM-exit stalls.
pub fn read_rtc() -> RtcDateTime {
    let now_tick = crate::arch::x86_64::idt::timer_ticks();
    let mut cache = RTC_CACHE.lock();
    if cache.valid && now_tick.saturating_sub(cache.last_tick) < 50 {
        return cache.dt;
    }

    // Bounded check until Update In Progress (UIP, bit 7 of Status Register A) clears
    let mut uip_clear = false;
    for _ in 0..64 {
        // SAFETY: Serialized by `RTC_CACHE` SpinLock; reading standard CMOS Status Register A.
        let status_a = unsafe { cmos_read(REG_STATUS_A) };
        if (status_a & 0x80) == 0 {
            uip_clear = true;
            break;
        }
        core::hint::spin_loop();
    }
    if !uip_clear && cache.valid {
        return cache.dt;
    }

    // SAFETY: Serialized by `RTC_CACHE` SpinLock; reading standard CMOS RTC time and date registers.
    let (mut sec, mut min, mut hour, mut day, mut month, mut year, status_b) = unsafe {
        (
            cmos_read(REG_SEC),
            cmos_read(REG_MIN),
            cmos_read(REG_HOUR),
            cmos_read(REG_DAY),
            cmos_read(REG_MONTH),
            cmos_read(REG_YEAR),
            cmos_read(REG_STATUS_B),
        )
    };

    let is_bcd = (status_b & 0x04) == 0;
    if is_bcd {
        sec = bcd_to_bin(sec);
        min = bcd_to_bin(min);
        hour = ((hour & 0x7F) & 0x0F) + (((hour & 0x7F) / 16) * 10) | (hour & 0x80);
        day = bcd_to_bin(day);
        month = bcd_to_bin(month);
        year = bcd_to_bin(year);
    }

    // Convert 12-hour format to 24-hour if bit 1 of Status Register B is 0
    let is_24h = (status_b & 0x02) != 0;
    if !is_24h && (hour & 0x80) != 0 {
        hour = ((hour & 0x7F) + 12) % 24;
    }

    // Assume 2000s for years < 70, 1900s otherwise
    let full_year = if year < 70 {
        2000u16 + (year as u16)
    } else {
        1900u16 + (year as u16)
    };

    let dt = RtcDateTime {
        year: full_year,
        month: month.clamp(1, 12),
        day: day.clamp(1, 31),
        hour: hour.clamp(0, 23),
        minute: min.clamp(0, 59),
        second: sec.clamp(0, 59),
    };
    *cache = RtcCache {
        valid: true,
        last_tick: now_tick,
        dt,
    };
    dt
}

/// Converts an `RtcDateTime` into a standard POSIX UNIX timestamp (seconds since 1970-01-01 00:00:00 UTC).
pub fn rtc_to_unix_timestamp(dt: &RtcDateTime) -> i64 {
    let y = dt.year as i64;
    let m = dt.month as i64;
    let d = dt.day as i64;

    // Cumulative days before each month in a non-leap year
    const DAYS_BEFORE_MONTH: [i64; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];

    fn is_leap_year(year: i64) -> bool {
        (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
    }

    let mut days = (y - 1970) * 365;
    // Add leap days between 1970 and y
    for yr in 1970..y {
        if is_leap_year(yr) {
            days += 1;
        }
    }

    let m_idx = (m - 1).clamp(0, 11) as usize;
    days += DAYS_BEFORE_MONTH[m_idx];
    if m > 2 && is_leap_year(y) {
        days += 1;
    }
    days += d - 1;

    days * 86400 + (dt.hour as i64) * 3600 + (dt.minute as i64) * 60 + (dt.second as i64)
}

/// Shuts down the system using ACPI FADT `PM1a_CNT_BLK`/`PM1b_CNT_BLK` + DSDT `_S5`
/// (`(SLP_TYP << 10) | (1 << 13)`), falling back safely to QEMU/VirtualBox/Bochs ports.
pub fn system_shutdown() -> ! {
    let fadt_pm1a = super::acpi_tables::pm1a_cnt_port();
    let fadt_pm1b = super::acpi_tables::pm1b_cnt_port();
    let s5 = super::acpi_tables::s5_sleep_types();
    let (typa, typb) = s5.unwrap_or((0, 0));
    let val_a = ((typa as u16) << 10) | (1u16 << 13);
    let val_b = ((typb as u16) << 10) | (1u16 << 13);

    crate::early_println!(
        "[ACPI::Power] Apagando el equipo (ACPI S5: PM1a={:?}, SLP_TYPa={}, val={:#06x})...",
        fadt_pm1a, typa, val_a
    );
    crate::fb_println!("[ACPI] Apagando el equipo (ACPI S5)...");

    // SAFETY: Writing standard ACPI PM1a_CNT / PM1b_CNT S5 sleep bits in Ring 0.
    unsafe {
        if let Some(port_a) = fadt_pm1a {
            core::arch::asm!("out dx, ax", in("dx") port_a, in("ax") val_a, options(nomem, nostack));
        }
        if let Some(port_b) = fadt_pm1b {
            core::arch::asm!("out dx, ax", in("dx") port_b, in("ax") val_b, options(nomem, nostack));
        }
        // QEMU q35 ACPI PM1a_CNT port: 0x604
        core::arch::asm!("out dx, ax", in("dx") 0x604u16, in("ax") 0x2000u16, options(nomem, nostack));
        // QEMU legacy PIIX4 / Bochs ACPI PM1a_CNT port: 0xB004
        core::arch::asm!("out dx, ax", in("dx") 0xB004u16, in("ax") 0x2000u16, options(nomem, nostack));
        // VirtualBox ACPI PM1a_CNT port: 0x4004
        core::arch::asm!("out dx, ax", in("dx") 0x4004u16, in("ax") 0x3400u16, options(nomem, nostack));
        // QEMU q35 alternative S5 (SLP_TYP=5)
        core::arch::asm!("out dx, ax", in("dx") 0x604u16, in("ax") 0x3400u16, options(nomem, nostack));
    }

    crate::halt_loop()
}

/// Restarts the system via ACPI FADT `RESET_REG` (I/O or MMIO), PS/2 `0x64 = 0xFE`, and PCI `0xCF9`.
pub fn system_reboot() -> ! {
    crate::early_println!("[ACPI::Power] Reiniciando el equipo (ACPI FADT RESET_REG / 0x64 / 0xCF9)...");
    crate::fb_println!("[ACPI] Reiniciando el equipo (Hardware Reset)...");

    let fadt_reset = super::acpi_tables::reset_reg();
    // SAFETY: Writing ACPI FADT RESET_REG / 8042 / x86 Reset Control Register (0xCF9).
    unsafe {
        if let Some((space, addr, val)) = fadt_reset {
            if space == 1 && addr <= u16::MAX as u64 {
                core::arch::asm!("out dx, al", in("dx") addr as u16, in("al") val, options(nomem, nostack));
            } else if space == 0 && addr != 0 {
                let virt = crate::mm::map_kernel_mmio(addr & !0xFFF, 0x1000) + (addr & 0xFFF);
                core::ptr::write_volatile(virt as *mut u8, val);
            }
        }
        // PS/2 8042 Controller pulse reset line
        core::arch::asm!("out dx, al", in("dx") 0x64u16, in("al") 0xFEu8, options(nomem, nostack));
        // PCI Reset Control Register: 0x02 then 0x06
        core::arch::asm!("out dx, al", in("dx") 0xCF9u16, in("al") 0x02u8, options(nomem, nostack));
        core::arch::asm!("out dx, al", in("dx") 0xCF9u16, in("al") 0x06u8, options(nomem, nostack));

        // Fallback: Triple fault via null IDT
        let null_idt = [0u8; 10];
        core::arch::asm!("lidt [{}]", "int 3", in(reg) null_idt.as_ptr(), options(noreturn));
    }
}
