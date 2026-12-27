#![forbid(unsafe_code)]

//! Dynamic `/sys/*`, `/proc/version`, `/proc/interrupts`, `/proc/uptime`, and hardware VMO
//! sync generators extracted from `devfs_sysfs.rs`.

use alloc::string::String;
use kernel_objects::Vmo;

static HWMON_CACHE: ostd::sync::SpinLock<(u64, u64, String)> =
    ostd::sync::SpinLock::new((0, 0, String::new()));

pub fn invalidate_hwmon_cache() {
    let mut cache = HWMON_CACHE.lock();
    cache.2.clear();
}

pub fn build_hwmon_text() -> String {
    let now_tick = ostd::arch::x86_64::idt::timer_ticks();
    let (net_cfg, net_epoch) = ostd::net::config_snapshot();
    {
        let cache = HWMON_CACHE.lock();
        if cache.1 == net_epoch && !cache.2.is_empty() && now_tick.saturating_sub(cache.0) < 25 {
            return cache.2.clone();
        }
    }
    let sensors = ostd::arch::x86_64::sensors::snapshot();
    let rtc = ostd::arch::x86_64::rtc_power::read_rtc();
    let topo = ostd::arch::x86_64::topology::detect();
    let faults = ostd::arch::syscall::user_faults_recovered();
    let mem = ostd::mm::memory_stats();
    let c0_usage = ostd::scheduler::cpu_usage_percent(0);
    let c1_usage = ostd::scheduler::cpu_usage_percent(1);
    let c0_idle = ostd::scheduler::cpu_control_block(0)
        .map(|b| b.idle_ticks.load(core::sync::atomic::Ordering::Relaxed))
        .unwrap_or(0);
    let c1_idle = ostd::scheduler::cpu_control_block(1)
        .map(|b| b.idle_ticks.load(core::sync::atomic::Ordering::Relaxed))
        .unwrap_or(0);
    let thermal = ostd::arch::x86_64::sensors::cpu_thermal_status();
    let temp_str = if thermal.available && thermal.tj_max != 0 {
        alloc::format!("{} C ({}, TjMax={} C)", thermal.celsius, thermal.label, thermal.tj_max)
    } else if thermal.available {
        alloc::format!("{} C ({})", thermal.celsius, thermal.label)
    } else {
        alloc::string::String::from(thermal.label)
    };
    let usb_str = ostd::bus::xhci::summary_text();
    let nvme_str = ostd::storage::nvme::summary_text();
    let local_ip = net_cfg.ip;
    let mask_ip = net_cfg.netmask;
    let gw_ip = net_cfg.gateway;
    let dns_ip = net_cfg.dns;
    let bat = ostd::arch::x86_64::power_battery::snapshot();
    #[cfg(target_arch = "x86_64")]
    let msr_gp = ostd::arch::x86_64::msr::msr_gp_recovered_count();
    #[cfg(not(target_arch = "x86_64"))]
    let msr_gp = 0u64;
    #[cfg(target_arch = "x86_64")]
    let (ioa_str, pic_mask_str, hpet_hz) = {
        let ioa = ostd::arch::x86_64::ioapic::snapshot();
        let hpet = ostd::arch::x86_64::ioapic::hpet_snapshot();
        (
            if ioa.active { "ACTIVO" } else { "XT-PIC" },
            if ioa.pic8259_masked { "ON" } else { "OFF" },
            if hpet.active { hpet.freq_hz } else { 0 },
        )
    };
    #[cfg(not(target_arch = "x86_64"))]
    let (ioa_str, pic_mask_str, hpet_hz) = ("N/A", "N/A", 0u64);
    let ecam = ostd::bus::ecam::snapshot();
    let msi_cnt = ostd::bus::msi::active_bindings().len();
    let vmf = ostd::mm::vm_fault_stats();
    let tlb_cnt = ostd::mm::tlb_shootdown_count();
    let smp_s = ostd::scheduler::smp_sched_stats();
    let birq = ostd::storage::block_irq_stats();
    let bcache = ostd::storage::block_cache_stats();
    let gpt_cnt = ostd::storage::gpt::list_partitions().len();
    let nexts = ostd::net::net_ext_stats();
    let net_hw = ostd::net::snapshot();
    let nic_drv = ostd::net::active_driver_name();
    let r8169_st = ostd::net::r8169_self_test();
    let bot_st = ostd::bus::usb::msc::bot_self_test();
    let msc = ostd::bus::usb::msc::snapshot();
    let msc_str = if msc.present {
        alloc::format!(
            "{} {} ({} MiB, mount={}, fs={}, rd={}, wr={}, bot_self_test={} {}/{})",
            msc.vendor,
            msc.product,
            msc.capacity_mib,
            if msc.mounted { msc.mount_point } else { "unmounted" },
            msc.fs_kind,
            msc.sectors_read,
            msc.sectors_written,
            if bot_st.passed { "PASS" } else { "FAIL" },
            bot_st.checks_passed,
            bot_st.checks_total
        )
    } else {
        alloc::format!(
            "NO DETECTADO (bot_self_test={} {}/{})",
            if bot_st.passed { "PASS" } else { "FAIL" },
            bot_st.checks_passed,
            bot_st.checks_total
        )
    };
    let nic_link_str = if net_hw.present && net_hw.link_up {
        if nic_drv == "rtl8139" { "LINK UP (100Mbps)" } else { "LINK UP (1Gbps)" }
    } else if let Some((_, pending_lbl)) = ostd::net::pending_realtek_gbe() {
        pending_lbl
    } else {
        "NO LINK"
    };

    let hda_str = super::audio_dev::hda_hwmon_summary();
    let fw = ostd::net::firewall::snapshot();
    let (ctr_total, ctr_running) = crate::container_runtime::container_counts();

    let text = alloc::format!(
        "[HWMON] FipSOs v10.10.0 Hardware Monitor & Sensores (BOOT_MODE={}):\n\
         CPU: {} (Family {}, Model {}, Stepping {}) @ {} MHz\n\
         Topology: {} nucleos fisicos / {} hilos logicos (SMT)\n\
         Interrupciones & Bus: IO-APIC={} (8259 Masked={}) | HPET={} Hz | PCIe ECAM={} ({:#x}) | MSI/MSI-X={} activos\n\
         Memoria Virtual MMU: CoW Faults={} (Copies={}, Promo={}) | Stack Demand={} KiB | TLB Shootdown IPIs={}\n\
         Planificador SMP & Hilos: Switches={} | AP Ring3={} | Futex Wakes={} | Resched IPIs={}\n\
         Cache de Bloques LRU: Slots={}/{} (Dirty={}) | Hits={} | Misses={} | Writebacks={} | GPT Part={}\n\
         Gobernador de Energia ACPI/HLT: ACTIVO | Core 0: {}% uso (idle: {} ticks) | Core 1: {}% uso (idle: {} ticks)\n\
         Temperatura: {}\n\
         Memoria Fisica: {} KiB Total | {} KiB Usados ({} frames) | {} KiB Libres ({} frames)\n\
         Reloj Real CMOS RTC: {:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC\n\
         Drivers Hardware:\n\
           - [NIC]  PCIe {:02x}:{:02x}.{} {:<14} : {} (IP={}.{}.{}.{}, MASK={}.{}.{}.{}, GW={}.{}.{}.{}, DNS={}.{}.{}.{}, MODE={}, LEASE={}s, MSI={}, UDP_TX={}, UDP_RX={}, LO={}, r8169_self_test={} {}/{})\n\
           - [SATA] PCIe 00:1f.2 ICH9 AHCI DMA  : {} (MSI={}, Wake={})\n\
           - [NVMe] PCIe Storage Controller     : {} (MSI={}, Wake={})\n\
           - [GPU]  Limine Framebuffer          : {}\n\
           - [USB]  Host Controllers (PCIe)    : {}\n\
           - [USB-MSC] Mass Storage BOT/SCSI    : {}\n\
           - [HDA]  Intel HDA PCM               : {}\n\
           - [SIMD] Motor SSE2/AVX Engine C11   : {}\n\
           - [IPC]  Anillos VMO Zero-Syscall    : ACTIVO (/dev/shm/io_ring, /dev/ipc/ring0)\n\
           - [PWR]  Bateria ACPI/EC (BAT0)     : {} ({}, AC: {}, Perfil: {}, Boost: {})\n\
           - [FW]   Firewall Ring 0            : Policy={} Rules={} Allowed={} Dropped={}\n\
           - [CTR]  Motor Contenedores Docker  : Running={}/{} activos\n\
         Recuperacion de Fallos Anillo 3 (#PF/#GP): {} fallos capturados (Kernel intacto)\n\
         Proteccion Ring 0 MSR (#GP Safe): {} traps recuperados\n",
        ostd::boot::boot_mode_str(),
        topo.brand(),
        topo.family,
        topo.model,
        topo.stepping,
        sensors.cpu_mhz,
        sensors.physical_cores,
        sensors.logical_threads,
        ioa_str,
        pic_mask_str,
        hpet_hz,
        if ecam.active { "ON" } else { "OFF" },
        ecam.phys_base,
        msi_cnt,
        vmf.cow_faults,
        vmf.cow_copies,
        vmf.cow_promotions,
        vmf.demand_stack_pages * 4,
        tlb_cnt,
        smp_s.smp_switches,
        smp_s.ap_ring3_runs,
        smp_s.futex_woken_threads,
        smp_s.resched_ipis,
        bcache.used_slots,
        bcache.capacity_slots,
        bcache.dirty_slots,
        bcache.hits,
        bcache.misses,
        bcache.writebacks,
        gpt_cnt,
        c0_usage,
        c0_idle,
        c1_usage,
        c1_idle,
        temp_str,
        mem.total_bytes() / 1024,
        mem.used_bytes() / 1024,
        mem.used_frames,
        mem.free_bytes() / 1024,
        mem.free_frames,
        rtc.year,
        rtc.month,
        rtc.day,
        rtc.hour,
        rtc.minute,
        rtc.second,
        net_hw.pci_bus,
        net_hw.pci_dev,
        net_hw.pci_fn,
        nic_drv,
        nic_link_str,
        local_ip[0], local_ip[1], local_ip[2], local_ip[3],
        mask_ip[0], mask_ip[1], mask_ip[2], mask_ip[3],
        gw_ip[0], gw_ip[1], gw_ip[2], gw_ip[3],
        dns_ip[0], dns_ip[1], dns_ip[2], dns_ip[3],
        net_cfg.mode.as_str(),
        net_cfg.lease_secs,
        nexts.e1000_msi_irqs,
        nexts.udp_tx,
        nexts.udp_rx,
        nexts.loopback_rx,
        if r8169_st.passed { "PASS" } else { "FAIL" },
        r8169_st.checks_passed,
        r8169_st.checks_total,
        if sensors.ahci_ok { "LINK UP (/dev/sda DMA)" } else { "NO LINK" },
        birq.ahci_msi_irqs,
        birq.ahci_irq_wakeups,
        nvme_str,
        birq.nvme_msi_irqs,
        birq.nvme_irq_wakeups,
        if sensors.fb0_ok { "ACTIVO (Doble Buffer DMA)" } else { "INACTIVO" },
        usb_str,
        msc_str,
        hda_str,
        if sensors.npu_ok { "ACTIVO (FP32 SSE2 FfiJail)" } else { "INACTIVO" },
        bat.capacity_pct.map_or_else(
            || alloc::string::String::from("N/A"),
            |p| alloc::format!("{}%", p),
        ),
        bat.status,
        match bat.ac_online {
            Some(true) => "ONLINE",
            Some(false) => "OFFLINE",
            None => "UNKNOWN",
        },
        bat.profile.as_str(),
        ostd::arch::x86_64::power_battery::boost_str(),
        if fw.default_allow { "ALLOW" } else { "DENY" },
        fw.rule_count,
        fw.rx_allowed,
        fw.rx_dropped,
        ctr_running,
        ctr_total,
        faults,
        msr_gp
    );
    let mut cache = HWMON_CACHE.lock();
    if ostd::net::config_epoch() == net_epoch {
        *cache = (now_tick, net_epoch, text.clone());
    }
    text
}

/// Builds `/proc/version` kernel release banner.
pub fn build_version_text() -> String {
    alloc::format!(
        "FipSOs version {} (framekernel@x86_64) (rustc #![forbid(unsafe_code)] + gcc/C++20) #28 SMP\n",
        crate::syscall::sysinfo::KERNEL_RELEASE
    )
}

/// Builds live `/proc/interrupts` table reflecting I/O APIC ISOs, MSI/MSI-X vectors, and HPET.
pub fn build_interrupts_text() -> String {
    #[cfg(target_arch = "x86_64")]
    {
        use core::fmt::Write;
        let ioa = ostd::arch::x86_64::ioapic::snapshot();
        let hpet = ostd::arch::x86_64::ioapic::hpet_snapshot();
        let ecam = ostd::bus::ecam::snapshot();
        let cnt = ostd::arch::x86_64::irq::irq_counts();
        let bindings = ostd::bus::msi::active_bindings();

        let mut out = String::new();
        let chip = if ioa.active { "IO-APIC" } else { "XT-PIC" };
        let _ = writeln!(
            out,
            "FipSOs Interrupts | Controller={} (8259_MASKED={} ID={} Ver={:#x} BSP_LAPIC={}) | ECAM={} ({:#x} bus {}..={}) | HPET={} ({} Hz, cnt={})",
            chip,
            ioa.pic8259_masked,
            ioa.ioapic_id,
            ioa.ioapic_ver,
            ioa.bsp_lapic_id,
            if ecam.active { "ON" } else { "OFF" },
            ecam.phys_base,
            ecam.start_bus,
            ecam.end_bus,
            if hpet.active { "ON" } else { "OFF" },
            hpet.freq_hz,
            hpet.counter
        );
        let _ = writeln!(out, "VEC   COUNT       TYPE          SOURCE    DEVICE");
        let _ = writeln!(out, "0x20: {:<10}  {}-edge  GSI={:<3}   pit-timer (8254)", cnt.timer, chip, ioa.timer_gsi);
        let _ = writeln!(out, "0x21: {:<10}  {}-edge  GSI={:<3}   i8042-kbd (PS/2)", cnt.keyboard, chip, ioa.kb_gsi);
        let _ = writeln!(out, "0x2c: {:<10}  {}-edge  GSI={:<3}   i8042-aux (PS/2)", cnt.mouse, chip, ioa.mouse_gsi);
        for b in bindings.iter() {
            let mode_str = match b.mode {
                ostd::bus::msi::MsiMode::Msi => "PCI-MSI",
                ostd::bus::msi::MsiMode::MsiX => "PCI-MSI-X",
            };
            let vec_cnt = ostd::arch::x86_64::irq::count_for_vector(b.vector);
            let _ = writeln!(
                out,
                "{:#04x}: {:<10}  {:<12}  {:02x}:{:02x}.{}  {}",
                b.vector, vec_cnt, mode_str, b.bus, b.device, b.function, b.label
            );
        }
        let ap_ticks = ostd::scheduler::cpu_control_block(1)
            .map(|c| {
                c.compute_ticks.load(core::sync::atomic::Ordering::Relaxed)
                    + c.idle_ticks.load(core::sync::atomic::Ordering::Relaxed)
            })
            .unwrap_or(0);
        let _ = writeln!(out, "0x40: {:<10}  LAPIC-Timer   AP1       smp-ap-preempt", ap_ticks);
        let _ = writeln!(out, "0x45: {:<10}  LAPIC-IPI     SMP       tlb-shootdown", cnt.tlb_shootdown);
        let _ = writeln!(out, "0x46: {:<10}  LAPIC-IPI     SMP       smp-resched", cnt.resched_ipi);
        let _ = writeln!(out, "0xff: {:<10}  LAPIC-Spur    SVR       spurious-irq", cnt.spurious);
        out
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        String::from("No x86_64 interrupt telemetry\n")
    }
}

pub fn build_bat0_boost_text() -> String {
    alloc::format!("{}\n", ostd::arch::x86_64::power_battery::boost_str())
}

pub fn build_wlan0_operstate_text() -> String {
    String::from(crate::net_80211::wlan0_operstate())
}

pub fn build_bat0_capacity_text() -> Option<String> {
    ostd::arch::x86_64::power_battery::snapshot()
        .capacity_pct
        .map(|pct| alloc::format!("{}\n", pct))
}

pub fn build_bat0_status_text() -> String {
    alloc::format!("{}\n", ostd::arch::x86_64::power_battery::snapshot().status)
}

pub fn build_bat0_profile_text() -> String {
    alloc::format!("{}\n", ostd::arch::x86_64::power_battery::snapshot().profile.as_str())
}

pub fn build_uptime_text() -> String {
    let ticks = ostd::arch::idt::timer_ticks();
    let sec = ticks / 100;
    let frac = ticks % 100;
    alloc::format!("{}.{:02} {}.{:02}\n", sec, frac, sec * 2, frac)
}

/// Builds a minimal 137-byte ELF64 test binary that dereferences an invalid user pointer to trigger `#PF`.
pub fn build_fault_test_elf() -> alloc::vec::Vec<u8> {
    let mut elf = alloc::vec![0u8; 137];
    elf[0..4].copy_from_slice(&crate::elf::ELF_MAGIC);
    elf[4] = crate::elf::ELFCLASS64;
    elf[5] = crate::elf::ELFDATA2LSB;
    elf[6] = 1;
    elf[16..18].copy_from_slice(&crate::elf::ET_EXEC.to_le_bytes());
    elf[18..20].copy_from_slice(&crate::elf::EM_X86_64.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&0x0040_0078u64.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes());
    elf[64..68].copy_from_slice(&crate::elf::PT_LOAD.to_le_bytes());
    elf[68..72].copy_from_slice(&(crate::elf::PF_R | crate::elf::PF_X).to_le_bytes());
    elf[72..80].copy_from_slice(&0u64.to_le_bytes());
    elf[80..88].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    elf[88..96].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    elf[96..104].copy_from_slice(&137u64.to_le_bytes());
    elf[104..112].copy_from_slice(&137u64.to_le_bytes());
    elf[112..120].copy_from_slice(&0x1000u64.to_le_bytes());
    let code: [u8; 17] = [
        0x48, 0xB8, 0xEF, 0xBE, 0xAD, 0xDE, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xC7, 0x00, 0x37, 0x13, 0x00, 0x00,
    ];
    elf[120..137].copy_from_slice(&code);
    elf
}

pub fn sync_mouse_vmo(vmo: &Vmo, snap: &ostd::arch::mouse::MouseSnapshot) -> u64 {
    let packed = snap.pack_u64();
    let mut state_bytes = [0u8; 32];
    state_bytes[0..2].copy_from_slice(&snap.x.to_le_bytes());
    state_bytes[2..4].copy_from_slice(&snap.y.to_le_bytes());
    state_bytes[4] = snap.buttons;
    state_bytes[8..16].copy_from_slice(&snap.event_seq.to_le_bytes());
    state_bytes[16..24].copy_from_slice(&snap.click_count.to_le_bytes());
    state_bytes[24..32].copy_from_slice(&packed.to_le_bytes());
    let _ = vmo.write(32, &state_bytes);
    packed
}

pub fn sync_net_vmo(
    vmo: &Vmo,
    res: &ostd::net::NetPingResult,
    http_payload: Option<&[u8]>,
) -> u64 {
    let packed = res.pack_u64();
    let mut hdr = [0u8; 64];
    hdr[0..6].copy_from_slice(&res.hw.mac);
    hdr[6..12].copy_from_slice(&res.gateway_mac);
    hdr[12..16].copy_from_slice(&res.local_ip);
    hdr[16..20].copy_from_slice(&res.gateway_ip);
    hdr[20..22].copy_from_slice(&res.rtt_us.to_le_bytes());
    hdr[24..32].copy_from_slice(&res.hw.tx_packets.to_le_bytes());
    hdr[32..40].copy_from_slice(&res.hw.rx_packets.to_le_bytes());
    hdr[40..48].copy_from_slice(&res.hw.tx_bytes.to_le_bytes());
    hdr[48..56].copy_from_slice(&res.hw.rx_bytes.to_le_bytes());
    hdr[56..64].copy_from_slice(&packed.to_le_bytes());
    let _ = vmo.write(32, &hdr);
    if let Some(body) = http_payload {
        let max_copy = body.len().min(vmo.size_bytes().saturating_sub(128));
        if max_copy > 0 {
            let _ = vmo.write(128, &body[..max_copy]);
        }
    }
    packed
}
