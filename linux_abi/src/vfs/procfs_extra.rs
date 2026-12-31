#![forbid(unsafe_code)]

use alloc::{string::String, sync::Arc};
use core::fmt::Write as _;
use kernel_objects::{KernelObject, Rights, Vmo, VmoUsage};

use super::devfs_sysfs::*;

impl super::CapabilityVfs {
    /// Each open descriptor retains a single log snapshot, even across ring wraps.
    pub(super) fn open_dmesg(&mut self, flags: u64) -> Result<u64, i64> {
        self.open_text_snapshot(PATH_PROC_DMESG, flags, ostd::dmesg::snapshot_text)
    }

    pub(super) fn open_net_sysfs(&mut self, flags: u64) -> Result<u64, i64> {
        self.open_text_snapshot(PATH_SYS_NET, flags, build_net_sysfs_text)
    }

    pub(super) fn open_disks_sysfs(&mut self, flags: u64) -> Result<u64, i64> {
        self.open_text_snapshot(
            super::boot_media::PATH_SYS_DISKS,
            flags,
            super::boot_media::build_disks_sysfs_text,
        )
    }

    fn open_text_snapshot(&mut self, path: &str, flags: u64, snapshot: impl FnOnce() -> String) -> Result<u64, i64> {
        if flags & (3 | 0x40 | 0x200) != 0 {
            return Err(-30); // EROFS
        }
        let text = snapshot();
        let vmo = Vmo::new(text.len(), VmoUsage::InitramfsFile).map_err(|_| -12i64)?;
        vmo.write(0, text.as_bytes()).map_err(|_| -5i64)?;
        let handle = self
            .handle_table
            .try_insert(vmo as Arc<dyn KernelObject>, Rights::READ | Rights::TRANSFER)
            .map_err(|_| -24i64)?;
        let fd = self.alloc_fd();
        let mut node = super::VfsDeviceNode::new_vmo(fd, String::from(path), handle, text.len(), false);
        node.flags = flags;
        self.devices.insert(fd, node);
        Ok(fd)
    }
}

/// Formats the live 16-entry ARP neighbor cache for `/proc/net/arp` and the `arp` CLI.
pub fn build_arp_text() -> String {
    let (entries, count) = ostd::net::config::arp_cache_snapshot();
    let mut out = String::from("IP address       HW address         State       Device\n");
    if count == 0 {
        out.push_str("(tabla ARP vacia)\n");
        return out;
    }
    for (ip, mac) in entries.iter().take(count) {
        let ip_s = alloc::format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
        let _ = writeln!(
            out,
            "{:<16} {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}  REACHABLE   eth0",
            ip_s, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );
    }
    out
}

/// Formats `/sys/fipsos/net` with live NIC, IPv4, DHCP, and TX/RX/ARP telemetry.
pub fn build_net_sysfs_text() -> String {
    let cfg = ostd::net::current_config();
    let snap = ostd::net::snapshot();
    let drv = ostd::net::active_driver_name();
    let (arp_ok, arp_fail) = ostd::net::arp_stats();
    let state = match cfg.mode {
        ostd::net::NetMode::Dhcp => "DHCP_OK",
        ostd::net::NetMode::Static => "STATIC",
        ostd::net::NetMode::Fallback => "FALLBACK_STATIC",
    };
    alloc::format!(
        "STATE={}\nNIC={}\nPCI={:02x}:{:02x}.{} ({:#06x}:{:#06x})\nLINK={}\nMAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\n\
         IP={}.{}.{}.{}\nMASK={}.{}.{}.{}\nGW={}.{}.{}.{}\nDNS={}.{}.{}.{}\nDNS2={}.{}.{}.{}\nLEASE={}\n\
         TX={}\nRX={}\nTX_DROPS={}\nRX_DROPS={}\nARP_OK={}\nARP_FAIL={}\n",
        state,
        drv,
        snap.pci_bus, snap.pci_dev, snap.pci_fn, snap.vendor_id, snap.device_id,
        if snap.link_up { "UP" } else { "DOWN" },
        snap.mac[0], snap.mac[1], snap.mac[2], snap.mac[3], snap.mac[4], snap.mac[5],
        cfg.ip[0], cfg.ip[1], cfg.ip[2], cfg.ip[3],
        cfg.netmask[0], cfg.netmask[1], cfg.netmask[2], cfg.netmask[3],
        cfg.gateway[0], cfg.gateway[1], cfg.gateway[2], cfg.gateway[3],
        cfg.dns[0], cfg.dns[1], cfg.dns[2], cfg.dns[3],
        cfg.dns2[0], cfg.dns2[1], cfg.dns2[2], cfg.dns2[3],
        cfg.lease_secs,
        snap.tx_packets,
        snap.rx_packets,
        snap.tx_drops,
        snap.rx_drops,
        arp_ok,
        arp_fail
    )
}

/// Dispatches dynamic `/proc/*` and `/sys/*` virtual file text generation.
pub(super) fn dynamic_sysfs_text(path: &str) -> Result<Option<String>, i64> {
    if matches!(path, PATH_PROC_AUDIO | PATH_SYS_HWMON) {
        // Snapshot generation can run under VFS locks. Use the cgroup mirror.
        let slot = ostd::scheduler::active_slot();
        super::audio_dev::master_access(crate::container_cgroup::get_slot_container_id_fast(slot),
                                        crate::seccomp::ns::in_user_namespace(slot))?;
    }
    if matches!(path, PATH_SYS_CPU_ONLINE | PATH_SYS_CPU_POSSIBLE | PATH_SYS_CPU_PRESENT) {
        Ok(Some(super::cpu_range::online_list()))
    } else if path == PATH_SYS_HWMON {
        Ok(Some(build_hwmon_text()))
    } else if path == PATH_SYS_NET {
        Ok(Some(build_net_sysfs_text()))
    } else if path == super::boot_media::PATH_SYS_DISKS {
        Ok(Some(super::boot_media::build_disks_sysfs_text()))
    } else if path == PATH_PROC_MEMINFO {
        Ok(Some(build_meminfo_text()))
    } else if path == PATH_PROC_MOUNTS || path == PATH_PROC_SELF_MOUNTS || path == PATH_ETC_MTAB {
        Ok(Some(build_mounts_text()))
    } else if path == PATH_PROC_UPTIME {
        Ok(Some(build_uptime_text()))
    } else if path == PATH_PROC_VERSION {
        Ok(Some(build_version_text()))
    } else if path == PATH_PROC_INTERRUPTS {
        Ok(Some(build_interrupts_text()))
    } else if path == PATH_PROC_PARTITIONS {
        Ok(Some(super::block_dev::build_partitions_text()))
    } else if path == PATH_PROC_NET_DEV {
        Ok(Some(super::block_dev::build_net_dev_text()))
    } else if path == PATH_PROC_NET_ARP {
        Ok(Some(build_arp_text()))
    } else if path == PATH_PROC_DMESG {
        Ok(Some(ostd::dmesg::snapshot_text()))
    } else if path == PATH_PROC_SECURITY {
        Ok(Some(crate::security_audit::report()))
    } else if path == PATH_PROC_CRASHES {
        Ok(Some(crate::security_audit::crashes_report()))
    } else if path == PATH_PROC_AUDIO {
        Ok(Some(super::audio_dev::hda_proc_audio_text()))
    } else if path == PATH_PROC_PERF {
        Ok(Some(crate::syscall::perf_sys::build_proc_perf_text()))
    } else if path == PATH_PROC_CPUINFO {
        Ok(Some(build_cpuinfo_text()))
    } else if path == PATH_PROC_STAT {
        Ok(Some(build_stat_text()))
    } else if path == PATH_BAT0_CAPACITY {
        match build_bat0_capacity_text() {
            Some(t) => Ok(Some(t)),
            None => Err(-19i64), // -ENODEV: sin bateria fisica EC
        }
    } else if path == PATH_BAT0_STATUS {
        Ok(Some(build_bat0_status_text()))
    } else if path == PATH_BAT0_PROFILE {
        Ok(Some(build_bat0_profile_text()))
    } else if path == PATH_BAT0_BOOST {
        Ok(Some(build_bat0_boost_text()))
    } else if path == PATH_WLAN0_OPERSTATE {
        Ok(Some(build_wlan0_operstate_text()))
    } else if path == "/proc/sys/kernel/unprivileged_userns_clone" {
        Ok(Some(String::from("1\n")))
    } else if path == "/proc/sys/user/max_user_namespaces" {
        Ok(Some(String::from("65536\n")))
    } else {
        Ok(None)
    }
}

/// Builds the real-time memory and block-cache statistics text for `/proc/meminfo`.
pub fn build_meminfo_text() -> String {
    let stats = ostd::mm::memory_stats();
    let vmf = ostd::mm::vm_fault_stats();
    let tlb_cnt = ostd::mm::tlb_shootdown_count();
    let (quarantined_fr, tlb_timeouts) = ostd::mm::tlb_quarantine_stats();
    let smp_s = ostd::scheduler::smp_sched_stats();
    let bcs = ostd::storage::block_cache_stats();
    let pcs = super::page_cache::stats();
    let total_kb = stats.total_bytes() / 1024;
    let free_kb = stats.free_bytes() / 1024;
    let cache_kb = ((bcs.used_slots * 512) / 1024).saturating_add((pcs.pages as u64) * 4);
    alloc::format!(
        "MemTotal:       {:8} kB\n\
         MemFree:        {:8} kB\n\
         MemAvailable:   {:8} kB\n\
         Buffers:        {:8} kB\n\
         Cached:         {:8} kB\n\
         SwapTotal:             0 kB\n\
         SwapFree:              0 kB\n\
         CoWFaults:      {:8}\n\
         CoWPromotions:  {:8}\n\
         CoWCopies:      {:8}\n\
         DemandStackKb:  {:8} kB\n\
         TlbShootdowns:  {:8}\n\
         TlbTimeouts:    {:8}\n\
         QuarantinedFr:  {:8}\n\
         SmpSwitches:    {:8}\n\
         FutexWakes:     {:8}\n\
         BlockCacheCap:  {:8}\n\
         BlockCacheUsed: {:8}\n\
         BlockCacheDirty:{:8}\n\
         BlockCacheHits: {:8}\n\
         BlockCacheMiss: {:8}\n\
         BlockCacheWb:   {:8}\n\
         BlockCacheEvic: {:8}\n\
         PageCachePages: {:8}\n\
         PageCacheHits:  {:8}\n\
         PageCacheMisses:{:8}\n\
         PageCacheDirty: {:8}\n\
         PageCacheWritebacks: {:8}\n",
        total_kb,
        free_kb,
        free_kb.saturating_add(cache_kb as usize),
        cache_kb,
        cache_kb,
        vmf.cow_faults,
        vmf.cow_promotions,
        vmf.cow_copies,
        vmf.demand_stack_pages * 4,
        tlb_cnt,
        tlb_timeouts,
        quarantined_fr,
        smp_s.smp_switches,
        smp_s.futex_woken_threads,
        bcs.capacity_slots,
        bcs.used_slots,
        bcs.dirty_slots,
        bcs.hits,
        bcs.misses,
        bcs.writebacks,
        bcs.evictions,
        pcs.pages,
        pcs.hits,
        pcs.misses,
        pcs.dirty,
        pcs.writebacks
    )
}

/// Builds the mount table text for `/proc/mounts`, `/proc/self/mounts`, and `/etc/mtab`.
pub fn build_mounts_text() -> String {
    let [fat_line, nvme_line, usb_line] = [0, 1, 2].map(crate::fat32::volumes::mount_line);
    let ext2_line = if crate::ext2::is_mounted() {
        alloc::format!("{} /mnt/ext2 ext2 {},relatime 0 0\n", crate::ext2::mount_dev_name(), if crate::ext2::is_read_only() { "ro" } else { "rw" })
    } else {
        String::new()
    };
    alloc::format!(
        "rootfs / rootfs rw 0 0\n\
         {} /disk {} rw 0 0\n\
         {}\
         {}\
         {}\
         {}\
         proc /proc proc rw 0 0\n\
         devtmpfs /dev devtmpfs rw 0 0\n",
        if crate::diskfs::is_protected_mode() { "tmpfs" } else { "/dev/sata0" },
        if crate::diskfs::is_protected_mode() { "tmpfs" } else { "diskfs" },
        fat_line,
        nvme_line,
        usb_line,
        ext2_line
    )
}

/// Formats real CPUID feature flags detected by `ostd::arch::topology` (never hardcodes fake `avx`/`aes`).
pub fn build_cpuid_flags_string(topo: &ostd::arch::topology::CpuTopology) -> String {
    let mut flags = String::new();
    let mut push = |bit: bool, name: &str| {
        if bit {
            if !flags.is_empty() {
                flags.push(' ');
            }
            flags.push_str(name);
        }
    };
    let d1 = topo.leaf1_edx;
    let c1 = topo.leaf1_ecx;
    let b7 = topo.leaf7_ebx;
    let e1 = topo.ext1_edx;

    push(d1 & (1 << 0) != 0, "fpu");
    push(d1 & (1 << 1) != 0, "vme");
    push(d1 & (1 << 2) != 0, "de");
    push(d1 & (1 << 3) != 0, "pse");
    push(d1 & (1 << 4) != 0, "tsc");
    push(d1 & (1 << 5) != 0, "msr");
    push(d1 & (1 << 6) != 0, "pae");
    push(d1 & (1 << 7) != 0, "mce");
    push(d1 & (1 << 8) != 0, "cx8");
    push(d1 & (1 << 9) != 0, "apic");
    push(d1 & (1 << 11) != 0, "sep");
    push(d1 & (1 << 12) != 0, "mtrr");
    push(d1 & (1 << 13) != 0, "pge");
    push(d1 & (1 << 14) != 0, "mca");
    push(d1 & (1 << 15) != 0, "cmov");
    push(d1 & (1 << 16) != 0, "pat");
    push(d1 & (1 << 17) != 0, "pse36");
    push(d1 & (1 << 19) != 0, "clflush");
    push(d1 & (1 << 23) != 0, "mmx");
    push(d1 & (1 << 24) != 0, "fxsr");
    push(d1 & (1 << 25) != 0, "sse");
    push(d1 & (1 << 26) != 0, "sse2");
    push(d1 & (1 << 28) != 0, "ht");
    push(e1 & (1 << 11) != 0, "syscall");
    push(e1 & (1 << 20) != 0, "nx");
    push(e1 & (1 << 29) != 0, "lm");
    push(e1 & (1 << 27) != 0, "rdtscp");
    push(c1 & (1 << 0) != 0, "pni");
    push(c1 & (1 << 1) != 0, "pclmulqdq");
    push(c1 & (1 << 9) != 0, "ssse3");
    push(c1 & (1 << 12) != 0, "fma");
    push(c1 & (1 << 13) != 0, "cx16");
    push(c1 & (1 << 17) != 0, "pcid");
    push(c1 & (1 << 19) != 0, "sse4_1");
    push(c1 & (1 << 20) != 0, "sse4_2");
    push(c1 & (1 << 21) != 0, "x2apic");
    push(c1 & (1 << 23) != 0, "popcnt");
    push(c1 & (1 << 25) != 0, "aes");
    push(c1 & (1 << 26) != 0, "xsave");
    push(c1 & (1 << 27) != 0, "osxsave");
    push(c1 & (1 << 28) != 0, "avx");
    push(c1 & (1 << 29) != 0, "f16c");
    push(c1 & (1 << 30) != 0, "rdrand");
    push(c1 & (1 << 31) != 0, "hypervisor");
    push(b7 & (1 << 3) != 0, "bmi1");
    push(b7 & (1 << 5) != 0, "avx2");
    push(b7 & (1 << 7) != 0, "smep");
    push(b7 & (1 << 8) != 0, "bmi2");
    push(b7 & (1 << 16) != 0, "avx512f");
    push(b7 & (1 << 20) != 0, "smap");
    flags
}

/// Builds the real-time `/proc/cpuinfo` multicore specifications text from live CPUID.
pub fn build_cpuinfo_text() -> String {
    let topo = ostd::arch::topology::detect();
    let mhz = ostd::arch::x86_64::sensors::cpu_mhz();
    let bogomips = mhz.saturating_mul(2);
    let flags_str = build_cpuid_flags_string(&topo);
    let online_cpus = ostd::scheduler::online_cpu_count().max(1);
    let mut out = String::new();

    for i in 0..ostd::scheduler::MAX_CPUS {
        let Some(cpu) = ostd::scheduler::cpu_control_block(i) else { continue; };
        let apic = cpu.lapic_id.load(core::sync::atomic::Ordering::Acquire);
        use core::fmt::Write;
        let _ = writeln!(out, "processor\t: {}", i);
        let _ = writeln!(out, "vendor_id\t: {}", topo.vendor());
        let _ = writeln!(out, "cpu family\t: {}", topo.family);
        let _ = writeln!(out, "model\t\t: {}", topo.model);
        let _ = writeln!(out, "model name\t: {}", topo.brand());
        let _ = writeln!(out, "stepping\t: {}", topo.stepping);
        let _ = writeln!(out, "cpu MHz\t\t: {}.000", mhz);
        if topo.l2_kib != 0 {
            let _ = writeln!(out, "cache size\t: {} KB", topo.l2_kib);
        }
        let _ = writeln!(out, "physical id\t: 0");
        let _ = writeln!(out, "siblings\t: {}", online_cpus);
        let _ = writeln!(out, "core id\t\t: {}", i);
        let _ = writeln!(out, "cpu cores\t: {}", online_cpus);
        let _ = writeln!(out, "apicid\t\t: {}", apic);
        let _ = writeln!(out, "fpu\t\t: {}", if topo.leaf1_edx & 1 != 0 { "yes" } else { "no" });
        let _ = writeln!(out, "cpuid level\t: {}", topo.max_basic_leaf);
        let _ = writeln!(out, "wp\t\t: yes");
        let _ = writeln!(out, "flags\t\t: {}", flags_str);
        let _ = writeln!(out, "bugs\t\t:");
        let _ = writeln!(out, "bogomips\t: {}.00", bogomips);
        if topo.clflush_bytes != 0 {
            let _ = writeln!(out, "clflush size\t: {}", topo.clflush_bytes);
        }
        if let Some((physical, linear)) = topo.address_bits {
            let _ = writeln!(out, "address sizes\t: {} bits physical, {} bits virtual", physical, linear);
        }
        let _ = writeln!(out, "power management:\n");
    }

    out
}

/// Builds the real-time `/proc/stat` multicore statistics breakdown text.
pub fn build_stat_text() -> String {
    let num_cpus = ostd::scheduler::online_cpu_count().max(1);
    let mut total_user = 0u64;
    let mut total_sys = 0u64;
    let mut total_idle = 0u64;

    let mut cpu_lines = String::new();
    for i in 0..num_cpus {
        use core::fmt::Write;
        let (compute, idle, _switches) = if let Some(blk) = ostd::scheduler::cpu_control_block(i) {
            (
                blk.compute_ticks.load(core::sync::atomic::Ordering::Relaxed),
                blk.idle_ticks.load(core::sync::atomic::Ordering::Relaxed).max(1),
                blk.total_switches.load(core::sync::atomic::Ordering::Relaxed),
            )
        } else {
            (0, 100, 0)
        };
        let user = compute / 2;
        let sys = compute.saturating_sub(user);
        total_user += user;
        total_sys += sys;
        total_idle += idle;
        let _ = writeln!(cpu_lines, "cpu{} {} 0 {} {} 0 0 0 0 0 0", i, user, sys, idle);
    }

    alloc::format!(
        "cpu  {} 0 {} {} 0 0 0 0 0 0\n{}intr {}\nctxt {}\nbtime 1700000000\nprocesses {}\nprocs_running {}\nprocs_blocked 0\nsoftirq 0\n",
        total_user,
        total_sys,
        total_idle,
        cpu_lines,
        total_user + total_sys,
        total_sys + 10,
        10,
        num_cpus
    )
}
