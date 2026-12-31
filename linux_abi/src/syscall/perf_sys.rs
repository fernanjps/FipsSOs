#![forbid(unsafe_code)]

//! Interfaz de Syscalls, ioctl e Informes `/proc/perf` del Perfilador (`linux_abi::syscall::perf_sys`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicU64, Ordering};
use ostd::arch::syscall::read_user_bytes;
use ostd::mm::write_user_bytes;
use ostd::sync::SpinLock;

use crate::vfs::{install_lowest_process_fd, VfsDeviceNode};

pub const SYS_PERF_EVENT_OPEN: u64 = 298;
pub const FIPSOS_IOCTL_PERF_SNAPSHOT: u64 = 0xC010_5308;

pub const PERF_TYPE_HARDWARE: u32 = 0;
pub const PERF_TYPE_SOFTWARE: u32 = 1;

#[derive(Clone, Copy)]
struct PerfEventDesc {
    type_id: u32,
    config: u64,
    baseline: u64,
}

static NEXT_PERF_ID: AtomicU64 = AtomicU64::new(1);
static PERF_EVENTS: SpinLock<BTreeMap<u64, PerfEventDesc>> = SpinLock::new(BTreeMap::new());

/// Captures live kernel-wide performance snapshot including Page Cache stats.
pub fn current_perf_snapshot() -> ostd::arch::perf::PerfSnapshot {
    let pc = crate::vfs::page_cache::stats();
    ostd::arch::perf::snapshot(pc.hits, pc.misses)
}

fn sample_counter(type_id: u32, config: u64) -> Result<u64, i64> {
    let s = current_perf_snapshot();
    match (type_id, config) {
        (PERF_TYPE_HARDWARE, 0) => Ok(if s.pmu_cpu_cycles > 0 { s.pmu_cpu_cycles } else { s.tsc_cycles }),
        (PERF_TYPE_HARDWARE, 1) => Ok(if s.pmu_inst_retired > 0 { s.pmu_inst_retired } else { s.syscalls }),
        (PERF_TYPE_HARDWARE, 2) => Ok(s.block_cache_hits + s.page_cache_hits),
        (PERF_TYPE_HARDWARE, 3) => Ok(s.block_cache_misses + s.page_cache_misses),
        (PERF_TYPE_SOFTWARE, 0) => Ok(s.hpet_ns),
        (PERF_TYPE_SOFTWARE, 2) => Ok(s.page_faults),
        (PERF_TYPE_SOFTWARE, 3) => Ok(s.context_switches),
        (PERF_TYPE_SOFTWARE, 9) => Ok(s.syscalls),
        (PERF_TYPE_SOFTWARE, 10) => Ok(s.cow_faults),
        (PERF_TYPE_SOFTWARE, 11) => Ok(s.tlb_shootdowns),
        _ => Err(-95), // -EOPNOTSUPP
    }
}

/// Serializes the 120-byte `PerfSnapshot` C struct for `FIPSOS_IOCTL_PERF_SNAPSHOT`.
pub fn handle_perf_ioctl(arg: u64) -> Result<u64, i64> {
    if arg == 0 {
        return Err(-14);
    }
    let s = current_perf_snapshot();
    let mut pkt = [0u8; 120];
    let u64_fields = [
        s.syscalls,
        s.context_switches,
        s.page_faults,
        s.cow_faults,
        s.tlb_shootdowns,
        s.irq_total,
        s.block_cache_hits,
        s.block_cache_misses,
        s.page_cache_hits,
        s.page_cache_misses,
        s.tsc_cycles,
        s.hpet_ns,
    ];
    for (idx, val) in u64_fields.iter().enumerate() {
        pkt[idx * 8..(idx + 1) * 8].copy_from_slice(&val.to_le_bytes());
    }
    pkt[96..100].copy_from_slice(&s.pmu_version.to_le_bytes());
    pkt[100..104].copy_from_slice(&s.pmu_fixed_ctrs.to_le_bytes());
    pkt[104..112].copy_from_slice(&s.pmu_inst_retired.to_le_bytes());
    pkt[112..120].copy_from_slice(&s.pmu_cpu_cycles.to_le_bytes());
    write_user_bytes(arg, &pkt).map_err(|_| -14i64)?;
    Ok(0)
}

/// Builds human- and machine-readable `/proc/perf` telemetry report.
pub fn build_proc_perf_text() -> String {
    let s = current_perf_snapshot();
    let mp = ostd::mm::mprotect_stats();
    let pc = crate::vfs::page_cache::stats();
    let cpus = ostd::arch::perf::per_cpu_counts();
    let (pmu_v, pmu_gp, pmu_fix) = ostd::arch::perf::pmu_caps();
    let mut out = format!(
        "FipSOs v10.18.0 Kernel Performance Counters\n\
         syscalls:          {}\n\
         context_switches:  {}\n\
         page_faults:       {}\n\
         cow_faults:        {}\n\
         tlb_shootdowns:    {}\n\
         mprotect_calls:    {}\n\
         mprotect_noops:    {}\n\
         mprotect_single:   {}\n\
         mprotect_twophase: {}\n\
         irq_total:         {}\n\
         block_cache_hits:  {}\n\
         block_cache_misses:{}\n\
         page_cache_pages:  {}\n\
         page_cache_hits:   {}\n\
         page_cache_misses: {}\n\
         page_cache_dirty:  {}\n\
         page_cache_wb:     {}\n\
         tsc_cycles:        {}\n\
         hpet_ns:           {}\n\
         pmu_cpuid_0ah:     v{} gp={} fixed={}\n\
         pmu_inst_retired:  {}\n\
         pmu_cpu_cycles:    {}\n",
        s.syscalls,
        s.context_switches,
        s.page_faults,
        s.cow_faults,
        s.tlb_shootdowns,
        mp.calls,
        mp.noops,
        mp.single_cpu_fast,
        mp.two_phase_wx,
        s.irq_total,
        s.block_cache_hits,
        s.block_cache_misses,
        pc.pages,
        s.page_cache_hits,
        s.page_cache_misses,
        pc.dirty,
        pc.writebacks,
        s.tsc_cycles,
        s.hpet_ns,
        pmu_v,
        pmu_gp,
        pmu_fix,
        s.pmu_inst_retired,
        s.pmu_cpu_cycles
    );
    let (installs, tsync, traps, errnos, kills, rejects) = crate::seccomp::telemetry_counts();
    out.push_str(&format!(
        "seccomp_installs: {installs}\nseccomp_tsync: {tsync}\nseccomp_traps: {traps}\nseccomp_errnos: {errnos}\nseccomp_kills: {kills}\nseccomp_verifier_rejects: {rejects}\n"
    ));
    let [sec, sig, iso, mem, net] = crate::security_audit::totals();
    let fw = ostd::net::firewall::snapshot();
    out.push_str(&format!(
        "audit_seccomp: {sec}\naudit_sigreturn_abi: {sig}\naudit_isolation: {iso}\n\
         audit_memory_abi: {mem}\naudit_firewall: {net}\nfirewall_drops: {}\n\
         firewall_auto_bans: {}\nfirewall_rate_drops: {}\nfirewall_active_bans: {}\n",
        fw.rx_dropped, fw.auto_bans, fw.rate_drops, fw.active_bans
    ));
    let online = ostd::scheduler::online_cpu_count().min(16);
    for (idx, &(sc, cs, pf, irq)) in cpus.iter().take(online).enumerate() {
        out.push_str(&format!(
            "cpu{}: syscalls={} ctx_switches={} page_faults={} irqs={}\n",
            idx, sc, cs, pf, irq
        ));
    }
    out
}

/// Linux `sys_perf_event_open` (syscall 298): opens a readable 8-byte performance counter FD.
pub fn sys_perf_event_open(
    attr_ptr: u64,
    _pid: i64,
    _cpu: i64,
    _group_fd: i64,
    _flags: u64,
) -> i64 {
    if attr_ptr == 0 {
        return -14; // -EFAULT
    }
    let mut hdr = [0u8; 16];
    if read_user_bytes(attr_ptr, &mut hdr).is_err() {
        return -14;
    }
    let type_id = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let attr_size = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    if attr_size != 0 && attr_size < 64 {
        return -22; // -EINVAL
    }
    let config = u64::from_le_bytes([
        hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
    ]);
    let baseline = match sample_counter(type_id, config) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let perf_id = NEXT_PERF_ID.fetch_add(1, Ordering::Relaxed);
    PERF_EVENTS.lock().insert(
        perf_id,
        PerfEventDesc {
            type_id,
            config,
            baseline,
        },
    );

    let slot = ostd::scheduler::active_slot();
    let node = VfsDeviceNode::new_perf(0, perf_id);
    match install_lowest_process_fd(slot, node) {
        Ok(fd) => fd as i64,
        Err(e) => {
            PERF_EVENTS.lock().remove(&perf_id);
            e
        }
    }
}

pub fn read_perf_counter(perf_id: u64, dst: &mut [u8]) -> Result<usize, i64> {
    let desc = PERF_EVENTS
        .lock()
        .get(&perf_id)
        .copied()
        .ok_or(-9i64)?;
    if dst.len() < 8 {
        return Err(-22);
    }
    let cur = sample_counter(desc.type_id, desc.config)?;
    let val = cur.saturating_sub(desc.baseline);
    dst[..8].copy_from_slice(&val.to_le_bytes());
    Ok(8)
}

pub fn close_perf_event(perf_id: u64) {
    PERF_EVENTS.lock().remove(&perf_id);
}
