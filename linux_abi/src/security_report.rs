#![forbid(unsafe_code)]

use super::alloc_telemetry::AllocFailSnapshot;
use super::security_audit::{Snapshot, CAPACITY, RECENT, NAMES};
use super::security_audit_crashes::{CrashSnapshot, CRASH_JSON_RECENT};
use core::fmt::Write;

/// Compact Intel HDA diagnostic telemetry snapshot exposed inside `/proc/fipsos/security`.
#[derive(Clone, Copy, Debug, Default)]
pub struct AudioTelemetry {
    pub present: bool,
    pub codec: u8,
    pub dac_nid: u8,
    pub pin_nid: u8,
    pub dac_gain: u8,
    pub pin_gain: u8,
    pub vol_knob_nid: u8,
    pub eapd_enabled: bool,
    pub active_streams: u32,
    pub dma_bytes_written: u64,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render(
    mut tail: Snapshot<RECENT>,
    crashes: &CrashSnapshot<CRASH_JSON_RECENT>,
    live_ro: bool,
    default_allow: bool,
    [rules, drops, bans, rate, active, threshold, window, duration]: [u64; 8],
    (installs, tsync, traps, errnos, kills, rejects): (u64, u64, u64, u64, u64, u64),
    audio: AudioTelemetry,
    alloc: AllocFailSnapshot,
) -> alloc::string::String {
    let fw_def = if default_allow { "ALLOW" } else { "DENY" };
    let mut out = alloc::format!("{{\n  \"seq\":{},\"capacity\":{CAPACITY},\n  \"categories\":{{", tail.seq);
    for (idx, name) in NAMES.iter().enumerate() {
        if idx > 0 { out.push(','); }
        let _ = write!(out, "\"{name}\":{}", tail.counts[idx]);
    }
    let _ = write!(out, "}},\n  \"policy\":{{\"live_ro\":{live_ro},\"wx_strict\":true,\"fw_default\":\"{fw_def}\"}},\n  \
        \"firewall\":{{\"rules\":{},\"drops\":{},\"auto_bans\":{},\
        \"rate_drops\":{},\"active_bans\":{},\"threshold\":{},\"window_ticks\":{},\"ban_ticks\":{}}},\n  \
        \"seccomp\":{{\"installs\":{installs},\"tsync\":{tsync},\"traps\":{traps},\
        \"errnos\":{errnos},\"kills\":{kills},\"verifier_rejects\":{rejects}}},\n  \
        \"audio\":{{\"present\":{},\"codec\":{},\"dac\":{},\"pin\":{},\"dac_gain\":{},\"pin_gain\":{},\"vol_knob\":{},\"eapd\":{},\"active_streams\":{},\"dma_bytes\":{}}},\n  \
        \"alloc_fail\":{{\"total\":{},\"suppressed\":{},\"VA_EXHAUSTED\":{},\"VMA_LIMIT\":{},\"SHM_TABLE_FULL\":{},\"OOM_RESERVE\":{},\"NOFILE_LIMIT\":{}}},\n  \"crashes\":",
        rules, drops, bans, rate, active, threshold, window, duration,
        audio.present, audio.codec, audio.dac_nid, audio.pin_nid, audio.dac_gain,
        audio.pin_gain, audio.vol_knob_nid, audio.eapd_enabled, audio.active_streams,
        audio.dma_bytes_written,
        alloc.total, alloc.suppressed, alloc.va_exhausted, alloc.vma_limit,
        alloc.shm_table_full, alloc.oom_reserve, alloc.nofile_limit);
    let _ = crashes.write_json(&mut out);
    out.push_str(",\n  \"events\":[");
    // Keep only whole records. The prefix contains all counters and the crash tail.
    const SUFFIX: &str = "\n  ]\n}\n";
    let prefix = out.len();
    loop {
        let _ = tail.write_events(&mut out);
        if out.len() + SUFFIX.len() < 8192 { break; }
        out.truncate(prefix);
        if !tail.discard_oldest() { break; }
    }
    out.push_str(SUFFIX);
    out
}
