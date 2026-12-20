//! Real Intel High Definition Audio (HDA) PCIe DMA Driver (`Class 0x04:0x03`).
//!
//! Zero simulated audio: if no Intel HDA controller or active codec is present on PCIe,
//! `play_pcm()` / `read_pcm()` return `Err(-19)` (`-ENODEV`).
//!
//! Concurrency model (`L0-21`):
//! - Output (`HDA_OUT`) and input (`HDA_IN`) DMA streams are serialized with `IoMutex` (`IF=1`),
//!   never holding an IRQ-disabling `SpinLock` during multi-millisecond DMA waits.
//! - `HDA_INFO` holds only a small `Copy` telemetry snapshot under a nanosecond `SpinLock`.

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{fence, AtomicU64, Ordering};
use crate::mm::dma::DmaBuffer;
use crate::mm::VirtAddr;
use crate::sync::{IoMutex, SpinLock};
use super::intel_hda_pcm::HdaOutput;
use super::intel_hda_ring::RING_BYTES;
pub use super::intel_hda_ring::PlaybackSession;

const REG_GCAP: u64 = 0x00;
const REG_GCTL: u64 = 0x08;
const REG_STATESTS: u64 = 0x0E;
const REG_INTCTL: u64 = 0x20;
const REG_CORBLBASE: u64 = 0x40;
const REG_CORBUBASE: u64 = 0x44;
const REG_CORBWP: u64 = 0x48;
const REG_CORBRP: u64 = 0x4A;
const REG_CORBCTL: u64 = 0x4C;
const REG_CORBSIZE: u64 = 0x4E;
const REG_RIRBLBASE: u64 = 0x50;
const REG_RIRBUBASE: u64 = 0x54;
const REG_RIRBWP: u64 = 0x58;
const REG_RINTCNT: u64 = 0x5A;
const REG_RIRBCTL: u64 = 0x5C;
const REG_RIRBSTS: u64 = 0x5D;
const REG_RIRBSIZE: u64 = 0x5E;

pub(super) const SD_OFF_CTL: u64 = 0x00;
pub(super) const SD_OFF_STS: u64 = 0x03;
pub(super) const SD_OFF_LPIB: u64 = 0x04;
pub(super) const SD_OFF_CBL: u64 = 0x08;
pub(super) const SD_OFF_LVI: u64 = 0x0C;
pub(super) const SD_OFF_FMT: u64 = 0x12;
pub(super) const SD_OFF_BDLPL: u64 = 0x18;
pub(super) const SD_OFF_BDLPU: u64 = 0x1C;

const HDA_MMIO_SIZE: usize = 0x4000;
const DMA32_LIMIT: u64 = 1u64 << 32;
pub(super) const PCM_DMA_BYTES: usize = 16 * 1024;
pub(super) const FMT_48KHZ_16BIT_2CH: u16 = 0x0011;

static HDA_IRQ_EPOCH: AtomicU64 = AtomicU64::new(0);
static HDA_MSI_IRQS: AtomicU64 = AtomicU64::new(0);

pub use super::intel_hda_pcm::{
    HdaPlayStats, mixer_state, play_pcm_stats, play_test_tone, read_pcm,
    set_mixer_mute, set_mixer_volume,
};

/// Lock-free hardware MSI interrupt handler invoked on IDT vector `0x47`.
pub fn on_msi_irq() {
    HDA_IRQ_EPOCH.fetch_add(1, Ordering::Release);
    HDA_MSI_IRQS.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub(super) fn irq_epoch_ref() -> &'static AtomicU64 {
    &HDA_IRQ_EPOCH
}

#[inline]
pub fn msi_irq_count() -> u64 {
    HDA_MSI_IRQS.load(Ordering::Relaxed)
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub(super) struct BdlEntry {
    pub(super) addr: u64,
    pub(super) len: u32,
    pub(super) ioc: u32,
}

/// Hardware telemetry and codec state for an Intel HDA controller.
#[derive(Clone, Copy, Debug)]
pub struct HdaInfo {
    pub present: bool,
    pub vendor_id: u16,
    pub device_id: u16,
    pub bar0_phys: u64,
    pub codec_mask: u16,
    pub active_codec: u8,
    pub dac_nid: u8,
    pub pin_nid: u8,
    pub adc_nid: u8,
    pub pin_in_nid: u8,
    pub iss: u8,
    pub oss: u8,
    pub frames_played: u64,
    pub frames_captured: u64,
    pub last_lpib: u32,
    pub streams_played: u32,
    pub output_resets: u32,
    pub output_writes: u64,
    pub output_running: bool,
}

impl HdaInfo {
    const fn empty() -> Self {
        Self {
            present: false,
            vendor_id: 0,
            device_id: 0,
            bar0_phys: 0,
            codec_mask: 0,
            active_codec: 0,
            dac_nid: 0,
            pin_nid: 0,
            adc_nid: 0,
            pin_in_nid: 0,
            iss: 0,
            oss: 0,
            frames_played: 0,
            frames_captured: 0,
            last_lpib: 0,
            streams_played: 0,
            output_resets: 0,
            output_writes: 0,
            output_running: false,
        }
    }
}

pub(super) struct HdaStream {
    pub(super) mmio: VirtAddr,
    pub(super) sd_base: u64,
    pub(super) stream_tag: u32,
    pub(super) bdl_dma: DmaBuffer,
    pub(super) pcm_dma: DmaBuffer,
    pub(super) msi_enabled: bool,
}

struct HdaController {
    mmio: VirtAddr,
    corb_dma: Option<DmaBuffer>,
    rirb_dma: Option<DmaBuffer>,
    corb_entries: u16,
    rirb_entries: u16,
    corb_wp: u16,
    rirb_rp: u16,
}

pub(super) static HDA_INFO: SpinLock<HdaInfo> = SpinLock::new(HdaInfo::empty());

static HDA_CTRL: IoMutex<HdaController> = IoMutex::new(HdaController {
    mmio: 0,
    corb_dma: None,
    rirb_dma: None,
    corb_entries: 256,
    rirb_entries: 256,
    corb_wp: 0,
    rirb_rp: 0,
});

pub(super) static HDA_OUT: IoMutex<Option<HdaOutput>> = IoMutex::new(None);
pub(super) static HDA_IN: IoMutex<Option<HdaStream>> = IoMutex::new(None);

#[inline]
pub(super) unsafe fn mmio_r8(base: VirtAddr, off: u64) -> u8 {
    read_volatile((base + off) as *const u8)
}

#[inline]
pub(super) unsafe fn mmio_w8(base: VirtAddr, off: u64, v: u8) {
    write_volatile((base + off) as *mut u8, v);
}

#[inline]
pub(super) unsafe fn mmio_r16(base: VirtAddr, off: u64) -> u16 {
    read_volatile((base + off) as *const u16)
}

#[inline]
pub(super) unsafe fn mmio_w16(base: VirtAddr, off: u64, v: u16) {
    write_volatile((base + off) as *mut u16, v);
}

#[inline]
pub(super) unsafe fn mmio_r32(base: VirtAddr, off: u64) -> u32 {
    read_volatile((base + off) as *const u32)
}

#[inline]
pub(super) unsafe fn mmio_w32(base: VirtAddr, off: u64, v: u32) {
    write_volatile((base + off) as *mut u32, v);
}

/// Negotiates a valid CORB/RIRB ring size encoding from `CORBSZCAP`/`RIRBSZCAP` bits `[7:4]`.
/// Returns `(size_code, entry_count)` preferring 256 -> 16 -> 2 entries.
pub(crate) const fn negotiate_ring_size(reg: u8) -> Option<(u8, u16)> {
    let cap = (reg >> 4) & 0x0F;
    if (cap & 0x04) != 0 {
        Some((0x02, 256))
    } else if (cap & 0x02) != 0 {
        Some((0x01, 16))
    } else if (cap & 0x01) != 0 {
        Some((0x00, 2))
    } else {
        match reg & 0x03 {
            0x02 => Some((0x02, 256)),
            0x01 => Some((0x01, 16)),
            0x00 => Some((0x00, 2)),
            _ => None,
        }
    }
}

const fn entries_for_size_code(code: u8) -> Option<u16> {
    match code & 0x03 {
        0x00 => Some(2),
        0x01 => Some(16),
        0x02 => Some(256),
        _ => None,
    }
}

unsafe fn reset_controller(mmio: VirtAddr) -> bool {
    let gctl = mmio_r32(mmio, REG_GCTL);
    mmio_w32(mmio, REG_GCTL, gctl & !1);
    let stop_deadline = crate::time::tsc_deadline_ms(50);
    while !crate::time::tsc_expired(stop_deadline) {
        if (mmio_r32(mmio, REG_GCTL) & 1) == 0 {
            break;
        }
        core::hint::spin_loop();
    }
    mmio_w32(mmio, REG_GCTL, 1);
    let start_deadline = crate::time::tsc_deadline_ms(50);
    while !crate::time::tsc_expired(start_deadline) {
        if (mmio_r32(mmio, REG_GCTL) & 1) != 0 {
            // Intel HDA Spec 4.3: software must wait at least 521 us after CRST=1 for codec enumeration.
            crate::time::tsc_delay_us(600);
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

unsafe fn setup_corb_rirb(ctl: &mut HdaController) -> bool {
    let mmio = ctl.mmio;
    let Some(corb) = ctl.corb_dma.as_ref() else { return false; };
    let Some(rirb) = ctl.rirb_dma.as_ref() else { return false; };

    mmio_w8(mmio, REG_CORBCTL, 0);
    let corb_stop_dl = crate::time::tsc_deadline_ms(50);
    while !crate::time::tsc_expired(corb_stop_dl) {
        if (mmio_r8(mmio, REG_CORBCTL) & 0x02) == 0 { break; }
        core::hint::spin_loop();
    }
    if mmio_r8(mmio, REG_CORBCTL) & 2 != 0 { return false; }
    let corb_sz_reg = mmio_r8(mmio, REG_CORBSIZE);
    let Some((corb_code, _)) = negotiate_ring_size(corb_sz_reg) else { return false; };
    mmio_w8(mmio, REG_CORBSIZE, (corb_sz_reg & !0x03) | corb_code);
    let Some(corb_entries) = entries_for_size_code(mmio_r8(mmio, REG_CORBSIZE)) else { return false; };
    ctl.corb_entries = corb_entries;

    let c_phys = corb.paddr();
    mmio_w32(mmio, REG_CORBLBASE, c_phys as u32);
    mmio_w32(mmio, REG_CORBUBASE, (c_phys >> 32) as u32);
    mmio_w16(mmio, REG_CORBRP, 0x8000);
    let rp_set_dl = crate::time::tsc_deadline_ms(50);
    while !crate::time::tsc_expired(rp_set_dl) {
        if (mmio_r16(mmio, REG_CORBRP) & 0x8000) != 0 { break; }
        core::hint::spin_loop();
    }
    mmio_w16(mmio, REG_CORBRP, 0);
    let rp_clr_dl = crate::time::tsc_deadline_ms(50);
    while !crate::time::tsc_expired(rp_clr_dl) {
        if (mmio_r16(mmio, REG_CORBRP) & 0x8000) == 0 { break; }
        core::hint::spin_loop();
    }
    mmio_w16(mmio, REG_CORBWP, 0);
    ctl.corb_wp = 0;

    mmio_w8(mmio, REG_RIRBCTL, 0);
    let rirb_stop_dl = crate::time::tsc_deadline_ms(50);
    while !crate::time::tsc_expired(rirb_stop_dl) {
        if (mmio_r8(mmio, REG_RIRBCTL) & 0x02) == 0 { break; }
        core::hint::spin_loop();
    }
    if mmio_r8(mmio, REG_RIRBCTL) & 2 != 0 { return false; }
    let rirb_sz_reg = mmio_r8(mmio, REG_RIRBSIZE);
    let Some((rirb_code, _)) = negotiate_ring_size(rirb_sz_reg) else { return false; };
    mmio_w8(mmio, REG_RIRBSIZE, (rirb_sz_reg & !0x03) | rirb_code);
    let Some(rirb_entries) = entries_for_size_code(mmio_r8(mmio, REG_RIRBSIZE)) else { return false; };
    ctl.rirb_entries = rirb_entries;

    let r_phys = rirb.paddr();
    mmio_w32(mmio, REG_RIRBLBASE, r_phys as u32);
    mmio_w32(mmio, REG_RIRBUBASE, (r_phys >> 32) as u32);
    mmio_w16(mmio, REG_RIRBWP, 0x8000);
    mmio_w16(mmio, REG_RINTCNT, (rirb_entries / 2).clamp(1, 0xFF));
    mmio_w8(mmio, REG_RIRBSTS, 0x05);
    ctl.rirb_rp = 0;

    mmio_w8(mmio, REG_CORBCTL, 0x02);
    mmio_w8(mmio, REG_RIRBCTL, 0x02);
    true
}

unsafe fn send_verb(ctl: &mut HdaController, codec: u8, nid: u8, verb: u32) -> Option<u32> {
    let corb = ctl.corb_dma.as_ref()?;
    let rirb = ctl.rirb_dma.as_ref()?;
    let corb_mask = ctl.corb_entries.saturating_sub(1);
    let rirb_mask = ctl.rirb_entries.saturating_sub(1);
    let next_wp = (ctl.corb_wp + 1) & corb_mask;
    let cmd: u32 = ((codec as u32) << 28) | ((nid as u32) << 20) | (verb & 0xF_FFFF);
    let _ = corb.write_bytes((next_wp as usize) * 4, &cmd.to_le_bytes());
    fence(Ordering::SeqCst);
    ctl.corb_wp = next_wp;
    mmio_w16(ctl.mmio, REG_CORBWP, next_wp);

    let deadline = crate::time::tsc_deadline_ms(50);
    while !crate::time::tsc_expired(deadline) {
        let wp = mmio_r16(ctl.mmio, REG_RIRBWP) & rirb_mask;
        if wp != ctl.rirb_rp {
            ctl.rirb_rp = (ctl.rirb_rp + 1) & rirb_mask;
            mmio_w8(ctl.mmio, REG_RIRBSTS, 0x05);
            fence(Ordering::Acquire);
            let mut buf = [0u8; 8];
            let _ = rirb.read_bytes((ctl.rirb_rp as usize) * 8, &mut buf);
            let resp = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
            let resp_ex = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
            // Intel HDA Spec 3.6.2: discard unsolicited responses (bit 4) or mismatched codec IDs.
            if (resp_ex & (1 << 4)) != 0 || ((resp_ex & 0x0F) as u8) != codec {
                continue;
            }
            return Some(resp);
        }
        core::hint::spin_loop();
    }
    None
}

#[derive(Clone, Copy)]
struct WidgetMeta {
    nid: u8,
    wtype: u8,
    wcaps: u32,
    pcaps: u32,
    cfg_def: u32,
}

impl WidgetMeta {
    const fn empty() -> Self {
        Self { nid: 0, wtype: 0xFF, wcaps: 0, pcaps: 0, cfg_def: 0 }
    }
}

unsafe fn read_conn_list(ctl: &mut HdaController, codec: u8, nid: u8, out: &mut [u8; 16]) -> usize {
    let raw = send_verb(ctl, codec, nid, 0xF000E).unwrap_or(0);
    let long_form = (raw & 0x80) != 0;
    let len = (raw & 0x7F) as usize;
    if len == 0 {
        return 0;
    }
    let mut count = 0usize;
    let mut i = 0usize;
    while i < len && count < out.len() {
        let entry = send_verb(ctl, codec, nid, 0xF0200 | (i as u32)).unwrap_or(0);
        if long_form {
            for shift in [0u32, 16u32] {
                if i >= len || count >= out.len() { break; }
                let v = ((entry >> shift) & 0xFFFF) as u16;
                let Ok(target) = u8::try_from(v & 0x7FFF) else { return 0; };
                if (v & 0x8000) != 0 {
                    if count == 0 || target <= out[count - 1] { return 0; }
                    let prev = out[count - 1];
                    for n in prev.saturating_add(1)..=target {
                        if count >= out.len() { break; }
                        out[count] = n;
                        count += 1;
                    }
                } else if target != 0 {
                    out[count] = target;
                    count += 1;
                }
                i += 1;
            }
        } else {
            for shift in [0u32, 8u32, 16u32, 24u32] {
                if i >= len || count >= out.len() { break; }
                let v = ((entry >> shift) & 0xFF) as u8;
                let target = v & 0x7F;
                if (v & 0x80) != 0 {
                    if count == 0 || target <= out[count - 1] { return 0; }
                    let prev = out[count - 1];
                    for n in prev.saturating_add(1)..=target {
                        if count >= out.len() { break; }
                        out[count] = n;
                        count += 1;
                    }
                } else if target != 0 {
                    out[count] = target;
                    count += 1;
                }
                i += 1;
            }
        }
    }
    count
}

fn find_widget(widgets: &[WidgetMeta], nid: u8) -> Option<WidgetMeta> {
    widgets.iter().copied().find(|w| w.nid == nid)
}

unsafe fn find_path_to_type(
    ctl: &mut HdaController,
    codec: u8,
    widgets: &[WidgetMeta],
    cur_nid: u8,
    target_wtype: u8,
    depth: usize,
    path: &mut [(u8, u8); 5],
    path_len: &mut usize,
) -> Option<u8> {
    if depth >= 4 || path[..*path_len].iter().any(|&(n, _)| n == cur_nid) {
        return None;
    }
    let w = find_widget(widgets, cur_nid)?;
    if (w.wcaps & (1 << 8)) == 0 {
        return None;
    }
    let mut conns = [0u8; 16];
    let n = read_conn_list(ctl, codec, cur_nid, &mut conns);
    for (idx, &upstream) in conns[..n].iter().enumerate() {
        let Some(uw) = find_widget(widgets, upstream) else { continue; };
        if uw.wtype == target_wtype {
            if *path_len < path.len() {
                path[*path_len] = (cur_nid, idx as u8);
                *path_len += 1;
            }
            return Some(upstream);
        }
    }
    for (idx, &upstream) in conns[..n].iter().enumerate() {
        let Some(uw) = find_widget(widgets, upstream) else { continue; };
        if matches!(uw.wtype, 0x2 | 0x3) {
            let saved = *path_len;
            if *path_len < path.len() {
                path[*path_len] = (cur_nid, idx as u8);
                *path_len += 1;
            }
            if let Some(found) = find_path_to_type(ctl, codec, widgets, upstream, target_wtype, depth + 1, path, path_len) {
                return Some(found);
            }
            *path_len = saved;
        }
    }
    None
}

unsafe fn unmute_output_amp(ctl: &mut HdaController, codec: u8, afg: u8, nid: u8, wcaps: u32) {
    // A pin without an amplifier can share the DAC's mixer in a hypervisor.
    // Sending it an unmute at gain zero would also silence the actual DAC.
    if wcaps & (1 << 2) == 0 { return; }
    // Without Amp Override the widget inherits its 0 dB offset from the AFG.
    let source = if wcaps & (1 << 3) != 0 { nid } else { afg };
    let Some(cap) = send_verb(ctl, codec, source, 0xF0012) else { return; };
    let gain = (cap & 0x7F).min((cap >> 8) & 0x7F);
    let _ = send_verb(ctl, codec, nid, 0x3B000 | gain);
}

unsafe fn unmute_input_amp(ctl: &mut HdaController, codec: u8, widget: WidgetMeta, idx: u8) {
    if widget.wcaps & (1 << 1) != 0 {
        let _ = send_verb(ctl, codec, widget.nid, 0x37000 | ((u32::from(idx) & 0x0F) << 8));
    }
}

unsafe fn configure_codec_io(ctl: &mut HdaController, codec: u8) -> (u8, u8, u8, u8) {
    let sub = send_verb(ctl, codec, 0, 0xF0004).unwrap_or(0);
    let fg_start = ((sub >> 16) & 0xFF) as u8;
    let fg_count = (sub & 0xFF) as u8;

    let mut afg_nid = 0u8;
    for nid in (fg_start..=u8::MAX).take(fg_count as usize).filter(|&n| n != 0) {
        let fg_type = send_verb(ctl, codec, nid, 0xF0005).unwrap_or(0) & 0xFF;
        if fg_type == 0x01 {
            afg_nid = nid;
            break;
        }
    }
    if afg_nid == 0 {
        return (0, 0, 0, 0);
    }
    let _ = send_verb(ctl, codec, afg_nid, 0x70500); // D0 power
    let wsub = send_verb(ctl, codec, afg_nid, 0xF0004).unwrap_or(0);
    let w_start = ((wsub >> 16) & 0xFF) as u8;
    let w_count = (wsub & 0xFF) as u8;

    let mut widgets = [WidgetMeta::empty(); 64];
    let mut w_len = 0usize;
    let (mut fallback_dac, mut fallback_adc) = (0u8, 0u8);
    let (mut best_out_pin, mut best_out_score) = (0u8, 0u8);
    let mut best_out_config = 0u32;
    let (mut best_in_pin, mut best_in_score) = (0u8, 0u8);

    for nid in (w_start..=u8::MAX).take(usize::from(w_count).min(widgets.len())) {
        if nid == 0 || nid == afg_nid { continue; }
        let Some(wcaps) = send_verb(ctl, codec, nid, 0xF0009) else { continue; };
        let wtype = ((wcaps >> 20) & 0xF) as u8;
        let (mut pcaps, mut cfg_def) = (0u32, 0u32);
        if wtype == 0x0 && fallback_dac == 0 {
            fallback_dac = nid;
        } else if wtype == 0x1 && fallback_adc == 0 {
            fallback_adc = nid;
        } else if wtype == 0x4 {
            pcaps = send_verb(ctl, codec, nid, 0xF000C).unwrap_or(0);
            cfg_def = send_verb(ctl, codec, nid, 0xF1C00).unwrap_or(0);
            let conn = (cfg_def >> 30) & 0x3;
            let dev_type = (cfg_def >> 20) & 0xF;
            if (pcaps & 0x10) != 0 {
                let score = if conn == 1 {
                    1
                } else {
                    match dev_type {
                        0x1 => 5, // Internal Speaker
                        0x2 => 4, // Headphones
                        0x0 => 3, // Line Out
                        _ => 2,
                    }
                };
                // Within a multichannel association sequence 0 is the front
                // stereo pair. The STAC9221 in VirtualBox lists CLFE first.
                let same_group = cfg_def & 0xf0 == best_out_config & 0xf0;
                let earlier = (cfg_def & 15) < (best_out_config & 15);
                if score > best_out_score || (score == best_out_score && same_group && earlier) {
                    best_out_score = score;
                    best_out_pin = nid;
                    best_out_config = cfg_def;
                }
            }
            if (pcaps & 0x20) != 0 {
                let score = if conn == 1 {
                    1
                } else {
                    match dev_type {
                        0xA => 4, // Mic In
                        0x8 => 3, // Line In
                        _ => 2,
                    }
                };
                if score > best_in_score {
                    best_in_score = score;
                    best_in_pin = nid;
                }
            }
        }
        if w_len < widgets.len() {
            widgets[w_len] = WidgetMeta { nid, wtype, wcaps, pcaps, cfg_def };
            w_len += 1;
        }
    }

    let active_widgets = &widgets[..w_len];
    let mut out_path = [(0u8, 0u8); 5];
    let mut out_path_len = 0usize;
    let dac_nid = if best_out_pin != 0 {
        find_path_to_type(ctl, codec, active_widgets, best_out_pin, 0x0, 0, &mut out_path, &mut out_path_len)
            .unwrap_or(fallback_dac)
    } else {
        fallback_dac
    };

    if dac_nid != 0 {
        let dac_caps = find_widget(active_widgets, dac_nid).map_or(0, |w| w.wcaps);
        let _ = send_verb(ctl, codec, dac_nid, 0x70500); // D0
        let _ = send_verb(ctl, codec, dac_nid, 0x70610); // Stream 1, Ch 0
        let _ = send_verb(ctl, codec, dac_nid, 0x20000 | (FMT_48KHZ_16BIT_2CH as u32));
        unmute_output_amp(ctl, codec, afg_nid, dac_nid, dac_caps);
    }

    // Power up & route intermediate Mixers / Selectors along Pin <- ... <- DAC
    for &(node_nid, conn_idx) in &out_path[..out_path_len] {
        let Some(w) = find_widget(active_widgets, node_nid) else { continue; };
        let _ = send_verb(ctl, codec, node_nid, 0x70500); // D0
        if w.wtype != 0x2 {
            let _ = send_verb(ctl, codec, node_nid, 0x70100 | u32::from(conn_idx));
        }
        unmute_input_amp(ctl, codec, w, conn_idx);
        unmute_output_amp(ctl, codec, afg_nid, node_nid, w.wcaps);
    }

    if best_out_pin != 0 {
        let w = find_widget(active_widgets, best_out_pin).unwrap_or(WidgetMeta::empty());
        let dev_type = (w.cfg_def >> 20) & 0xF;
        let pin_ctrl = if dev_type == 0x2 { 0x707C0 } else { 0x70740 }; // OUT_EN (+ HP_EN for headphones)
        let _ = send_verb(ctl, codec, best_out_pin, 0x70500); // D0
        let _ = send_verb(ctl, codec, best_out_pin, pin_ctrl);
        unmute_output_amp(ctl, codec, afg_nid, best_out_pin, w.wcaps);
        if w.pcaps & (1 << 16) != 0 {
            let _ = send_verb(ctl, codec, best_out_pin, 0x70C02);
        }
    }

    // Activate EAPD on any additional connected speaker/headphone pins advertising EAPD capability.
    for w in active_widgets {
        if w.wtype == 0x4 && w.nid != best_out_pin && (w.pcaps & (1 << 16)) != 0 {
            let conn = (w.cfg_def >> 30) & 0x3;
            let dev_type = (w.cfg_def >> 20) & 0xF;
            if conn != 1 && matches!(dev_type, 0x0 | 0x1 | 0x2) {
                let _ = send_verb(ctl, codec, w.nid, 0x70500);
                let _ = send_verb(ctl, codec, w.nid, 0x70C02);
            }
        }
    }

    // Input path: ADC -> Pin In
    let mut adc_nid = fallback_adc;
    if best_in_pin != 0 {
        for w in active_widgets {
            if w.wtype == 0x1 {
                let mut conns = [0u8; 16];
                let n = read_conn_list(ctl, codec, w.nid, &mut conns);
                if let Some(pos) = conns[..n].iter().position(|&c| c == best_in_pin) {
                    adc_nid = w.nid;
                    let _ = send_verb(ctl, codec, adc_nid, 0x70100 | (pos as u32));
                    break;
                }
            }
        }
    }
    if adc_nid != 0 {
        let _ = send_verb(ctl, codec, adc_nid, 0x70500); // D0
        let _ = send_verb(ctl, codec, adc_nid, 0x70620); // Stream 2, Ch 0
        let _ = send_verb(ctl, codec, adc_nid, 0x20000 | (FMT_48KHZ_16BIT_2CH as u32));
        if let Some(w) = find_widget(active_widgets, adc_nid) {
            unmute_input_amp(ctl, codec, w, 0);
        }
    }
    if best_in_pin != 0 {
        let _ = send_verb(ctl, codec, best_in_pin, 0x70500); // D0
        let _ = send_verb(ctl, codec, best_in_pin, 0x70720); // Pin IN_EN
        if let Some(w) = find_widget(active_widgets, best_in_pin) {
            unmute_input_amp(ctl, codec, w, 0);
        }
    }

    (dac_nid, best_out_pin, adc_nid, best_in_pin)
}

/// Probes and initializes Intel HDA PCIe controller (`0x04:0x03`) with CORB/RIRB DMA.
pub fn init() {
    let Some((dev, bar0_phys, _pci_cmd)) = crate::bus::pcie::probe_intel_hda() else {
        crate::early_println!("[ostd::hda] No se detecto controladora Intel HDA PCIe (0x04:0x03)");
        return;
    };
    // Enable MMIO Space first; Bus Master DMA is enabled only after controller reset (`L0-23`).
    if crate::bus::pcie::enable_mmio_space(dev) & 6 != 2 { return; }
    let Some(mmio) = crate::mm::vm_space::mmio::try_map_kernel_mmio(bar0_phys, HDA_MMIO_SIZE) else {
        crate::early_println!("[ostd::hda] Fallo al mapear MMIO BAR0={:#x}", bar0_phys);
        return;
    };

    // SAFETY: `mmio` maps Intel HDA BAR0 registers in Ring 0.
    let (gcap, iss, oss, ok64) = unsafe {
        if !reset_controller(mmio) {
            crate::early_println!("[ostd::hda] Timeout en reset GCTL.CRST");
            return;
        }
        let gcap = mmio_r16(mmio, REG_GCAP);
        let iss = ((gcap >> 8) & 0xF) as u8;
        let oss = ((gcap >> 12) & 0xF) as u8;
        let ok64 = (gcap & 1) != 0;
        (gcap, iss, oss, ok64)
    };
    let dma_limit = if ok64 { u64::MAX } else { DMA32_LIMIT };

    let (Ok(corb), Ok(rirb), Ok(bdl), Ok(pcm), Ok(in_bdl), Ok(in_pcm)) = (
        DmaBuffer::allocate_below(4096, dma_limit, 1),
        DmaBuffer::allocate_below(4096, dma_limit, 1),
        DmaBuffer::allocate_below(4096, dma_limit, 1),
        DmaBuffer::allocate_below(RING_BYTES, dma_limit, 1),
        DmaBuffer::allocate_below(4096, dma_limit, 1),
        DmaBuffer::allocate_below(PCM_DMA_BYTES, dma_limit, 1),
    ) else {
        crate::early_println!("[ostd::hda] Sin memoria DMA contigua (64OK={}) para CORB/RIRB/BDL", ok64 as u8);
        return;
    };

    // Enable Bus Master DMA strictly after controller reset.
    if crate::bus::pcie::enable_bus_master(dev) & 6 != 6 { return; }

    let mut ctl = HDA_CTRL.lock();
    ctl.mmio = mmio;
    ctl.corb_dma = Some(corb);
    ctl.rirb_dma = Some(rirb);

    // SAFETY: `mmio` maps Intel HDA BAR0 registers in Ring 0 and controller is out of reset.
    unsafe {
        let mut codec_mask = mmio_r16(mmio, REG_STATESTS) & 0x7FFF;
        if codec_mask == 0 {
            let statests_dl = crate::time::tsc_deadline_ms(10);
            while !crate::time::tsc_expired(statests_dl) {
                codec_mask = mmio_r16(mmio, REG_STATESTS) & 0x7FFF;
                if codec_mask != 0 {
                    break;
                }
                core::hint::spin_loop();
            }
        }
        if oss == 0 || !setup_corb_rirb(&mut ctl) {
            crate::bus::pcie::pci_set_command(dev, 0, 4);
            crate::early_println!("[ostd::hda] Fallo al configurar CORB/RIRB o OSS=0");
            return;
        }
        let mut active_codec = 0u8;
        let mut found_codec = false;
        for c in 0..15u8 {
            if (codec_mask & (1 << c)) != 0 {
                active_codec = c;
                found_codec = true;
                break;
            }
        }
        let (dac_nid, pin_nid, adc_nid, pin_in_nid) = if found_codec {
            configure_codec_io(&mut ctl, active_codec)
        } else {
            (0, 0, 0, 0)
        };

        #[cfg(target_arch = "x86_64")]
        let msi_enabled = {
            let dest = crate::arch::x86_64::ioapic::bsp_apic_id();
            let vec = crate::arch::x86_64::irq::MSI_HDA_VECTOR as u8;
            crate::bus::msi::enable_msi_or_msix(dev, vec, dest, false, "intel-hda").is_some()
        };
        #[cfg(not(target_arch = "x86_64"))]
        let msi_enabled = false;

        if msi_enabled {
            let total_streams = (iss as u32).saturating_add(oss as u32).min(30);
            let stream_mask = if total_streams == 0 { 0 } else { (1u32 << total_streams) - 1 };
            // Enable Global Interrupt Enable (bit 31) + stream interrupts (no CIE unsolicited flood).
            mmio_w32(mmio, REG_INTCTL, (1u32 << 31) | stream_mask);
        } else {
            mmio_w32(mmio, REG_INTCTL, 0);
        }

        let out_sd_base = 0x80 + (iss as u64) * 0x20;
        *HDA_OUT.lock() = (found_codec && dac_nid != 0).then(|| HdaOutput::new(HdaStream {
            mmio,
            sd_base: out_sd_base,
            stream_tag: 1,
            bdl_dma: bdl,
            pcm_dma: pcm,
            msi_enabled,
        }));
        *HDA_IN.lock() = if iss > 0 {
            Some(HdaStream {
                mmio,
                sd_base: 0x80,
                stream_tag: 2,
                bdl_dma: in_bdl,
                pcm_dma: in_pcm,
                msi_enabled,
            })
        } else {
            None
        };

        *HDA_INFO.lock() = HdaInfo {
            present: found_codec && dac_nid != 0,
            vendor_id: dev.vendor_id,
            device_id: dev.device_id,
            bar0_phys,
            codec_mask,
            active_codec,
            dac_nid,
            pin_nid,
            adc_nid,
            pin_in_nid,
            iss,
            oss,
            ..HdaInfo::empty()
        };
        crate::early_println!(
            "[ostd::hda] Intel HDA {:04x}:{:04x} BAR0={:#x} | GCAP={:#x} (64OK={}) CORB={} RIRB={} MSI={} | STATESTS={:#x} Codec={} DAC={} PinOut={} ADC={} PinIn={} (ISS={}, OSS={})",
            dev.vendor_id, dev.device_id, bar0_phys, gcap, ok64 as u8, ctl.corb_entries, ctl.rirb_entries,
            msi_enabled as u8, codec_mask, active_codec, dac_nid, pin_nid, adc_nid, pin_in_nid, iss, oss
        );
    }
}

/// Plays raw PCM samples over the Intel HDA output stream (`OSD0`) BDL DMA engine.
/// Returns `Err(-19)` (`-ENODEV`) if no Intel HDA controller is present.
pub fn play_pcm(data: &[u8]) -> Result<usize, i64> {
    play_pcm_stats(data).map(|s| s.bytes_played)
}

/// Returns the current Intel HDA controller and codec telemetry snapshot.
pub fn info() -> HdaInfo {
    *HDA_INFO.lock()
}
