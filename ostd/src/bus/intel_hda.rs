//! Real Intel High Definition Audio (HDA) PCIe DMA Driver (`Class 0x04:0x03`).
//!
//! Zero simulated audio: if no Intel HDA controller or active codec is present on PCIe,
//! `play_pcm()` / `read_pcm()` return `Err(-19)` (`-ENODEV`).
//!
//! Concurrency model (`L0-21`):
//! - Output (`HDA_OUT`) and input (`HDA_IN`) DMA streams are serialized with `IoMutex` (`IF=1`),
//!   never holding an IRQ-disabling `SpinLock` during multi-millisecond DMA waits.
//! - `HDA_INFO` holds only a small `Copy` telemetry snapshot under a nanosecond `SpinLock`.

mod codec;
pub(super) mod status;
use codec::configure_codec_io;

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

pub use super::intel_hda_mixer::{
    MAX_MIXER_STREAMS, MIX_HIGH_WATER_BYTES, MIX_LOW_WATER_BYTES, STREAM_RING_FRAMES,
};
pub use super::intel_hda_pcm::{
    HdaPlayStats, MixerSession, mixer_state, output_delay, output_delay_session, play_pcm_stats,
    play_test_tone, read_pcm, set_mixer_mute, set_mixer_volume, set_session_active,
    write_pcm_session,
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
    pub dac_gain: u8,
    pub pin_gain: u8,
    pub vol_knob_nid: u8,
    pub eapd_enabled: bool,
    pub iss: u8,
    pub oss: u8,
    pub frames_played: u64,
    pub frames_captured: u64,
    pub last_lpib: u32,
    pub streams_played: u32,
    pub output_resets: u32,
    pub output_writes: u64,
    pub dma_bytes_written: u64,
    pub active_streams: u32,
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
            dac_gain: 0,
            pin_gain: 0,
            vol_knob_nid: 0,
            eapd_enabled: false,
            iss: 0,
            oss: 0,
            frames_played: 0,
            frames_captured: 0,
            last_lpib: 0,
            streams_played: 0,
            output_resets: 0,
            output_writes: 0,
            dma_bytes_written: 0,
            active_streams: 0,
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
    verb_failed: bool,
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
    verb_failed: false,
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
    mmio_w32(mmio, REG_INTCTL, 0);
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
    ctl.verb_failed = false;

    mmio_w8(mmio, REG_CORBCTL, 0x02);
    mmio_w8(mmio, REG_RIRBCTL, 0x02);
    true
}

unsafe fn send_verb(ctl: &mut HdaController, codec: u8, nid: u8, verb: u32) -> Option<u32> {
    // Responses carry a codec ID but no request ID. After a lost response
    // no later verb can safely consume this RIRB until the rings are reset.
    if ctl.verb_failed { return None; }
    ctl.verb_failed = true;
    let corb = ctl.corb_dma.as_ref()?;
    let rirb = ctl.rirb_dma.as_ref()?;
    let corb_mask = ctl.corb_entries.saturating_sub(1);
    let rirb_mask = ctl.rirb_entries.saturating_sub(1);
    let next_wp = (ctl.corb_wp + 1) & corb_mask;
    let cmd: u32 = ((codec as u32) << 28) | ((nid as u32) << 20) | (verb & 0xF_FFFF);
    corb.write_bytes((next_wp as usize) * 4, &cmd.to_le_bytes()).ok()?;
    fence(Ordering::SeqCst);
    ctl.corb_wp = next_wp;
    mmio_w16(ctl.mmio, REG_CORBWP, next_wp);

    let deadline = crate::time::tsc_deadline_ms(50);
    while !crate::time::tsc_expired(deadline) {
        if mmio_r8(ctl.mmio, REG_RIRBSTS) & 4 != 0 { return None; }
        let wp = mmio_r16(ctl.mmio, REG_RIRBWP) & rirb_mask;
        if wp != ctl.rirb_rp {
            ctl.rirb_rp = (ctl.rirb_rp + 1) & rirb_mask;
            mmio_w8(ctl.mmio, REG_RIRBSTS, 1);
            fence(Ordering::Acquire);
            let mut buf = [0u8; 8];
            rirb.read_bytes((ctl.rirb_rp as usize) * 8, &mut buf).ok()?;
            let resp = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
            let resp_ex = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
            // Intel HDA Spec 3.6.2: discard unsolicited responses (bit 4) or mismatched codec IDs.
            if (resp_ex & (1 << 4)) != 0 || ((resp_ex & 0x0F) as u8) != codec {
                continue;
            }
            ctl.verb_failed = false;
            return Some(resp);
        }
        core::hint::spin_loop();
    }
    None
}

#[path = "intel_hda_path.rs"]
mod path;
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
        let cfg = if found_codec {
            // Consume the selected discovery event before issuing verbs.
            // Leave other codec addresses and subsequent wakeups pending.
            mmio_w16(mmio, REG_STATESTS, status::codec_ack(codec_mask, active_codec));
            let c = configure_codec_io(|nid, cmd| send_verb(&mut ctl, active_codec, nid, cmd));
            if ctl.verb_failed {
                crate::early_println!("[ostd::hda] CORB/RIRB fuera de sincronizacion");
                codec::CodecConfig::default()
            } else { c }
        } else {
            codec::CodecConfig::default()
        };

        let play = found_codec && cfg.dac_nid != 0;
        let capture = iss != 0 && cfg.adc_nid != 0;
        let stream_mask = status::stream_interrupts(iss, play, capture);
        for index in [0, iss] {
            if stream_mask & (1 << index) != 0 {
                let sd = 0x80 + u64::from(index) * 0x20;
                ack_stopped_stream(mmio, sd);
            }
            if iss == 0 { break; }
        }

        #[cfg(target_arch = "x86_64")]
        let msi_enabled = {
            let dest = crate::arch::x86_64::ioapic::bsp_apic_id();
            let vec = crate::arch::x86_64::irq::MSI_HDA_VECTOR as u8;
            crate::bus::msi::enable_msi_or_msix(dev, vec, dest, false, "intel-hda").is_some()
        };
        #[cfg(not(target_arch = "x86_64"))]
        let msi_enabled = false;

        if msi_enabled && stream_mask != 0 {
            // Enable Global Interrupt Enable (bit 31) + stream interrupts (no CIE unsolicited flood).
            mmio_w32(mmio, REG_INTCTL, (1u32 << 31) | stream_mask);
        } else {
            mmio_w32(mmio, REG_INTCTL, 0);
        }

        let out_sd_base = 0x80 + (iss as u64) * 0x20;
        *HDA_OUT.lock() = play.then(|| HdaOutput::new(HdaStream {
            mmio,
            sd_base: out_sd_base,
            stream_tag: 1,
            bdl_dma: bdl,
            pcm_dma: pcm,
            msi_enabled,
        }));
        *HDA_IN.lock() = if capture {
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
            present: found_codec && cfg.dac_nid != 0,
            vendor_id: dev.vendor_id,
            device_id: dev.device_id,
            bar0_phys,
            codec_mask,
            active_codec,
            dac_nid: cfg.dac_nid,
            pin_nid: cfg.pin_nid,
            adc_nid: cfg.adc_nid,
            pin_in_nid: cfg.pin_in_nid,
            dac_gain: cfg.dac_gain,
            pin_gain: cfg.pin_gain,
            vol_knob_nid: cfg.vol_knob_nid,
            eapd_enabled: cfg.eapd_enabled,
            iss,
            oss,
            ..HdaInfo::empty()
        };
        crate::early_println!(
            "[ostd::hda] Intel HDA {:04x}:{:04x} BAR0={:#x} | GCAP={:#x} (64OK={}) CORB={} RIRB={} MSI={} | STATESTS={:#x} Codec={} DAC={}(gain={}) PinOut={}(gain={},eapd={}) VolKnob={} ADC={} PinIn={} (ISS={}, OSS={})",
            dev.vendor_id, dev.device_id, bar0_phys, gcap, ok64 as u8, ctl.corb_entries, ctl.rirb_entries,
            msi_enabled as u8, codec_mask, active_codec, cfg.dac_nid, cfg.dac_gain, cfg.pin_nid,
            cfg.pin_gain, cfg.eapd_enabled as u8, cfg.vol_knob_nid, cfg.adc_nid, cfg.pin_in_nid, iss, oss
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
    let mut snap = *HDA_INFO.lock();
    // HDA_INFO is released before acquiring the mixer (IRQ order is the reverse).
    snap.active_streams = super::intel_hda_pcm::active_mixer_streams();
    snap.output_running = super::intel_hda_pcm::OUTPUT_RUNNING.load(Ordering::Acquire);
    snap
}

/// # Safety
/// Caller owns this stopped stream in the pinned controller BAR.
pub(super) unsafe fn ack_stopped_stream(mmio: VirtAddr, sd: u64) -> u8 {
    let observed = status::stream_ack(mmio_r8(mmio, sd + SD_OFF_STS), 0x1c);
    if observed != 0 { mmio_w8(mmio, sd + SD_OFF_STS, observed); }
    observed
}
