#![forbid(unsafe_code)]

//! `/dev/dsp` PCM Audio Device (`#![forbid(unsafe_code)]`) backed by Intel HDA DMA (`ostd::bus::intel_hda`).

use super::devfs_sysfs::invalidate_hwmon_cache;
use ostd::bus::intel_hda::MixerSession;

pub type DspSession = MixerSession;

pub const PATH_DSP: &str = "/dev/dsp";

/// Returns a 32-byte `DspStatus` struct describing Intel HDA PCM state.
pub const DSP_IOCTL_GET_STATUS: u64 = 0xC010_5010;
/// Plays a deterministic 48 kHz 16-bit stereo sine tone over Intel HDA DMA.
/// `arg` packs `(freq_hz & 0xFFFF) | ((duration_ms & 0xFFFF) << 16)` (0 => 440 Hz, 200 ms).
/// Returns observed `LPIB` (> 0 on hardware/QEMU DMA advance) or `-ENODEV` (`-19`).
pub const DSP_IOCTL_PLAY_TONE: u64 = 0xC010_5011;
/// Validates requested PCM sample rate (only 48000 Hz S16LE stereo supported).
pub const DSP_IOCTL_SET_RATE: u64 = 0xC010_5012;
/// Reads current mixer volume (`0..=100`) and mute (`0|1`) into `[u8; 4]` if `arg != 0`.
pub const FIPSOS_IOCTL_AUDIO_GET_VOL: u64 = 0xC010_5013;
/// Sets deterministic PCM mixer volume (`0..=100`).
pub const FIPSOS_IOCTL_AUDIO_SET_VOL: u64 = 0xC010_5014;
/// Sets deterministic PCM mixer mute (`0|1`).
pub const FIPSOS_IOCTL_AUDIO_SET_MUTE: u64 = 0xC010_5015;
/// Output backlog in 48 kHz stereo frames for a writable /dev/dsp.
pub const DSP_IOCTL_OUTPUT_DELAY: u64 = 0xC010_5016;
/// Keep the DMA timeline alive across producer scheduling gaps until pause/close.
pub const DSP_IOCTL_OUTPUT_ACTIVE: u64 = 0xC010_5017;

/// Returns `"PLAYED"`, `"READY"`, or `"OFF"` reflecting real Intel HDA PCM hardware state.
pub fn hda_status_label() -> &'static str {
    let info = ostd::bus::intel_hda::info();
    if !info.present || info.oss == 0 {
        "OFF"
    } else if info.frames_played > 0 && info.last_lpib > 0 {
        "PLAYED"
    } else {
        "READY"
    }
}

/// Formats the Intel HDA + mixer summary line for `/sys/fipsos/hwmon`.
pub fn hda_hwmon_summary() -> alloc::string::String {
    let info = ostd::bus::intel_hda::info();
    if !info.present || info.oss == 0 {
        return alloc::string::String::from("OFF");
    }
    let state = hda_status_label();
    let (vol, muted) = ostd::bus::intel_hda::mixer_state();
    alloc::format!(
        "{} (48000Hz S16LE 2ch, vol={}%, mute={}, DAC={}(gain={}), PinOut={}(gain={},eapd={}), VolKnob={}, frames={}, LPIB={}) MSI_IRQs={} DMA_Bytes={} Written_Bytes={} Active_Streams={} OSD0_Starts={} OSD0_Resets={} OSD0_Writes={} OSD0_RUN={}",
        state,
        vol,
        if muted { "ON" } else { "OFF" },
        info.dac_nid,
        info.dac_gain,
        info.pin_nid,
        info.pin_gain,
        u8::from(info.eapd_enabled),
        info.vol_knob_nid,
        info.frames_played,
        info.last_lpib,
        ostd::bus::intel_hda::msi_irq_count(),
        info.frames_played.saturating_mul(4),
        info.dma_bytes_written,
        info.active_streams,
        info.streams_played,
        info.output_resets,
        info.output_writes,
        u8::from(info.output_running)
    )
}

/// Formats read-only audio & mixer telemetry for `/proc/fipsos/audio`.
pub fn hda_proc_audio_text() -> alloc::string::String {
    let info = ostd::bus::intel_hda::info();
    let (vol, muted) = ostd::bus::intel_hda::mixer_state();
    alloc::format!(
        "present={}\nstate={}\nvolume={}\nmute={}\nsample_rate=48000\nchannels=2\nformat=S16LE\n\
         active_streams={}\nmax_streams={}\nstream_ring_frames={}\nmix_high_water_bytes={}\n\
         mix_low_water_bytes={}\nframes_played={}\ndma_bytes_written={}\nosd0_run={}\n",
        u8::from(info.present && info.oss > 0),
        hda_status_label(),
        vol,
        u8::from(muted),
        info.active_streams,
        ostd::bus::intel_hda::MAX_MIXER_STREAMS,
        ostd::bus::intel_hda::STREAM_RING_FRAMES,
        ostd::bus::intel_hda::MIX_HIGH_WATER_BYTES,
        ostd::bus::intel_hda::MIX_LOW_WATER_BYTES,
        info.frames_played,
        info.dma_bytes_written,
        u8::from(info.output_running),
    )
}

/// Writes raw PCM S16LE 48 kHz stereo samples to `/dev/dsp` or `/dev/audio`.
pub fn write_dsp(src: &[u8]) -> Result<usize, i64> {
    let stats = ostd::bus::intel_hda::play_pcm_stats(src)?;
    invalidate_hwmon_cache();
    Ok(stats.bytes_played)
}

/// Writes raw PCM S16LE 48 kHz stereo samples into an independent per-descriptor mixer session.
pub fn write_dsp_session(src: &[u8], session: Option<&DspSession>) -> Result<usize, i64> {
    let stats = match session {
        Some(sess) => ostd::bus::intel_hda::write_pcm_session(sess, src)?,
        None => return Err(-9),
    };
    invalidate_hwmon_cache();
    Ok(stats.bytes_played)
}

/// Reads captured PCM samples from `/dev/dsp` (`ISD0`).
pub fn read_dsp(dst: &mut [u8]) -> Result<usize, i64> {
    ostd::bus::intel_hda::read_pcm(dst)
}

/// Transfer directly through a validated process descriptor, including a dup of `/dev/dsp` or `/dev/audio`.
pub(crate) fn transfer(addr: u64, len: usize, playback: bool, session: Option<&DspSession>) -> isize {
    if len > 65536 || len % 4 != 0 { return -22; }
    let mut buf = [0u8; 4096];
    let mut done = 0;
    while done < len {
        let size = (len - done).min(buf.len());
        let Some(ptr) = addr.checked_add(done as u64) else { return if done == 0 { -14 } else { done as isize }; };
        let chunk = &mut buf[..size];
        let result = if playback {
            ostd::arch::syscall::read_user_bytes(ptr, chunk).map_err(|_| -14i64)
                .and_then(|_| write_dsp_session(chunk, session))
        } else {
            read_dsp(chunk).and_then(|n| ostd::arch::syscall::write_user_bytes(ptr, &chunk[..n])
                .map(|_| n).map_err(|_| -14i64))
        };
        match result {
            Ok(n) => { done += n; if n < size { break; } }
            Err(e) => return if done == 0 { e as isize } else { done as isize },
        }
    }
    done as isize
}

/// Returns `true` if `request` is a `/dev/dsp` audio ioctl command.
pub fn is_dsp_ioctl(request: u64) -> bool {
    matches!(
        request,
        DSP_IOCTL_GET_STATUS
            | DSP_IOCTL_PLAY_TONE
            | DSP_IOCTL_SET_RATE
            | DSP_IOCTL_OUTPUT_DELAY
            | DSP_IOCTL_OUTPUT_ACTIVE
            | FIPSOS_IOCTL_AUDIO_GET_VOL
            | FIPSOS_IOCTL_AUDIO_SET_VOL
            | FIPSOS_IOCTL_AUDIO_SET_MUTE
    )
}

/// Handles `/dev/dsp` ioctls (`DSP_IOCTL_*`, `FIPSOS_IOCTL_AUDIO_*`).
pub fn ioctl_dsp(request: u64, arg: u64, session: Option<&DspSession>) -> Result<u64, i64> {
    if crate::vfs::get_process_container_id(ostd::scheduler::active_slot()) != 0
        && !matches!(request, DSP_IOCTL_GET_STATUS | DSP_IOCTL_SET_RATE | DSP_IOCTL_OUTPUT_DELAY
            | DSP_IOCTL_OUTPUT_ACTIVE)
    {
        return Err(-13);
    }
    if request == FIPSOS_IOCTL_AUDIO_GET_VOL {
        let (vol, muted) = ostd::bus::intel_hda::mixer_state();
        if arg != 0 {
            let buf = [vol, u8::from(muted), 0, 0];
            ostd::mm::write_user_bytes(arg, &buf).map_err(|_| -14i64)?;
        }
        return Ok((u64::from(muted) << 8) | u64::from(vol));
    }
    if request == FIPSOS_IOCTL_AUDIO_SET_VOL {
        if arg > 100 {
            return Err(-22);
        }
        let vol = ostd::bus::intel_hda::set_mixer_volume(arg as u8)?;
        invalidate_hwmon_cache();
        return Ok(u64::from(vol));
    }
    if request == FIPSOS_IOCTL_AUDIO_SET_MUTE {
        if arg > 1 {
            return Err(-22);
        }
        let muted = ostd::bus::intel_hda::set_mixer_mute(arg != 0);
        invalidate_hwmon_cache();
        return Ok(u64::from(muted));
    }
    let info = ostd::bus::intel_hda::info();
    if !info.present || info.oss == 0 { return Err(-19); }
    match request {
        DSP_IOCTL_OUTPUT_ACTIVE => {
            let sess = session.ok_or(-9i64)?;
            match arg {
                0 => ostd::bus::intel_hda::set_session_active(sess, false)?,
                1 => ostd::bus::intel_hda::set_session_active(sess, true)?,
                _ => return Err(-22),
            }
            Ok(0)
        }
        DSP_IOCTL_OUTPUT_DELAY => match session {
            Some(sess) => ostd::bus::intel_hda::output_delay_session(sess).map(|n| n as u64),
            None => Err(-9),
        },
        DSP_IOCTL_GET_STATUS => {
            if arg == 0 {
                return Err(-14); // -EFAULT
            }
            let mut buf = [0u8; 32];
            buf[0..4].copy_from_slice(&(u32::from(info.present && info.oss > 0)).to_le_bytes());
            buf[4..8].copy_from_slice(&48_000u32.to_le_bytes());
            buf[8..12].copy_from_slice(&info.last_lpib.to_le_bytes());
            buf[12..16].copy_from_slice(&info.streams_played.to_le_bytes());
            buf[16..24].copy_from_slice(&info.frames_played.to_le_bytes());
            buf[24..28].copy_from_slice(&(info.dac_nid as u32).to_le_bytes());
            buf[28..32].copy_from_slice(&(info.pin_nid as u32).to_le_bytes());
            if ostd::mm::write_user_bytes(arg, &buf).is_err() {
                return Err(-14);
            }
            Ok(0)
        }
        DSP_IOCTL_PLAY_TONE => {
            if arg > u64::from(u32::MAX) { return Err(-22); }
            let freq_hz = (arg & 0xFFFF) as u32;
            let duration_ms = ((arg >> 16) & 0xFFFF) as u32;
            let stats = ostd::bus::intel_hda::play_test_tone(freq_hz, duration_ms)?;
            invalidate_hwmon_cache();
            Ok(stats.last_lpib as u64)
        }
        DSP_IOCTL_SET_RATE => {
            if arg == 48_000 {
                Ok(48_000)
            } else {
                Err(-22) // -EINVAL
            }
        }
        _ => Err(-25), // -ENOTTY
    }
}
