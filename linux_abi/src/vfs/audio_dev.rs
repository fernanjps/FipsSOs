#![forbid(unsafe_code)]

//! `/dev/dsp` PCM Audio Device (`#![forbid(unsafe_code)]`) backed by Intel HDA DMA (`ostd::bus::intel_hda`).

use super::devfs_sysfs::invalidate_hwmon_cache;

pub const PATH_DSP: &str = "/dev/dsp";

/// Returns a 32-byte `DspStatus` struct describing Intel HDA PCM state.
pub const DSP_IOCTL_GET_STATUS: u64 = 0xC010_5010;
/// Plays a deterministic 48 kHz 16-bit stereo sine tone over Intel HDA DMA.
/// `arg` packs `(freq_hz & 0xFFFF) | ((duration_ms & 0xFFFF) << 16)` (0 => 440 Hz, 200 ms).
/// Returns observed `LPIB` (> 0 on hardware/QEMU DMA advance) or `-ENODEV` (`-19`).
pub const DSP_IOCTL_PLAY_TONE: u64 = 0xC010_5011;
/// Validates requested PCM sample rate (only 48000 Hz S16LE stereo supported).
pub const DSP_IOCTL_SET_RATE: u64 = 0xC010_5012;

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

/// Writes raw PCM S16LE 48 kHz stereo samples to `/dev/dsp`.
pub fn write_dsp(src: &[u8]) -> Result<usize, i64> {
    let stats = ostd::bus::intel_hda::play_pcm_stats(src)?;
    invalidate_hwmon_cache();
    Ok(stats.bytes_played)
}

/// Reads captured PCM samples from `/dev/dsp` (`ISD0`).
pub fn read_dsp(dst: &mut [u8]) -> Result<usize, i64> {
    ostd::bus::intel_hda::read_pcm(dst)
}

/// Transfer directly through a validated process descriptor, including a dup of /dev/dsp.
pub(crate) fn transfer(addr: u64, len: usize, playback: bool) -> isize {
    let mut buf = [0u8; 4096];
    let mut done = 0;
    while done < len {
        let size = (len - done).min(buf.len());
        let Some(ptr) = addr.checked_add(done as u64) else { return if done == 0 { -14 } else { done as isize }; };
        let chunk = &mut buf[..size];
        let result = if playback {
            ostd::arch::syscall::read_user_bytes(ptr, chunk).map_err(|_| -14i64)
                .and_then(|_| write_dsp(chunk))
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
    matches!(request, DSP_IOCTL_GET_STATUS | DSP_IOCTL_PLAY_TONE | DSP_IOCTL_SET_RATE)
}

/// Handles `/dev/dsp` ioctls (`DSP_IOCTL_GET_STATUS`, `DSP_IOCTL_PLAY_TONE`, `DSP_IOCTL_SET_RATE`).
pub fn ioctl_dsp(request: u64, arg: u64) -> Result<u64, i64> {
    let info = ostd::bus::intel_hda::info();
    if !info.present || info.oss == 0 { return Err(-19); }
    match request {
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
