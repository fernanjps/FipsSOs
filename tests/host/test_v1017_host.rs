#![forbid(unsafe_code)]

//! FipSOs v10.17.1 Host Unit Tests (`#![forbid(unsafe_code)]`):
//!   1. Master volume scaling `0..=100` (identity at `100`, exact `0` at `0` and `mute=true`).
//!   2. Expanded multi-stream mixer ring capacity (`8192` frames = `32 KiB`/stream, `16` streams = `512 KiB` `.bss`),
//!      recalibrated watermarks (`MIX_LOW_WATER_BYTES = 12288`, `MIX_HIGH_WATER_BYTES = 20480`).
//!   3. Safe `i32` saturating accumulation + pre-clamp volume scaling across 3 simultaneous streams
//!      (YouTube + AnimeFLV + Facebook Reels bursts) without underruns or producer cross-blocking.
//!   4. Clean draining and `OutputRing::should_stop()` halting `OSD0.RUN` when the last stream closes.

extern crate alloc;

mod sync {
    pub struct SpinLock<T>(std::sync::Mutex<T>);
    impl<T> SpinLock<T> {
        pub const fn new(t: T) -> Self { Self(std::sync::Mutex::new(t)) }
        pub fn lock(&self) -> std::sync::MutexGuard<'_, T> { self.0.lock().unwrap() }
    }
}

static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[allow(dead_code)]
#[path = "../../ostd/src/bus/intel_hda_ring.rs"]
mod intel_hda_ring;

#[allow(dead_code)]
#[path = "../../ostd/src/bus/intel_hda_mixer.rs"]
mod intel_hda_mixer;

use alloc::boxed::Box;
use alloc::vec::Vec;
use intel_hda_mixer::{
    AudioMixer, MAX_MIXER_STREAMS, MIX_HIGH_WATER_BYTES, MIX_LOW_WATER_BYTES, STREAM_RING_BYTES,
    STREAM_RING_FRAMES,
};
use intel_hda_ring::{active_player_count, silence, OutputRing, PERIOD_BYTES, RING_BYTES};

fn make_stereo_pcm(frames: usize, left: i16, right: i16) -> Vec<u8> {
    let mut out = Vec::with_capacity(frames * 4);
    for _ in 0..frames {
        out.extend_from_slice(&left.to_le_bytes());
        out.extend_from_slice(&right.to_le_bytes());
    }
    out
}

fn read_frame(buf: &[u8], idx: usize) -> (i16, i16) {
    let off = idx * 4;
    (
        i16::from_le_bytes([buf[off], buf[off + 1]]),
        i16::from_le_bytes([buf[off + 2], buf[off + 3]]),
    )
}

#[test]
fn mixer_v1017_buffer_dimensions_and_watermarks() {
    assert_eq!(MAX_MIXER_STREAMS, 16);
    assert_eq!(STREAM_RING_FRAMES, 8192);
    assert_eq!(STREAM_RING_BYTES, 32 * 1024);
    assert_eq!(MAX_MIXER_STREAMS * STREAM_RING_BYTES, 512 * 1024);
    assert_eq!(MIX_LOW_WATER_BYTES, 3 * PERIOD_BYTES);
    assert_eq!(MIX_HIGH_WATER_BYTES, 5 * PERIOD_BYTES);
    assert!(MIX_HIGH_WATER_BYTES < RING_BYTES - PERIOD_BYTES);
}

#[test]
fn master_volume_scale_0_to_100_and_exact_mute_silence() {
    let _serial = TEST_LOCK.lock().unwrap();
    let mut mixer = Box::new(AudioMixer::new());
    let s0 = mixer.alloc_slot().unwrap();
    mixer.set_active(s0, true).unwrap();

    // Test every volume step 0..=100 on a known stereo signal (10000, -20000).
    for vol in 0u8..=100u8 {
        let pcm = make_stereo_pcm(16, 10_000, -20_000);
        assert_eq!(mixer.push_pcm(s0, &pcm).unwrap(), 64);
        let mut out = [0x5Au8; 64];
        assert_eq!(mixer.mix_into(&mut out, vol, false, PERIOD_BYTES), 64);
        let exp_l = ((10_000i32 * i32::from(vol)) / 100) as i16;
        let exp_r = ((-20_000i32 * i32::from(vol)) / 100) as i16;
        for i in 0..16 {
            assert_eq!(read_frame(&out, i), (exp_l, exp_r));
        }
    }

    // Vol > 100 clamps safely to 100 inside mix_into (defense-in-depth).
    let pcm = make_stereo_pcm(8, 12_345, -12_345);
    assert_eq!(mixer.push_pcm(s0, &pcm).unwrap(), 32);
    let mut out = [0u8; 32];
    assert_eq!(mixer.mix_into(&mut out, 255, false, PERIOD_BYTES), 32);
    assert_eq!(read_frame(&out, 0), (12_345, -12_345));

    // Mute = true must output exact zero across every byte even at vol = 100, while draining queue.
    let loud = make_stereo_pcm(64, i16::MAX, i16::MIN);
    assert_eq!(mixer.push_pcm(s0, &loud).unwrap(), 256);
    let mut muted = [0xFFu8; 256];
    assert_eq!(mixer.mix_into(&mut muted, 100, true, PERIOD_BYTES), 256);
    assert!(muted.iter().all(|&b| b == 0));
    assert_eq!(mixer.slot_queued_bytes(s0), 0);

    assert!(mixer.free_slot(s0));
    assert_eq!(active_player_count(), 0);
}

#[test]
fn three_simultaneous_streams_burst_saturation_and_clean_drain() {
    let _serial = TEST_LOCK.lock().unwrap();
    let mut mixer = Box::new(AudioMixer::new());
    let mut ring = OutputRing::default();

    let yt = mixer.alloc_slot().unwrap();
    let anime = mixer.alloc_slot().unwrap();
    let reels = mixer.alloc_slot().unwrap();
    for s in [yt, anime, reels] {
        mixer.set_active(s, true).unwrap();
    }
    assert_eq!(active_player_count(), 3);

    // Push large decoding bursts into the expanded 8192-frame rings (up to 6000 frames = 125 ms each!).
    let b_yt = make_stereo_pcm(6000, 15_000, -15_000);
    let b_an = make_stereo_pcm(6000, 15_000, -15_000);
    let b_rl = make_stereo_pcm(6000, 15_000, -15_000);
    assert_eq!(mixer.push_pcm(yt, &b_yt).unwrap(), 24_000);
    assert_eq!(mixer.push_pcm(anime, &b_an).unwrap(), 24_000);
    assert_eq!(mixer.push_pcm(reels, &b_rl).unwrap(), 24_000);

    // Target mix fills up to MIX_HIGH_WATER_BYTES (20480 B) when all 3 peers have data ready.
    let take1 = mixer.next_mix_bytes(0, ring.free());
    assert_eq!(take1, ring.free().min(MIX_HIGH_WATER_BYTES));
    let mut dma = vec![0u8; RING_BYTES];
    let mut tmp = vec![0u8; take1];
    // At vol=100, 3 * 15000 = +45000 -> clamped to i16::MAX, -45000 -> clamped to i16::MIN.
    assert_eq!(mixer.mix_into(&mut tmp, 100, false, ring.lead()), take1);
    assert_eq!(read_frame(&tmp, 0), (i16::MAX, i16::MIN));
    assert_eq!(read_frame(&tmp, take1 / 4 - 1), (i16::MAX, i16::MIN));
    ring.commit_at(take1, 0, 300_000);

    // At vol=50, 3 * 15000 = +45000 -> scaled BEFORE clamp -> +22500 (no premature clipping!).
    let rep = mixer.retire(&mut ring, 12_288, 64_000, 1000);
    assert_eq!(rep.consumed, 12_288);
    let take2 = mixer.next_mix_bytes(ring.queued, ring.free());
    assert!(take2 > 0);
    let mut tmp2 = vec![0u8; take2];
    assert_eq!(mixer.mix_into(&mut tmp2, 50, false, ring.lead()), take2);
    assert_eq!(read_frame(&tmp2, 0), (22_500, -22_500));
    ring.commit_at(take2, 64_000, 364_000);

    // Simulate one tab stalling while two others remain queued -> MIX_LOW_WATER_BYTES (12288 B) keeps DMA fed!
    mixer.set_active(reels, false).unwrap();
    mixer.set_active(reels, true).unwrap(); // active peer with 0 bytes ready
    assert_eq!(mixer.slot_queued_bytes(reels), 0);
    let next_lpib = (ring.lpib + ring.queued.saturating_sub(4096)) % RING_BYTES;
    let rep2 = mixer.retire(&mut ring, next_lpib, 120_000, 1000);
    assert!(rep2.consumed > 0);
    assert!(ring.queued < MIX_LOW_WATER_BYTES);
    let stall_mix = mixer.next_mix_bytes(ring.queued, ring.free());
    assert_eq!(stall_mix, (MIX_LOW_WATER_BYTES - ring.queued).min(mixer.slot_queued_bytes(yt)));

    // Close all 3 streams and verify clean tail drain + silence + stop.
    assert!(mixer.free_slot(yt));
    assert!(mixer.free_slot(anime));
    assert!(mixer.free_slot(reels));
    assert_eq!(active_player_count(), 0);
    assert!(!mixer.has_queued_data());

    let final_lpib = (ring.lpib + ring.queued) % RING_BYTES;
    let rep_end = mixer.retire(&mut ring, final_lpib, 200_000, 1000);
    silence(rep_end.silence_offset, rep_end.silence_len, |pos, zeros| {
        dma[pos..pos + zeros.len()].copy_from_slice(zeros);
        Ok::<(), ()>(())
    })
    .unwrap();
    assert!(dma.iter().all(|&b| b == 0));
    assert_eq!(ring.queued, 0);
    assert!(ring.should_stop(200_000, rep_end.consumed, 1_000_000));
    ring.stop();
    assert!(!ring.running);
}

#[path = "../../linux_abi/src/vfs/audio_policy.rs"]
mod audio_policy;

#[test]
fn master_ioctl_full_register_and_access_before_validation() {
    use audio_policy::*;
    for request in [0xc0105013, 0xc0105014, 0xc0105015] {
        assert!(master_request(request));
        for arg in [0, 1, 2, 99, 100, 101, 256, 1 << 32, u64::MAX] {
            assert_eq!(validate_master(request, arg, 1, false), Err(-13));
            assert_eq!(validate_master(request, arg, 0, true), Err(-13));
            let ok = request == FIPSOS_IOCTL_AUDIO_GET_VOL ||
                arg <= if request == FIPSOS_IOCTL_AUDIO_SET_VOL { 100 } else { 1 };
            assert_eq!(validate_master(request, arg, 0, false), if ok { Ok(()) } else { Err(-22) });
        }
    }
    assert!(!master_request(0xc0105016));
    assert_eq!(validate_master(FIPSOS_IOCTL_AUDIO_SET_MUTE, 2, 0, false), Err(-22));
}

#[test]
fn all_streams_extrema_asymmetric_pause_tail_and_scratch() {
    use intel_hda_mixer::{scale_sample, MIX_SCRATCH_BYTES};
    let _serial = TEST_LOCK.lock().unwrap();
    assert_eq!(MIX_SCRATCH_BYTES, 1024);
    for sum in [i32::MIN, i32::MAX, -524288, 524272, -1, 0, 1] {
        for gain in 0..=100 {
            let value = i64::from(sum) * i64::from(gain) / 100;
            assert_eq!(scale_sample(sum, gain), value.clamp(-32768, 32767) as i16);
        }
    }
    let mut mixer = Box::new(AudioMixer::new());
    let mut ids = Vec::new();
    let pcm = make_stereo_pcm(8192, i16::MIN, i16::MAX);
    for _ in 0..16 {
        let id = mixer.alloc_slot().unwrap();
        mixer.set_active(id, true).unwrap();
        assert_eq!(mixer.push_pcm(id, &pcm), Ok(32768));
        assert_eq!(mixer.push_pcm(id, &pcm[..4]), Ok(0));
        ids.push(id);
    }
    assert!(mixer.alloc_slot().is_none());
    let mut buf = [0x55; MIX_SCRATCH_BYTES];
    for gain in [100, 6, 1, 0] {
        assert_eq!(mixer.mix_into(&mut buf, gain, false, 0), buf.len());
        for frame in 0..256 {
            let g = i32::from(gain);
            assert_eq!(read_frame(&buf, frame),
                ((-524288 * g / 100).max(-32768) as i16, (524272 * g / 100).min(32767) as i16));
        }
    }
    mixer.set_active(ids[0], false).unwrap();
    assert_eq!(mixer.slot_delay_frames(ids[0]), 0);
    assert_eq!(mixer.next_mix_bytes(0, RING_BYTES), 20480);
    mixer.set_active(ids[0], true).unwrap();
    assert_eq!(mixer.next_mix_bytes(0, RING_BYTES), 12288);
    assert_eq!(mixer.next_mix_bytes(12288, RING_BYTES), 0);
    assert_eq!(mixer.next_mix_bytes(12284, RING_BYTES), 4);
    while mixer.has_queued_data() {
        assert!(mixer.mix_into(&mut buf, 100, true, 0) > 0);
        assert!(buf.iter().all(|&b| b == 0));
    }
    mixer.on_dma_consumed(1024, false);
    for id in ids {
        assert_eq!(mixer.slot_delay_frames(id), 0);
        assert!(mixer.free_slot(id));
    }
    assert_eq!(active_player_count(), 0);
}

#[path = "../../ostd/src/arch/x86_64/keyboard_state.rs"]
mod keyboard_state;
use keyboard_state::*;
static INPUT: std::sync::Mutex<KeyboardState> = std::sync::Mutex::new(KeyboardState::new());

// Wire the production HID decoder into the same FIFO as Set 1.
mod arch {
    pub mod x86_64 {
        pub mod keyboard {
            pub use crate::keyboard_state::*;
            pub fn push_gui_event(ev: u16) { crate::INPUT.lock().unwrap().push_gui_ev(ev); }
        }
        pub mod input_events {
            pub fn push_usb_hid_report(_: u8, _: &[u8; 6], _: u8, _: &[u8]) {}
        }
    }
}
mod xhci_enum {
    pub struct HidPipe {
        pub prev_kbd_mod: u8,
        pub prev_kbd_keys: [u8; 6],
        pub super_combo_used: bool,
        pub caps_lock: bool,
        pub num_lock: bool,
    }
}
fn push_hid_bytes(bytes: &[u8]) { INPUT.lock().unwrap().push_bytes(bytes); }
#[allow(dead_code)]
#[path = "../../ostd/src/bus/usb/descriptors.rs"]
mod descriptors;
#[allow(dead_code, unused_imports)]
#[path = "../../ostd/src/bus/usb/hid.rs"]
mod hid;

#[test]
fn fifo_ps2_e0_interleaved_with_real_hid_usage_codes() {
    let mut k = INPUT.lock().unwrap();
    k.handle_scancode(0x1e);
    k.handle_scancode(0xe0);
    drop(k);
    std::thread::spawn(|| {
        for usage in [0x05, 0x7f, 0x80, 0x81, 0x06] { hid::decode_hid_boot_keycode(0, usage); }
    }).join().unwrap();
    let mut k = INPUT.lock().unwrap();
    k.handle_scancode(0x48);
    for event in [97, 98, GUI_EV_VOL_MUTE, GUI_EV_VOL_UP, GUI_EV_VOL_DOWN, 99, 27, 91, 65] {
        assert_eq!(k.pop_gui_or_byte(), Some(event));
    }
    assert!(!k.has_byte());
    assert_eq!(k.pop_byte(), None);
}

#[test]
fn fifo_full_releases_wrap_and_atomic_csi() {
    let mut k = KeyboardState::new();
    for round in 0..300u16 {
        for i in 0..255u16 { k.push_gui_ev(round.wrapping_mul(255).wrapping_add(i)); }
        for i in 0..255u16 {
            assert_eq!(k.pop_gui_or_byte(), Some(round.wrapping_mul(255).wrapping_add(i)));
        }
    }
    k.push_bytes(&[b'x'; 254]);
    k.waker = Some(std::task::Waker::noop().clone());
    for code in [0xe0, 0x48, 0xe0, 0x53] { assert!(k.handle_scancode(code).is_none()); }
    assert_eq!(k.dropped, 2);
    assert!(k.push_bytes(b"yz").is_some());
    // Shift, Ctrl, Alt, both Super keys and the E0 variants while completely full.
    for code in [0x2a, 0x36, 0x1d, 0x38, 0xe0, 0x1d, 0xe0, 0x38, 0xe0, 0x5b, 0xe0, 0x5c,
                 0xaa, 0xb6, 0x9d, 0xb8, 0xe0, 0x9d, 0xe0, 0xb8, 0xe0, 0xdb, 0xe0, 0xdc,
                 0xe0, 0xdc, 0x1e] { k.handle_scancode(code); }
    assert_eq!(k.dropped, 4); // Super tap and 'a'. No repeated tap on a duplicate release.
    for _ in 0..254 { assert_eq!(k.pop_byte(), Some(b'x')); }
    assert_eq!(k.pop_byte(), Some(b'y'));
    assert_eq!(k.pop_byte(), Some(b'z'));
    for code in [0x1e, 0x0f, 0x03] { k.handle_scancode(code); }
    for &b in b"a\t2" { assert_eq!(k.pop_gui_or_byte(), Some(u16::from(b))); }
    assert_eq!(k.pop_gui_or_byte(), None);
}
