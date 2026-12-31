#![forbid(unsafe_code)]

//! FipSOs v10.17.0 Host Unit Tests (`#![forbid(unsafe_code)]`):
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
