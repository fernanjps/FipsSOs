#![forbid(unsafe_code)]

//! FipSOs v10.17.0 Host Unit Tests (`#![forbid(unsafe_code)]`):
//!   1. Multi-stream `AudioMixer` mixing across 2..=8 (and up to 16) concurrent streams
//!      with `i32` saturating clamping (zero wraparound/overflow) and master volume/mute scaling.
//!   2. Asymmetric stream pause/close without interrupting peer streams or halting DMA `RUN`.
//!   3. Independent per-stream `slot_delay_frames()` immune to peer burst writes.
//!   4. Clean DMA idle stop when the last active stream closes and drains its tail.
//!   5. Two-watermark peer-stall resilience (`MIX_LOW_WATER_BYTES` vs `MIX_HIGH_WATER_BYTES`).

extern crate alloc;

// Host adapter only. Exercise the production session guard, generation and Drop.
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
};
use intel_hda_ring::{active_player_count, OutputRing, PERIOD_BYTES};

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
fn multi_stream_mix_2_to_8_streams_with_saturation_and_master_volume() {
    let _serial = TEST_LOCK.lock().unwrap();
    let mut mixer = Box::new(AudioMixer::new());

    // 1. Two concurrent streams (AnimeFLV + YouTube) add cleanly without clipping.
    let s0 = mixer.alloc_slot().unwrap();
    let s1 = mixer.alloc_slot().unwrap();
    mixer.set_active(s0, true).unwrap();
    mixer.set_active(s1, true).unwrap();
    assert_eq!(active_player_count(), 2);

    let pcm0 = make_stereo_pcm(256, 7_000, -4_000);
    let pcm1 = make_stereo_pcm(256, 5_000, -9_000);
    assert_eq!(mixer.push_pcm(s0, &pcm0).unwrap(), 1024);
    assert_eq!(mixer.push_pcm(s1, &pcm1).unwrap(), 1024);

    let mut mixed = [0u8; 1024];
    let n = mixer.mix_into(&mut mixed, 100, false, 3 * PERIOD_BYTES);
    assert_eq!(n, 1024);
    for i in 0..256 {
        assert_eq!(read_frame(&mixed, i), (12_000, -13_000));
    }

    // 2. Eight simultaneous streams saturating positive and negative extremes without wraparound.
    let mut streams = Vec::new();
    streams.push(s0);
    streams.push(s1);
    for _ in 2..8 {
        let id = mixer.alloc_slot().unwrap();
        mixer.set_active(id, true).unwrap();
        streams.push(id);
    }
    assert_eq!(streams.len(), 8);
    assert_eq!(active_player_count(), 8);

    for &id in &streams {
        let loud = make_stereo_pcm(64, 10_000, -10_000);
        assert_eq!(mixer.push_pcm(id, &loud).unwrap(), 256);
    }
    // 8 * 10000 = +80000 -> clamped to +32767; 8 * -10000 = -80000 -> clamped to -32768.
    let mut sat = [0u8; 256];
    assert_eq!(mixer.mix_into(&mut sat, 100, false, PERIOD_BYTES), 256);
    for i in 0..64 {
        assert_eq!(read_frame(&sat, i), (i16::MAX, i16::MIN));
    }

    // 3. Volume scaling runs on i32 accumulator BEFORE clamp (4 * 12000 = 48000 -> 50% = 24000).
    for &id in &streams[..4] {
        let loud = make_stereo_pcm(32, 12_000, -12_000);
        assert_eq!(mixer.push_pcm(id, &loud).unwrap(), 128);
    }
    let mut scaled = [0u8; 128];
    assert_eq!(mixer.mix_into(&mut scaled, 50, false, PERIOD_BYTES), 128);
    for i in 0..32 {
        assert_eq!(read_frame(&scaled, i), (24_000, -24_000));
    }

    // 4. Master mute zeroes output cleanly while still draining stream queues.
    let tone = make_stereo_pcm(16, 15_000, -15_000);
    assert_eq!(mixer.push_pcm(streams[0], &tone).unwrap(), 64);
    let mut muted_out = [0xAAu8; 64];
    assert_eq!(mixer.mix_into(&mut muted_out, 100, true, PERIOD_BYTES), 64);
    assert!(muted_out.iter().all(|&b| b == 0));

    for id in streams {
        assert!(mixer.free_slot(id));
    }
    assert_eq!(active_player_count(), 0);
    assert_eq!(mixer.allocated_count(), 0);
}

#[test]
fn asymmetric_close_and_pause_preserve_peer_stream_and_dma_run() {
    let _serial = TEST_LOCK.lock().unwrap();
    let mut mixer = Box::new(AudioMixer::new());
    let mut ring = OutputRing::default();

    let s_anime = mixer.alloc_slot().unwrap();
    let s_yt = mixer.alloc_slot().unwrap();
    mixer.set_active(s_anime, true).unwrap();
    mixer.set_active(s_yt, true).unwrap();
    assert_eq!(active_player_count(), 2);

    // Both streams submit 480 frames (1920 B = 10 ms).
    let a_pcm = make_stereo_pcm(480, 4_000, 4_000);
    let y_pcm = make_stereo_pcm(480, 3_000, 3_000);
    assert_eq!(mixer.push_pcm(s_anime, &a_pcm).unwrap(), 1920);
    assert_eq!(mixer.push_pcm(s_yt, &y_pcm).unwrap(), 1920);

    let mix_len = mixer.next_mix_bytes(0, ring.free());
    assert_eq!(mix_len, 1920);
    let mut block = [0u8; 1920];
    assert_eq!(mixer.mix_into(&mut block, 100, false, ring.lead()), 1920);
    assert_eq!(read_frame(&block, 0), (7_000, 7_000));
    ring.commit_at(1920, 1_000, 5_000);

    // Push a second block to both, then close AnimeFLV abruptly while YouTube keeps playing!
    assert_eq!(mixer.push_pcm(s_anime, &a_pcm).unwrap(), 1920);
    assert_eq!(mixer.push_pcm(s_yt, &y_pcm).unwrap(), 1920);
    assert!(mixer.free_slot(s_anime));
    assert_eq!(active_player_count(), 1);
    // Stale StreamId operations are rejected cleanly.
    assert_eq!(mixer.push_pcm(s_anime, &a_pcm), Err(-9));
    assert_eq!(mixer.slot_delay_frames(s_anime), 0);

    // DMA must NOT stop while YouTube is still active, even past the idle deadline!
    assert!(!ring.idle(100_000));
    assert!(!ring.should_stop(100_000, 0, 1_000));

    // Advance LPIB by 4096 B so DMA queued drops below MIX_HIGH_WATER_BYTES.
    let rep = ring.consume_timed(4096, 20_000, 1_000);
    mixer.on_dma_consumed(rep.consumed, rep.full_wrap);
    let mix2 = mixer.next_mix_bytes(ring.queued, ring.free());
    assert_eq!(mix2, 1920);
    assert_eq!(mixer.mix_into(&mut block, 100, false, ring.lead()), 1920);
    // Only YouTube audio remains (3000, not 7000).
    assert_eq!(read_frame(&block, 0), (3_000, 3_000));
    ring.commit_at(1920, 20_000, 25_000);

    // Closing the last active stream allows DMA to drain its tail and stop cleanly.
    assert!(mixer.free_slot(s_yt));
    assert_eq!(active_player_count(), 0);
    assert!(!mixer.has_queued_data());
    let rep_drain = ring.consume_timed(ring.lpib + ring.queued, 120_000, 1_000);
    mixer.on_dma_consumed(rep_drain.consumed, rep_drain.full_wrap);
    assert_eq!(ring.queued, 0);
    assert!(ring.should_stop(120_000, rep_drain.consumed, 1_000));
    ring.stop();
    assert!(!ring.running);
}

#[test]
fn independent_per_stream_delay_and_peer_stall_watermarks() {
    let _serial = TEST_LOCK.lock().unwrap();
    let mut mixer = Box::new(AudioMixer::new());
    let s_a = mixer.alloc_slot().unwrap();
    let s_b = mixer.alloc_slot().unwrap();
    mixer.set_active(s_a, true).unwrap();
    mixer.set_active(s_b, true).unwrap();

    // Stream A submits 480 frames; Stream B submits 3072 frames (large burst).
    let a_blk = make_stereo_pcm(480, 1_000, 1_000);
    let b_burst = make_stereo_pcm(3072, 2_000, 2_000);
    assert_eq!(mixer.push_pcm(s_a, &a_blk).unwrap(), 1920);
    assert_eq!(mixer.push_pcm(s_b, &b_burst).unwrap(), 12288);
    assert_eq!(mixer.slot_delay_frames(s_a), 480);
    assert_eq!(mixer.slot_delay_frames(s_b), 3072);

    // Pass 1: both non-empty -> mix min(1920, 12288) = 1920 B (shared span).
    let m1 = mixer.next_mix_bytes(0, 16384);
    assert_eq!(m1, 1920);
    let mut tmp = vec![0u8; m1];
    mixer.mix_into(&mut tmp, 100, false, PERIOD_BYTES);
    assert_eq!(read_frame(&tmp, 0), (3_000, 3_000));
    // Stream A has 0 queued + (4096 + 1920)/4 = 1504 frames in DMA tail.
    assert_eq!(mixer.slot_delay_frames(s_a), (PERIOD_BYTES + 1920) / 4);

    // Pass 2: Stream A is now empty while Stream B still has 10368 B queued.
    // Even with Stream A temporarily empty, Stream B fills up to MIX_LOW_WATER_BYTES (8192 B)!
    let dma_queued = PERIOD_BYTES + 1920; // 6016 B < MIX_LOW_WATER_BYTES (8192 B)
    let m2 = mixer.next_mix_bytes(dma_queued, 16384);
    assert_eq!(m2, MIX_LOW_WATER_BYTES - dma_queued); // 2176 B
    let mut tmp2 = vec![0u8; m2];
    mixer.mix_into(&mut tmp2, 100, false, dma_queued);
    assert_eq!(read_frame(&tmp2, 0), (2_000, 2_000));

    // Crucially, Stream B's solo mix MUST NOT inflate Stream A's delay!
    assert_eq!(mixer.slot_delay_frames(s_a), (PERIOD_BYTES + 1920) / 4);
    // Once hardware retires 6016 B, Stream A's delay hits 0 while Stream B still has backlog!
    mixer.on_dma_consumed(PERIOD_BYTES + 1920, false);
    assert_eq!(mixer.slot_delay_frames(s_a), 0);
    assert!(mixer.slot_delay_frames(s_b) > 2000);

    // When Stream B pauses, its delay resets immediately without touching Stream A.
    mixer.set_active(s_b, false).unwrap();
    assert_eq!(mixer.slot_delay_frames(s_b), 0);
    assert_eq!(active_player_count(), 1);

    // Verify all 16 slots can be allocated, 17th rejected, and slot recycling works cleanly.
    let mut extra = Vec::new();
    while let Some(id) = mixer.alloc_slot() {
        extra.push(id);
    }
    assert_eq!(extra.len() + 2, MAX_MIXER_STREAMS);
    assert!(mixer.alloc_slot().is_none());
    // Ring full bound check.
    let full = make_stereo_pcm(STREAM_RING_BYTES / 4 + 64, 100, 100);
    assert_eq!(mixer.push_pcm(s_a, &full).unwrap(), STREAM_RING_BYTES);
    assert_eq!(mixer.push_pcm(s_a, &a_blk).unwrap(), 0);
    assert_eq!(mixer.push_pcm(s_a, &[1, 2, 3]), Err(-22));

    mixer.free_slot(s_a);
    mixer.free_slot(s_b);
    for id in extra {
        mixer.free_slot(id);
    }
    assert_eq!(active_player_count(), 0);
    assert_eq!(mixer.allocated_count(), 0);
    assert!(MIX_HIGH_WATER_BYTES > MIX_LOW_WATER_BYTES);
}

#[test]
fn open_limit_dup_fork_and_last_inflight_reference() {
    use alloc::sync::Arc;
    use intel_hda_mixer::{MixerSession, HDA_MIXER};
    let _serial = TEST_LOCK.lock().unwrap();
    let mut fds: Vec<_> = (0..MAX_MIXER_STREAMS)
        .map(|_| Arc::new(MixerSession::try_open().unwrap())).collect();
    let fd = fds.pop().unwrap();
    let id = fd.ensure_slot().unwrap();
    HDA_MIXER.lock().set_active(id, true).unwrap();
    assert!(matches!(MixerSession::try_open(), Err(-16)));
    let dup = Arc::clone(&fd);
    let mut dup2 = fds.pop().unwrap();
    let displaced = dup2.ensure_slot().unwrap();
    dup2 = Arc::clone(&fd);
    assert!(!HDA_MIXER.lock().free_slot(displaced));
    let recycled = MixerSession::try_open().unwrap();
    assert_ne!(recycled.stream_id(), Some(displaced));
    let child = Arc::clone(&dup2);
    let inflight = Arc::clone(&child);
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            drop((fd, dup, dup2, child));
            barrier.wait();
        });
        barrier.wait();
        assert!(matches!(MixerSession::try_open(), Err(-16)));
        assert_eq!(inflight.stream_id(), Some(id));
        assert_eq!(HDA_MIXER.lock().push_pcm(id, &[1; 4]), Ok(4));
        assert_eq!(active_player_count(), 1);
        drop(inflight);
    });
    assert_eq!(active_player_count(), 0);
    let fresh = MixerSession::try_open().unwrap();
    assert_eq!(HDA_MIXER.lock().push_pcm(id, &[0; 4]), Err(-9));
    assert_eq!(HDA_MIXER.lock().slot_delay_frames(fresh.ensure_slot().unwrap()), 0);
    drop((fresh, recycled, fds));
    assert_eq!(HDA_MIXER.lock().allocated_count(), 0);
}

#[test]
fn last_pause_or_close_silences_tail_before_stop() {
    use intel_hda_ring::{silence, RING_BYTES};
    let _serial = TEST_LOCK.lock().unwrap();
    for close in [false, true] {
        let mut m = Box::new(AudioMixer::new());
        let id = m.alloc_slot().unwrap();
        let peer = m.alloc_slot().unwrap();
        m.set_active(peer, true).unwrap();
        m.set_active(id, true).unwrap();
        m.push_pcm(id, &[99; STREAM_RING_BYTES]).unwrap();
        assert_eq!(m.next_mix_bytes(0, STREAM_RING_BYTES), MIX_LOW_WATER_BYTES);
        m.set_active(peer, false).unwrap();
        assert_eq!(m.next_mix_bytes(0, STREAM_RING_BYTES), MIX_HIGH_WATER_BYTES);
        assert_eq!(m.push_pcm(peer, &[0; 4]), Err(-11));
        let mut ring = OutputRing::default();
        let mut dma = vec![0; RING_BYTES];
        let off = ring.write_offset();
        let n = m.mix_into(&mut dma[off..off + PERIOD_BYTES], 100, false, ring.lead());
        assert_eq!(n, PERIOD_BYTES);
        ring.commit_at(n, 0, 300_000);
        let first = m.retire(&mut ring, off, 64_000, 1000);
        assert_eq!(first.consumed, off);
        assert_eq!(m.slot_delay_frames(id), STREAM_RING_BYTES / 4);
        if close { assert!(m.free_slot(id)); } else { m.set_active(id, false).unwrap(); }
        assert!(!m.has_queued_data());
        assert!(!ring.should_stop(64_000, first.consumed, 1_000_000));
        let last = m.retire(&mut ring, off + n, 86_000, 1000);
        silence(last.silence_offset, last.silence_len, |pos, zeros| {
            dma[pos..pos + zeros.len()].copy_from_slice(zeros);
            Ok::<(), ()>(())
        }).unwrap();
        assert!(dma.iter().all(|&b| b == 0));
        assert!(ring.should_stop(86_000, last.consumed, 1_000_000));
        ring.stop();
        assert!(!ring.running);
    }
}

#[test]
fn shared_cursor_retires_all_tails_once_and_preserves_unmixed_frames() {
    let _serial = TEST_LOCK.lock().unwrap();
    for stall in [false, true] {
        let mut m = Box::new(AudioMixer::new());
        let mut ring = OutputRing::default();
        let a = m.alloc_slot().unwrap();
        let b = m.alloc_slot().unwrap();
        m.push_pcm(a, &[1; 512]).unwrap();
        m.push_pcm(b, &[2; 1024]).unwrap();
        let lead = ring.lead();
        assert_eq!(m.mix_into(&mut [0; 512], 100, false, lead), 512);
        ring.commit_at(512, 0, 300_000);
        for (pos, t) in [(256, 1000), (256, 1000), (252, 999)] {
            m.retire(&mut ring, pos, t, 1000);
            assert_eq!(m.slot_delay_frames(a), (lead + 256) / 4);
            assert_eq!(m.slot_delay_frames(b), (lead + 768) / 4);
        }
        if stall {
            for i in 1..=10 {
                let r = m.retire(&mut ring, 256, 1000 + i * 100_000, 1000);
                assert_eq!(r.stalled, i == 10);
            }
            ring.stop();
        } else {
            assert!(m.retire(&mut ring, 256, 172_000, 1000).full_wrap);
        }
        assert_eq!(m.slot_delay_frames(a), 0);
        assert_eq!(m.slot_delay_frames(b), 128);
        assert_eq!(m.next_mix_bytes(ring.queued, ring.free()), 512);
    }
}
