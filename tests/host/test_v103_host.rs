#![forbid(unsafe_code)]

extern crate alloc;
extern crate self as ostd;
mod scheduler {
    use core::sync::atomic::{AtomicUsize, Ordering};
    pub static ONLINE: AtomicUsize = AtomicUsize::new(1);
    pub fn online_cpu_count() -> usize { ONLINE.load(Ordering::Acquire) }
}
#[path = "../../linux_abi/src/vfs/cpu_range.rs"]
mod cpu_range;
#[allow(dead_code)]
#[path = "../../ostd/src/bus/intel_hda_ring.rs"]
mod intel_hda_ring;
use intel_hda_ring::{silence, spans, OutputRing, PlaybackSession, PERIOD_BYTES, RING_BYTES};

#[test]
fn one_start_per_burst_and_real_backpressure() {
    let mut ring = OutputRing::default();
    assert!(!ring.running && !ring.idle(500));
    assert_eq!(ring.write_offset(), 3 * PERIOD_BYTES);
    assert_eq!(ring.free(), 16384);
    ring.commit(1920, 300);
    let first_end = ring.write_offset();
    assert!(ring.running && !ring.idle(299));
    assert_eq!(ring.consume(2048), 2048);
    assert_eq!(ring.write_offset(), first_end);
    assert_eq!(ring.consume(2048), 0); // duplicate IOC, no LPIB movement
    ring.commit(1920, 310);
    assert_eq!(ring.write_offset(), first_end + 1920);
    assert!(!ring.idle(300));
    let room = ring.free();
    ring.commit(room, 320);
    assert_eq!(ring.free(), 0);
    assert_eq!(ring.consume(3967), 1916); // do not reclaim a partial frame
    assert!(ring.free() < 1920);
    assert_eq!(ring.consume(3968), 4);
    assert_eq!(ring.free(), 1920);
    assert_eq!(intel_hda_ring::active_player_count(), 0);
    let session = alloc::sync::Arc::new(PlaybackSession::begin());
    assert_eq!(intel_hda_ring::active_player_count(), 1);
    let dup = session.clone();
    drop(session);
    assert!(!ring.idle(1000)); // delayed producer, duplicate descriptor still active
    drop(dup);
    assert_eq!(intel_hda_ring::active_player_count(), 0);
    assert!(ring.idle(320));
    ring.stop();
    assert!(!ring.running && !ring.idle(321));
    assert_eq!((ring.lpib, ring.queued), (0, 0));
    assert_eq!(ring.write_offset(), 3 * PERIOD_BYTES);
    // Both cases use the driver's global player count. Run on the same test thread.
    last_close_waits_for_tail_but_not_for_a_stuck_cursor();
}

#[test]
fn silence_only_retired_spans_across_the_cbl_boundary() {
    let mut ring = OutputRing::default();
    let mut dma = [0u8; RING_BYTES];
    ring.commit(16384, 300);
    assert_eq!(ring.consume(24576), 24576);
    assert_eq!(ring.write_offset(), RING_BYTES - 4096);
    for (pos, n) in spans(ring.write_offset(), 8192) {
        dma[pos..pos + n].fill(0x5a);
    }
    ring.commit(8192, 400);
    assert_eq!(ring.write_offset(), 4096);
    for (lpib, expected) in [(31744, 7168), (2048, 3072)] {
        let old = ring.lpib;
        let delta = ring.consume(lpib);
        assert_eq!(delta, expected);
        silence(old, delta, |pos, zeros| {
            dma[pos..pos + zeros.len()].copy_from_slice(zeros);
            Ok::<_, ()>(())
        }).unwrap();
    }
    assert!(dma[..2048].iter().all(|&v| v == 0));
    assert!(dma[2048..4096].iter().all(|&v| v == 0x5a));
    assert!(dma[4096..].iter().all(|&v| v == 0));
    assert_eq!(ring.queued, 2048);
    assert_eq!(ring.consume(6144), 4096); // underrun
    assert_eq!(ring.queued, 0);
    assert_eq!(ring.write_offset(), 6144 + PERIOD_BYTES);
    assert_eq!(ring.consume(RING_BYTES), RING_BYTES - 6144);
    assert_eq!(ring.consume(0), 0);
}

#[test]
fn cpu_list_changes_after_ap_startup() {
    for (n, expected) in [(1, "0\n"), (4, "0-3\n"), (16, "0-15\n")] {
        scheduler::ONLINE.store(n, core::sync::atomic::Ordering::Release);
        assert_eq!(cpu_range::online_list(), expected);
    }
}

fn last_close_waits_for_tail_but_not_for_a_stuck_cursor() {
    let mut ring = OutputRing::default();
    let player = PlaybackSession::begin();
    ring.commit(480, 300);
    assert!(!ring.should_stop(1300, 0, 1000));
    drop(player);
    assert!(!ring.should_stop(1301, 0, 1000));
    assert!(!ring.should_stop(2300, 4, 1000));
    assert!(!ring.should_stop(3299, 0, 1000));
    assert!(ring.should_stop(3300, 0, 1000));
    ring.stop();
    ring.commit(480, 3600);
    let delta = ring.consume(3 * PERIOD_BYTES + 480);
    assert!(ring.should_stop(3600, delta, 1000));
}
