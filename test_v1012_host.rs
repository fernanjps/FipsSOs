#![forbid(unsafe_code)]
//! FipSOs v10.12.0 Host Unit Tests:
//! - Intel HDA 0 dB amplifier gain decoding (`amp_gain_0db`) for STAC9221, Realtek, and QEMU
//! - Full DAC -> Mixer -> Selector -> PinOut routing + STAC9221 Volume Knob / EAPD / multi-DAC broadcast
//! - Safe `/dev/audio` Live RO exemption rejecting `ext2` traversal and prefix tricks
//! - Multithreaded concurrent `SIGSEGV` group teardown planning & 512-slot bitset invariants

extern crate alloc;

#[path = "ostd/src/bus/intel_hda_path.rs"]
mod hda_path;
#[path = "linux_abi/src/vfs/paths.rs"]
mod paths;
#[path = "ostd/src/scheduler/terminal_exit.rs"]
mod terminal_exit;
#[path = "ostd/src/scheduler/slot_bits.rs"]
mod slot_bits;

#[test]
fn hda_amp_gain_0db_covers_stac9221_realtek_qemu_and_mute_only() {
    use hda_path::amp_gain_0db;
    // VirtualBox STAC9221 AFG Output Amp Caps: mute=1, step=0.75dB, 127 steps, 0 dB at step 127.
    assert_eq!(amp_gain_0db(0x8002_7F7F, true), 0x7F);
    // Output amp with unset offset (0) but 127 steps must pick 0x7F instead of silent step 0.
    assert_eq!(amp_gain_0db(0x8002_7F00, true), 0x7F);
    // Input amp (e.g. STAC9221 ADC MUX) with 0 dB at step 0 stays at 0 dB (step 0).
    assert_eq!(amp_gain_0db(0x0027_0500, false), 0);
    // Realtek ALC & QEMU hda-duplex output amps with explicit 0 dB offset.
    assert_eq!(amp_gain_0db(0x0005_5757, true), 0x57);
    assert_eq!(amp_gain_0db(0x0002_4020, true), 0x20);
    assert_eq!(amp_gain_0db(0x0003_4A4A, true), 0x4A);
    // Offset exceeding num_steps is clamped to num_steps.
    assert_eq!(amp_gain_0db(0x0002_2040, true), 0x20);
    // Mute-only amplifier (num_steps == 0) unmutes cleanly at step 0.
    assert_eq!(amp_gain_0db(0x8000_0000, true), 0);
    assert_eq!(amp_gain_0db(0x8000_0000, false), 0);
}

#[test]
fn hda_stac9221_virtualbox_routing_vol_knob_eapd_and_multi_dac() {
    use hda_path::{route_detailed, RouteResult, Widget};

    // Model VirtualBox ICH6 + STAC9221:
    // - AFG = 1 (Output Amp Caps = 0x8002_7F7F -> 0 dB = 0x7F)
    // - DAC0 = 2 (Front/HP, inherits AFG caps) -> PinA = 10 (HP Out, EAPD + HP_CAP)
    // - DAC1 = 3 (Speaker/Port C, AmpOverride=1 returning 0 -> must fall back to AFG caps)
    //   -> PinC = 12 (Speaker, EAPD + HP_CAP)
    // - Volume Knob = 22 (wtype=6, power-capable, 0x7F steps)
    let mut nodes = [Widget::default(); 5];
    nodes[0] = Widget { nid: 2, wtype: 0, wcaps: 0x000D_0C05, ..Widget::default() };
    nodes[1] = Widget { nid: 3, wtype: 0, wcaps: 0x000D_0C0D, ..Widget::default() };
    nodes[2] = Widget {
        nid: 10,
        wtype: 4,
        wcaps: 0x0040_0181,
        pcaps: 0x0001_0018,
        cfg_def: (2 << 20) | 0x0F, // HP Out, seq 15
        inputs: [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    };
    nodes[3] = Widget {
        nid: 12,
        wtype: 4,
        wcaps: 0x0040_0181,
        pcaps: 0x0001_0018,
        cfg_def: 1 << 20, // Speaker, seq 0 (highest priority)
        inputs: [3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    };
    nodes[4] = Widget { nid: 22, wtype: 6, wcaps: 0x0060_0400, ..Widget::default() };

    let mut verbs = Vec::new();
    let res = route_detailed(&nodes, 1, 0x0011, |nid, cmd| {
        verbs.push((nid, cmd));
        match (nid, cmd) {
            (1, 0xF0012) => Some(0x8002_7F7F),
            (3, 0xF0012) => Some(0), // AmpOverride=1 returning 0 forces AFG fallback
            (22, 0xF0013) => Some(0x0000_00FF), // delta=1, num_steps=0x7F
            _ => Some(0),
        }
    });

    assert_eq!(
        res,
        Some(RouteResult {
            dac_nid: 3,
            pin_nid: 12,
            dac_gain: 0x7F,
            pin_gain: 0,
            vol_knob_nid: 22,
            eapd_enabled: true,
            aux_dac_nid: 2,
        })
    );
    // Primary DAC 3 + Pin 12 configured at D0, Stream 1, 48 kHz S16LE, 0 dB gain, OUT+HP+EAPD.
    for expected in [
        (12, 0x70500),
        (12, 0x70100),
        (3, 0x70500),
        (3, 0x70610),
        (3, 0x20011),
        (3, 0x3B07F),
        (12, 0x707C0),
        (12, 0x70C02),
    ] {
        assert!(verbs.contains(&expected), "missing primary verb {expected:#x?}");
    }
    // Secondary Front/HP path (DAC 2 -> Pin 10) receives stream 1 broadcast cleanly.
    for expected in [
        (10, 0x70500),
        (10, 0x70100),
        (2, 0x70500),
        (2, 0x70610),
        (2, 0x20011),
        (2, 0x3B07F),
        (10, 0x707C0),
        (10, 0x70C02),
    ] {
        assert!(verbs.contains(&expected), "missing secondary verb {expected:#x?}");
    }
    assert_eq!(
        hda_path::route(&nodes, 1, 0x0011, |nid, cmd| match (nid, cmd) {
            (1, 0xF0012) => Some(0x8002_7F7F),
            (22, 0xF0013) => Some(0x0000_00FF),
            _ => Some(0),
        }),
        Some((3, 12))
    );
    assert_eq!(hda_path::connections(1, |_| Some(3)).unwrap()[0], 3);
    // Master Volume Knob (NID 22) powered D0 and programmed to Direct=1, max step 0x7F.
    assert!(verbs.contains(&(22, 0x70500)));
    assert!(verbs.contains(&(22, 0x70FFF)));
}

#[test]
fn hda_full_dac_mixer_selector_pin_path_unmutes_all_intermediates_at_0db() {
    use hda_path::{route_detailed, Widget};

    let mut nodes = [Widget::default(); 5];
    nodes[0] = Widget { nid: 2, wtype: 0, wcaps: 0x0000_000C, ..Widget::default() };
    nodes[1] = Widget {
        nid: 12,
        wtype: 2, // Mixer
        wcaps: 0x0020_010E,
        inputs: [99, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ..Widget::default()
    };
    nodes[2] = Widget {
        nid: 13,
        wtype: 3, // Selector
        wcaps: 0x0030_010E,
        inputs: [99, 98, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ..Widget::default()
    };
    nodes[3] = Widget {
        nid: 20,
        wtype: 4, // PinOut (Line Out with HP_CAP + EAPD)
        wcaps: 0x0040_010E,
        pcaps: 0x0001_0018,
        cfg_def: 0,
        inputs: [13, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    };
    nodes[4] = Widget { nid: 24, wtype: 6, wcaps: 0x0060_0000, ..Widget::default() };

    let mut verbs = Vec::new();
    let res = route_detailed(&nodes, 1, 0x0011, |nid, cmd| {
        verbs.push((nid, cmd));
        match (nid, cmd) {
            (2, 0xF0012) => Some(0x0005_5757),  // 0 dB = 0x57
            (12, 0xF000D) => Some(0x0002_2018), // input amp 0 dB = 0x18
            (12, 0xF0012) => Some(0x0002_302A), // output amp 0 dB = 0x2A
            (13, 0xF000D) => Some(0x0002_1F10), // input amp 0 dB = 0x10
            (13, 0xF0012) => Some(0x0002_1F14), // output amp 0 dB = 0x14
            (20, 0xF000D) => Some(0x8000_0000), // mute-only input amp -> 0
            (20, 0xF0012) => Some(0x0003_4A4A), // output amp 0 dB = 0x4A
            (24, 0xF0013) => Some(0x0000_003F), // 63-step volume knob
            _ => Some(0),
        }
    })
    .unwrap();

    assert_eq!((res.dac_nid, res.pin_nid, res.dac_gain, res.pin_gain), (2, 20, 0x57, 0x4A));
    assert_eq!((res.vol_knob_nid, res.eapd_enabled, res.aux_dac_nid), (24, true, 0));
    for n in [20, 13, 12, 2] {
        assert!(verbs.contains(&(n, 0x70500)), "node {n} missing D0 power");
    }
    // Selector 13 picks input idx 2; Mixer 12 must NEVER get 0x701 connection select.
    assert!(verbs.contains(&(13, 0x70102)));
    assert!(!verbs.iter().any(|&(nid, cmd)| nid == 12 && (cmd & 0xFFF00) == 0x70100));
    // Every intermediate input & output amp is unmuted at exact 0 dB step.
    for expected in [
        (12, 0x37118),
        (12, 0x3B02A),
        (13, 0x37210),
        (13, 0x3B014),
        (20, 0x37000),
        (20, 0x3B04A),
        (2, 0x3B057),
        (20, 0x707C0),
        (20, 0x70C02),
        (24, 0x70FBF), // 0x70F80 | 0x3F
    ] {
        assert!(verbs.contains(&expected), "missing verb {expected:#x?}");
    }
}

#[test]
fn live_ro_dev_audio_exemption_blocks_ext2_traversal_and_prefix_tricks() {
    use paths::is_virtual_audio_path;

    // Legitimate host and confined container `/dev/audio` paths are exempted cleanly.
    for allowed in [
        ("/dev/audio", "/"),
        ("/dev//audio", "/"),
        ("/dev/./audio", "/"),
        ("/mnt/ext2/containers/alpine_firefox-rootfs/dev/audio", "/"),
        ("/mnt/ext2/containers/alpine_firefox-rootfs/dev//./audio", "/"),
        ("/mnt/ext2/dev/audio", "/mnt/ext2"),
        ("/mnt/ext2/containers/alpine_firefox-rootfs/dev/audio", "/mnt/ext2/containers/alpine_firefox-rootfs"),
    ] {
        assert!(is_virtual_audio_path(allowed.0, allowed.1), "should allow {allowed:?}");
    }

    // Traversal, sibling prefixes, child paths, and partial root matches MUST be rejected.
    for blocked in [
        ("/dev/audio/../etc/passwd", "/"),
        ("/mnt/ext2/containers/alpine_firefox-rootfs/dev/audio/../etc/passwd", "/"),
        ("/mnt/ext2/containers/alpine_firefox-rootfs/dev/audio/../../etc/shadow", "/"),
        ("/mnt/ext2/dev/audio/../origin", "/mnt/ext2"),
        ("/dev/audio-extra", "/"),
        ("/mnt/ext2/containers/alpine_firefox-rootfs/dev/audio-extra", "/"),
        ("/dev/audio/sub", "/"),
        ("/mnt/ext2/audio", "/mnt/ext2"),
        ("/mnt/ext2/dev/audio ", "/mnt/ext2"),
        ("/mnt/ext22/dev/audio", "/mnt/ext2"),
    ] {
        assert!(!is_virtual_audio_path(blocked.0, blocked.1), "must reject {blocked:?}");
    }
    assert_eq!(paths::proc_path("/mnt/ext2/proc/self/fdinfo", "/mnt/ext2"), Some("/proc/self/fdinfo"));
    assert!(paths::internal_fat("/mnt/nvme0/file") && paths::mutating_open(1));
}

#[test]
fn multithreaded_sigsegv_teardown_and_512_slot_capacity() {
    use slot_bits::*;
    use terminal_exit::{compute_terminal_exit_plan, should_terminate_group_on_fatal, PendingTerminalExit};

    assert_eq!(MAX_PROCESSES, 512);
    assert_eq!(MAX_PROCESS_SLOTS, 512);
    assert_eq!(SLOT_BITSET_WORDS, 8);

    let mut mask: SlotBitset = [0; SLOT_BITSET_WORDS];
    assert!(slot_bitset_is_empty(&mask));
    for slot in [0u64, 63, 64, 255, 256, 384, 511] {
        let (w, b) = slot_word_and_bit(slot).expect("valid slot");
        mask[w] |= b;
        assert!(slot_bitset_contains(&mask, slot));
        assert!(!slot_bitset_is_empty(&mask));
    }
    assert!(slot_word_and_bit(512).is_none());
    assert!(!slot_bitset_contains(&mask, 512));
    assert!(!slot_bitset_contains(&mask, u64::MAX));

    // Any real fatal fault (leader or worker thread) must kill sibling threads; only exec de_thread skips it.
    assert!(should_terminate_group_on_fatal(false));
    assert!(!should_terminate_group_on_fatal(true));

    // Simulate a 4-thread session-leader process (pid=100, sid=100, owner=10) crashing concurrently
    // on slots 10, 280, 350, 511 alongside an unrelated live process (slot=400, pid=200, owner=400).
    let other_proc = (400u64, 200u64, 400u64);

    // Worker 511 dies first while leader 10 and workers 280, 350 are still running.
    let p1 = compute_terminal_exit_plan(
        511, 100, 100, 10,
        [(10, 100, 10), (280, 100, 10), (350, 100, 10), other_proc].into_iter(),
    );
    assert_eq!(p1, PendingTerminalExit { detach_sid: 0, close_owner: None });

    // Leader 10 dies next while workers 280 and 350 are still unwinding on other CPUs.
    let p2 = compute_terminal_exit_plan(
        10, 100, 100, 10,
        [(280, 100, 10), (350, 100, 10), other_proc].into_iter(),
    );
    assert_eq!(p2, PendingTerminalExit { detach_sid: 0, close_owner: None });

    // Worker 280 exits while worker 350 is still unwinding.
    let p3 = compute_terminal_exit_plan(
        280, 100, 100, 10,
        [(350, 100, 10), other_proc].into_iter(),
    );
    assert_eq!(p3, PendingTerminalExit { detach_sid: 0, close_owner: None });

    // Final worker 350 exits: FD table owner 10 closes & session 100 detaches strictly ONCE,
    // even while unrelated process slot 400 remains live.
    let p4 = compute_terminal_exit_plan(350, 100, 100, 10, [other_proc].into_iter());
    assert_eq!(p4, PendingTerminalExit { detach_sid: 100, close_owner: Some(10) });
}
