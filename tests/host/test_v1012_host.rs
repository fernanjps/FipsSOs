#![forbid(unsafe_code)]
//! FipSOs v10.12.1 Host Unit Tests:
//! - Intel HDA 0 dB amplifier gain decoding (`amp_gain_0db`) for STAC9221, Realtek, and QEMU
//! - Full DAC -> Mixer -> Selector -> PinOut routing + STAC9221 Volume Knob / EAPD / multi-DAC broadcast
//! - Safe `/dev/audio` Live RO exemption rejecting `ext2` traversal and prefix tricks
//! - Multithreaded concurrent `SIGSEGV` group teardown planning & 512-slot bitset invariants

extern crate alloc;

#[path = "../../ostd/src/bus/intel_hda_path.rs"]
mod hda_path;
use hda_path as path;
const FMT_48KHZ_16BIT_2CH: u16 = 0x0011;
#[path = "../../ostd/src/bus/intel_hda/codec.rs"]
mod codec;
#[path = "../../linux_abi/src/vfs/paths.rs"]
mod paths;
#[path = "../../ostd/src/scheduler/terminal_exit.rs"]
mod terminal_exit;
#[path = "../../ostd/src/scheduler/slot_bits.rs"]
mod slot_bits;
#[path = "../../ostd/src/scheduler/exit_state.rs"]
mod exit_state;
#[path = "../../linux_abi/src/vfs/slot_packet.rs"]
mod slot_packet;
#[path = "../../linux_abi/src/syscall/epoll/probe.rs"]
mod probe;
#[path = "../../ostd/src/bus/intel_hda/status.rs"]
mod status;

#[test]
fn hda_amp_gain_0db_covers_stac9221_realtek_qemu_and_mute_only() {
    use hda_path::amp_gain_0db;
    // VirtualBox STAC9221 AFG Output Amp Caps: mute=1, step=0.75dB, 127 steps, 0 dB at step 127.
    assert_eq!(amp_gain_0db(0x8002_7F7F, true), 0x7F);
    // A real zero offset means 0 dB, even on a writable output.
    assert_eq!(amp_gain_0db(0x8002_7F00, true), 0);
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
            (22, 0xF0F00) => Some(0xff),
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
            (22, 0xF0F00) => Some(0xff),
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
            (24, 0xF0013) => Some(0xbf), // 63 writable steps
            (24, 0xF0F00) => Some(0xbf),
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
    assert!(should_terminate_group_on_fatal(false, 9));
    assert!(!should_terminate_group_on_fatal(true, 9));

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

#[test]
fn slot_ownership_and_cleanup_interleavings() {
    use slot_bits::*;
    let state = exit_state::Cleanup::new();
    // A leader can be reaped before its last CLONE_FILES worker exits.
    state.enqueue(256);
    assert!(state.queued());
    assert!(slot_bitset_is_empty(&state.claim([256, 511].into_iter())));
    assert!(state.reserved(256));
    assert!(state.pin(256));
    assert!(!state.pin(256));
    assert!(state.pin(511));
    state.enqueue(511);
    state.enqueue(319);
    let other = state.claim(core::iter::empty());
    assert!(slot_bitset_contains(&other, 319));
    assert!(!slot_bitset_contains(&other, 256) && !slot_bitset_contains(&other, 511));
    state.finish(other);
    assert!(state.reserved(256) && state.reserved(511));
    state.unpin(256);
    state.unpin(511);
    // After callbacks the deferred reaper still owns the next transition.
    assert!(state.reserved(256) && state.reserved(511));
    let mine = state.claim(core::iter::empty());
    assert!(slot_bitset_contains(&mine, 256) && slot_bitset_contains(&mine, 511));
    assert!(!state.queued() && !state.pin(511));
    assert!(slot_bitset_is_empty(&state.claim(core::iter::empty())));
    state.finish(mine);
    for slot in 2..512 {
        assert!(!state.reserved(slot));
        state.enqueue(slot);
    }
    let all = state.claim(core::iter::empty());
    for slot in 2..512 {
        assert!(slot_bitset_contains(&all, slot) && state.reserved(slot));
    }
    assert!(!state.pin(512) && !state.pin(u64::MAX));
    state.finish(all);
    assert!(!state.queued());
}

#[test]
fn slot_telemetry_keeps_legacy_offsets_and_full_ids() {
    let mut packet = [0x55; 192];
    for first in 0..512 {
        let slots = [first, 511 - first];
        slot_packet::write_cpu_slots(&mut packet, slots);
        for i in 0..2 {
            let off = 176 + i * 2;
            assert_eq!(packet[174 + i], slots[i] as u8);
            assert_eq!(u16::from_le_bytes([packet[off], packet[off + 1]]), slots[i] as u16);
        }
        assert_eq!((packet[173], packet[180]), (0x55, 0x55));
    }
}

#[test]
fn exec_victim_publication_competing_exec_and_real_fatal_signal() {
    use core::sync::atomic::{AtomicBool, Ordering};
    use exit_state::*;
    use terminal_exit::should_terminate_group_on_fatal;
    let flags = [const { AtomicBool::new(false) }; slot_bits::MAX_PROCESSES];
    for slot in [256, 383, 511] {
        let flag = &flags[slot];
        assert!(can_exec(flag.load(Ordering::Acquire), 0, None));
        publish_victim(flag, || {
            let victim = flag.load(Ordering::Acquire);
            assert!(victim);
            assert!(!should_terminate_group_on_fatal(victim, 9));
            assert!(should_terminate_group_on_fatal(victim, 11));
            assert!(!can_exec(victim, 0, None));
        });
        assert!(!flags[slot - 256].load(Ordering::Acquire));
        flag.store(false, Ordering::Release);
        assert!(should_terminate_group_on_fatal(flag.load(Ordering::Acquire), 9));
    }
    assert!(!can_exec(false, 9, None));
    assert!(!can_exec(false, 0, Some(11)));
    assert_eq!(group_status(None, 11), 11);
    assert_eq!(group_status(Some(11), 9), 11);
    assert_eq!(group_status(Some(0), 11), 0);
    let mut roots = [0u64; 512];
    roots[511] = 0x1000;
    assert!(!last_vm_user(0x1000, 0x1000, roots.iter().copied()));
    roots[511] = 0x2000;
    assert!(last_vm_user(0x1000, 0x1000, roots.iter().copied()));
    assert!(!last_vm_user(0x1000, 0x3000, roots.iter().copied()));
    assert!(!last_vm_user(0, 0, core::iter::empty()));
}

#[test]
fn epoll_removal_and_readiness_revalidate_the_same_snapshot() {
    use probe::{validate, Action::*};
    assert_eq!(validate(12, 12, true, false), Remove);
    assert_eq!(validate(12, 12, true, true), Apply);
    for present in [true, false] {
        assert_eq!(validate(12, 13, true, present), Ignore); // MOD or DEL/ADD
        assert_eq!(validate(12, 12, false, present), Ignore); // ONESHOT
    }
}

#[test]
fn gain_caps_are_bounded_independently_of_mute_and_fixed_gain() {
    use hda_path::{amp, amp_gain_0db, Widget};
    for steps in 0..=127 {
        for offset in 0..=127 {
            for mute in [0, 1 << 31] {
                let caps = mute | steps << 8 | offset;
                for output in [true, false] {
                    assert_eq!(amp_gain_0db(caps, output), steps.min(offset));
                }
            }
        }
    }
    let mut node = Widget { nid: 3, ..Widget::default() };
    assert_eq!(amp(node, 1, None, &mut |_, _| panic!()), None);
    node.wcaps = 4;
    for (caps, expected) in [(0, None), (0x8000_0000, Some(0)), (0x2005, Some(5))] {
        let mut written = None;
        let result = amp(node, 1, None, &mut |nid, cmd| {
            if nid == 1 { return Some(caps); }
            written = Some(cmd);
            Some(0)
        });
        assert_eq!(result, expected);
        assert_eq!(written, expected.map(|g| 0x3b000 | u32::from(g)));
    }
}

#[test]
fn single_dac_shared_pins_and_knob_readback() {
    use hda_path::{route_detailed, Widget};
    let mut nodes = [Widget::default(); 5];
    nodes[0].nid = 2;
    for (i, w) in nodes[1..4].iter_mut().enumerate() {
        w.nid = 10 + i as u8;
        w.wtype = 4;
        w.pcaps = 0x10010;
        w.inputs[0] = 2;
    }
    nodes[3].wcaps = 1 << 9; // digital
    nodes[4].nid = 22;
    nodes[4].wtype = 6;
    for (caps, reply, wrote, active) in [
        (None, None, false, false), (Some(0), None, false, false),
        (Some(0x80), None, false, false), (Some(0x7f), None, false, false),
        (Some(u32::MAX), None, false, false), (Some(0xbf), None, true, false),
        (Some(0xbf), Some(0x3f), true, false), (Some(0xbf), Some(0xbf), true, true),
    ] {
        let mut sent = Vec::new();
        let route = route_detailed(&nodes, 1, 17, |nid, cmd| {
            sent.push((nid, cmd));
            match cmd { 0xf0013 => caps, 0xf0f00 => reply, _ => Some(0) }
        }).unwrap();
        assert_eq!((route.dac_nid, route.aux_dac_nid), (2, 0));
        assert_eq!(route.vol_knob_nid, if active { 22 } else { 0 });
        assert_eq!(sent.contains(&(22, 0x70fbf)), wrote);
        let stream: Vec<_> = sent.iter().filter(|(_, v)| v & 0xfff00 == 0x70600
            || v & 0xf0000 == 0x20000).copied().collect();
        assert_eq!(stream, [(2, 0x70610), (2, 0x20011)]);
        for pin in [10, 11] { assert!(sent.contains(&(pin, 0x70740))); }
        assert!(!sent.iter().any(|&(n, _)| n == 12));
    }
}

#[test]
fn w1c_preserves_other_codecs_streams_and_late_status() {
    assert_eq!(status::codec_ack(0x8005, 2), 4);
    assert_eq!(status::codec_ack(0xffff, 15), 0);
    assert_eq!(status::stream_interrupts(4, true, true), 0x11);
    assert_eq!(status::stream_interrupts(0, true, true), 1);
    assert_eq!(status::stream_interrupts(4, false, false), 0);
    for observed in 0..=255u8 {
        for handled in [4, 0x1c, 0xff] {
            let ack = status::stream_ack(observed, handled);
            assert_eq!(ack, observed & handled & 0x1c);
            let late = !observed & 0x1c;
            assert_eq!((observed | late) & !ack & late, late);
        }
    }
}

#[test]
fn audio_overlay_requires_an_absolute_resolved_device_leaf() {
    use paths::is_virtual_audio_path as audio;
    for invalid in ["dev/audio", "/dev/audio/", "/dev/audio/.", "/tmp/../dev/audio",
        "/dev/audio/../audio", "/mnt/ext2/containers//dev/audio", "/containers/./dev/audio",
        "/containers/../dev/audio", "/containers/ /dev/audio", "/containers/.foo/dev/audio",
        "/containers/a/b/dev/audio", "/mnt/ext2/containers/a/../b/dev/audio",
        "/containers/bad\\name/dev/audio", "/containers/a\0b/dev/audio",
        "/mnt/nvme0/dev/audio", "/mnt/ext2/dev/audio"] {
        assert!(!audio(invalid, "/"), "{invalid}");
    }
    assert!(audio("//dev///./audio", "/"));
    assert!(audio("/containers/base-rootfs/./dev//audio", "/"));
    assert!(audio("/mnt//ext2/dev/audio", "/mnt/ext2/"));
    assert!(!audio("/containers/b/dev/audio", "/containers/a"));
    assert!(!audio("/dev/audio", ""));
}

#[test]
fn codec_preserves_shared_bidir_out_and_selects_correct_capture_amp() {
    // DAC 2 feeds two bidirectional jacks. ADC 5 takes mic 6 on input 1.
    let mut sent = Vec::new();
    let config = codec::configure_codec_io(|nid, cmd| {
        sent.push((nid, cmd));
        Some(match (nid, cmd) {
            (0, 0xf0004) => 0x10001, (1, 0xf0005) => 1, (1, 0xf0004) => 0x20005,
            (2, 0xf0009) => 5, (1, 0xf0012) => 0x8002_7f7f,
            (3 | 4 | 6, 0xf0009) => 0x400100, (3 | 4, 0xf000c) => 0x10030,
            (3, 0xf1c00) => 1 << 20, (4, 0xf1c00) => 2 << 20,
            (3 | 4, 0xf000e) => 1, (3 | 4, 0xf0200) => 2,
            (5, 0xf0009) => 0x100102, (5, 0xf000e) => 2, (5, 0xf0200) => 0x0604,
            (1, 0xf000d) => 0x8000_0000, (6, 0xf000c) => 0x20,
            _ => 0,
        })
    });
    assert_eq!((config.dac_nid, config.pin_nid, config.adc_nid, config.pin_in_nid), (2, 3, 5, 6));
    assert_eq!((config.dac_gain, config.pin_gain, config.vol_knob_nid), (127, 0, 0));
    assert!(config.eapd_enabled);
    for pin in [3, 4] {
        assert!(sent.contains(&(pin, 0x70740)));
        assert!(!sent.contains(&(pin, 0x70720)));
    }
    assert!(sent.contains(&(6, 0x70720)));
    assert!(sent.contains(&(5, 0x70101)) && sent.contains(&(5, 0x37100)));
    assert!(!sent.contains(&(5, 0x37000)));
}
