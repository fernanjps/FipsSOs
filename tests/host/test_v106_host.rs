#![forbid(unsafe_code)]

extern crate alloc;

#[path = "../../ostd/src/storage/policy.rs"]
pub mod policy;
#[path = "../../linux_abi/src/fat32/paths.rs"]
mod paths;
#[path = "../../ostd/src/bus/usb/descriptors.rs"]
pub mod usb;
#[path = "../../ostd/src/arch/x86_64/apic_ids.rs"]
mod apic;
#[path = "../../ostd/src/bus"]
pub mod bus {
    pub mod pcie_ids;
    pub mod realtek_ids;
}
#[path = "../../ostd/src/net/r8169_regs.rs"]
pub mod rtl;

use policy::BlockDeviceId::*;
use policy::*;

#[test]
fn live_write_authority() {
    for args in ["", "quiet", "fipsos.rw_internal=10", "x=fipsos.rw_internal=1"] {
        assert!(!allow_internal(args));
    }
    let opt_in = allow_internal("quiet fipsos.rw_internal=1 target=shell");
    for (path, expected) in [
        ("/mnt/nvme0/nvme_ready.txt", Err(-30)), ("/mnt/fat0/new", Err(-30)),
        ("/mnt/usb0/new", Ok(())),
    ] {
        let (idx, _) = paths::split_mount_path(path).unwrap();
        let dev = [Sata0, Nvme0n1, Usb0][idx];
        assert_eq!(check_write(dev, false), expected);
        assert_eq!(check_write(dev, opt_in), Ok(()));
    }
    assert_eq!(paths::split_mount_path("/mnt/usb01/other"), None);
    for source in [include_str!("../../linux_abi/src/fat32/format.rs"),
                   include_str!("../../linux_abi/src/fat32/volumes.rs"),
                   include_str!("../../linux_abi/src/vfs/mount_storage.rs")] {
        assert!(!source.contains("nvme_ready.txt"));
    }
}

#[test]
fn ext2_discovery_skips_foreign_partitions_and_survives_bad_superblocks() {
    let partition = |dev, index, type_guid| BlockPartition {
        dev, index, start_lba: 2048 * u64::from(index), total_sectors: 2048,
        type_guid, is_gpt: true,
    };
    let parts = [
        partition(Nvme0n1, 1, GUID_EFI_SYSTEM), partition(Nvme0n1, 2, GUID_LINUX_FS),
        partition(Usb0, 1, GUID_MS_BASIC_DATA), partition(Usb0, 2, GUID_LINUX_FS),
        partition(Usb0, 3, GUID_LINUX_FS), partition(Sata0, 1, GUID_LINUX_FS),
    ];
    let mut probes = Vec::new();
    let result = find_linux_fs(&parts, None, |p| {
        probes.push((p.dev, p.index));
        (p.index == 3).then_some(p.dev)
    });
    assert_eq!(probes, [(Usb0, 2), (Usb0, 3)]);
    assert_eq!(result, Some(Usb0));
    assert_eq!(find_linux_fs(&parts, None, |p| (p.dev != Usb0).then_some(p.dev)), Some(Nvme0n1));
    assert_eq!(find_linux_fs(&parts, Some(Sata0), |p| Some(p.dev)), Some(Sata0));
    assert_eq!(find_linux_fs(&parts[..1], None, |_| panic!("EFI probe")), None::<u8>);
}

#[test]
fn legacy_capabilities_bounded_and_smi_disabled() {
    use usb::*;
    assert_eq!(legacy_offset(0, 0, |_| panic!()), Ok(None));
    let read = |offset| match offset {
        32 => 2 | (5 << 8), 52 => 3 | (2 << 8), 60 => 1 | BIOS_OWNED, _ => panic!(),
    };
    assert_eq!(legacy_offset(8, 68, read), Ok(Some(60)));
    assert_eq!(legacy_offset(8, 64, read), Err(()));
    assert_eq!(legacy_offset(8, 52, read), Err(()));
    assert_eq!(legacy_offset(8, 36, |_| 2), Ok(None));
    assert_eq!(legacy_offset(8, 2048, |_| 0x102), Err(()));
    assert_eq!(disable_smi(u32::MAX) & 0xe011, 0);
    assert_eq!(disable_smi(0), 7 << 29);
}

#[test]
fn composite_hid_and_short_mouse_packets() {
    use usb::*;
    let mut config = vec![9, 2, 0, 0, 4, 1, 0, 0x80, 10];
    for (iface, class, proto, addr) in [(0, 8, 1, 0x81), (1, 3, 1, 0x82),
                                        (2, 3, 2, 0x83), (3, 3, 2, 0x83)] {
        config.extend([9, 4, iface, 0, 1, class, 1, proto, 0, 7, 5, addr, 3, 8, 0, 1]);
    }
    config[2] = config.len() as u8;
    let pipes = parse_boot_endpoints(&config);
    assert_eq!(pipes.len(), 2);
    assert_eq!((pipes[0].kind, pipes[0].interface, pipes[0].dci), (HidDeviceKind::Keyboard, 1, 5));
    assert_eq!((pipes[1].kind, pipes[1].interface, pipes[1].dci), (HidDeviceKind::Mouse, 2, 7));
    let keyboard_addr = 9 + 16 + 9 + 2;
    for invalid in [0x02, 0x12, 0x80, 0x92] {
        let mut bad = config.clone();
        bad[keyboard_addr] = invalid;
        let rest = parse_boot_endpoints(&bad);
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].kind, HidDeviceKind::Mouse);
    }
    config[keyboard_addr + 3] = 0x08;
    assert_eq!(parse_boot_endpoints(&config).len(), 1);
    config[9] = 0;
    assert!(parse_boot_endpoints(&config).is_empty());
    let wheel = [
        0x05, 9, 0x75, 1, 0x95, 3, 0x81, 2, 0x75, 5, 0x95, 1, 0x81, 1,
        0x05, 1, 0x09, 0x30, 0x09, 0x31, 0x09, 0x38, 0x75, 8, 0x95, 3, 0x81, 6,
    ];
    assert!(wheel_layout(&wheel));
    assert!(!wheel_layout(&wheel[..wheel.len() - 1]));
    assert!(!wheel_layout(&[&[0x85, 1][..], &wheel].concat()));
    let report = [0xf9, 255, 2, 254, 0, 0, 0, 0];
    assert!(parse_hid_mouse_report(&report[..2]).is_none());
    for n in 3..=8 {
        let r = parse_hid_mouse_report(&report[..n]).unwrap();
        assert_eq!((r.buttons, r.dx, r.dy, r.wheel), (1, -1, 2, if n == 3 { 0 } else { -2 }));
    }
}

#[test]
fn realtek_variants_and_descriptors() {
    use rtl::*;
    let report = run_self_test();
    assert!(report.passed && report.checks_passed == 10, "{report:?}");
    for id in [0x8168, 0x8169, 0x8136, 0x8161, 0x8125, 0x8126] {
        assert!(bus::realtek_ids::realtek_gbe_pending_label(0x10ec, id).is_some());
        assert!(bus::realtek_ids::realtek_gbe_pending_label(0x8086, id).is_none());
        let map = R8169RegMap::for_variant(R8169Variant::from_device_id(id));
        assert_eq!(map.isr_32bit, matches!(id, 0x8125 | 0x8126));
    }
    assert!(RING_LEN >= 128);
    for i in 0..RING_LEN {
        let addr = 0x1_0000_0000 + (i * PKT_STRIDE) as u64;
        let desc = R8169Desc::pack_rx(addr, PKT_STRIDE as u16, i + 1 == RING_LEN);
        assert_eq!(desc.opts1 & DESC_EOR != 0, i == RING_LEN - 1);
        assert_eq!(desc.addr64(), addr);
    }
    let mut walk = bus::pcie_ids::BusWalk::new();
    walk.push(0, 1);
    walk.push(1, 1);
    assert_eq!([walk.pop(), walk.pop(), walk.pop()], [Some(0), Some(1), None]);
}

#[test]
fn madt_dense_indices_and_icr_width() {
    let (mut ids, mut count, mut x2) = ([0; 64], 0, false);
    for id in [0, 8, 47, 8] {
        apic::add_processor(&[0, 8, 0, id, 1, 0, 0, 0], &mut ids, &mut count, &mut x2);
    }
    assert!(!x2);
    for id in [47u32, 0x1234_5678, u32::MAX] {
        let mut rec = [9, 16, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
        rec[4..8].copy_from_slice(&id.to_le_bytes());
        apic::add_processor(&rec, &mut ids, &mut count, &mut x2);
        apic::add_processor(&rec[..12], &mut ids, &mut count, &mut x2);
    }
    apic::add_processor(&[0, 8, 0, 14, 0, 0, 0, 0], &mut ids, &mut count, &mut x2);
    assert!(x2);
    assert_eq!(&ids[..count as usize], &[0, 8, 47, 0x1234_5678]);
    for id in 50..180 {
        apic::add_processor(&[0, 8, 0, id, 1, 0, 0, 0], &mut ids, &mut count, &mut x2);
    }
    assert_eq!(count, 64);
    assert_eq!(apic::icr(ids[2], 0x4045, false), Some(0x2f00_0000_0000_4045));
    assert_eq!(apic::icr(ids[3], 0x4045, true), Some(0x1234_5678_0000_4045));
    assert_eq!(apic::icr(ids[3], 0x4045, false), None);
    assert_eq!(apic::icr(255, 0x4045, false), None);
    assert_eq!(apic::icr(u32::MAX, 0x4045, true), None);
}

#[test]
fn madt_rejects_partial_stream_and_routes_sparse_mask() {
    let mut bytes = vec![0, 8, 0, 9, 1, 0, 0, 0];
    bytes.extend([9, 16, 0, 0, 0x67, 0x45, 0x23, 0x81, 1, 0, 0, 0, 3, 0, 0, 0]);
    bytes.extend([0, 8, 9, 9, 1, 0, 0, 0, 0, 8, 9, 72, 1, 0, 0, 0]);
    let (mut ids, mut count, mut x2) = ([0; 64], 0, false);
    for rec in apic::madt_records(&bytes).unwrap() {
        apic::add_processor(rec, &mut ids, &mut count, &mut x2);
    }
    assert_eq!(&ids[..count as usize], &[9, 0x8123_4567, 72]);
    for tail in [&[0][..], &[0, 0], &[9, 1], &[9, 16, 3], &[0, 8, 1, 2, 1, 0, 0]] {
        assert!(apic::madt_records(&[&bytes[..], tail].concat()).is_none());
    }
    for n in 9..24 { assert!(apic::madt_records(&bytes[..n]).is_none()); }
    for (kind, min) in [(0, 8), (1, 12), (2, 10), (5, 12), (9, 16)] {
        for len in 2..min {
            let mut record = vec![0; usize::from(len)];
            record[..2].copy_from_slice(&[kind, len]);
            assert!(apic::madt_records(&[&bytes[..], &record].concat()).is_none());
        }
    }
    assert_eq!(apic::madt_records(&[0xfe, 2]).unwrap().count(), 1);
    ids[63] = 0xabcd;
    let mut sent = Vec::new();
    assert!(apic::send_mask((1 << 63) | 6, |i| {
        sent.push(apic::icr(ids[i], 0x4045, x2).unwrap() >> 32);
        true
    }));
    assert_eq!(sent, [0x8123_4567, 72, 0xabcd]);
    assert!(!apic::send_mask(2, |i| apic::icr(ids[i], 0x4045, false).is_some()));
    let mut polls = 0;
    assert!(!apic::wait_idle(|| 1 << 12, || { polls += 1; polls == 4 }));
    assert_eq!(polls, 4);
    assert!(apic::wait_idle(|| 0, || panic!()));
    assert!(!apic::wait_idle(|| u32::MAX, || false));
}

#[test]
fn xecp_bounds_aliases_and_stuck_firmware() {
    use usb::*;
    let windows = RegisterWindows([(64, 1104), (2048, 2112), (3072, 3136)]);
    assert!(windows.valid(4096));
    assert!(!windows.valid(3135));
    assert!(!RegisterWindows([(64, 1104), (1024, 1300), (3000, 3200)]).valid(4096));
    assert!(windows.extended(56, 8));
    assert!(!windows.extended(60, 8));
    assert!(!windows.extended(2048, 4));
    assert!(!windows.extended(usize::MAX, 4));
    assert_eq!(legacy_offset(7, 4096, |_| panic!()), Err(()));
    assert_eq!(legacy_offset(u16::MAX, 4096, |_| panic!()), Err(()));
    assert_eq!(legacy_offset(8, 40, |_| 0x101), Err(()));
    // next is relative and unsigned. A device repeating the same link
    // (including a putative negative offset) must never wrap the cursor.
    let mut reads = 0;
    assert_eq!(legacy_offset(8, usize::MAX, |off| {
        assert_eq!(off, 32 + reads * 1020);
        reads += 1;
        0xff02
    }), Err(()));
    assert_eq!(reads, 256);
    let mut waits = 0;
    assert!(!wait_owned(|| BIOS_OWNED | OS_OWNED | 1, || { waits += 1; waits == 8 }));
    assert_eq!(waits, 8);
    assert!(wait_owned(|| OS_OWNED | 1, || panic!()));
    assert!(!wait_owned(|| u32::MAX, || panic!()));
}

#[test]
fn hid_rejects_bad_tail_even_after_valid_endpoint() {
    use usb::*;
    let mut config = vec![9, 2, 25, 0, 1, 1, 0, 0x80, 10,
        9, 4, 1, 0, 1, 3, 1, 2, 0, 7, 5, 0x8f, 3, 8, 0, 1];
    assert_eq!(parse_boot_endpoints(&config)[0].dci, 31);
    for n in 0..config.len() {
        assert!(parse_boot_endpoints(&config[..n]).is_empty());
    }
    for tail in [&[1][..], &[0, 5], &[1, 4], &[8, 4, 0], &[2, 4], &[6, 5, 0, 0, 0, 0],
                 &[9, 0x21, 0, 0, 0, 2, 0, 0, 0]] {
        let mut malformed = [&config[..], tail].concat();
        malformed[2] = malformed.len() as u8;
        assert!(!valid_config(&malformed));
        assert!(parse_boot_endpoints(&malformed).is_empty());
    }
    config[18] = 0;
    assert!(!valid_config(&config));
    for n in 3..=8 {
        assert_eq!(report_bytes(8, 8 - n), Some(n as usize));
        let r = parse_hid_mouse_report(&[0xff, 128, 127, 128, 0, 0, 0, 0][..n as usize]).unwrap();
        assert_eq!((r.dx, r.dy, r.buttons), (-128, 127, 7));
    }
    assert_eq!(report_bytes(8, 9), None);
    assert_eq!(report_bytes(65, 0), None);
    assert_eq!(report_bytes(64, 0xffffff), None);
    assert!(parse_hid_mouse_report(&[0; 9]).is_none());
}

#[test]
fn rtl_dma_ownership_order_and_reset() {
    use rtl::*;
    use core::cell::RefCell;
    let size = RING_LEN * PKT_STRIDE;
    assert!(ring_aligned(0xffff_ff00));
    for low in 1..256 { assert!(!ring_aligned(0x1_0000_0000 + low)); }
    assert_eq!(packet_slot(0, size, RING_LEN), None);
    assert_eq!(packet_slot(u64::MAX, size, 0), None);
    assert_eq!(packet_slot(0, size - 1, RING_LEN - 1), None);
    for dev in [0x8168, 0x8125, 0x8126] {
        let regs = R8169RegMap::for_variant(R8169Variant::from_device_id(dev));
        for i in 0..RING_LEN {
            let (offset, phys) = packet_slot(0xffff_f800, size, i).unwrap();
            assert_eq!(offset, i * PKT_STRIDE);
            let tx = R8169Desc::pack_tx(phys, 1518, i == RING_LEN - 1);
            assert_eq!(tx.addr64(), phys);
            assert!(!cpu_owned(tx.opts1));
            assert!(cpu_owned(tx.opts1 & !DESC_OWN));
            assert_eq!(tx.opts1 & DESC_EOR != 0, i == RING_LEN - 1);
            let trace = RefCell::new(Vec::new());
            publish(tx, |field, val| trace.borrow_mut().push((field, val)),
                Some(|| trace.borrow_mut().push((regs.tx_poll, regs.tx_poll_npq as u32))));
            assert_eq!(trace.into_inner(), [(1, 0), (2, phys as u32), (3, (phys >> 32) as u32),
                (0, tx.opts1), if dev == 0x8168 { (0x38, 0x40) } else { (0x90, 1) }]);
        }
    }
    let ok = DESC_FS | DESC_LS | 1518;
    for bit in [19, 20, 21, 22, 31] { assert_eq!(payload_len(ok | (1 << bit), size), None); }
    assert_eq!(payload_len(ok, 1513), None);
    assert_eq!(payload_len(DESC_FS | DESC_LS | 2049, size), None);
    assert_eq!(engine_action(CMD_RE | CMD_TE, false, false), EngineAction::Running);
    assert_eq!(engine_action(CMD_RE, false, false), EngineAction::Reset);
    assert_eq!(engine_action(CMD_RST, true, false), EngineAction::Wait);
    assert_eq!(engine_action(CMD_RST, true, true), EngineAction::Offline);
    assert_eq!(engine_action(0, true, false), EngineAction::Restore);
    assert_eq!(engine_action(255, false, false), EngineAction::Offline);
}

#[test]
fn live_rejection_never_submits_a_write() {
    for dev in [Sata0, Nvme0n1, Usb0] {
        for args in ["", "x=fipsos.rw_internal=1", "fipsos.rw_internal=10", "fipsos.rw_internal=1"] {
            let mut calls = 0;
            let mut sector = [0xa5u8; 512];
            let result = submit_write(dev, allow_internal(args), || {
                calls += 1;
                sector.fill(0);
                Err("media failure")
            });
            if dev == Usb0 || args == "fipsos.rw_internal=1" {
                assert_eq!(calls, 1);
                assert_eq!(result, Err("media failure"));
            } else {
                assert_eq!(calls, 0);
                assert_eq!(sector, [0xa5; 512]);
                assert_eq!(result, Err("EROFS"));
            }
        }
    }
}
