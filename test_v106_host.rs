#![forbid(unsafe_code)]

extern crate alloc;

#[path = "ostd/src/storage/policy.rs"]
pub mod policy;
#[path = "linux_abi/src/fat32/paths.rs"]
mod paths;
#[path = "ostd/src/bus/usb/descriptors.rs"]
pub mod usb;
#[path = "ostd/src/arch/x86_64/apic_ids.rs"]
mod apic;
#[path = "ostd/src/bus"]
pub mod bus {
    pub mod pcie_ids;
    pub mod realtek_ids;
}
#[path = "ostd/src/net/r8169_regs.rs"]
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
    for source in [include_str!("linux_abi/src/fat32/format.rs"),
                   include_str!("linux_abi/src/fat32/volumes.rs"),
                   include_str!("linux_abi/src/vfs/mount_storage.rs")] {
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
