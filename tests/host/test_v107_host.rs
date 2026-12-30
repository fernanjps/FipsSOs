#![forbid(unsafe_code)]

extern crate alloc;
#[path = "../../ostd/src/bus/usb/descriptors.rs"]
pub mod descriptors;
#[path = "../../ostd/src/bus/usb/net_wire.rs"]
pub mod wire;
#[path = "../../ostd/src/bus/intel_hda_path.rs"]
mod audio;
#[path = "../../ostd/src/arch/x86_64/acpi_tables/aml.rs"]
mod aml;

#[test]
fn cdc_association_alt_and_mac() {
    let mut d = vec![
        9,2,0,0,2,7,0,128,50,
        9,4,2,0,0,2,6,0,0,
        5,0x24,6,2,5,
        13,0x24,15,9,0,0,0,0,0xea,5,0,0,0,
        9,4,5,0,0,10,0,0,0,
        9,4,5,1,2,10,0,0,0,
        7,5,0x81,2,0,2,0, 7,5,2,2,0,2,0,
    ];
    d[2] = d.len() as u8;
    for i in 0..d.len() { assert!(wire::parse(&d[..i]).is_none()); }
    let f = wire::parse(&d).unwrap();
    assert_eq!(f.protocol, wire::Protocol::Ecm(9));
    assert_eq!((f.config, f.control, f.data, f.alt), (7,2,5,1));
    assert_eq!((f.rx, f.tx), ((129,512), (2,512)));
    let mut string = vec![26,3];
    for c in b"02aAbB012345" { string.extend([*c,0]); }
    assert_eq!(wire::mac_string(&string), Some([2,170,187,1,35,69]));
    string[2] = b'G';
    assert_eq!(wire::mac_string(&string), None);
    for (idx, v) in [(22,3), (26,0), (56,128), (63,129), (57,3)] {
        let mut bad = d.clone();
        bad[idx] = v;
        assert!(wire::parse(&bad).is_none(), "{idx}");
    }
    for bad in [&[2, 0x24][..], &[3, 0x24, 6], &[4, 0x24, 1, 0], &[3, 0x24, 15]] {
        let mut short = d.clone();
        short.splice(18..18, bad.iter().copied());
        short[2] = short.len() as u8;
        assert!(wire::parse(&short).is_none());
    }
    d.drain(23..36);
    d[2] = d.len() as u8;
    for class in [[2,2,255], [224,1,3]] {
        d[14..17].copy_from_slice(&class);
        assert_eq!(wire::parse(&d).unwrap().protocol, wire::Protocol::Rndis);
    }
}

fn words(v: &[u32]) -> Vec<u8> { v.iter().flat_map(|n| n.to_le_bytes()).collect() }

#[test]
fn rndis_control_uses_request_id_length_status_and_oid() {
    use wire::*;
    let mut b = [0;32];
    assert_eq!(request(INIT,1,&mut b).unwrap(), words(&[2,24,1,1,0,4096]));
    assert_eq!(request(QUERY,2,&mut b).unwrap(), words(&[4,28,2,0x01010102,0,0,0]));
    assert_eq!(request(SET,3,&mut b).unwrap(), words(&[5,32,3,0x1010e,4,20,0,13]));
    let mut mac = words(&[0x80000004,30,2,0,6,16]);
    mac.extend([2,1,2,3,4,5]);
    assert_eq!(completion(QUERY,2,&mac), Some(Some([2,1,2,3,4,5])));
    for (id, op, good) in [
        (1,INIT,words(&[0x80000002,52,1,0,1,0,1,0,1,1580,0,0,0])),
        (2,QUERY,mac.clone()), (3,SET,words(&[0x80000005,16,3,0])),
    ] {
        assert!(completion(op,id,&good).is_some());
        for end in 0..good.len() { assert!(completion(op,id,&good[..end]).is_none()); }
        for i in [0,4,8,12] {
            let mut bad = good.clone();
            bad[i] ^= 128;
            assert!(completion(op,id,&bad).is_none());
        }
    }
    for offset in [0u32,15,17,u32::MAX] {
        mac[20..24].copy_from_slice(&offset.to_le_bytes());
        assert!(completion(QUERY,2,&mac).is_none());
    }
}

#[test]
fn rndis_packet_and_aggregate() {
    let data = [42; 1514];
    let mut msg = wire::packet_header(data.len()).unwrap().to_vec();
    msg.extend(data);
    for n in 0..msg.len() { assert!(wire::packet(&msg[..n]).is_none()); }
    for i in [0,4,8,12,16,40] {
        let mut bad = msg.clone();
        bad[i..i+4].fill(255);
        assert!(wire::packet(&bad).is_none());
    }
    let batch = [msg.as_slice(), msg.as_slice()].concat();
    let (frame, rest) = wire::packet(&batch).unwrap();
    assert_eq!(frame, data);
    assert_eq!(rest, msg);
    assert!(wire::packet_header(1515).is_none());
}

#[test]
fn realtek_analog_pin_selector_mixer_dac() {
    use audio::Widget;
    let mut nodes = [Widget::default(); 5];
    for (w, (nid, kind)) in nodes.iter_mut().zip([(2,0), (12,2), (13,3), (20,4), (21,4)]) {
        w.nid = nid;
        w.wtype = kind;
        w.wcaps = 0x10e;
        w.pcaps = 0x10018;
    }
    nodes[1].inputs[..2].copy_from_slice(&[13,2]);
    nodes[2].inputs[2] = 12;
    nodes[3].cfg_def = 1 << 20;
    nodes[3].inputs[0] = 13;
    nodes[4].cfg_def = 2 << 20;
    nodes[4].inputs[0] = 2;
    let mut sent = Vec::new();
    let result = audio::route(&nodes, 1, 17, |nid, verb| {
        sent.push((nid, verb));
        Some(0x100e)
    });
    assert_eq!(result, Some((2,20)));
    for n in [20,13,12,2] {
        assert!(sent.contains(&(n,0x70500)) && sent.contains(&(n,0x3b00e)));
    }
    assert!(sent.contains(&(13,0x70102)) && sent.contains(&(13,0x3720e)));
    assert!(sent.contains(&(12,0x3710e)) && !sent.contains(&(12,0x70101)));
    assert!(sent.contains(&(20,0x70c02)) && sent.contains(&(21,0x70c02)));
    nodes[1].inputs[1] = 0;
    assert_eq!(audio::route(&nodes, 1, 17, |_,_| Some(0)), Some((2,21)));
    assert_eq!(audio::route(&nodes[..4], 1, 17, |_,_| panic!()), None);
}

#[test]
fn s5_firmware_packages_and_reset_gas() {
    for (bytes, pair) in [
        (&b"\x08_S5_\x12\x06\x04\0\0\0\0"[..], (0,0)),
        (b"\x08\\_S5_\x12\x08\x04\x0a\x05\x0a\x06\0\0", (5,6)),
        (b"\x08_S5_\x12\x07\x04\x0a\x05\0\0\0", (5,0)), // HP, BytePrefix and three ZeroOps
        (b"\x08_S5_\x12\x10\x02\x0c\x05\0\0\0\x0e\x03\0\0\0\0\0\0\0", (5,3)),
    ] {
        assert_eq!(aml::parse_s5(bytes), Some(pair));
        for n in 0..bytes.len() { assert!(aml::parse_s5(&bytes[..n]).is_none()); }
    }
    assert_eq!(aml::parse_s5(b"\x08_S5_\x12\x04\x04\0\0"), None);
    let mut f = [0;129];
    f[8] = 2;
    f[113] = 4;
    f[116..121].copy_from_slice(&[1,8,0,1,0xf9]);
    f[121] = 12;
    f[128] = 6;
    assert_eq!(aml::reset_register(&f), Some((1,0xcf9,6)));
    for n in 0..129 { assert!(aml::reset_register(&f[..n]).is_none()); }
    for (i,v) in [(113,0),(116,2),(117,16),(118,1),(119,2),(122,1)] {
        let mut bad = f;
        bad[i] = v;
        assert!(aml::reset_register(&bad).is_none());
    }
    f[116] = 0;
    f[120..128].copy_from_slice(&0xfed00000u64.to_le_bytes());
    assert_eq!(aml::reset_register(&f), Some((0,0xfed00000,6)));
}

#[path = "../../linux_abi/src/syscall/unix_cmsg.rs"]
pub mod unix_cmsg;

#[test]
fn mac_utf16_and_langid_boundaries() {
    assert_eq!(wire::language(&[4, 3, 9, 4]), Some(0x409));
    for d in [&[][..], &[3, 3, 1], &[5, 3, 1, 1, 0], &[4, 3, 0, 0], &[4, 3, 1, 1, 1, 1]] {
        assert_eq!(wire::language(d), None);
    }
    for digits in ["000000000000", "010000000000", "FFFFFFFFFFFF", "02:000000000", "02000000000g"] {
        let mut d = vec![26, 3];
        d.extend(digits.encode_utf16().flat_map(u16::to_le_bytes));
        assert_eq!(wire::mac_string(&d), None);
    }
    let mut d = vec![26, 3];
    d.extend("020000000001".encode_utf16().flat_map(u16::to_le_bytes));
    for i in 0..d.len() { assert_eq!(wire::mac_string(&d[..i]), None); }
    for i in (3..26).step_by(2) {
        d[i] = 1;
        assert_eq!(wire::mac_string(&d), None);
        d[i] = 0;
    }
}

#[test]
fn rndis_atomic_batch_and_response_limits() {
    let mut msg = wire::packet_header(64).unwrap().to_vec();
    msg.extend([0x55; 64]);
    let mut batch = msg.repeat(2);
    assert!(wire::valid_batch(&batch));
    batch.push(0);
    assert!(wire::valid_batch(&batch));
    batch.push(0);
    assert!(!wire::valid_batch(&batch));
    for n in 1..msg.len() {
        assert!(!wire::valid_batch(&batch[..msg.len() + n]));
    }
    for (pos, val) in [(0, 7), (4, 0), (4, u32::MAX), (8, u32::MAX - 7),
                       (8, 32), (8, 40), (12, u32::MAX), (12, 13)] {
        let mut broken = msg.repeat(2);
        let off = msg.len() + pos;
        broken[off..off + 4].copy_from_slice(&val.to_le_bytes());
        assert!(!wire::valid_batch(&broken));
    }
    let mut set = words(&[0x80000005, 16, 3, 0]);
    set.push(0);
    let mut huge = words(&[0x80000002, 1025, 1, 0, 1, 0, 1, 0, 1, 1558, 0, 0, 0]);
    huge.resize(1025, 0);
    assert!(wire::completion(wire::INIT, 1, &huge).is_none());
    for bad in [&[][..], &[0], &set, &huge] {
        assert!(wire::completion(wire::SET, 3, bad).is_none());
    }
}

fn sdt(signature: &[u8; 4], revision: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 36];
    bytes.extend(payload);
    bytes[..4].copy_from_slice(signature);
    let len = bytes.len() as u32;
    bytes[4..8].copy_from_slice(&len.to_le_bytes());
    bytes[8] = revision;
    bytes[9] = bytes.iter().fold(0u8, |s, b| s.wrapping_sub(*b));
    bytes
}

#[test]
fn dsdt_checksum_lengths_multibyte_and_truncation() {
    for (op, expected) in [
        (&b"\x08\\_S5_\x12\x45\x00\x02\x00\x01"[..], (0, 1)),
        (b"\x08_S5_\x12\x87\x00\x00\x02\x0a\x07\x01", (7, 1)),
        (b"\x08_S5_\x12\xc7\x00\x00\x00\x02\x01\x00", (1, 0)),
    ] {
        let mut table = sdt(b"DSDT", 2, op);
        assert!(aml::valid_sdt(&table, b"DSDT"));
        assert_eq!(aml::parse_s5(&table[36..]), Some(expected));
        for n in 0..table.len() {
            assert!(!aml::valid_sdt(&table[..n], b"DSDT"));
            if n >= 36 { assert_eq!(aml::parse_s5(&table[36..n]), None); }
        }
        table[9] ^= 1;
        assert!(!aml::valid_sdt(&table, b"DSDT"));
        table[9] ^= 1;
        table.push(0);
        assert!(!aml::valid_sdt(&table, b"DSDT"));
    }
    for lead in [0, 1, 0x40, 0x51, 0x80, 0xcf, 0xff] {
        let mut bad = b"\x08\\_S5_\x12\x45\x00\x02\x00\x01".to_vec();
        bad[7] = lead;
        assert_eq!(aml::parse_s5(&bad), None);
    }
}

#[test]
fn fadt_v1_ignores_padded_extensions_and_pci_config_never_means_io() {
    let mut f = sdt(b"FACP", 1, &[0; 184]);
    f[40] = 42;
    f[140] = 84;
    f[64] = 32;
    f[68] = 34;
    f[113] = 4;
    f[116..122].copy_from_slice(&[1, 8, 0, 1, 249, 12]);
    f[128] = 6;
    f[172..177].copy_from_slice(&[1, 16, 0, 2, 64]);
    f[184..189].copy_from_slice(&[1, 16, 0, 2, 66]);
    // Plausible but unrelated PM2 and timer GAS must never be selected.
    f[196..201].copy_from_slice(&[1, 16, 0, 2, 80]);
    f[208..213].copy_from_slice(&[1, 16, 0, 2, 82]);
    let ports = |b: &[u8]| (aml::pm1_port(b, false), aml::pm1_port(b, true));
    for revision in [1, 2, 3, 6] {
        f = sdt(b"FACP", revision, &f[36..]);
        assert!(aml::valid_sdt(&f, b"FACP"));
        let modern = revision >= 2;
        assert_eq!(ports(&f), if modern { (64, 66) } else { (32, 34) });
        assert_eq!(aml::dsdt_addresses(&f), [if modern { 84 } else { 0 }, 42]);
        assert_eq!(aml::reset_register(&f), modern.then_some((1, 0xcf9, 6)));
    }
    assert_eq!(ports(&f[..195]), (64, 34));
    assert_eq!(ports(&f[..183]), (32, 34));
    assert_eq!(aml::dsdt_addresses(&f[..147]), [0, 42]);
    f[116] = 2;
    assert_eq!(aml::reset_register(&f), None);
    f[176..178].fill(255);
    f[188..190].fill(255);
    assert_eq!(ports(&f), (32, 34));
}

#[test]
fn hda_indices_holes_and_truncated_ranges() {
    let list = audio::connections(3, |_| Some(0x078502)).unwrap();
    assert_eq!(&list[..5], &[2, 3, 4, 5, 7]);
    assert_eq!(&audio::connections(0x82, |_| Some(0x80050002)).unwrap()[..4], &[2, 3, 4, 5]);
    for (len, word) in [(3, 0x030002), (1, 0x82), (2, 0x8102), (2, 0x9201), (0x81, 256)] {
        assert!(audio::connections(len, |_| Some(word)).is_none());
    }
    assert!(audio::connections(17, |_| panic!()).is_none());
    assert!(audio::connections(5, |i| (i == 0).then_some(0x05040302)).is_none());
}

#[test]
fn hda_long_path_cycles_and_unavailable_pins() {
    let mut g = [audio::Widget::default(); audio::LIMIT];
    for (i, w) in g.iter_mut().enumerate() {
        w.nid = (i + 1) as u8;
        w.wtype = if i == 0 { 0 } else { 3 };
        w.inputs[15] = i as u8;
        w.inputs[0] = w.nid;
    }
    let last = g.len() - 1;
    g[last].wtype = 4;
    g[last].pcaps = 16;
    let mut verbs = 0;
    assert_eq!(audio::route(&g, 1, 17, |_, _| { verbs += 1; Some(0) }), Some((1, 128)));
    assert!(verbs <= g.len() * 3);
    assert!(audio::route(&g, 1, 17, |_, _| None).is_none());
    g[last].cfg_def = 1 << 30;
    assert!(audio::route(&g, 1, 17, |_, _| panic!()).is_none());
    g[last].cfg_def = 0;
    g[1].inputs[15] = 3;
    assert!(audio::route(&g, 1, 17, |_, _| panic!()).is_none());
    assert!(audio::route(&g.repeat(2), 1, 17, |_, _| panic!()).is_none());
}

#[test]
fn scm_rights_ctrunc_eof_and_rollback_release_each_copy_once() {
    use unix_cmsg::*;
    for cap in 0..=32 {
        for failure in [false, true] {
            let mut owners = [0; 3];
            let mut discarded = Vec::new();
            let mut calls = 0;
            let result = with_recvmsg_rights(&[0, 1, 2], 1, cap, |fds, len, flags| {
                calls += 1;
                let fits = (cap as usize).saturating_sub(16) / 4;
                assert_eq!(fds.len(), fits.min(3));
                assert_eq!(flags, if fits < 3 { MSG_CTRUNC } else { 0 });
                assert!(len <= cap as usize);
                if failure { return Err(-14); }
                if calls == 1 && !fds.is_empty() { return Err(-11); }
                for &id in fds { owners[id as usize] += 1; }
                Ok(())
            }, |ids| discarded.extend_from_slice(ids));
            assert_eq!(result.is_err(), failure);
            for id in discarded { owners[id as usize] += 1; }
            assert_eq!(owners, [1; 3]);
        }
    }
    with_recvmsg_rights(&[], 1, 128, |ids, n, flags| {
        assert!(ids.is_empty() && n == 0 && flags == 0);
        Ok(())
    }, |ids| assert!(ids.is_empty())).unwrap();
    assert_eq!(with_recvmsg_rights(&[0; 65], 1, 300, |_, _, _| panic!(),
        |discarded| assert_eq!(discarded.len(), 65)), Err(-22));
}

#[path = "../../ostd/src/bus/usb/xhci_transfer.rs"]
mod transfer;

#[test]
fn ep0_residual_and_bulk_stall_retirement() {
    let mut n = None;
    assert!(!transfer::short_data(&mut n, 1024, 0xffffff));
    assert!(transfer::short_data(&mut n, 1024, 1024));
    assert_eq!(n, Some(0));
    assert!(!transfer::short_data(&mut n, 1024, 1));
    assert_eq!(n, Some(0));
    let mut bulk = transfer::BulkProgress::default();
    assert!(!bulk.expired(u64::MAX));
    bulk.arm_tx(2000);
    for _ in 0..3 { assert!(bulk.complete(true, true)); }
    assert!(!bulk.expired(1999));
    assert!(bulk.expired(2000));
    assert!(bulk.complete(false, true));
    assert!(!bulk.expired(u64::MAX));
    assert!(!bulk.complete(true, true));
    assert!(bulk.complete(true, false));
    assert!(bulk.complete(true, true));
    bulk.arm_tx(4000);
    assert!(bulk.complete(false, false));
    assert!(!bulk.expired(4000));
}
