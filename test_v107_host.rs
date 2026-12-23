#![forbid(unsafe_code)]

extern crate alloc;
#[path = "ostd/src/bus/usb/descriptors.rs"]
pub mod descriptors;
#[path = "ostd/src/bus/usb/net_wire.rs"]
pub mod wire;
#[path = "ostd/src/bus/intel_hda_path.rs"]
mod audio;
#[path = "ostd/src/arch/x86_64/acpi_tables/aml.rs"]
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
        (b"\x08_S5_\x12\x10\x02\x0c\x05\0\0\0\x0e\x03\0\0\0\0\0\0\0", (5,3)),
    ] {
        assert_eq!(aml::parse_s5(bytes), Some(pair));
        for n in 0..bytes.len() { assert!(aml::parse_s5(&bytes[..n]).is_none()); }
    }
    assert_eq!(aml::parse_s5(b"\x08_S5_\x12\x04\x04\0\0"), None);
    let mut f = [0;129];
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
