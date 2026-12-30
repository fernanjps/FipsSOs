#![forbid(unsafe_code)]

//! Host harness for the production DHCP encoder and parser.
#[path = "../../ostd/src/net/dhcp/packet.rs"]
mod packet;

#[derive(Clone, Copy, PartialEq, Debug)]
enum NetMode { Dhcp }

#[derive(Clone, Copy, PartialEq, Debug)]
struct NetConfig {
    ip: [u8; 4],
    netmask: [u8; 4],
    gateway: [u8; 4],
    dns: [u8; 4],
    dns2: [u8; 4],
    dhcp_server: [u8; 4],
    lease_secs: u32,
    mode: NetMode,
}

#[derive(Clone, Copy)]
enum Selection {
    Offer,
    Ack(NetConfig),
    Renew(NetConfig, bool),
}

const MAC: [u8; 6] = [2, 1, 2, 3, 4, 5];
const CFG: NetConfig = NetConfig {
    ip: [10, 0, 2, 15],
    netmask: [255, 255, 255, 0],
    gateway: [10, 0, 2, 2],
    dns: [10, 0, 2, 3],
    dns2: [10, 0, 2, 4],
    dhcp_server: [10, 0, 2, 2],
    lease_secs: 300,
    mode: NetMode::Dhcp,
};

#[test]
fn renew_keeps_address_and_rebind_changes_server() {
    let t1 = Selection::Renew(CFG, false);
    let t2 = Selection::Renew(CFG, true);
    for (state, flag) in [(t1, 0), (t2, 128)] {
        let req = packet::request(7, MAC, 0, state);
        assert_eq!(req[10], flag);
        assert_eq!(&req[12..16], &CFG.ip);
        assert_eq!(&req[240..244], &[53, 1, 3, 55]);
    }
    let mut ack = packet::request(7, MAC, 0, Selection::Offer);
    ack[0] = 2;
    ack[16..20].copy_from_slice(&CFG.ip);
    ack[240..256].copy_from_slice(&[53, 1, 5, 54, 4, 10, 0, 2, 2, 51, 4, 0, 0, 1, 44, 255]);
    let parse = |buf: &[u8], state| packet::parse_reply(buf, CFG.ip, 7, MAC, state);
    let renewed = parse(&ack, t1).unwrap();
    assert!(renewed.kind == packet::ReplyKind::Ack);
    assert_eq!(renewed.config, CFG);
    assert!(parse(&ack, Selection::Ack(CFG)).is_some());
    assert!(packet::parse_reply(&ack, CFG.ip, 8, MAC, t1).is_none());
    for len in (0..249).chain(250..255) {
        assert!(parse(&ack[..len], t1).is_none());
    }
    ack[248] = 9;
    assert!(parse(&ack, t1).is_none());
    assert_eq!(parse(&ack, t2).unwrap().config.dhcp_server, [10, 0, 2, 9]);
    ack[19] += 1;
    assert!(parse(&ack, t2).is_none());
}
