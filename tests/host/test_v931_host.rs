#![forbid(unsafe_code)]

#[path = "../../ostd/src/net/ipv4.rs"]
mod ipv4;

use ipv4::next_hop;

#[test]
fn routes_with_the_configured_mask() {
    let ip = [192, 168, 88, 135];
    let mask = [255, 255, 255, 128];
    let gw = [192, 168, 88, 129];
    for (dst, expected) in [
        ([192, 168, 88, 200], [192, 168, 88, 200]),
        ([192, 168, 88, 2], gw),
        ([203, 0, 113, 10], gw),
        ([192, 168, 88, 255], [192, 168, 88, 255]),
        ([255; 4], [255; 4]),
        ([192, 168, 88, 128], [0; 4]),
        ([224, 0, 0, 1], [0; 4]),
        ([127, 0, 0, 1], [0; 4]),
        ([0; 4], [0; 4]),
    ] {
        assert_eq!(next_hop(ip, mask, gw, dst), expected, "{dst:?}");
    }
}

#[test]
fn retains_local_routes_without_a_gateway_and_rejects_off_link_gateways() {
    let ip = [192, 168, 88, 135];
    let mask = [255, 255, 255, 128];
    for gw in [[0; 4], [192, 168, 89, 1], ip, [192, 168, 88, 255]] {
        assert_eq!(next_hop(ip, mask, gw, [203, 0, 113, 10]), [0; 4]);
        assert_eq!(next_hop(ip, mask, gw, [192, 168, 88, 200]), [192, 168, 88, 200]);
    }
    assert_eq!(next_hop(ip, [255, 0, 255, 0], [0; 4], [192, 168, 88, 200]), [0; 4]);
    let peer = [192, 0, 2, 1];
    assert_eq!(next_hop([192, 0, 2, 0], [255, 255, 255, 254], [0; 4], peer), peer);
    assert!(!ipv4::is_broadcast([192, 0, 2, 0], [255, 255, 255, 254], peer));
}
