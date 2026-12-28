//! Unified Socket Dispatch & Poll Readiness Facade (`ostd::net::socket_api`).

use super::{
    current_gateway_ipv4, current_ipv4, loopback, rx_dispatch, tcp_client, tcp_server, udp,
};

pub fn shutdown_any_socket(sid: u64, read: bool, write: bool) -> Result<(), i64> {
    if udp::is_udp_socket(sid) {
        udp::shutdown(sid, read, write)
    } else {
        tcp_client::shutdown(sid, read, write)
    }
}

pub fn close_any_socket(sid: u64) -> Result<(), i64> {
    if udp::is_udp_socket(sid) {
        udp::close(sid)
    } else {
        tcp_client::close(sid)
    }
}

pub fn socket_read(sid: u64, dst: &mut [u8]) -> Result<usize, i64> {
    socket_recv(sid, dst, false)
}

pub fn socket_recv(sid: u64, dst: &mut [u8], nonblock: bool) -> Result<usize, i64> {
    if udp::is_udp_socket(sid) {
        udp::recvfrom(sid, dst, nonblock).map(|(n, _, _)| n)
    } else {
        tcp_client::recv_with_mode(sid, dst, nonblock)
    }
}

pub fn socket_peek(sid: u64, dst: &mut [u8], nonblock: bool) -> Result<usize, i64> {
    if udp::is_udp_socket(sid) {
        udp::peek_from(sid, dst, nonblock).map(|(n, _, _)| n)
    } else {
        tcp_client::peek_with_mode(sid, dst, nonblock)
    }
}

pub fn socket_write(sid: u64, src: &[u8]) -> Result<usize, i64> {
    socket_send(sid, src, false)
}

pub fn socket_send(sid: u64, src: &[u8], nonblock: bool) -> Result<usize, i64> {
    if udp::is_udp_socket(sid) {
        udp::sendto(sid, src, None)
    } else {
        tcp_client::send_with_mode(sid, src, nonblock)
    }
}

pub fn socket_local_addr(sid: u64) -> ([u8; 4], u16) {
    if udp::is_udp_socket(sid) {
        return udp::local_addr(sid).unwrap_or((current_ipv4(), 0));
    }
    tcp_client::socket_addrs(sid)
        .map(|(l, _)| l)
        .unwrap_or((current_ipv4(), 49152))
}

pub fn socket_peer_addr(sid: u64) -> ([u8; 4], u16) {
    socket_connected_peer(sid).unwrap_or((current_gateway_ipv4(), 8080))
}

/// Returns the connected peer IPv4 endpoint, or `None` if unconnected.
pub fn socket_connected_peer(sid: u64) -> Option<([u8; 4], u16)> {
    if udp::is_udp_socket(sid) {
        udp::peer_addr(sid)
    } else {
        tcp_client::connected_peer(sid)
    }
}

/// Batches NIC RX ring draining and TCP timer/SynSent/window maintenance once per `poll`/`epoll`.
pub fn poll_io_batch() {
    let _ = rx_dispatch::drain_nic_frames(64);
    tcp_client::service_tcp_timers();
}

/// Returns `(POLL_MASK, [rx_epoch, tx_epoch])` without re-draining NIC or scanning all TCP timers.
/// Callers scanning multiple sockets MUST invoke `poll_io_batch()` once before looping.
pub fn socket_poll_readiness_cached(sid: u64) -> (u32, [u64; 2]) {
    if udp::is_udp_socket(sid) {
        return udp::poll_readiness_cached(sid);
    }
    if loopback::is_loopback_socket(sid) {
        return loopback::tcp_poll_readiness(sid);
    }
    if tcp_server::is_listener_socket(sid) {
        return tcp_server::listener_readiness_cached(sid);
    }
    tcp_client::poll_readiness_cached(sid)
}

/// Returns unified Linux readiness bitmask without re-draining NIC/timers per socket.
pub fn socket_poll_events_cached(sid: u64) -> u32 {
    socket_poll_readiness_cached(sid).0
}

/// Returns `(POLL_MASK, [rx_epoch, tx_epoch])` for `epoll`/`EPOLLET`, `poll`, and `select`.
pub fn socket_poll_readiness(sid: u64) -> (u32, [u64; 2]) {
    poll_io_batch();
    socket_poll_readiness_cached(sid)
}

/// Returns unified Linux `POLLIN`/`POLLOUT`/`POLLERR`/`POLLHUP` readiness bitmask for socket `sid`.
pub fn socket_poll_events(sid: u64) -> u32 {
    socket_poll_readiness(sid).0
}

pub fn socket_set_rcv_timeout_ms(sid: u64, ms: u64) {
    if udp::is_udp_socket(sid) {
        udp::set_rcv_timeout_ms(sid, ms);
    } else {
        tcp_client::set_rcv_timeout_ms(sid, ms);
    }
}

pub fn socket_take_error(sid: u64) -> i32 {
    if udp::is_udp_socket(sid) {
        udp::take_error(sid)
    } else if loopback::is_loopback_socket(sid) {
        loopback::tcp_take_error(sid)
    } else {
        tcp_client::take_last_error(sid)
    }
}

pub fn socket_type(sid: u64) -> i32 {
    if udp::is_udp_socket(sid) { 2 } else { 1 }
}

pub fn socket_poll_readable(sid: u64) -> bool {
    (socket_poll_events(sid) & 0x0001) != 0
}
