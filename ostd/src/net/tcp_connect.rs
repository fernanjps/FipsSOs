//! Blocking and Non-Blocking (`O_NONBLOCK` / `-EINPROGRESS`) TCP Three-Way Handshake Engine.

use super::arp_ipv4::build_tcp_frame_with_options;
use super::tcp_client::{
    generate_isn, next_ephemeral_port, service_tcp_timers, TcpConnection, TcpState,
    EPHEMERAL_END, EPHEMERAL_START, TCP_FLAG_SYN, TCP_REGISTRY,
};
use super::tcp_io::Advertisement;
use super::tcp_proto::{encode_syn_options, TCP_LOCAL_MSS, TCP_LOCAL_WSCALE};

pub(super) fn build_syn_frame(conn: &TcpConnection, out: &mut [u8; 128]) -> usize {
    let mut opts = [0u8; 8];
    let opt_len = encode_syn_options(TCP_LOCAL_MSS, Some(TCP_LOCAL_WSCALE), &mut opts);
    build_tcp_frame_with_options(
        conn.local_mac,
        conn.remote_mac,
        conn.local_ip,
        conn.remote_ip,
        conn.local_port,
        conn.remote_port,
        conn.syn_isn,
        0,
        TCP_FLAG_SYN,
        65_535,
        &opts[..opt_len],
        &[],
        out,
    )
}

/// Advances any in-progress non-blocking `SynSent` handshake (NIC RX drain, SYN retransmit, timeout).
pub(super) fn advance_syn_sent(socket_id: u64) {
    let _ = super::rx_dispatch::drain_nic_frames(16);
    let mut syn_pkt = None;
    let mut timed_out = false;
    {
        let mut registry = TCP_REGISTRY.lock();
        let Some(conn) = registry.get_mut(&socket_id) else {
            return;
        };
        if conn.state != TcpState::SynSent {
            return;
        }
        if conn.syn_deadline_tsc != 0 && crate::time::tsc_expired(conn.syn_deadline_tsc) {
            conn.reset(110); // ETIMEDOUT
            timed_out = true;
        } else if conn.syn_next_tx_tsc != 0 && crate::time::tsc_expired(conn.syn_next_tx_tsc) {
            let mut frame = [0u8; 128];
            let len = build_syn_frame(conn, &mut frame);
            syn_pkt = Some((frame, len, Advertisement::new(conn)));
            conn.syn_next_tx_tsc = crate::time::tsc_deadline_ms(1_000);
        }
    }
    if let Some((frame, len, window)) = syn_pkt {
        window.send(&frame[..len]);
    }
    if timed_out {
        crate::scheduler::wake_io_waiters();
    }
}

fn check_connect_state(socket_id: u64) -> Result<(), i64> {
    let state = TCP_REGISTRY.lock().get(&socket_id).map(|conn| conn.state);
    match state {
        Some(
            TcpState::Established
            | TcpState::CloseWait
            | TcpState::FinWait1
            | TcpState::FinWait2,
        ) => Err(-106), // -EISCONN
        Some(TcpState::SynSent) => Err(-114), // -EALREADY
        Some(TcpState::Closed | TcpState::TimeWait | TcpState::Closing | TcpState::LastAck) => {
            Ok(())
        }
        None if super::loopback::is_loopback_socket(socket_id) => Err(-106),
        None => Err(-9),
    }
}

/// Executes a blocking or non-blocking (`O_NONBLOCK` -> `-EINPROGRESS`) TCP connect.
pub fn connect_with_mode(
    socket_id: u64,
    remote_ip: [u8; 4],
    remote_port: u16,
    nonblock: bool,
) -> Result<(), i64> {
    if super::loopback::is_loopback_ip(remote_ip)
        || (remote_ip == super::current_ipv4()
            && super::tcp_server::is_listening_for(remote_ip, remote_port))
    {
        return super::tcp_server::connect_loopback(socket_id, remote_ip, remote_port);
    }

    check_connect_state(socket_id)?;
    let route = super::rx_dispatch::resolve_route(remote_ip).ok_or(-113i64)?;
    let (local_ip, src_mac, dst_mac) = (route.src_ip, route.src_mac, route.dst_mac);
    let total_dl = crate::time::tsc_deadline_ms(15_000);
    let next_syn = crate::time::tsc_deadline_ms(1_000);

    let mut syn_frame = [0u8; 128];
    let (local_port, isn, syn_len, window) = {
        let _ports = super::tcp_server::PORT_ASSIGNMENT.lock();
        let candidate = TCP_REGISTRY.lock().get(&socket_id).map(|conn| conn.local_port);
        let mut candidate = match candidate {
            Some(port) => port,
            None => return check_connect_state(socket_id),
        };
        let bound = super::tcp_server::bound_address(socket_id);
        if bound.is_some_and(|(ip, _)| ip != [0; 4] && ip != local_ip) {
            return Err(-99);
        }
        let mut assigned = None;
        for _ in EPHEMERAL_START..=EPHEMERAL_END {
            if bound.is_some() || !super::tcp_server::is_bound_port(candidate) {
                let mut registry = TCP_REGISTRY.lock();
                if !registry.values().any(|c| {
                    c.socket_id != socket_id
                        && c.state != TcpState::Closed
                        && c.local_port == candidate
                }) {
                    if super::config_epoch() != route.epoch {
                        return Err(-102);
                    }
                    let Some(conn) = registry.get_mut(&socket_id) else {
                        drop(registry);
                        return Err(if super::loopback::is_loopback_socket(socket_id) {
                            -106
                        } else {
                            -9
                        });
                    };
                    if conn.state == TcpState::SynSent {
                        return Err(-114);
                    }
                    if conn.state != TcpState::Closed {
                        return Err(-106);
                    }
                    let isn = generate_isn(local_ip, candidate, remote_ip, remote_port).ok_or(-11i64)?;
                    conn.local_port = candidate;
                    conn.local_ip = local_ip;
                    conn.remote_ip = remote_ip;
                    conn.remote_port = remote_port;
                    conn.local_mac = src_mac;
                    conn.remote_mac = dst_mac;
                    conn.syn_isn = isn;
                    conn.syn_deadline_tsc = total_dl;
                    conn.syn_next_tx_tsc = next_syn;
                    conn.snd_nxt = isn.wrapping_add(1);
                    conn.snd_una = isn;
                    conn.state = TcpState::SynSent;
                    conn.read_shutdown = false;
                    conn.write_shutdown = false;
                    conn.rst_received = false;
                    conn.is_eof = false;
                    conn.last_error = 0;
                    conn.ooo.clear();
                    conn.tx.clear();
                    let flen = build_syn_frame(conn, &mut syn_frame);
                    assigned = Some((candidate, isn, flen, Advertisement::new(conn)));
                    break;
                }
            }
            if bound.is_some() { return Err(-98); }
            candidate = next_ephemeral_port();
        }
        assigned.ok_or(-99i64)? // -EADDRNOTAVAIL
    };

    window.send(&syn_frame[..syn_len]);

    // Nonblocking browsers open many connections. Leave the UART off
    // that hot path, even though the registry and NIC locks are released.
    if nonblock {
        return Err(-115); // -EINPROGRESS
    }

    crate::early_println!(
        "[ostd::net::tcp] Handshake TCP (sync): {}.{}.{}.{}:{} -> {}.{}.{}.{}:{} (ISN={:#x})",
        local_ip[0], local_ip[1], local_ip[2], local_ip[3], local_port,
        remote_ip[0], remote_ip[1], remote_ip[2], remote_ip[3], remote_port,
        isn
    );

    while !crate::time::tsc_expired(total_dl) {
        let nic_ep = super::hal::irq_epoch();
        advance_syn_sent(socket_id);
        service_tcp_timers();

        let st = TCP_REGISTRY
            .lock()
            .get(&socket_id)
            .map(|c| (c.state, c.rst_received, c.snd_nxt, c.rcv_nxt, c.last_error));
        match st {
            Some((TcpState::Established, _, snd_nxt, rcv_nxt, _)) => {
                crate::early_println!(
                    "[ostd::net::tcp] Three-Way Handshake completado: ESTABLISHED (Seq={:#x}, Ack={:#x})",
                    snd_nxt, rcv_nxt
                );
                return Ok(());
            }
            Some((_, true, _, _, error)) => {
                return Err(-i64::from(if error == 0 { 104 } else { error }));
            }
            None => return Err(-9),
            _ => {}
        }
        let _ = super::rx_dispatch::wait_net_irq_brief(nic_ep, total_dl);
    }

    if let Some(conn) = TCP_REGISTRY.lock().get_mut(&socket_id) {
        conn.reset(110); // ETIMEDOUT
    }
    crate::early_println!("[ostd::net::tcp] Timeout esperando SYN-ACK del servidor!");
    Err(-110)
}
