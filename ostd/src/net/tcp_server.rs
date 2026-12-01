//! FipSOs Ring 0 Passive TCP Listener (`bind` / `listen` / `accept`) for Ring 3 & Kernel servers.
//! Supports concurrent multi-connection handshakes (`PENDING_SYNS` + `ACCEPTED_QUEUE`),
//! SYN retransmit deduplication, RST cleanup, and leak-free unbind teardown.

use alloc::collections::{BTreeMap, VecDeque};

use crate::sync::SpinLock;
use super::arp_ipv4::{
    build_tcp_frame, inspect_and_answer_arp, parse_tcp_frame, parse_tcp_segment, TcpParsedHeader,
};
use super::e1000::PKT_BUF_SIZE;
use super::tcp_client::{
    close as tcp_close, insert_accepted_connection, TCP_FLAG_ACK, TCP_FLAG_RST, TCP_FLAG_SYN,
};
use super::{current_ipv4, read_tsc, NET_STACK};

#[derive(Debug, Clone, Copy)]
struct ListenerState {
    port: u16,
    listening: bool,
}

#[derive(Debug, Clone, Copy)]
struct PendingSyn {
    local_mac: [u8; 6],
    client_mac: [u8; 6],
    snd_nxt: u32,
    rcv_nxt: u32,
    deadline: u64,
}

const MAX_PENDING_SYNS: usize = 32;
const MAX_ACCEPTED_PER_PORT: usize = 32;

static LISTENERS: SpinLock<BTreeMap<u64, ListenerState>> = SpinLock::new(BTreeMap::new());
static PENDING_SYNS: SpinLock<BTreeMap<(u16, [u8; 4], u16), PendingSyn>> =
    SpinLock::new(BTreeMap::new());
static ACCEPTED_QUEUE: SpinLock<BTreeMap<u16, VecDeque<u64>>> = SpinLock::new(BTreeMap::new());

/// Binds a socket ID to a local TCP `port`.
pub fn bind(socket_id: u64, port: u16) -> Result<(), i64> {
    if port == 0 {
        return Err(-22); // -EINVAL
    }
    let mut listeners = LISTENERS.lock();
    if listeners.values().any(|l| l.port == port) {
        return Err(-98); // -EADDRINUSE
    }
    listeners.insert(socket_id, ListenerState { port, listening: false });
    crate::early_println!("[ostd::net::tcp_server] bind(sock={}, port={})", socket_id, port);
    Ok(())
}

/// Removes a bound/listening socket from `LISTENERS` and reclaims pending/accepted slots for its port.
pub fn unbind(socket_id: u64) {
    let removed_port = LISTENERS.lock().remove(&socket_id).map(|st| st.port);
    let Some(port) = removed_port else {
        return;
    };
    PENDING_SYNS.lock().retain(|&(p, _, _), _| p != port);
    let queued = ACCEPTED_QUEUE.lock().remove(&port);
    if let Some(q) = queued {
        for sid in q {
            let _ = tcp_close(sid);
        }
    }
}

/// Marks a bound socket ID as passive listener.
pub fn listen(socket_id: u64) -> Result<(), i64> {
    let mut listeners = LISTENERS.lock();
    let st = listeners.get_mut(&socket_id).ok_or(-22i64)?;
    st.listening = true;
    crate::early_println!("[ostd::net::tcp_server] listen(sock={}, port={})", socket_id, st.port);
    Ok(())
}

/// Returns `true` if any active socket is listening on local TCP `port`.
pub fn is_listening_port(port: u16) -> bool {
    LISTENERS.try_lock().map_or(false, |l| l.values().any(|s| s.listening && s.port == port))
}

/// Returns `true` if `socket_id` is a bound/passive listener socket.
pub fn is_listener_socket(socket_id: u64) -> bool {
    LISTENERS.try_lock().map_or(false, |l| l.contains_key(&socket_id))
}

/// Non-blocking check returning `true` when listener `socket_id` has a pending client to `accept`.
pub fn is_listener_readable(socket_id: u64) -> bool {
    let Some(st) = LISTENERS.try_lock().and_then(|l| l.get(&socket_id).copied()) else {
        return false;
    };
    if !st.listening {
        return false;
    }
    if super::loopback::tcp_has_pending_accept(st.port) {
        return true;
    }
    let _ = super::rx_dispatch::drain_nic_frames(8);
    ACCEPTED_QUEUE
        .try_lock()
        .and_then(|q| q.get(&st.port).map(|v| !v.is_empty()))
        .unwrap_or(false)
}

/// Extracts `(src_mac, src_ip, src_port, parsed_hdr, payload)` for any TCP packet
/// addressed to `LOCAL_IPV4` and `expected_local_port`.
fn match_inbound_tcp<'a>(
    frame: &'a [u8],
    expected_local_port: u16,
) -> Option<([u8; 6], [u8; 4], u16, TcpParsedHeader, &'a [u8])> {
    let (src_ip, dst_ip, src_port, dst_port, parsed, payload) = parse_tcp_segment(frame)?;
    let local_ip = current_ipv4();
    if dst_ip != local_ip && dst_ip != [10, 0, 2, 15] {
        return None;
    }
    if dst_port != expected_local_port {
        return None;
    }
    let src_mac = [frame[6], frame[7], frame[8], frame[9], frame[10], frame[11]];
    Some((src_mac, src_ip, src_port, parsed, payload))
}

/// Processes an inbound TCP frame targeting any active passive listener port without blocking.
/// Handles parallel `SYN`, duplicate `SYN` retransmits, `RST` aborts, and handshake `ACK`s.
pub fn feed_listener_frame(frame: &[u8], local_mac: [u8; 6]) -> bool {
    let Some((src_ip, dst_ip, src_port, dst_port, hdr, payload)) = parse_tcp_segment(frame) else {
        return false;
    };
    let local_ip = current_ipv4();
    if dst_ip != local_ip && dst_ip != [10, 0, 2, 15] {
        return false;
    }
    if !is_listening_port(dst_port) {
        return false;
    }
    let src_mac = [frame[6], frame[7], frame[8], frame[9], frame[10], frame[11]];
    let peer = (dst_port, src_ip, src_port);

    if (hdr.flags & TCP_FLAG_RST) != 0 {
        if let Some(mut syns) = PENDING_SYNS.try_lock() {
            syns.remove(&peer);
        }
        return true;
    }

    if (hdr.flags & TCP_FLAG_SYN) != 0 && (hdr.flags & TCP_FLAG_ACK) == 0 {
        let rcv_nxt = hdr.seq_num.wrapping_add(1);
        let server_isn = {
            let Some(mut syns) = PENDING_SYNS.try_lock() else {
                return true;
            };
            syns.retain(|_, pending| !crate::time::tsc_expired(pending.deadline));
            if let Some(existing) = syns.get_mut(&peer) {
                if existing.rcv_nxt == rcv_nxt {
                    existing.deadline = crate::time::tsc_deadline_ms(5000);
                    existing.snd_nxt.wrapping_sub(1)
                } else {
                    let isn = ((read_tsc() as u32) ^ 0x5A3C_9E17 ^ ((src_port as u32) << 16))
                        .wrapping_add(1);
                    existing.local_mac = local_mac;
                    existing.client_mac = src_mac;
                    existing.snd_nxt = isn.wrapping_add(1);
                    existing.rcv_nxt = rcv_nxt;
                    existing.deadline = crate::time::tsc_deadline_ms(5000);
                    isn
                }
            } else {
                if syns.len() >= MAX_PENDING_SYNS {
                    return true;
                }
                let isn = ((read_tsc() as u32) ^ 0x5A3C_9E17 ^ ((src_port as u32) << 16))
                    .wrapping_add(1);
                syns.insert(
                    peer,
                    PendingSyn {
                        local_mac,
                        client_mac: src_mac,
                        snd_nxt: isn.wrapping_add(1),
                        rcv_nxt,
                        deadline: crate::time::tsc_deadline_ms(5000),
                    },
                );
                isn
            }
        };

        let mut synack = [0u8; 64];
        let synack_len = build_tcp_frame(
            local_mac,
            src_mac,
            dst_ip,
            src_ip,
            dst_port,
            src_port,
            server_isn,
            rcv_nxt,
            TCP_FLAG_SYN | TCP_FLAG_ACK,
            65535,
            &[],
            &mut synack,
        );
        if let Some(mut guard) = NET_STACK.try_lock() {
            let _ = guard.nic.transmit_frame(&synack[..synack_len]);
        }
        return true;
    }

    if (hdr.flags & TCP_FLAG_ACK) != 0 && (hdr.flags & TCP_FLAG_SYN) == 0 {
        let pending = PENDING_SYNS.try_lock().and_then(|mut syns| {
            let p = syns.get(&peer)?;
            if crate::time::tsc_expired(p.deadline) {
                syns.remove(&peer);
                None
            } else if hdr.ack_num == p.snd_nxt && hdr.seq_num == p.rcv_nxt {
                syns.remove(&peer)
            } else {
                None
            }
        });
        if let Some(p) = pending {
            let final_rcv = p.rcv_nxt.wrapping_add(payload.len() as u32);
            if let Ok(cli_sid) = insert_accepted_connection(
                dst_port,
                src_ip,
                src_port,
                p.local_mac,
                p.client_mac,
                p.snd_nxt,
                final_rcv,
                hdr.window,
                payload,
            ) {
                if !payload.is_empty() {
                    let mut ack_frame = [0u8; 64];
                    let ack_len = build_tcp_frame(
                        p.local_mac,
                        p.client_mac,
                        dst_ip,
                        src_ip,
                        dst_port,
                        src_port,
                        p.snd_nxt,
                        final_rcv,
                        TCP_FLAG_ACK,
                        65535u16.saturating_sub(payload.len().min(65535) as u16),
                        &[],
                        &mut ack_frame,
                    );
                    if let Some(mut guard) = NET_STACK.try_lock() {
                        let _ = guard.nic.transmit_frame(&ack_frame[..ack_len]);
                    }
                }
                let mut pushed = false;
                if let Some(mut qmap) = ACCEPTED_QUEUE.try_lock() {
                    let q = qmap.entry(dst_port).or_insert_with(VecDeque::new);
                    if q.len() < MAX_ACCEPTED_PER_PORT {
                        q.push_back(cli_sid);
                        pushed = true;
                    }
                }
                if !pushed {
                    let _ = tcp_close(cli_sid);
                }
            }
        }
        return true;
    }

    false
}

/// Non-blocking accept for background kernel-polled daemons (drains NIC and pops ready client).
pub fn try_accept_nonblocking(listener_sock_id: u64) -> Option<u64> {
    let port = {
        let listeners = LISTENERS.try_lock()?;
        let st = listeners.get(&listener_sock_id)?;
        if !st.listening {
            return None;
        }
        st.port
    };
    if let Some(loop_sid) = super::loopback::tcp_try_accept(port) {
        return Some(loop_sid);
    }
    let _ = super::rx_dispatch::drain_nic_frames(16);
    ACCEPTED_QUEUE
        .try_lock()
        .and_then(|mut qmap| qmap.get_mut(&port).and_then(|q| q.pop_front()))
}

/// Blocks until an inbound TCP client completes the 3-way handshake on `listener_sock_id`
/// (or arrives over `127.0.0.1` loopback), returning the newly accepted `client_sock_id`.
pub fn accept(listener_sock_id: u64) -> Result<u64, i64> {
    let port = {
        let listeners = LISTENERS.lock();
        let st = listeners.get(&listener_sock_id).ok_or(-22i64)?;
        if !st.listening {
            return Err(-22);
        }
        st.port
    };

    if let Some(loop_sid) = super::loopback::tcp_try_accept(port) {
        return Ok(loop_sid);
    }
    if let Some(ready) = ACCEPTED_QUEUE.lock().get_mut(&port).and_then(|q| q.pop_front()) {
        return Ok(ready);
    }

    let local_mac = NET_STACK.lock().nic.mac_address();
    let mut rx_buf = [0u8; PKT_BUF_SIZE];
    let accept_dl = crate::time::tsc_deadline_ms(3_000);

    // Phase 1: Drain NIC (allowing parallel handshakes via `feed_listener_frame`) or direct SYN.
    let (client_mac, client_ip, client_port, client_isn) = {
        let mut found = None;
        while !crate::time::tsc_expired(accept_dl) {
            if let Some(loop_sid) = super::loopback::tcp_try_accept(port) {
                return Ok(loop_sid);
            }
            if let Some(ready) = ACCEPTED_QUEUE.lock().get_mut(&port).and_then(|q| q.pop_front()) {
                return Ok(ready);
            }
            let nic_ep = super::e1000::irq_epoch();
            let maybe_frame = {
                let mut guard = NET_STACK.lock();
                guard.nic.receive_frame(&mut rx_buf)
            };
            if let Some(pkt_len) = maybe_frame {
                let frame = &rx_buf[..pkt_len];
                if super::rx_dispatch::parse_and_deliver_udp_frame(frame) {
                    continue;
                }
                {
                    let mut guard = NET_STACK.lock();
                    let _ = inspect_and_answer_arp(&mut guard.nic, frame, local_mac);
                }
                if super::tcp_client::feed_client_socket(frame) {
                    continue;
                }
                if let Some((src_mac, src_ip, src_port, hdr, _)) = match_inbound_tcp(frame, port) {
                    if (hdr.flags & TCP_FLAG_SYN) != 0 && (hdr.flags & TCP_FLAG_ACK) == 0 {
                        found = Some((src_mac, src_ip, src_port, hdr.seq_num));
                        break;
                    }
                }
            } else {
                crate::scheduler::on_sys_sched_yield(0, 0);
                let _ = super::rx_dispatch::wait_net_irq_brief(nic_ep, accept_dl);
            }
        }
        found.ok_or(-11i64)?
    };

    let server_isn: u32 = ((read_tsc() as u32) ^ 0x5A3C_9E17).wrapping_add(1);
    let rcv_nxt = client_isn.wrapping_add(1);

    // Phase 2: Transmit SYN+ACK
    let mut synack = [0u8; 64];
    let synack_len = build_tcp_frame(
        local_mac,
        client_mac,
        current_ipv4(),
        client_ip,
        port,
        client_port,
        server_isn,
        rcv_nxt,
        TCP_FLAG_SYN | TCP_FLAG_ACK,
        65535,
        &[],
        &mut synack,
    );
    {
        let mut guard = NET_STACK.lock();
        if !guard.nic.transmit_frame(&synack[..synack_len]) {
            return Err(-5);
        }
    }

    let snd_nxt = server_isn.wrapping_add(1);

    // Phase 3: Wait for final ACK
    let ack_dl = crate::time::tsc_deadline_ms(3_000);
    while !crate::time::tsc_expired(ack_dl) {
        let maybe_frame = {
            let mut guard = NET_STACK.lock();
            guard.nic.receive_frame(&mut rx_buf)
        };
        if let Some(pkt_len) = maybe_frame {
            let frame = &rx_buf[..pkt_len];
            if super::rx_dispatch::parse_and_deliver_udp_frame(frame) {
                continue;
            }
            {
                let mut guard = NET_STACK.lock();
                let _ = inspect_and_answer_arp(&mut guard.nic, frame, local_mac);
            }
            if let Some((hdr, payload)) =
                parse_tcp_frame(frame, current_ipv4(), client_ip, port, client_port)
            {
                if (hdr.flags & TCP_FLAG_ACK) != 0
                    && hdr.ack_num == snd_nxt
                    && hdr.seq_num == rcv_nxt
                {
                    let final_rcv = rcv_nxt.wrapping_add(payload.len() as u32);
                    return insert_accepted_connection(
                        port,
                        client_ip,
                        client_port,
                        local_mac,
                        client_mac,
                        snd_nxt,
                        final_rcv,
                        hdr.window,
                        payload,
                    );
                }
            }
        } else {
            core::hint::spin_loop();
        }
    }

    Err(-110) // -ETIMEDOUT
}
