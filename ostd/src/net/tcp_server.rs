//! TCP listener, `sin_addr`-aware binding, MSS/WScale handshake, and accept queue.

use alloc::collections::{btree_map::Entry, BTreeMap, VecDeque};

use super::arp_ipv4::{build_tcp_frame, build_tcp_frame_with_options, TcpSegment};
use super::tcp_client::{
    advertised_window, connected_on_port, generate_isn, insert_accepted_connection,
    next_ephemeral_port, socket_reset, TcpState, EPHEMERAL_END, EPHEMERAL_START, TCP_FLAG_ACK,
    TCP_FLAG_FIN, TCP_FLAG_RST, TCP_FLAG_SYN, TCP_REGISTRY,
};
use super::tcp_io::transmit_raw_frame;
use super::tcp_proto::{encode_syn_options, TCP_DEFAULT_MSS, TCP_LOCAL_MSS, TCP_LOCAL_WSCALE};
use super::current_ipv4;
use crate::sync::SpinLock;

type Peer = ([u8; 4], [u8; 4], u16); // local IP, remote IP, remote port
type BindKey = ([u8; 4], u16); // bound local IP, local port

struct ListenerState {
    socket_id: u64,
    bind_ip: [u8; 4],
    listening: bool,
    pending: BTreeMap<Peer, PendingSyn>,
    accepted: VecDeque<(u64, u64)>,
    accept_epoch: u64,
}

struct PendingSyn {
    snd_nxt: u32,
    rcv_nxt: u32,
    peer_mss: u16,
    snd_wscale: u8,
    rcv_wscale: u8,
    deadline: u64,
}

const MAX_PENDING_SYNS: usize = 32;
const MAX_ACCEPTED: usize = 32;
const HANDSHAKE_TIMEOUT_MS: u64 = 5_000;
const ACCEPT_TIMEOUT_MS: u64 = 10_000;

pub(super) static PORT_ASSIGNMENT: SpinLock<()> = SpinLock::new(());
static LISTENERS: SpinLock<BTreeMap<(u64, BindKey), ListenerState>> = SpinLock::new(BTreeMap::new());

fn ip_conflicts(a: [u8; 4], b: [u8; 4]) -> bool {
    a == [0; 4] || b == [0; 4] || a == b
}

fn valid_bind_ip(ip: [u8; 4]) -> bool {
    ip == [0; 4] || super::loopback::is_loopback_ip(ip) || ip == current_ipv4()
}

/// Binds `socket_id` to `local_ip:port` (`0.0.0.0` = all interfaces, `127.x.x.x` = loopback only).
pub fn bind_addr(socket_id: u64, local_ip: [u8; 4], req_port: u16) -> Result<(), i64> {
    bind_in_namespace(0, socket_id, local_ip, req_port)
}

pub fn bind_in_namespace(netns: u64, socket_id: u64, local_ip: [u8; 4], req_port: u16) -> Result<(), i64> {
    if !valid_bind_ip(local_ip) || (netns != 0 && local_ip != [0; 4] && local_ip[0] != 127) {
        return Err(-99); // -EADDRNOTAVAIL
    }
    let _ports = PORT_ASSIGNMENT.lock();
    let mut listeners = LISTENERS.lock();
    if listeners.values().any(|l| l.socket_id == socket_id) {
        return Err(-22); // -EINVAL: already bound
    }
    let port = if req_port == 0 {
        let mut chosen = None;
        let mut cand = next_ephemeral_port();
        for _ in EPHEMERAL_START..=EPHEMERAL_END {
            let busy = cand == super::remote_shell::REMOTE_CONSOLE_PORT
                || listeners.keys().any(|&(ns, (ip, p))| ns == netns && p == cand && ip_conflicts(ip, local_ip))
                || connected_on_port(cand);
            if !busy {
                chosen = Some(cand);
                break;
            }
            cand = next_ephemeral_port();
        }
        chosen.ok_or(-98i64)?
    } else {
        if req_port == super::remote_shell::REMOTE_CONSOLE_PORT
            || listeners.keys().any(|&(ns, (ip, p))| ns == netns && p == req_port && ip_conflicts(ip, local_ip))
            || connected_on_port(req_port)
        {
            return Err(-98); // -EADDRINUSE
        }
        req_port
    };

    listeners.insert(
        (netns, (local_ip, port)),
        ListenerState {
            socket_id,
            bind_ip: local_ip,
            listening: false,
            pending: BTreeMap::new(),
            accepted: VecDeque::new(),
            accept_epoch: 0,
        },
    );
    if let Some(conn) = TCP_REGISTRY.lock().get_mut(&socket_id) {
        conn.local_ip = local_ip;
        conn.local_port = port;
    }
    Ok(())
}

/// Backward-compatible wildcard (`0.0.0.0`) TCP bind.
pub fn bind(socket_id: u64, port: u16) -> Result<(), i64> {
    if port == 0 {
        return Err(-22);
    }
    bind_addr(socket_id, [0; 4], port)
}

pub fn unbind(socket_id: u64) {
    let removed = {
        let mut listeners = LISTENERS.lock();
        let Some(key) = listeners
            .iter()
            .find_map(|(&k, l)| (l.socket_id == socket_id).then_some(k))
        else {
            return;
        };
        let removed = listeners.remove(&key);
        super::loopback::tcp_close_pending(socket_id);
        removed
    };
    if let Some(listener) = removed {
        for (sid, _) in listener.accepted {
            super::tcp_client::close_transport(sid);
        }
    }
}

pub fn listen(socket_id: u64) -> Result<(), i64> {
    let mut listeners = LISTENERS.lock();
    let listener = listeners
        .values_mut()
        .find(|l| l.socket_id == socket_id)
        .ok_or(-22i64)?;
    listener.listening = true;
    Ok(())
}

pub(super) fn bound_address(id: u64) -> Option<BindKey> {
    LISTENERS.lock().iter().find_map(|(&key, l)| (l.socket_id == id).then_some(key.1))
}

pub(super) fn is_bound_port(port: u16) -> bool {
    LISTENERS.lock().keys().any(|&(ns, (_, p))| ns == 0 && p == port)
}

pub fn is_listening_for(dst_ip: [u8; 4], port: u16) -> bool {
    let listeners = LISTENERS.lock();
    listeners.iter().any(|(&(ns, (bind_ip, p)), l)| {
        ns == 0 && p == port
            && l.listening
            && (bind_ip == [0; 4] || bind_ip == dst_ip)
    })
}

pub fn is_listening_port(port: u16) -> bool {
    LISTENERS.lock().iter().any(|(&(ns, (_, p)), l)| ns == 0 && p == port && l.listening)
}

pub fn listener_port(socket_id: u64) -> Option<u16> {
    LISTENERS
        .lock()
        .iter()
        .find_map(|(&(_, (_, port)), l)| (l.socket_id == socket_id && l.listening).then_some(port))
}

pub fn is_listener_socket(socket_id: u64) -> bool {
    listener_port(socket_id).is_some()
}

pub(super) fn connect_loopback(socket_id: u64, dst_ip: [u8; 4], port: u16) -> Result<(), i64> {
    connect_local_in_namespace(0, socket_id, dst_ip, port)
}

/// Only local socket pairs are possible outside the host network stack.
pub fn connect_local_in_namespace(netns: u64, socket_id: u64, dst_ip: [u8; 4], port: u16) -> Result<(), i64> {
    if netns != 0 && !super::loopback::is_loopback_ip(dst_ip) { return Err(-101); }
    let mut listeners = LISTENERS.lock();
    let mut registry = TCP_REGISTRY.lock();
    let Some(conn) = registry.get(&socket_id) else {
        return Err(if super::loopback::is_loopback_socket(socket_id) {
            -106
        } else {
            -9
        });
    };
    match conn.state {
        TcpState::Established | TcpState::CloseWait => return Err(-106),
        TcpState::SynSent => return Err(-114),
        TcpState::Closed => {}
        _ => return Err(-106),
    }
    let src_ip = listeners.values().find(|l| l.socket_id == socket_id)
        .map(|l| l.bind_ip).filter(|ip| *ip != [0; 4])
        .unwrap_or(if super::loopback::is_loopback_ip(dst_ip) { [127, 0, 0, 1] } else { dst_ip });
    let Some(listener) = listeners.iter_mut().find_map(|(&(ns, (bind_ip, p)), l)| {
        (ns == netns && p == port
            && l.listening
            && (bind_ip == [0; 4] || bind_ip == dst_ip))
            .then_some(l)
    }) else {
        return Err(-111);
    };
    super::loopback::tcp_connect(socket_id, listener.socket_id, (src_ip, conn.local_port),
        (dst_ip, port), MAX_ACCEPTED, conn.rcv_timeout_ms)?;
    listener.accept_epoch = listener.accept_epoch.wrapping_add(1);
    registry.remove(&socket_id);
    drop(registry);
    drop(listeners);
    crate::scheduler::wake_io_waiters();
    Ok(())
}

pub fn listener_readiness_cached(socket_id: u64) -> (u32, [u64; 2]) {
    const POLLIN: u32 = 0x0001;
    let listeners = LISTENERS.lock();
    for l in listeners.values() {
        if l.socket_id == socket_id && l.listening {
            let ready = !l.accepted.is_empty() || super::loopback::tcp_has_pending_accept(socket_id);
            return (if ready { POLLIN } else { 0 }, [l.accept_epoch, 0]);
        }
    }
    (0, [0, 0])
}

pub fn listener_readiness(socket_id: u64) -> (u32, [u64; 2]) {
    let _ = super::rx_dispatch::drain_nic_frames(8);
    listener_readiness_cached(socket_id)
}

pub fn is_listener_readable(socket_id: u64) -> bool {
    listener_readiness(socket_id).0 != 0
}

pub(super) fn reap_listeners() {
    let Some(mut listeners) = LISTENERS.try_lock() else {
        return;
    };
    for listener in listeners.values_mut() {
        listener
            .pending
            .retain(|_, p| !crate::time::tsc_expired(p.deadline));
        listener.accepted.retain(|&(sid, deadline)| {
            if crate::time::tsc_expired(deadline) || socket_reset(sid) {
                super::tcp_client::close_transport(sid);
                false
            } else {
                true
            }
        });
    }
}

pub(super) fn clear_wire_backlog() {
    for listener in LISTENERS.lock().values_mut() {
        listener.pending.clear();
        for (sid, _) in listener.accepted.drain(..) {
            super::tcp_client::close_transport(sid);
        }
    }
}

pub(super) fn feed_listener_segment(
    segment: &TcpSegment<'_>,
    local_mac: [u8; 6],
    peer_mac: [u8; 6],
) {
    let local_ip = segment.dst_ip;
    if local_ip != current_ipv4() {
        return;
    }
    let port = segment.dst_port;
    let peer = (local_ip, segment.src_ip, segment.src_port);
    let hdr = &segment.header;
    let mut reply_pkt: Option<([u8; 128], usize)> = None;
    let mut accepted_feed = false;

    {
        let mut listeners = LISTENERS.lock();
        // Honor sin_addr: exact wire IP first, then wildcard 0.0.0.0; NEVER expose 127.x to LAN!
        let listener = if listeners
            .get(&(0, (local_ip, port)))
            .is_some_and(|l| l.listening)
        {
            listeners.get_mut(&(0, (local_ip, port)))
        } else {
            listeners
                .get_mut(&(0, ([0; 4], port)))
                .filter(|l| l.listening && l.bind_ip == [0; 4])
        };
        let Some(listener) = listener else {
            return;
        };

        if hdr.flags & TCP_FLAG_RST != 0 {
            if listener
                .pending
                .get(&peer)
                .is_some_and(|p| p.rcv_nxt == hdr.seq_num)
            {
                listener.pending.remove(&peer);
            }
            return;
        }
        if hdr.flags & (TCP_FLAG_SYN | TCP_FLAG_ACK | TCP_FLAG_FIN) == TCP_FLAG_SYN {
            let rcv_nxt = hdr.seq_num.wrapping_add(1);
            let has_room = listener.pending.len() < MAX_PENDING_SYNS;
            let peer_mss = hdr.options.mss.unwrap_or(TCP_DEFAULT_MSS);
            let (snd_ws, rcv_ws) = match hdr.options.window_scale {
                Some(ws) => (ws.min(14), TCP_LOCAL_WSCALE),
                None => (0, 0),
            };
            let new_syn = || {
                let isn = generate_isn(local_ip, port, segment.src_ip, segment.src_port)?;
                Some(PendingSyn {
                    snd_nxt: isn.wrapping_add(1),
                    rcv_nxt,
                    peer_mss,
                    snd_wscale: snd_ws,
                    rcv_wscale: rcv_ws,
                    deadline: crate::time::tsc_deadline_ms(HANDSHAKE_TIMEOUT_MS),
                })
            };
            let pending = match listener.pending.entry(peer) {
                Entry::Occupied(entry) => {
                    let pending = entry.into_mut();
                    if crate::time::tsc_expired(pending.deadline) {
                        let Some(syn) = new_syn() else { return };
                        *pending = syn;
                    }
                    pending
                }
                Entry::Vacant(entry) if has_room => {
                    let Some(syn) = new_syn() else { return };
                    entry.insert(syn)
                }
                Entry::Vacant(_) => return,
            };
            if pending.rcv_nxt == rcv_nxt {
                let mut opts = [0u8; 8];
                let ws_opt = (pending.rcv_wscale > 0).then_some(pending.rcv_wscale);
                let opt_len = encode_syn_options(TCP_LOCAL_MSS, ws_opt, &mut opts);
                let mut frame = [0u8; 128];
                let len = build_tcp_frame_with_options(
                    local_mac,
                    peer_mac,
                    segment.dst_ip,
                    segment.src_ip,
                    segment.dst_port,
                    segment.src_port,
                    pending.snd_nxt.wrapping_sub(1),
                    rcv_nxt,
                    TCP_FLAG_SYN | TCP_FLAG_ACK,
                    advertised_window(0),
                    &opts[..opt_len],
                    &[],
                    &mut frame,
                );
                reply_pkt = Some((frame, len));
            }
        } else if hdr.flags & (TCP_FLAG_ACK | TCP_FLAG_SYN) == TCP_FLAG_ACK {
            if let Some(pending) = listener.pending.get(&peer) {
                if !crate::time::tsc_expired(pending.deadline)
                    && hdr.seq_num == pending.rcv_nxt
                    && hdr.ack_num == pending.snd_nxt
                {
                    let pending = listener.pending.remove(&peer).unwrap();
                    if listener.accepted.len() >= MAX_ACCEPTED {
                        let mut frame = [0u8; 128];
                        let len = build_tcp_frame(
                            local_mac,
                            peer_mac,
                            segment.dst_ip,
                            segment.src_ip,
                            segment.dst_port,
                            segment.src_port,
                            hdr.ack_num,
                            0,
                            TCP_FLAG_RST,
                            0,
                            &[],
                            &mut frame,
                        );
                        reply_pkt = Some((frame, len));
                    } else if let Ok(sid) = insert_accepted_connection(
                        segment,
                        local_mac,
                        peer_mac,
                        pending.peer_mss,
                        pending.snd_wscale,
                        pending.rcv_wscale,
                    ) {
                        listener
                            .accepted
                            .push_back((sid, crate::time::tsc_deadline_ms(ACCEPT_TIMEOUT_MS)));
                        listener.accept_epoch = listener.accept_epoch.wrapping_add(1);
                        accepted_feed = true;
                    }
                }
            }
        }
    }

    if let Some((frame, len)) = reply_pkt {
        let _ = transmit_raw_frame(&frame[..len], None);
    }
    if accepted_feed {
        let _ = super::tcp_rx::feed_client_segment(segment);
        crate::scheduler::wake_io_waiters();
    }
}

fn take_accepted(socket_id: u64) -> Result<Option<u64>, i64> {
    let mut listeners = LISTENERS.lock();
    let (_, listener) = listeners
        .iter_mut()
        .find(|(_, l)| l.socket_id == socket_id && l.listening)
        .ok_or(-22i64)?;
    while let Some((sid, deadline)) = listener.accepted.pop_front() {
        if !crate::time::tsc_expired(deadline) && !socket_reset(sid) {
            return Ok(Some(sid));
        }
        super::tcp_client::close_transport(sid);
    }
    Ok(super::loopback::tcp_try_accept(socket_id))
}

pub fn try_accept_nonblocking(listener_sock_id: u64) -> Option<u64> {
    let _ = super::rx_dispatch::drain_nic_frames(16);
    take_accepted(listener_sock_id).ok().flatten()
}

pub fn accept_with_mode(listener_sock_id: u64, nonblock: bool) -> Result<u64, i64> {
    if nonblock {
        let _ = super::rx_dispatch::drain_nic_frames(16);
        return take_accepted(listener_sock_id)?.ok_or(-11); // -EAGAIN
    }
    let deadline = crate::time::tsc_deadline_ms(3_000);
    loop {
        let epoch = super::hal::irq_epoch();
        let _ = super::rx_dispatch::drain_nic_frames(16);
        if let Some(sid) = take_accepted(listener_sock_id)? {
            return Ok(sid);
        }
        if crate::scheduler::has_pending_caught_signal()
            || crate::scheduler::has_pending_fatal_signal()
        {
            return Err(-4); // -EINTR
        }
        if crate::time::tsc_expired(deadline) {
            return Err(-11);
        }
        let _ = super::rx_dispatch::wait_net_irq_brief(epoch, deadline);
    }
}

pub fn accept(listener_sock_id: u64) -> Result<u64, i64> {
    accept_with_mode(listener_sock_id, false)
}
