//! TCP listener, bounded handshake state, and accept queue for each listening port.

use alloc::collections::{btree_map::Entry, BTreeMap, VecDeque};

use super::arp_ipv4::{build_tcp_frame, TcpSegment};
use super::tcp_client::{
    advertised_window, connected_on_port, insert_accepted_connection, socket_reset, TCP_FLAG_ACK,
    TCP_FLAG_FIN, TCP_FLAG_RST, TCP_FLAG_SYN,
};
use super::{current_ipv4, read_tsc, NET_STACK};
use crate::sync::SpinLock;

type Peer = ([u8; 4], [u8; 4], u16); // local IP, remote IP, remote port

struct ListenerState {
    socket_id: u64,
    listening: bool,
    pending: BTreeMap<Peer, PendingSyn>,
    accepted: VecDeque<(u64, u64)>,
}

struct PendingSyn {
    snd_nxt: u32,
    rcv_nxt: u32,
    deadline: u64,
}

const MAX_PENDING_SYNS: usize = 32;
const MAX_ACCEPTED: usize = 32;
const HANDSHAKE_TIMEOUT_MS: u64 = 5_000;
const ACCEPT_TIMEOUT_MS: u64 = 10_000;

// The listener, handshakes and queued children share one lifetime and one lock.
pub(super) static PORT_ASSIGNMENT: SpinLock<()> = SpinLock::new(());
static LISTENERS: SpinLock<BTreeMap<u16, ListenerState>> = SpinLock::new(BTreeMap::new());

pub fn bind(socket_id: u64, port: u16) -> Result<(), i64> {
    if port == 0 {
        return Err(-22);
    }
    let _ports = PORT_ASSIGNMENT.lock();
    let mut listeners = LISTENERS.lock();
    if port == super::remote_shell::REMOTE_CONSOLE_PORT
        || listeners.contains_key(&port)
        || connected_on_port(port)
        || listeners
            .values()
            .any(|listener| listener.socket_id == socket_id)
    {
        return Err(-98);
    }
    listeners.insert(
        port,
        ListenerState {
            socket_id,
            listening: false,
            pending: BTreeMap::new(),
            accepted: VecDeque::new(),
        },
    );
    Ok(())
}

pub fn unbind(socket_id: u64) {
    let removed = {
        let mut listeners = LISTENERS.lock();
        let Some(port) = listeners
            .iter()
            .find_map(|(&port, l)| (l.socket_id == socket_id).then_some(port))
        else {
            return;
        };
        let removed = listeners.remove(&port);
        super::loopback::tcp_close_pending(port);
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

pub(super) fn is_bound_port(port: u16) -> bool {
    LISTENERS.lock().contains_key(&port)
}

pub fn is_listening_port(port: u16) -> bool {
    LISTENERS.lock().get(&port).is_some_and(|l| l.listening)
}

pub fn listener_port(socket_id: u64) -> Option<u16> {
    LISTENERS
        .lock()
        .iter()
        .find_map(|(&port, l)| (l.socket_id == socket_id && l.listening).then_some(port))
}

pub fn is_listener_socket(socket_id: u64) -> bool {
    LISTENERS.lock().values().any(|l| l.socket_id == socket_id)
}

pub(super) fn connect_loopback(socket_id: u64, port: u16) -> Result<(), i64> {
    use super::tcp_client::{TcpState, TCP_REGISTRY};

    let listeners = LISTENERS.lock();
    let mut registry = TCP_REGISTRY.lock();
    let Some(conn) = registry.get(&socket_id) else {
        return Err(if super::loopback::is_loopback_socket(socket_id) { -106 } else { -9 });
    };
    match conn.state {
        TcpState::Established | TcpState::CloseWait => return Err(-106),
        TcpState::SynSent => return Err(-114),
        TcpState::Closed => {}
    }
    if !listeners.get(&port).is_some_and(|l| l.listening) {
        return Err(-111);
    }
    super::loopback::tcp_connect(socket_id, conn.local_port, port, MAX_ACCEPTED)?;
    registry.remove(&socket_id);
    Ok(())
}

pub fn is_listener_readable(socket_id: u64) -> bool {
    let _ = super::rx_dispatch::drain_nic_frames(8);
    LISTENERS.lock().iter().any(|(&port, l)| {
        l.socket_id == socket_id
            && l.listening
            && (!l.accepted.is_empty() || super::loopback::tcp_has_pending_accept(port))
    })
}

/// Reap passive handshakes and unclaimed sockets even when no new SYNs arrive.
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

/// Purges handshakes and unclaimed wire sockets while retaining listening ports.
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
    let mut listeners = LISTENERS.lock();
    let Some(listener) = listeners.get_mut(&port).filter(|l| l.listening) else {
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
        let new_syn = || {
            let isn = (read_tsc() as u32) ^ 0x5A3C_9E17 ^ (u32::from(segment.src_port) << 16);
            PendingSyn {
                snd_nxt: isn.wrapping_add(1),
                rcv_nxt,
                deadline: crate::time::tsc_deadline_ms(HANDSHAKE_TIMEOUT_MS),
            }
        };
        let pending = match listener.pending.entry(peer) {
            Entry::Occupied(entry) => {
                let pending = entry.into_mut();
                if crate::time::tsc_expired(pending.deadline) {
                    *pending = new_syn();
                }
                pending
            }
            Entry::Vacant(entry) if has_room => entry.insert(new_syn()),
            Entry::Vacant(_) => return,
        };
        if pending.rcv_nxt == rcv_nxt {
            send_reply(
                segment,
                local_mac,
                peer_mac,
                pending.snd_nxt.wrapping_sub(1),
                rcv_nxt,
                TCP_FLAG_SYN | TCP_FLAG_ACK,
                advertised_window(0),
            );
        }
        return;
    }

    if hdr.flags & (TCP_FLAG_ACK | TCP_FLAG_SYN) != TCP_FLAG_ACK {
        return;
    }
    let Some(pending) = listener.pending.get(&peer) else {
        return;
    };
    if crate::time::tsc_expired(pending.deadline)
        || hdr.seq_num != pending.rcv_nxt
        || hdr.ack_num != pending.snd_nxt
    {
        return;
    }
    listener.pending.remove(&peer);
    if listener.accepted.len() >= MAX_ACCEPTED {
        send_reply(
            segment,
            local_mac,
            peer_mac,
            hdr.ack_num,
            0,
            TCP_FLAG_RST,
            0,
        );
        return;
    }
    if let Ok(sid) = insert_accepted_connection(segment, local_mac, peer_mac) {
        listener
            .accepted
            .push_back((sid, crate::time::tsc_deadline_ms(ACCEPT_TIMEOUT_MS)));
        // The final ACK can also carry the first bytes (or FIN) of the stream.
        let _ = super::tcp_rx::feed_client_segment(segment);
    }
}

fn send_reply(
    segment: &TcpSegment<'_>,
    local_mac: [u8; 6],
    peer_mac: [u8; 6],
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
) {
    let mut frame = [0u8; 64];
    let len = build_tcp_frame(
        local_mac,
        peer_mac,
        segment.dst_ip,
        segment.src_ip,
        segment.dst_port,
        segment.src_port,
        seq,
        ack,
        flags,
        window,
        &[],
        &mut frame,
    );
    let _ = NET_STACK.lock().nic.transmit_frame(&frame[..len]);
}

fn take_accepted(socket_id: u64) -> Result<Option<u64>, i64> {
    let mut listeners = LISTENERS.lock();
    let (&port, listener) = listeners
        .iter_mut()
        .find(|(_, l)| l.socket_id == socket_id && l.listening)
        .ok_or(-22i64)?;
    while let Some((sid, deadline)) = listener.accepted.pop_front() {
        if !crate::time::tsc_expired(deadline) && !socket_reset(sid) {
            return Ok(Some(sid));
        }
        super::tcp_client::close_transport(sid);
    }
    Ok(super::loopback::tcp_try_accept(port))
}

pub fn try_accept_nonblocking(listener_sock_id: u64) -> Option<u64> {
    take_accepted(listener_sock_id).ok().flatten()
}

pub fn accept(listener_sock_id: u64) -> Result<u64, i64> {
    let deadline = crate::time::tsc_deadline_ms(3_000);
    loop {
        let epoch = super::hal::irq_epoch();
        let _ = super::rx_dispatch::drain_nic_frames(16);
        if let Some(sid) = take_accepted(listener_sock_id)? {
            return Ok(sid);
        }
        if crate::time::tsc_expired(deadline) {
            return Err(-11);
        }
        let _ = super::rx_dispatch::wait_net_irq_brief(epoch, deadline);
    }
}
