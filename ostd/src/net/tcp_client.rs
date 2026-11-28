//! FipSOs Ring 0 TCP State Machine & Outbound Socket Transport (ostd::net::tcp_client).
//! RFC 793 Three-Way Handshake, RFC 1071 Pseudo-Header Checksum, PSH/ACK Stream
//! Transmission & Orderly FIN/ACK Teardown over Intel e1000e PCIe Bus Master DMA.

use alloc::collections::{BTreeMap, VecDeque};
use core::sync::atomic::{AtomicU16, AtomicU64, Ordering};

use crate::sync::SpinLock;
use super::arp_ipv4::{build_tcp_frame, inspect_and_answer_arp, parse_tcp_frame};
use super::e1000::PKT_BUF_SIZE;
use super::{read_tsc, NET_STACK};

pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_PSH: u8 = 0x08;
pub const TCP_FLAG_ACK: u8 = 0x10;
pub const TCP_FLAG_URG: u8 = 0x20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    SynSent,
    Established,
    CloseWait,
}

pub struct TcpConnection {
    pub socket_id: u64,
    pub state: TcpState,
    pub local_ip: [u8; 4],
    pub local_port: u16,
    pub remote_ip: [u8; 4],
    pub remote_port: u16,
    pub local_mac: [u8; 6],
    pub remote_mac: [u8; 6],
    pub snd_nxt: u32,
    pub rcv_nxt: u32,
    pub rx_buffer: VecDeque<u8>,
    pub is_eof: bool,
    read_shutdown: bool,
    write_shutdown: bool,
}

static TCP_REGISTRY: SpinLock<BTreeMap<u64, TcpConnection>> = SpinLock::new(BTreeMap::new());
static NEXT_SOCKET_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_EPHEMERAL_PORT: AtomicU16 = AtomicU16::new(49152);


#[inline]
pub fn alloc_socket_id() -> u64 {
    NEXT_SOCKET_ID.fetch_add(1, Ordering::SeqCst)
}

pub fn create_socket() -> Result<u64, i64> {
    let sock_id = alloc_socket_id();
    let mut local_port = NEXT_EPHEMERAL_PORT.fetch_add(1, Ordering::SeqCst);
    if local_port >= 65000 {
        NEXT_EPHEMERAL_PORT.store(49152, Ordering::SeqCst);
        local_port = 49152;
    }

    let local_ip = super::current_ipv4();
    let conn = TcpConnection {
        socket_id: sock_id,
        state: TcpState::Closed,
        local_ip,
        local_port,
        remote_ip: [0; 4],
        remote_port: 0,
        local_mac: [0; 6],
        remote_mac: [0; 6],
        snd_nxt: 0,
        rcv_nxt: 0,
        rx_buffer: VecDeque::with_capacity(8192),
        is_eof: false,
        read_shutdown: false,
        write_shutdown: false,
    };

    TCP_REGISTRY.lock().insert(sock_id, conn);
    crate::early_println!("[ostd::net::tcp] Socket creado: ID={} (Puerto local efimero={})", sock_id, local_port);
    Ok(sock_id)
}

/// Registers an already-established inbound TCP connection (accepted by `tcp_server`) in `TCP_REGISTRY`.
pub fn insert_accepted_connection(
    local_port: u16,
    remote_ip: [u8; 4],
    remote_port: u16,
    local_mac: [u8; 6],
    remote_mac: [u8; 6],
    snd_nxt: u32,
    rcv_nxt: u32,
    initial_rx: &[u8],
) -> u64 {
    let sock_id = alloc_socket_id();
    let mut rx_buffer = VecDeque::with_capacity(8192);
    rx_buffer.extend(initial_rx.iter().copied());
    let conn = TcpConnection {
        socket_id: sock_id,
        state: TcpState::Established,
        local_ip: super::current_ipv4(),
        local_port,
        remote_ip,
        remote_port,
        local_mac,
        remote_mac,
        snd_nxt,
        rcv_nxt,
        rx_buffer,
        is_eof: false,
        read_shutdown: false,
        write_shutdown: false,
    };
    TCP_REGISTRY.lock().insert(sock_id, conn);
    sock_id
}

/// Executes the RFC 793 Three-Way Handshake (SYN -> SYN-ACK -> ACK) or fast in-kernel loopback.
pub fn connect(socket_id: u64, remote_ip: [u8; 4], remote_port: u16) -> Result<(), i64> {
    if super::loopback::is_loopback_ip(remote_ip)
        || (remote_ip == super::current_ipv4() && super::tcp_server::is_listening_port(remote_port))
    {
        let local_port = TCP_REGISTRY
            .lock()
            .get(&socket_id)
            .map(|c| c.local_port)
            .ok_or(-9i64)?;
        super::loopback::tcp_connect(socket_id, local_port, remote_port)?;
        TCP_REGISTRY.lock().remove(&socket_id);
        return Ok(());
    }

    let local_ip = super::current_ipv4();
    let (_, src_mac, dst_mac) = super::rx_dispatch::resolve_gateway_mac();

    let (local_port, isn) = {
        let mut registry = TCP_REGISTRY.lock();
        let conn = registry.get_mut(&socket_id).ok_or(-9i64)?; // -EBADF
        conn.local_ip = local_ip;
        conn.remote_ip = remote_ip;
        conn.remote_port = remote_port;
        conn.local_mac = src_mac;
        conn.remote_mac = dst_mac;

        let isn: u32 = ((read_tsc() as u32) ^ 0x5F19_5001) & 0x7FFF_FFFF;
        conn.snd_nxt = isn;
        (conn.local_port, isn)
    };

    crate::early_println!(
        "[ostd::net::tcp] Iniciando Three-Way Handshake TCP: {}.{}.{}.{}:{} -> {}.{}.{}.{}:{} (ISN={:#x})",
        local_ip[0], local_ip[1], local_ip[2], local_ip[3],
        local_port,
        remote_ip[0], remote_ip[1], remote_ip[2], remote_ip[3],
        remote_port,
        isn
    );

    // 1. Transmit TCP SYN
    let mut syn_frame = [0u8; 128];
    let syn_len = build_tcp_frame(
        src_mac,
        dst_mac,
        local_ip,
        remote_ip,
        local_port,
        remote_port,
        isn,
        0,
        TCP_FLAG_SYN,
        16384,
        &[],
        &mut syn_frame,
    );

    {
        let mut guard = NET_STACK.lock();
        let _ = guard.nic.transmit_frame(&syn_frame[..syn_len]);
    }

    {
        let mut registry = TCP_REGISTRY.lock();
        if let Some(conn) = registry.get_mut(&socket_id) {
            conn.snd_nxt = conn.snd_nxt.wrapping_add(1);
            conn.state = TcpState::SynSent;
        }
    }

    // 2. Poll RxDesc ring for TCP SYN-ACK
    let mut synack_received = false;
    let mut server_seq: u32 = 0;
    let mut rx_buf = [0u8; PKT_BUF_SIZE];

    let syn_dl = crate::time::tsc_deadline_ms(300);
    while !crate::time::tsc_expired(syn_dl) {
        let nic_ep = super::e1000::irq_epoch();
        let maybe_frame = {
            let mut guard = NET_STACK.lock();
            guard.nic.receive_frame(&mut rx_buf)
        };

        if let Some(pkt_len) = maybe_frame {
            let frame = &rx_buf[..pkt_len];
            {
                let mut guard = NET_STACK.lock();
                let _ = inspect_and_answer_arp(&mut guard.nic, frame, src_mac);
            }

            if let Some((tcp_hdr, _payload)) = parse_tcp_frame(
                frame,
                local_ip,
                remote_ip,
                local_port,
                remote_port,
            ) {
                if (tcp_hdr.flags & TCP_FLAG_RST) != 0 {
                    let mut registry = TCP_REGISTRY.lock();
                    if let Some(conn) = registry.get_mut(&socket_id) {
                        conn.state = TcpState::Closed;
                    }
                    crate::early_println!("[ostd::net::tcp] Conexion rechazada con RST por el servidor!");
                    return Err(-111); // -ECONNREFUSED
                }

                if (tcp_hdr.flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == (TCP_FLAG_SYN | TCP_FLAG_ACK) {
                    server_seq = tcp_hdr.seq_num;
                    synack_received = true;
                    break;
                }
            }
        } else {
            let _ = super::rx_dispatch::wait_net_irq_brief(nic_ep, syn_dl);
        }
    }

    if !synack_received {
        let mut registry = TCP_REGISTRY.lock();
        if let Some(conn) = registry.get_mut(&socket_id) {
            conn.state = TcpState::Closed;
        }
        crate::early_println!("[ostd::net::tcp] Timeout esperando SYN-ACK del servidor!");
        return Err(-110); // -ETIMEDOUT
    }

    // 3. Send TCP ACK to complete 3-way handshake and enter ESTABLISHED state
    let (snd_nxt, rcv_nxt) = {
        let mut registry = TCP_REGISTRY.lock();
        let conn = registry.get_mut(&socket_id).ok_or(-9i64)?;
        conn.rcv_nxt = server_seq.wrapping_add(1);
        conn.state = TcpState::Established;
        (conn.snd_nxt, conn.rcv_nxt)
    };

    let mut ack_frame = [0u8; 64];
    let ack_len = build_tcp_frame(
        src_mac,
        dst_mac,
        local_ip,
        remote_ip,
        local_port,
        remote_port,
        snd_nxt,
        rcv_nxt,
        TCP_FLAG_ACK,
        16384,
        &[],
        &mut ack_frame,
    );

    {
        let mut guard = NET_STACK.lock();
        let _ = guard.nic.transmit_frame(&ack_frame[..ack_len]);
    }

    crate::early_println!(
        "[ostd::net::tcp] Three-Way Handshake completado exitosamente: Estado ESTABLISHED (Seq={:#x}, Ack={:#x})",
        snd_nxt,
        rcv_nxt
    );

    Ok(())
}

/// Transmits payload data over an established TCP connection (loopback or `e1000e` wire DMA).
pub fn send(socket_id: u64, data: &[u8]) -> Result<usize, i64> {
    if data.is_empty() {
        return Ok(0);
    }
    if super::loopback::is_loopback_socket(socket_id) {
        return super::loopback::tcp_send(socket_id, data);
    }
    let mut registry = TCP_REGISTRY.lock();
    let conn = registry.get_mut(&socket_id).ok_or(-9i64)?;
    if conn.write_shutdown {
        return Err(-32); // -EPIPE
    }
    if !matches!(conn.state, TcpState::Established | TcpState::CloseWait) {
        return Err(-107); // -ENOTCONN
    }

    let src_mac = conn.local_mac;
    let dst_mac = conn.remote_mac;
    let local_ip = if conn.local_ip == [0; 4] { super::current_ipv4() } else { conn.local_ip };
    let local_port = conn.local_port;
    let remote_ip = conn.remote_ip;
    let remote_port = conn.remote_port;

    let max_mss = 1400usize;
    let mut total_sent = 0usize;

    for chunk in data.chunks(max_mss) {
        let mut frame = alloc::vec![0u8; 14 + 20 + 20 + chunk.len()];
        let wire_len = build_tcp_frame(
            src_mac,
            dst_mac,
            local_ip,
            remote_ip,
            local_port,
            remote_port,
            conn.snd_nxt,
            conn.rcv_nxt,
            TCP_FLAG_PSH | TCP_FLAG_ACK,
            16384,
            chunk,
            &mut frame,
        );

        let sent = {
            let mut guard = NET_STACK.lock();
            guard.nic.transmit_frame(&frame[..wire_len])
        };

        if !sent {
            if total_sent > 0 {
                return Ok(total_sent);
            } else {
                return Err(-5); // -EIO
            }
        }

        conn.snd_nxt = conn.snd_nxt.wrapping_add(chunk.len() as u32);
        total_sent += chunk.len();
    }

    crate::early_println!("[ostd::net::tcp] Enviados {} bytes TCP PSH+ACK -> Seq={:#x}", total_sent, conn.snd_nxt);
    Ok(total_sent)
}

/// Reads received stream data from the TCP buffer (loopback or `e1000e` wire IRQ-driven RX).
pub fn recv(socket_id: u64, out: &mut [u8]) -> Result<usize, i64> {
    recv_with_mode(socket_id, out, false)
}

pub(super) fn recv_with_mode(socket_id: u64, out: &mut [u8], nonblock: bool) -> Result<usize, i64> {
    if out.is_empty() {
        return Ok(0);
    }
    if super::loopback::is_loopback_socket(socket_id) {
        return super::loopback::tcp_recv(socket_id, out, nonblock);
    }

    let rx_dl = crate::time::tsc_deadline_ms(300);
    loop {
        {
            let mut registry = TCP_REGISTRY.lock();
            let conn = registry.get_mut(&socket_id).ok_or(-9i64)?;
            if !conn.rx_buffer.is_empty() {
                let to_copy = core::cmp::min(out.len(), conn.rx_buffer.len());
                for slot in out.iter_mut().take(to_copy) {
                    *slot = conn.rx_buffer.pop_front().unwrap();
                }
                return Ok(to_copy);
            }
            if conn.is_eof || conn.read_shutdown {
                return Ok(0);
            }
        }
        if nonblock { return Err(-11); }
        if crate::time::tsc_expired(rx_dl) {
            return Ok(0);
        }
        let nic_ep = super::e1000::irq_epoch();
        if super::rx_dispatch::drain_nic_frames(8) == 0 {
            let _ = super::rx_dispatch::wait_net_irq_brief(nic_ep, rx_dl);
        }
    }
}

fn send_fin(conn: &mut TcpConnection) -> Result<(), i64> {
    let mut frame = [0u8; 64];
    let len = build_tcp_frame(
        conn.local_mac, conn.remote_mac, conn.local_ip, conn.remote_ip,
        conn.local_port, conn.remote_port, conn.snd_nxt, conn.rcv_nxt,
        TCP_FLAG_FIN | TCP_FLAG_ACK, 16384, &[], &mut frame,
    );
    if !NET_STACK.lock().nic.transmit_frame(&frame[..len]) {
        return Err(-5);
    }
    conn.snd_nxt = conn.snd_nxt.wrapping_add(1);
    conn.write_shutdown = true;
    Ok(())
}

pub(super) fn shutdown(socket_id: u64, read: bool, write: bool) -> Result<(), i64> {
    if super::loopback::is_loopback_socket(socket_id) {
        return super::loopback::tcp_shutdown(socket_id, read, write);
    }
    let mut registry = TCP_REGISTRY.lock();
    let conn = registry.get_mut(&socket_id).ok_or(-9i64)?;
    if !matches!(conn.state, TcpState::Established | TcpState::CloseWait) {
        return Err(-107);
    }
    if write && !conn.write_shutdown {
        send_fin(conn)?;
    }
    if read {
        conn.read_shutdown = true;
        conn.rx_buffer.clear();
    }
    Ok(())
}

/// Closes the descriptor's transport, sending a FIN if the write side is still open.
pub fn close(socket_id: u64) -> Result<(), i64> {
    super::tcp_server::unbind(socket_id);
    if super::loopback::is_loopback_socket(socket_id) {
        super::loopback::tcp_close(socket_id);
        return Ok(());
    }
    let mut registry = TCP_REGISTRY.lock();
    if let Some(mut conn) = registry.remove(&socket_id) {
        if !conn.write_shutdown && matches!(conn.state, TcpState::Established | TcpState::CloseWait) {
            let _ = send_fin(&mut conn);
        }
    }
    Ok(())
}

pub fn socket_addrs(socket_id: u64) -> Option<(([u8; 4], u16), ([u8; 4], u16))> {
    if let Some(addrs) = super::loopback::tcp_addrs(socket_id) {
        return Some(addrs);
    }
    let registry = TCP_REGISTRY.lock();
    let conn = registry.get(&socket_id)?;
    Some(((conn.local_ip, conn.local_port), (conn.remote_ip, conn.remote_port)))
}

/// Returns `true` if the TCP socket has buffered bytes or EOF ready to read.
pub fn has_readable(socket_id: u64) -> bool {
    if super::loopback::is_loopback_socket(socket_id) {
        return super::loopback::tcp_has_readable(socket_id);
    }
    let _ = super::rx_dispatch::drain_nic_frames(4);
    TCP_REGISTRY
        .lock()
        .get(&socket_id)
        .map(|c| !c.rx_buffer.is_empty() || c.is_eof)
        .unwrap_or(false)
}

/// Dispatches an incoming TCP packet to any waiting client socket matching `(local_port, remote_ip)`
/// and transmits a TCP `ACK` if new payload bytes or `FIN` arrived.
pub fn feed_client_socket(frame: &[u8]) {
    if frame.len() < 54 {
        return;
    }
    let ip_hdr = &frame[14..];
    let ihl = ((ip_hdr[0] & 0x0F) as usize) * 4;
    if ip_hdr.len() < ihl + 20 {
        return;
    }
    let ip_total_len = (u16::from_be_bytes([ip_hdr[2], ip_hdr[3]]) as usize).min(frame.len() - 14);
    let src_ip = [ip_hdr[12], ip_hdr[13], ip_hdr[14], ip_hdr[15]];
    let tcp_hdr = &ip_hdr[ihl..];
    let src_port = u16::from_be_bytes([tcp_hdr[0], tcp_hdr[1]]);
    let dst_port = u16::from_be_bytes([tcp_hdr[2], tcp_hdr[3]]);
    let seq_num = u32::from_be_bytes([tcp_hdr[4], tcp_hdr[5], tcp_hdr[6], tcp_hdr[7]]);
    let flags = tcp_hdr[13];
    let data_offset = ((tcp_hdr[12] >> 4) as usize) * 4;
    let payload_len = ip_total_len.saturating_sub(ihl + data_offset);

    let mut ack_info = None;
    {
        let mut registry = TCP_REGISTRY.lock();
        for conn in registry.values_mut() {
            if conn.local_port == dst_port
                && (conn.remote_port == src_port || conn.remote_port == 0)
                && (conn.remote_ip == src_ip || conn.remote_ip == [0; 4])
            {
                let mut need_ack = false;
                if payload_len > 0 && ihl + data_offset + payload_len <= ip_hdr.len() {
                    if seq_num == conn.rcv_nxt {
                        let payload = &ip_hdr[ihl + data_offset..ihl + data_offset + payload_len];
                        if !conn.read_shutdown { conn.rx_buffer.extend(payload.iter().copied()); }
                        conn.rcv_nxt = conn.rcv_nxt.wrapping_add(payload_len as u32);
                        need_ack = true;
                    } else if seq_num < conn.rcv_nxt {
                        need_ack = true;
                    }
                }
                if (flags & TCP_FLAG_FIN) != 0 && !conn.is_eof {
                    conn.is_eof = true;
                    conn.state = TcpState::CloseWait;
                    conn.rcv_nxt = seq_num.wrapping_add(payload_len as u32).wrapping_add(1);
                    need_ack = true;
                }
                if need_ack && conn.remote_ip != [0; 4] {
                    let lip = if conn.local_ip == [0; 4] { super::current_ipv4() } else { conn.local_ip };
                    ack_info = Some((
                        conn.local_mac, conn.remote_mac, lip, conn.remote_ip,
                        conn.local_port, conn.remote_port, conn.snd_nxt, conn.rcv_nxt,
                    ));
                }
                break;
            }
        }
    }
    if let Some((lm, rm, lip, rip, lp, rp, seq, ack)) = ack_info {
        let mut ack_frame = [0u8; 64];
        let ack_len = build_tcp_frame(lm, rm, lip, rip, lp, rp, seq, ack, TCP_FLAG_ACK, 16384, &[], &mut ack_frame);
        let mut guard = NET_STACK.lock();
        let _ = guard.nic.transmit_frame(&ack_frame[..ack_len]);
    }
}

