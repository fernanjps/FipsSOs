//! TCP Remote Console Server on Port 2222 (`ostd::net::remote_shell`).
//!
//! Provides a bidirectional remote terminal bridge on port 2222 with infinite multi-session
//! reconnection support (handling new `SYN`, clean `FIN`, and abrupt `RST`).

use crate::sync::SpinLock;
use super::arp_ipv4::{build_tcp_frame, TcpSegment};
use super::tcp_client::{
    TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN,
};
use super::{current_ipv4, read_tsc, NET_STACK};

/// Well-known TCP port for the FipSOs Bare-Metal Remote Console Bridge.
pub const REMOTE_CONSOLE_PORT: u16 = 2222;
const REMOTE_BUF_SIZE: usize = 1024;

struct RemoteConsoleState {
    active: bool,
    established: bool,
    welcome_sent: bool,
    local_ip: [u8; 4],
    remote_ip: [u8; 4],
    remote_port: u16,
    local_mac: [u8; 6],
    remote_mac: [u8; 6],
    snd_nxt: u32,
    rcv_nxt: u32,
    rx_buf: [u8; REMOTE_BUF_SIZE],
    rx_head: usize,
    rx_tail: usize,
    rx_len: usize,
}

impl RemoteConsoleState {
    const fn new() -> Self {
        Self {
            active: false,
            established: false,
            welcome_sent: false,
            local_ip: [0; 4],
            remote_ip: [0; 4],
            remote_port: 0,
            local_mac: [0; 6],
            remote_mac: [0; 6],
            snd_nxt: 0,
            rcv_nxt: 0,
            rx_buf: [0; REMOTE_BUF_SIZE],
            rx_head: 0,
            rx_tail: 0,
            rx_len: 0,
        }
    }

    fn reset_session(&mut self) {
        self.active = false;
        self.established = false;
        self.welcome_sent = false;
        self.local_ip = [0; 4];
        self.remote_ip = [0; 4];
        self.remote_port = 0;
        self.snd_nxt = 0;
        self.rcv_nxt = 0;
        self.rx_head = 0;
        self.rx_tail = 0;
        self.rx_len = 0;
    }

    fn push_byte(&mut self, b: u8) {
        if self.rx_len < REMOTE_BUF_SIZE {
            self.rx_buf[self.rx_tail] = b;
            self.rx_tail = (self.rx_tail + 1) % REMOTE_BUF_SIZE;
            self.rx_len += 1;
        }
    }

    fn pop_byte(&mut self) -> Option<u8> {
        if self.rx_len == 0 {
            return None;
        }
        let b = self.rx_buf[self.rx_head];
        self.rx_head = (self.rx_head + 1) % REMOTE_BUF_SIZE;
        self.rx_len -= 1;
        Some(b)
    }
}

static REMOTE_CONSOLE: SpinLock<RemoteConsoleState> = SpinLock::new(RemoteConsoleState::new());

pub(super) fn clear_wire_session() {
    REMOTE_CONSOLE.lock().reset_session();
}

/// Polls the shared NIC dispatcher, including the remote console on port 2222.
pub fn poll_remote_console_tcp() {
    let _ = super::rx_dispatch::drain_nic_frames(16);
}

pub(super) fn feed_remote_console(segment: &TcpSegment<'_>, my_mac: [u8; 6], sender_mac: [u8; 6]) {
    let my_ip = segment.dst_ip;
    if my_ip != current_ipv4() {
        return;
    }
    let src_ip = segment.src_ip;
    let src_port = segment.src_port;
    let seq_num = segment.header.seq_num;
    let flags = segment.header.flags;
    let payload_len = segment.payload.len();

    // 1. Connection initiation: SYN packet (supports infinite reconnection from any port/client)
    if (flags & TCP_FLAG_SYN) != 0 && (flags & TCP_FLAG_ACK) == 0 {
        let isn = ((read_tsc() as u32) ^ 0x3344_5566) & 0x7FFF_FFFF;
        let rcv_nxt = seq_num.wrapping_add(1);
        let snd_nxt = isn.wrapping_add(1);

        {
            let mut state = REMOTE_CONSOLE.lock();
            state.reset_session();
            state.active = true;
            state.established = true;
            state.welcome_sent = false;
            state.local_ip = my_ip;
            state.remote_ip = src_ip;
            state.remote_port = src_port;
            state.local_mac = my_mac;
            state.remote_mac = sender_mac;
            state.snd_nxt = snd_nxt;
            state.rcv_nxt = rcv_nxt;
        }

        // Send SYN+ACK response
        let mut syn_ack = [0u8; 64];
        let frame_len = build_tcp_frame(
            my_mac,
            sender_mac,
            my_ip,
            src_ip,
            REMOTE_CONSOLE_PORT,
            src_port,
            isn,
            rcv_nxt,
            TCP_FLAG_SYN | TCP_FLAG_ACK,
            16384,
            &[],
            &mut syn_ack,
        );
        if let Some(mut guard) = NET_STACK.try_lock() {
            let _ = guard.nic.transmit_frame(&syn_ack[..frame_len]);
        }

        crate::early_println!(
            "[ostd::net::remote_shell] Remote Console TCP :2222: Nueva sesion aceptada desde {}.{}.{}.{}:{} (SYN+ACK)",
            src_ip[0], src_ip[1], src_ip[2], src_ip[3], src_port
        );
        return;
    }

    // 2. Incoming data, ACK handshake completion, or FIN / RST on active connection
    let mut state = REMOTE_CONSOLE.lock();
    if state.established && state.local_ip == my_ip
        && state.remote_port == src_port && state.remote_ip == src_ip
    {
        // Handle RST: immediate disconnect and reset to LISTEN
        if (flags & TCP_FLAG_RST) != 0 {
            state.reset_session();
            crate::early_println!(
                "[ostd::net::remote_shell] Remote Console TCP :2222: Sesion reseteada por cliente (RST) -> Estado LISTEN"
            );
            return;
        }

        // Handle FIN: orderly termination with ACK and return to LISTEN
        if (flags & TCP_FLAG_FIN) != 0 {
            let next_ack = seq_num.wrapping_add(1);
            let mut fin_ack = [0u8; 64];
            let flen = build_tcp_frame(
                my_mac,
                sender_mac,
                my_ip,
                src_ip,
                REMOTE_CONSOLE_PORT,
                src_port,
                state.snd_nxt,
                next_ack,
                TCP_FLAG_ACK | TCP_FLAG_FIN,
                16384,
                &[],
                &mut fin_ack,
            );
            state.reset_session();
            drop(state);
            if let Some(mut guard) = NET_STACK.try_lock() {
                let _ = guard.nic.transmit_frame(&fin_ack[..flen]);
            }
            crate::early_println!(
                "[ostd::net::remote_shell] Remote Console TCP :2222: Sesion finalizada por cliente (FIN+ACK) -> Estado LISTEN"
            );
            return;
        }

        // Check if welcome banner has not been transmitted yet (sent on 3-way ACK or first payload)
        if !state.welcome_sent && ((flags & TCP_FLAG_ACK) != 0 || payload_len > 0) {
            state.welcome_sent = true;
            let welcome = b"\r\n=== Conectado a FipSOs v10.18.1 Remote Shell (TCP :2222) ===\r\nfipsos:/# ";
            let mut banner_frame = alloc::vec![0u8; 14 + 20 + 20 + welcome.len()];
            let flen = build_tcp_frame(
                my_mac,
                sender_mac,
                my_ip,
                src_ip,
                REMOTE_CONSOLE_PORT,
                src_port,
                state.snd_nxt,
                state.rcv_nxt,
                TCP_FLAG_PSH | TCP_FLAG_ACK,
                16384,
                welcome,
                &mut banner_frame,
            );
            state.snd_nxt = state.snd_nxt.wrapping_add(welcome.len() as u32);
            if let Some(mut guard) = NET_STACK.try_lock() {
                let _ = guard.nic.transmit_frame(&banner_frame[..flen]);
            }
        }

        // Buffer incoming data payload and acknowledge
        if payload_len > 0 {
            let overlap = state.rcv_nxt.wrapping_sub(seq_num) as usize;
            let fresh = segment.payload.get(overlap..).unwrap_or_default();
            let count = fresh.len().min(REMOTE_BUF_SIZE - state.rx_len);
            for &b in &fresh[..count] {
                state.push_byte(b);
            }
            state.rcv_nxt = state.rcv_nxt.wrapping_add(count as u32);

            let mut ack_pkt = [0u8; 64];
            let flen = build_tcp_frame(
                my_mac,
                sender_mac,
                my_ip,
                src_ip,
                REMOTE_CONSOLE_PORT,
                src_port,
                state.snd_nxt,
                state.rcv_nxt,
                TCP_FLAG_ACK,
                16384,
                &[],
                &mut ack_pkt,
            );
            drop(state);
            if let Some(mut guard) = NET_STACK.try_lock() {
                let _ = guard.nic.transmit_frame(&ack_pkt[..flen]);
            }
        }
    }
}

/// Pops a received byte from the TCP Remote Console stream buffer.
pub fn pop_remote_console_byte() -> Option<u8> {
    REMOTE_CONSOLE.lock().pop_byte()
}

/// Broadcasts console output to the connected TCP Remote Console client on port 2222.
pub fn remote_console_broadcast(data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let (snap, epoch) = {
        let mut state = REMOTE_CONSOLE.lock();
        if !state.established {
            return;
        }
        let res = (
            state.local_mac,
            state.remote_mac,
            state.local_ip,
            state.remote_ip,
            state.remote_port,
            state.snd_nxt,
            state.rcv_nxt,
        );
        state.snd_nxt = state.snd_nxt.wrapping_add(data.len() as u32);
        (res, super::config_epoch())
    };

    let (src_mac, dst_mac, my_ip, remote_ip, remote_port, snd_nxt, rcv_nxt) = snap;
    let mut frame = alloc::vec![0u8; 14 + 20 + 20 + data.len()];
    let wire_len = build_tcp_frame(
        src_mac,
        dst_mac,
        my_ip,
        remote_ip,
        REMOTE_CONSOLE_PORT,
        remote_port,
        snd_nxt,
        rcv_nxt,
        TCP_FLAG_PSH | TCP_FLAG_ACK,
        16384,
        data,
        &mut frame,
    );

    if let Some(mut guard) = NET_STACK.try_lock() {
        if super::config_epoch() == epoch && my_ip == current_ipv4() {
            let _ = guard.nic.transmit_frame(&frame[..wire_len]);
        }
    }
}
