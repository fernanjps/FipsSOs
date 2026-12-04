#![forbid(unsafe_code)]

//! Non-blocking HTTP/1.x poller for the background web panel.

mod request;

use alloc::vec::Vec;
use core::mem;
use ostd::net::tcp;
use ostd::sync::SpinLock;
use ostd::time::{tsc_deadline_ms, tsc_expired};

use super::web_panel_api::{self, DeferredAction};
use request::{Framing, MAX_REQUEST_BYTES};

const MAX_HTTP_CONNS: usize = 16;
const READ_IDLE_TIMEOUT_MS: u64 = 5_000;
const READ_TOTAL_TIMEOUT_MS: u64 = 15_000;
const WRITE_TOTAL_TIMEOUT_MS: u64 = 10_000;
const RETRANSMIT_MS: u64 = 250;
const MAX_RETRANSMITS: u8 = 4;
const CLOSE_TIMEOUT_MS: u64 = 1_000;

enum Phase {
    Reading(Reading),
    Dispatching,
    Writing(Writing),
    Closing { deadline: u64 },
}

struct Reading {
    raw: Vec<u8>,
    framing: Option<Framing>,
    idle_deadline: u64,
    total_deadline: u64,
}

struct Writing {
    data: Vec<u8>,
    deferred: Option<DeferredAction>,
    start_seq: u32,
    sent: usize,
    acked: usize,
    retry_deadline: u64,
    retries: u8,
    deadline: u64,
}

struct Connection {
    sid: u64,
    phase: Phase,
}

struct Server {
    listener: u64,
    port: u16,
    conns: Vec<Connection>,
    requests: u64,
}

static SERVER: SpinLock<Option<Server>> = SpinLock::new(None);

fn register(server: &mut Option<Server>, sid: u64, port: u16) {
    *server = Some(Server {
        listener: sid,
        port,
        conns: Vec::new(),
        requests: 0,
    });
    ostd::scheduler::register_bg_httpd(ostd::scheduler::active_pid(), port);
    ostd::net::register_bg_net_poll_hook(poll_bg_httpd);
}

/// Registers a Ring 3 listener as the background HTTP service.
pub fn start_bg_httpd(sock_id: u64, port: u16) -> i64 {
    if let Err(e) = web_panel_api::prepare_token() {
        return e;
    }
    let mut server = SERVER.lock();
    if let Some(existing) = server.as_ref() {
        return if existing.listener == sock_id { 0 } else { -98 };
    }
    if tcp::listener_port(sock_id) != Some(port) {
        return -22;
    }
    register(&mut server, sock_id, port);
    0
}

pub fn start_webpanel(port: u16) -> Result<u16, i64> {
    web_panel_api::prepare_token()?;
    let mut server = SERVER.lock();
    if let Some(existing) = server.as_ref() {
        return Ok(existing.port);
    }
    let sid = tcp::create_socket()?;
    if let Err(e) = tcp::bind(sid, port).and_then(|()| tcp::listen(sid)) {
        let _ = tcp::close(sid);
        return Err(e);
    }
    register(&mut server, sid, port);
    Ok(port)
}

fn stop(server: &mut Option<Server>) -> bool {
    let Some(server) = server.take() else {
        return false;
    };
    ostd::scheduler::unregister_bg_httpd();
    let _ = tcp::close(server.listener);
    for conn in server.conns {
        let _ = tcp::close(conn.sid);
    }
    true
}

pub fn stop_webpanel() -> bool {
    stop(&mut SERVER.lock())
}

pub(super) fn owns_listener(sid: u64) -> bool {
    SERVER
        .lock()
        .as_ref()
        .is_some_and(|server| server.listener == sid)
}

pub fn webpanel_status_snapshot() -> (bool, u16, usize, u64) {
    if let Some(server) = SERVER.lock().as_ref() {
        (true, server.port, server.conns.len(), server.requests)
    } else {
        (false, 0, 0, 0)
    }
}

/// Handles the fixed 152-byte FIPSOS_IOCTL_WEBPANEL_CTL packet.
pub fn handle_webpanel_ioctl(arg: u64) -> Result<u64, i64> {
    const PKT_LEN: usize = 152;
    let mut pkt = [0u8; PKT_LEN];
    ostd::arch::syscall::read_user_bytes(arg, &mut pkt).map_err(|_| -14i64)?;

    let op = u32::from_le_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
    let req_port = u16::from_le_bytes([pkt[4], pkt[5]]);
    match op {
        1 => {
            start_webpanel(if req_port == 0 { 8080 } else { req_port })?;
        }
        2 => {
            stop_webpanel();
        }
        3 => {}
        4 => {
            super::sandbox::check_write_path_sandbox("/disk/web_token")?;
            let nul = pkt[24..].iter().position(|&b| b == 0).ok_or(-22i64)?;
            let token = core::str::from_utf8(&pkt[24..24 + nul]).map_err(|_| -22i64)?;
            web_panel_api::set_runtime_token(token)?;
        }
        _ => return Err(-22),
    }

    let (active, port, conns, reqs) = webpanel_status_snapshot();
    pkt[4..6].copy_from_slice(&port.to_le_bytes());
    pkt[6..8].copy_from_slice(&u16::from(active).to_le_bytes());
    pkt[8..12].copy_from_slice(&(conns as u32).to_le_bytes());
    pkt[12..16].fill(0);
    pkt[16..24].copy_from_slice(&reqs.to_le_bytes());
    web_panel_api::copy_token(&mut pkt[24..]);
    ostd::arch::syscall::write_user_bytes(arg, &pkt).map_err(|_| -14i64)?;
    Ok(u64::from(active))
}

enum ReadStep {
    Wait,
    Closed,
    Reject(&'static str),
    Ready(Framing),
}

fn read_request(sid: u64, read: &mut Reading) -> ReadStep {
    if tsc_expired(read.idle_deadline) || tsc_expired(read.total_deadline) {
        return ReadStep::Closed;
    }
    let mut chunk = [0u8; 1024];
    for _ in 0..4 {
        let room = MAX_REQUEST_BYTES - read.raw.len();
        let limit = chunk.len().min(room);
        match tcp::recv_with_mode(sid, &mut chunk[..limit], true) {
            Err(-11) => break,
            Err(_) | Ok(0) => return ReadStep::Closed,
            Ok(n) => {
                read.idle_deadline = tsc_deadline_ms(READ_IDLE_TIMEOUT_MS);
                read.raw.extend_from_slice(&chunk[..n]);
            }
        }
        if read.framing.is_none() {
            match request::frame_request(&read.raw) {
                Ok(framing) => read.framing = framing,
                Err(status) => return ReadStep::Reject(status),
            }
        }
        if let Some(framing) = read
            .framing
            .take_if(|framing| framing.is_complete(&read.raw))
        {
            return ReadStep::Ready(framing);
        }
    }
    ReadStep::Wait
}

impl Writing {
    fn new(sid: u64, data: Vec<u8>, deferred: Option<DeferredAction>) -> Option<Self> {
        let status = tcp::tx_status(sid)?;
        status.open_for_write.then(|| Self {
            data,
            deferred,
            start_seq: status.snd_nxt,
            sent: 0,
            acked: 0,
            retry_deadline: tsc_deadline_ms(RETRANSMIT_MS),
            retries: 0,
            deadline: tsc_deadline_ms(WRITE_TOTAL_TIMEOUT_MS),
        })
    }

    fn step(&mut self, sid: u64) -> WriteStep {
        let Some(status) = tcp::tx_status(sid) else {
            return WriteStep::Done;
        };
        if tsc_expired(self.deadline) {
            return WriteStep::Done;
        }
        let loopback = ostd::net::loopback::is_loopback_socket(sid);
        let acked = if loopback && self.deferred.is_some() {
            let Some(consumed) = ostd::net::loopback::tcp_consumed_by_peer(sid) else {
                return WriteStep::Done;
            };
            consumed as usize
        } else if loopback {
            self.sent
        } else {
            status.snd_una.wrapping_sub(self.start_seq) as usize
        };
        if acked > self.acked && acked <= self.sent {
            self.acked = acked;
            self.retries = 0;
            self.retry_deadline = tsc_deadline_ms(RETRANSMIT_MS);
        }
        if !status.open_for_write && (self.acked != self.data.len() || self.deferred.is_none()) {
            return WriteStep::Done;
        }
        if self.acked == self.data.len() {
            if let Some(action) = self.deferred.take() {
                if !loopback && status.open_for_write {
                    let _ = ostd::net::shutdown_any_socket(sid, false, true);
                }
                return WriteStep::Deferred(action);
            }
            if loopback {
                return WriteStep::Done;
            }
            if status.peer_wnd == 0 {
                return WriteStep::Wait;
            }
            return if ostd::net::shutdown_any_socket(sid, false, true).is_ok() {
                WriteStep::FinSent
            } else {
                WriteStep::Wait
            };
        }

        for _ in 0..4 {
            if self.sent == self.data.len() {
                break;
            }
            match tcp::send_segment_windowed(sid, &self.data[self.sent..]) {
                Ok(0) => break,
                Ok(n) => {
                    if self.sent == self.acked {
                        self.retry_deadline = tsc_deadline_ms(RETRANSMIT_MS);
                    }
                    self.sent += n;
                }
                Err(_) => return WriteStep::Done,
            }
        }

        if self.sent > self.acked && status.peer_wnd > 0 && tsc_expired(self.retry_deadline) {
            if self.retries >= MAX_RETRANSMITS {
                return WriteStep::Done;
            }
            let seq = self.start_seq.wrapping_add(self.acked as u32);
            match tcp::retransmit_segment(sid, seq, &self.data[self.acked..self.sent]) {
                Ok(true) => self.retries += 1,
                Ok(false) => {}
                Err(_) => return WriteStep::Done,
            }
            self.retry_deadline = tsc_deadline_ms(RETRANSMIT_MS);
        }
        WriteStep::Wait
    }
}

enum WriteStep {
    Wait,
    FinSent,
    Done,
    Deferred(DeferredAction),
}

struct PendingRequest {
    sid: u64,
    raw: Vec<u8>,
    framing: Framing,
    number: u64,
}

pub fn poll_bg_httpd() {
    web_panel_api::poll_dhcp();
    if !ostd::scheduler::bg_httpd_status().0 {
        return;
    }
    let _ = ostd::net::rx_dispatch::drain_nic_frames(16);
    let Some(mut guard) = SERVER.try_lock() else {
        return;
    };
    let Some(server) = guard.as_mut() else {
        return;
    };
    if tcp::listener_port(server.listener) != Some(server.port) {
        stop(&mut guard);
        return;
    }

    let mut requests = Vec::new();
    let mut acknowledged_actions = [const { None }; MAX_HTTP_CONNS];
    let mut acknowledged_count = 0;
    server.conns.retain_mut(|conn| {
        let keep = match &mut conn.phase {
            Phase::Reading(read) => match read_request(conn.sid, read) {
                ReadStep::Wait => true,
                ReadStep::Closed => false,
                ReadStep::Reject(status) => {
                    let data = request::response(status, "text/plain", status.as_bytes());
                    Writing::new(conn.sid, data, None).is_some_and(|write| {
                        conn.phase = Phase::Writing(write);
                        true
                    })
                }
                ReadStep::Ready(framing) => {
                    server.requests = server.requests.saturating_add(1);
                    requests.push(PendingRequest {
                        sid: conn.sid,
                        raw: mem::take(&mut read.raw),
                        framing,
                        number: server.requests,
                    });
                    conn.phase = Phase::Dispatching;
                    true
                }
            },
            Phase::Writing(write) => match write.step(conn.sid) {
                WriteStep::Wait => true,
                WriteStep::FinSent => {
                    conn.phase = Phase::Closing {
                        deadline: tsc_deadline_ms(CLOSE_TIMEOUT_MS),
                    };
                    true
                }
                WriteStep::Done => false,
                WriteStep::Deferred(action) => {
                    let is_power = matches!(action, DeferredAction::Power(_));
                    acknowledged_actions[acknowledged_count] = Some(action);
                    acknowledged_count += 1;
                    is_power
                }
            },
            Phase::Closing { deadline } => {
                !tsc_expired(*deadline)
                    && tcp::tx_status(conn.sid).is_some_and(|status| {
                        !status.rst_received && (!status.is_eof || status.snd_una != status.snd_nxt)
                    })
            }
            Phase::Dispatching => true,
        };
        if !keep {
            let _ = tcp::close(conn.sid);
        }
        keep
    });

    for _ in 0..(MAX_HTTP_CONNS - server.conns.len()).min(8) {
        let Some(sid) = tcp::try_accept_nonblocking(server.listener) else {
            break;
        };
        server.conns.push(Connection {
            sid,
            phase: Phase::Reading(Reading {
                raw: Vec::new(),
                framing: None,
                idle_deadline: tsc_deadline_ms(READ_IDLE_TIMEOUT_MS),
                total_deadline: tsc_deadline_ms(READ_TOTAL_TIMEOUT_MS),
            }),
        });
    }

    let (listener, port, count) = (server.listener, server.port, server.conns.len());
    drop(guard);
    for action in acknowledged_actions.into_iter().take(acknowledged_count).flatten() {
        // The response was acknowledged. Execute power/netcfg with no HTTP or TCP locks held.
        action.execute();
    }
    for req in requests {
        // Diagnostics can acquire VFS, scheduler and NIC locks. No server lock is held here.
        if !SERVER
            .lock()
            .as_ref()
            .is_some_and(|server| server.listener == listener)
        {
            break;
        }
        if !tcp::tx_status(req.sid).is_some_and(|status| status.open_for_write) {
            let mut guard = SERVER.lock();
            if let Some(server) = guard.as_mut().filter(|s| s.listener == listener) {
                server.conns.retain(|c| c.sid != req.sid);
                let _ = tcp::close(req.sid);
            }
            continue;
        }
        let mut deferred = None;
        let data = request::dispatch(&req.raw, req.framing, port, count, req.number, &mut deferred);
        let mut guard = SERVER.lock();
        let Some(server) = guard.as_mut().filter(|s| s.listener == listener) else {
            break;
        };
        let Some(index) = server.conns.iter().position(|c| c.sid == req.sid) else {
            continue;
        };
        if let Some(write) = Writing::new(req.sid, data, deferred) {
            server.conns[index].phase = Phase::Writing(write);
            continue;
        }
        server.conns.swap_remove(index);
        let _ = tcp::close(req.sid);
    }
}
