#![forbid(unsafe_code)]

//! Non-blocking HTTP/1.x poller for the background web panel (`L12-26`).
//!
//! `poll_bg_httpd` only advances TCP framing/I/O and enqueues requests/actions to `worker::drain_worker`,
//! keeping the network poll hook free of `EXT2_FS`/`GLOBAL_VFS`, `spawn_kernel_elf`, and blocking ICMP.

mod conn;
mod request;
mod worker;

use alloc::vec::Vec;
use core::mem;
use ostd::net::tcp;
use ostd::sync::SpinLock;
use ostd::time::tsc_deadline_ms;

use super::web_panel_api::{self, DeferredAction};
use conn::{
    read_request, Connection, PendingRequest, Phase, ReadStep, Reading, WriteStep, Writing,
    CLOSE_TIMEOUT_MS, MAX_HTTP_CONNS, READ_IDLE_TIMEOUT_MS, READ_TOTAL_TIMEOUT_MS,
};

pub use worker::drain_worker;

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

fn stop(server: &mut Option<Server>) -> Option<u64> {
    let server = server.take()?;
    ostd::scheduler::unregister_bg_httpd();
    let _ = tcp::close(server.listener);
    for conn in server.conns {
        let _ = tcp::close(conn.sid);
    }
    Some(server.listener)
}

pub fn stop_webpanel() -> bool {
    let stopped = stop(&mut SERVER.lock());
    if let Some(listener) = stopped {
        worker::cancel_listener(listener);
        true
    } else {
        false
    }
}

pub(super) fn owns_listener(sid: u64) -> bool {
    SERVER
        .lock()
        .as_ref()
        .is_some_and(|server| server.listener == sid)
}

pub(super) fn is_listener_active(listener: u64) -> bool {
    SERVER
        .lock()
        .as_ref()
        .is_some_and(|server| server.listener == listener)
}

pub(super) fn drop_connection(listener: u64, sid: u64) {
    let mut guard = SERVER.lock();
    if let Some(server) = guard.as_mut().filter(|s| s.listener == listener) {
        server.conns.retain(|c| c.sid != sid);
        let _ = tcp::close(sid);
    }
}

pub(super) fn attach_response(
    listener: u64,
    sid: u64,
    data: Vec<u8>,
    deferred: Option<DeferredAction>,
) {
    let mut guard = SERVER.lock();
    let Some(server) = guard.as_mut().filter(|s| s.listener == listener) else {
        return;
    };
    let Some(index) = server.conns.iter().position(|c| c.sid == sid) else {
        return;
    };
    let (data, deferred) = if deferred.is_some() {
        let waiting = server.conns.iter().filter(|conn| {
            matches!(&conn.phase, Phase::Writing(w) if w.deferred.is_some())
        }).count();
        if worker::reserve_deferred(waiting) {
            (data, deferred)
        } else {
            (request::response("503 Service Unavailable", "text/plain", b"Action queue full\n"), None)
        }
    } else {
        (data, None)
    };
    if let Some(write) = Writing::new(sid, data, deferred) {
        server.conns[index].phase = Phase::Writing(write);
        return;
    }
    server.conns.swap_remove(index);
    let _ = tcp::close(sid);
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

pub fn poll_bg_httpd() {
    if !ostd::scheduler::bg_httpd_status().0 {
        if worker::has_pending_work() {
            ostd::scheduler::reap::set_deferred_reap_pending(true);
        }
        return;
    }
    let _ = ostd::net::rx_dispatch::drain_nic_frames(16);

    let mut ready_reqs: [Option<PendingRequest>; MAX_HTTP_CONNS] = [const { None }; MAX_HTTP_CONNS];
    let mut ready_count = 0usize;
    let mut rejects: [Option<(u64, &'static str)>; MAX_HTTP_CONNS] = [const { None }; MAX_HTTP_CONNS];
    let mut reject_count = 0usize;
    let mut stopped_listener = None;
    let listener_id;

    {
        let Some(mut guard) = SERVER.try_lock() else {
            if worker::has_pending_work() {
                ostd::scheduler::reap::set_deferred_reap_pending(true);
            }
            return;
        };
        let Some(server) = guard.as_mut() else {
            return;
        };
        if tcp::listener_port(server.listener) != Some(server.port) {
            stopped_listener = stop(&mut guard);
            listener_id = 0;
        } else {
            listener_id = server.listener;
            let port = server.port;
            let active_conns = server.conns.len();
            server.conns.retain_mut(|conn| {
                let keep = match &mut conn.phase {
                    Phase::Reading(read) => match read_request(conn.sid, read) {
                        ReadStep::Wait => true,
                        ReadStep::Closed => false,
                        ReadStep::Reject(status) => {
                            if reject_count < MAX_HTTP_CONNS {
                                rejects[reject_count] = Some((conn.sid, status));
                                reject_count += 1;
                                conn.phase = Phase::Dispatching { deadline: tsc_deadline_ms(30_000) };
                                true
                            } else {
                                false
                            }
                        }
                        ReadStep::Ready(framing) => {
                            if ready_count < MAX_HTTP_CONNS {
                                server.requests = server.requests.saturating_add(1);
                                ready_reqs[ready_count] = Some(PendingRequest {
                                    listener: listener_id,
                                    sid: conn.sid,
                                    port,
                                    active_conns,
                                    raw: mem::take(&mut read.raw),
                                    framing,
                                    number: server.requests,
                                });
                                ready_count += 1;
                                conn.phase = Phase::Dispatching { deadline: tsc_deadline_ms(30_000) };
                                true
                            } else {
                                false
                            }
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
                            worker::enqueue_deferred(action);
                            is_power
                        }
                    },
                    Phase::Closing { deadline } => {
                        !ostd::time::tsc_expired(*deadline)
                            && tcp::tx_status(conn.sid).is_some_and(|status| {
                                !status.rst_received
                                    && (!status.is_eof || status.snd_una != status.snd_nxt)
                            })
                    }
                    Phase::Dispatching { deadline } => {
                        !ostd::time::tsc_expired(*deadline)
                            && tcp::tx_status(conn.sid).is_some_and(|s| s.open_for_write)
                    }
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
                if server.conns.try_reserve(1).is_err() {
                    let _ = tcp::close(sid);
                    break;
                }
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
        }
    }

    if let Some(lid) = stopped_listener {
        worker::cancel_listener(lid);
        return;
    }

    // Build reject responses outside SERVER.lock().
    for (sid, status) in rejects.into_iter().take(reject_count).flatten() {
        let data = request::response(status, "text/plain", status.as_bytes());
        attach_response(listener_id, sid, data, None);
    }

    for req in ready_reqs.into_iter().take(ready_count).flatten() {
        let sid = req.sid;
        if !worker::enqueue_request(req) {
            let busy = request::response("503 Service Unavailable", "text/plain", b"Worker queue full\n");
            attach_response(listener_id, sid, busy, None);
        }
    }

    if worker::has_pending_work() {
        ostd::scheduler::reap::set_deferred_reap_pending(true);
    }
}
