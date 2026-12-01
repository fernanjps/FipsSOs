#![forbid(unsafe_code)]

//! Hardened Multi-Connection Non-Blocking HTTP/1.1 Server & Hybrid Node Web Panel Daemon.
//! Tolerates parallel browser connections, 4 KiB headers, multi-segment windowed TCP TX
//! with retransmission, clean `FIN`/`ACK` teardown, and strict `UsedFr delta = +0` stop.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use ostd::sync::SpinLock;

use super::web_panel_api;
use super::web_panel_ui::{FAVICON_SVG, PANEL_HTML};

const MAX_HTTP_CONNS: usize = 16;
const MAX_HTTP_HDR_BYTES: usize = 4096;
const MAX_HTTP_BODY_BYTES: usize = 4096;
const READ_IDLE_TIMEOUT_MS: u64 = 5_000;
const WRITE_TOTAL_TIMEOUT_MS: u64 = 10_000;
const RETRANSMIT_MS: u64 = 250;
const FIN_GRACE_MS: u64 = 600;
const MAX_RETRANSMITS: u8 = 4;

enum HttpConnPhase {
    Reading {
        rx_buf: Vec<u8>,
        hdr_end: Option<usize>,
        deadline_tsc: u64,
    },
    Writing {
        tx_buf: Vec<u8>,
        tx_sent: usize,
        tx_start_seq: u32,
        last_acked: usize,
        retransmit_dl: u64,
        retries: u8,
        fin_dl: Option<u64>,
        deadline_tsc: u64,
    },
}

struct HttpClientConn {
    sock_id: u64,
    phase: HttpConnPhase,
}

static BG_HTTPD_STATE: SpinLock<Option<(u64, u16)>> = SpinLock::new(None);
static HTTP_CONNS: SpinLock<Vec<HttpClientConn>> = SpinLock::new(Vec::new());
static TOTAL_HTTP_REQUESTS: AtomicU64 = AtomicU64::new(0);

/// Registers an already-listening TCP socket as the background HTTP/1.1 web panel daemon.
pub fn start_bg_httpd(sock_id: u64, port: u16) -> i64 {
    let pid = ostd::scheduler::active_pid();
    *BG_HTTPD_STATE.lock() = Some((sock_id, port));
    ostd::scheduler::register_bg_httpd(pid, port);
    ostd::net::register_bg_net_poll_hook(poll_bg_httpd);
    let ip = ostd::net::current_ipv4();
    let tok = web_panel_api::active_web_token();
    ostd::early_println!(
        "[webpanel] FipSOs v7.8 Hybrid Node Web Panel activo en http://{}.{}.{}.{}:{}/ (PID={}, token={})",
        ip[0], ip[1], ip[2], ip[3], port, pid, tok
    );
    0
}

/// Starts the background web panel directly on `port` (default 8080) without an external daemon process.
pub fn start_webpanel(port: u16) -> Result<u16, i64> {
    if let Some((_, existing_port)) = *BG_HTTPD_STATE.lock() {
        let (active, _, _) = ostd::scheduler::bg_httpd_status();
        if active {
            return Ok(existing_port);
        }
    }
    let sock_id = ostd::net::tcp::create_socket()?;
    if let Err(e) = ostd::net::tcp::bind(sock_id, port) {
        let _ = ostd::net::tcp::close(sock_id);
        return Err(e);
    }
    if let Err(e) = ostd::net::tcp::listen(sock_id) {
        let _ = ostd::net::tcp::close(sock_id);
        return Err(e);
    }
    start_bg_httpd(sock_id, port);
    Ok(port)
}

/// Stops the background web panel, closes all active connections, and frees all buffers.
pub fn stop_webpanel() -> bool {
    ostd::scheduler::unregister_bg_httpd();
    web_panel_api::clear_runtime_token();
    let mut active_conns = HTTP_CONNS.lock();
    for c in active_conns.drain(..) {
        let _ = ostd::net::tcp::close(c.sock_id);
    }
    *active_conns = Vec::new();
    drop(active_conns);

    let prev = BG_HTTPD_STATE.lock().take();
    if let Some((srv_sock, port)) = prev {
        ostd::net::tcp::unbind(srv_sock);
        let _ = ostd::net::tcp::close(srv_sock);
        ostd::early_println!("[webpanel] Servicio detenido limpiamente (port={})", port);
        true
    } else {
        false
    }
}

/// Returns `(active, port, active_conns, total_requests)` for CLI status reporting.
pub fn webpanel_status_snapshot() -> (bool, u16, usize, u64) {
    let (active, _, port) = ostd::scheduler::bg_httpd_status();
    let conns = HTTP_CONNS.try_lock().map_or(0, |v| v.len());
    let reqs = TOTAL_HTTP_REQUESTS.load(Ordering::Relaxed);
    (active, port, conns, reqs)
}

/// Handles `FIPSOS_IOCTL_WEBPANEL_CTL` (`0xC010_5308`) for `webpanel start|stop|status|token`.
pub fn handle_webpanel_ioctl(arg: u64) -> Result<u64, i64> {
    const PKT_LEN: usize = 152;
    let mut pkt = [0u8; PKT_LEN];
    ostd::arch::syscall::read_user_bytes(arg, &mut pkt).map_err(|_| -14i64)?;

    let op = u32::from_le_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
    let req_port = u16::from_le_bytes([pkt[4], pkt[5]]);
    let target_port = if req_port == 0 { 8080 } else { req_port };

    match op {
        1 => {
            let _ = start_webpanel(target_port)?;
        }
        2 => {
            let _ = stop_webpanel();
        }
        3 => {}
        4 => {
            let nul = pkt[24..PKT_LEN].iter().position(|&b| b == 0).unwrap_or(128);
            let tok = core::str::from_utf8(&pkt[24..24 + nul]).map_err(|_| -22i64)?;
            web_panel_api::set_runtime_token(tok).map_err(|_| -22i64)?;
        }
        _ => return Err(-22),
    }

    let (active, port, conns, reqs) = webpanel_status_snapshot();
    pkt[4..6].copy_from_slice(&port.to_le_bytes());
    pkt[6..8].copy_from_slice(&(if active { 1u16 } else { 0u16 }).to_le_bytes());
    pkt[8..12].copy_from_slice(&(conns as u32).to_le_bytes());
    pkt[12..16].copy_from_slice(&0u32.to_le_bytes());
    pkt[16..24].copy_from_slice(&reqs.to_le_bytes());
    pkt[24..PKT_LEN].fill(0);
    let active_tok = web_panel_api::active_web_token();
    let tbytes = active_tok.as_bytes();
    let tlen = tbytes.len().min(127);
    pkt[24..24 + tlen].copy_from_slice(&tbytes[..tlen]);

    ostd::arch::syscall::write_user_bytes(arg, &pkt).map_err(|_| -14i64)?;
    Ok(if active { 1 } else { 0 })
}

fn format_http_response(status: &str, ctype: &str, body: &[u8]) -> Vec<u8> {
    let hdr = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        status,
        ctype,
        body.len()
    );
    let mut out = Vec::with_capacity(hdr.len() + body.len());
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(body);
    out
}

fn parse_content_length(hdr_str: &str) -> usize {
    for line in hdr_str.split("\r\n") {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("content-length") {
            if let Ok(v) = val.trim().parse::<usize>() {
                return v.min(MAX_HTTP_BODY_BYTES);
            }
        }
    }
    0
}

fn dispatch_http_request(raw: &[u8], he: usize, port: u16, active_conns: usize) -> Vec<u8> {
    let total_reqs = TOTAL_HTTP_REQUESTS.fetch_add(1, Ordering::Relaxed) + 1;
    let hdr_str = core::str::from_utf8(&raw[..he]).unwrap_or("");
    let first_line = hdr_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let uri = parts.next().unwrap_or("/");

    if uri.contains("..") {
        return format_http_response("403 Forbidden", "text/plain; charset=utf-8", b"Path traversal rejected\n");
    }

    let clean_uri = uri.split('?').next().unwrap_or(uri);
    let body = &raw[he..];

    if clean_uri.starts_with("/api/") {
        let (st, ct, resp_body) = web_panel_api::handle_api_request(
            method,
            clean_uri,
            hdr_str,
            body,
            port,
            active_conns,
            total_reqs,
        );
        return format_http_response(st, ct, &resp_body);
    }

    if method == "GET" {
        if clean_uri == "/" || clean_uri == "/index.html" {
            return format_http_response("200 OK", "text/html; charset=utf-8", PANEL_HTML.as_bytes());
        }
        if clean_uri == "/favicon.ico" {
            return format_http_response("200 OK", "image/svg+xml", FAVICON_SVG);
        }
        let rel = clean_uri.trim_start_matches('/');
        let path = format!("/mnt/fat0/{}", rel);
        return match crate::fat32::try_read_file(&path) {
            Ok(data) => format_http_response("200 OK", "text/plain; charset=utf-8", &data),
            Err("Volumen FAT32 ocupado") => {
                format_http_response("503 Service Unavailable", "text/plain", b"FAT32 busy\n")
            }
            Err(_) => format_http_response("404 Not Found", "text/plain", b"Not Found\n"),
        };
    }

    if method == "POST" && clean_uri == "/upload" {
        let mut target_name = String::new();
        if let Some((_, query)) = uri.split_once('?') {
            for kv in query.split('&') {
                if let Some(val) = kv.strip_prefix("file=") {
                    target_name = String::from(val);
                    break;
                }
            }
        }
        if target_name.is_empty() || target_name.contains("..") || target_name.contains('/') {
            return format_http_response("400 Bad Request", "text/plain", b"Invalid upload filename\n");
        }
        let clen = parse_content_length(hdr_str);
        let write_len = if clen > 0 { clen.min(body.len()) } else { body.len() };
        let path = format!("/mnt/fat0/{}", target_name);
        return match crate::fat32::try_write_file(&path, &body[..write_len]) {
            Ok(()) => {
                let msg = format!("{{\"ok\":true,\"file\":\"{}\",\"bytes\":{}}}\n", target_name, write_len);
                format_http_response("200 OK", "application/json", msg.as_bytes())
            }
            Err(_) => format_http_response("500 Internal Server Error", "text/plain", b"FAT32 write failed\n"),
        };
    }

    format_http_response("405 Method Not Allowed", "text/plain", b"Method Not Allowed\n")
}

fn begin_writing(sock_id: u64, tx_buf: Vec<u8>) -> HttpConnPhase {
    let start_seq = ostd::net::tcp::tx_status(sock_id).map_or(0, |s| s.snd_nxt);
    HttpConnPhase::Writing {
        tx_buf,
        tx_sent: 0,
        tx_start_seq: start_seq,
        last_acked: 0,
        retransmit_dl: ostd::time::tsc_deadline_ms(RETRANSMIT_MS),
        retries: 0,
        fin_dl: None,
        deadline_tsc: ostd::time::tsc_deadline_ms(WRITE_TOTAL_TIMEOUT_MS),
    }
}

/// Steps one active client connection. Returns `true` to keep alive, `false` when done/closed.
fn step_client(conn: &mut HttpClientConn, port: u16, active_conns: usize) -> bool {
    let sock_id = conn.sock_id;
    let next_phase = match &mut conn.phase {
        HttpConnPhase::Reading { rx_buf, hdr_end, deadline_tsc } => {
            if ostd::time::tsc_expired(*deadline_tsc) {
                return false;
            }
            let mut chunk = [0u8; 1024];
            for _ in 0..4 {
                match ostd::net::tcp::recv_with_mode(sock_id, &mut chunk, true) {
                    Ok(0) => return false,
                    Ok(n) => {
                        let max_total = MAX_HTTP_HDR_BYTES + MAX_HTTP_BODY_BYTES;
                        let room = max_total.saturating_sub(rx_buf.len());
                        if room > 0 {
                            rx_buf.extend_from_slice(&chunk[..n.min(room)]);
                        }
                        if hdr_end.is_none() {
                            if let Some(pos) = rx_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                *hdr_end = Some(pos + 4);
                            } else if rx_buf.len() > MAX_HTTP_HDR_BYTES {
                                let resp = format_http_response(
                                    "431 Request Header Fields Too Large",
                                    "text/plain",
                                    b"Header too large\n",
                                );
                                return {
                                    conn.phase = begin_writing(sock_id, resp);
                                    true
                                };
                            }
                        }
                    }
                    Err(-11) => break, // -EAGAIN
                    Err(_) => return false,
                }
            }
            if let Some(he) = *hdr_end {
                let hdr_str = core::str::from_utf8(&rx_buf[..he]).unwrap_or("");
                let clen = parse_content_length(hdr_str);
                if rx_buf.len() >= he + clen {
                    let resp = dispatch_http_request(rx_buf, he, port, active_conns);
                    Some(begin_writing(sock_id, resp))
                } else {
                    None
                }
            } else {
                None
            }
        }
        HttpConnPhase::Writing {
            tx_buf,
            tx_sent,
            tx_start_seq,
            last_acked,
            retransmit_dl,
            retries,
            fin_dl,
            deadline_tsc,
        } => {
            if ostd::time::tsc_expired(*deadline_tsc) {
                return false;
            }
            let Some(st) = ostd::net::tcp::tx_status(sock_id) else {
                return false;
            };
            if st.rst_received || !st.open_for_write {
                return false;
            }
            let is_lo = ostd::net::loopback::is_loopback_socket(sock_id);
            let acked = if is_lo {
                *tx_sent
            } else {
                (st.snd_una.wrapping_sub(*tx_start_seq) as usize).min(*tx_sent)
            };
            if acked > *last_acked {
                *last_acked = acked;
                *retries = 0;
                *retransmit_dl = ostd::time::tsc_deadline_ms(RETRANSMIT_MS);
            }

            if *tx_sent < tx_buf.len() {
                for _ in 0..4 {
                    if *tx_sent >= tx_buf.len() {
                        break;
                    }
                    match ostd::net::tcp::send_segment_windowed(sock_id, &tx_buf[*tx_sent..]) {
                        Ok(0) => break,
                        Ok(n) => {
                            *tx_sent += n;
                            *retransmit_dl = ostd::time::tsc_deadline_ms(RETRANSMIT_MS);
                        }
                        Err(_) => return false,
                    }
                }
                if *tx_sent >= tx_buf.len() && fin_dl.is_none() {
                    *fin_dl = Some(ostd::time::tsc_deadline_ms(FIN_GRACE_MS));
                }
            }

            if *tx_sent > *last_acked && ostd::time::tsc_expired(*retransmit_dl) {
                if *retries >= MAX_RETRANSMITS {
                    return false;
                }
                let seq = tx_start_seq.wrapping_add(*last_acked as u32);
                let _ = ostd::net::tcp::retransmit_segment(sock_id, seq, &tx_buf[*last_acked..*tx_sent]);
                *retries += 1;
                *retransmit_dl = ostd::time::tsc_deadline_ms(RETRANSMIT_MS);
            }

            if *tx_sent >= tx_buf.len() {
                let all_acked = is_lo || *last_acked >= tx_buf.len();
                let grace_done = fin_dl.map_or(false, ostd::time::tsc_expired);
                if all_acked || grace_done {
                    return false;
                }
            }
            None
        }
    };

    if let Some(p) = next_phase {
        conn.phase = p;
        // Immediately push first write segments on the same tick for snappy latency.
        return step_client(conn, port, active_conns);
    }
    true
}

/// Non-blocking AP worker poll entrypoint (outside IRQ) for the multi-connection HTTP/1.1 server.
pub fn poll_bg_httpd() {
    let Some((srv_sock, port)) = BG_HTTPD_STATE.try_lock().and_then(|g| *g) else {
        return;
    };

    let (active, _, _) = ostd::scheduler::bg_httpd_status();
    if !active {
        let _ = stop_webpanel();
        return;
    }

    let _ = ostd::net::rx_dispatch::drain_nic_frames(16);

    let Some(mut conns) = HTTP_CONNS.try_lock() else {
        return;
    };

    for _ in 0..8 {
        let Some(cli) = ostd::net::tcp::try_accept_nonblocking(srv_sock) else {
            break;
        };
        if conns.len() >= MAX_HTTP_CONNS {
            let _ = ostd::net::tcp::close(cli);
            continue;
        }
        conns.push(HttpClientConn {
            sock_id: cli,
            phase: HttpConnPhase::Reading {
                rx_buf: Vec::new(),
                hdr_end: None,
                deadline_tsc: ostd::time::tsc_deadline_ms(READ_IDLE_TIMEOUT_MS),
            },
        });
    }

    let active_count = conns.len();
    let mut i = 0usize;
    while i < conns.len() {
        if step_client(&mut conns[i], port, active_count) {
            i += 1;
        } else {
            let done = conns.swap_remove(i);
            let _ = ostd::net::tcp::close(done.sock_id);
        }
    }
}
