#![forbid(unsafe_code)]

//! Framing and routing for one HTTP/1.x request per connection.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::super::web_panel_api;
use super::super::web_panel_ui::{FAVICON_SVG, PANEL_HTML};

const MAX_HEADER_BYTES: usize = 4096;
const MAX_BODY_BYTES: usize = 4096;
pub(super) const MAX_REQUEST_BYTES: usize = MAX_HEADER_BYTES + MAX_BODY_BYTES;

pub(super) struct Framing {
    header_end: usize,
    total_len: usize,
}

impl Framing {
    pub(super) fn is_complete(&self, bytes: &[u8]) -> bool {
        bytes.len() >= self.total_len
    }
}

pub(super) fn frame_request(bytes: &[u8]) -> Result<Option<Framing>, &'static str> {
    const BAD_REQUEST: &str = "400 Bad Request";
    const HEAD_TOO_LARGE: &str = "431 Request Header Fields Too Large";
    let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if bytes.len() >= MAX_HEADER_BYTES {
            Err(HEAD_TOO_LARGE)
        } else {
            Ok(None)
        };
    };
    let header_end = end + 4;
    if header_end > MAX_HEADER_BYTES {
        return Err(HEAD_TOO_LARGE);
    }
    let head = core::str::from_utf8(&bytes[..end]).map_err(|_| BAD_REQUEST)?;
    let mut lines = head.split("\r\n");
    let (method, target, version) =
        request_line(lines.next().ok_or(BAD_REQUEST)?).ok_or(BAD_REQUEST)?;
    if !method.bytes().all(is_token_byte)
        || !target.starts_with('/')
        || target
            .bytes()
            .any(|b| b.is_ascii_control() || b == b'\\' || b == b'#')
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
    {
        return Err(BAD_REQUEST);
    }

    let mut size = None;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(BAD_REQUEST)?;
        if name.is_empty()
            || !name.bytes().all(is_token_byte)
            || value.bytes().any(|b| b.is_ascii_control() && b != b'\t')
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            return Err(BAD_REQUEST);
        }
        if name.eq_ignore_ascii_case("content-length") {
            let value = value.trim_matches([' ', '\t']);
            if size.is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(BAD_REQUEST);
            }
            let mut length = 0;
            for byte in value.bytes() {
                length = length * 10 + usize::from(byte - b'0');
                if length > MAX_BODY_BYTES {
                    return Err("413 Payload Too Large");
                }
            }
            size = Some(length);
        }
    }
    Ok(Some(Framing {
        header_end,
        total_len: header_end + size.unwrap_or(0),
    }))
}

fn request_line(line: &str) -> Option<(&str, &str, &str)> {
    let mut fields = line.split(' ');
    let method = fields.next().filter(|s| !s.is_empty())?;
    let target = fields.next()?;
    let version = fields.next()?;
    fields.next().is_none().then_some((method, target, version))
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^`_|~".contains(&b)
}

pub(super) fn response(status: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let header = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n",
        status, content_type, body.len(),
    );
    let mut out = header.into_bytes();
    out.extend_from_slice(body);
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if bytes.len() - i < 3 { return None; }
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
            return None;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

fn has_traversal_or_ctrl(path: &str) -> bool {
    // Inspect the decoded value once. Reject residual escape sequences
    // without treating every valid percent-encoded path as traversal.
    path.contains("..") || path.contains('\\') || path.chars().any(char::is_control)
        || path.as_bytes().windows(3).any(|w| {
            w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit()
        })
}

pub(super) enum DispatchOutcome {
    Response(Vec<u8>),
    AsyncPing(web_panel_api::PingSpec),
}

pub(super) fn dispatch(
    raw: &[u8],
    framing: Framing,
    port: u16,
    active_conns: usize,
    total_reqs: u64,
    deferred: &mut Option<web_panel_api::DeferredAction>,
) -> DispatchOutcome {
    let headers = core::str::from_utf8(&raw[..framing.header_end]).unwrap_or_default();
    let Some((method, target, _)) = headers.split("\r\n").next().and_then(request_line) else {
        return DispatchOutcome::Response(response("400 Bad Request", "text/plain", b"Bad Request\n"));
    };
    let (raw_path, query) = target.split_once('?').unwrap_or((target, ""));
    let Some(decoded_path) = percent_decode(raw_path) else {
        return DispatchOutcome::Response(response("400 Bad Request", "text/plain", b"Invalid path\n"));
    };
    if has_traversal_or_ctrl(&decoded_path) {
        return DispatchOutcome::Response(response(
            "403 Forbidden",
            "text/plain; charset=utf-8",
            b"Path traversal rejected\n",
        ));
    }
    let body = &raw[framing.header_end..framing.total_len];

    // Classify the API namespace before static files and path-specific dispatch.
    let mut components = decoded_path.split('/').filter(|part| !matches!(*part, "" | "."));
    if components.next() == Some("api") {
        let mut route = String::from("/api");
        for part in components {
            route.push('/');
            route.push_str(part);
        }
        return match web_panel_api::handle_api_request(
            method,
            &route,
            headers,
            body,
            port,
            (active_conns, total_reqs),
            deferred,
        ) {
            web_panel_api::ApiOutcome::Ready(status, content_type, data) => {
                DispatchOutcome::Response(response(status, content_type, &data))
            }
            web_panel_api::ApiOutcome::AsyncPing(spec) => DispatchOutcome::AsyncPing(spec),
        };
    }
    let bytes = match (method, decoded_path.as_str()) {
        ("GET", "/" | "/index.html") => {
            response("200 OK", "text/html; charset=utf-8", PANEL_HTML.as_bytes())
        }
        ("GET", "/favicon.ico") => response("200 OK", "image/svg+xml", FAVICON_SVG),
        ("GET", rel) => {
            if !web_panel_api::is_authorized(headers) {
                return DispatchOutcome::Response(response(
                    "401 Unauthorized",
                    "application/json; charset=utf-8",
                    b"{\"error\":\"unauthorized\"}\n",
                ));
            }
            let path = format!("/mnt/fat0/{}", rel.trim_start_matches('/'));
            match crate::fat32::try_read_http_file(&path) {
                Ok(data) => response("200 OK", "text/plain; charset=utf-8", &data),
                Err(crate::fat32::BOOTCFG_RESERVED) => reserved_file_response(),
                Err("Volumen FAT32 ocupado") => {
                    response("503 Service Unavailable", "text/plain", b"FAT32 busy\n")
                }
                Err(_) => response("404 Not Found", "text/plain", b"Not Found\n"),
            }
        }
        ("POST", "/upload") => {
            if !web_panel_api::is_authorized(headers) {
                return DispatchOutcome::Response(response(
                    "401 Unauthorized",
                    "application/json; charset=utf-8",
                    b"{\"error\":\"unauthorized\"}\n",
                ));
            }
            upload(query, body)
        }
        _ => response(
            "405 Method Not Allowed",
            "text/plain",
            b"Method Not Allowed\n",
        ),
    };
    DispatchOutcome::Response(bytes)
}

fn upload(query: &str, body: &[u8]) -> Vec<u8> {
    let raw_name = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("file="))
        .unwrap_or_default();
    let Some(decoded_name) = percent_decode(raw_name) else {
        return response("400 Bad Request", "text/plain", b"Invalid filename\n");
    };
    if raw_name.is_empty() || decoded_name.is_empty() {
        return response(
            "400 Bad Request",
            "text/plain",
            b"Invalid upload filename\n",
        );
    }
    if has_traversal_or_ctrl(&decoded_name) || decoded_name.contains('/') {
        return response(
            "403 Forbidden",
            "text/plain; charset=utf-8",
            b"Path traversal rejected\n",
        );
    }
    let path = format!("/mnt/fat0/{}", decoded_name);
    match crate::fat32::try_write_http_file(&path, body) {
        Ok(()) => {
            let msg = format!(
                "{{\"ok\":true,\"file\":\"{}\",\"bytes\":{}}}\n",
                web_panel_api::json_escape(&decoded_name),
                body.len(),
            );
            response("200 OK", "application/json", msg.as_bytes())
        }
        Err(crate::fat32::BOOTCFG_RESERVED) => reserved_file_response(),
        Err(_) => response(
            "500 Internal Server Error",
            "text/plain",
            b"FAT32 write failed\n",
        ),
    }
}

fn reserved_file_response() -> Vec<u8> {
    response("403 Forbidden", "text/plain", b"Reserved boot configuration file\n")
}
