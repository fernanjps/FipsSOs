#![forbid(unsafe_code)]

//! Authenticated `GET /api/containers` and `POST /api/containers/action` endpoints for the Web Panel.
//! Container `run` executes asynchronously as a deferred action so the HTTP loop never blocks or holds locks.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::container_runtime;
use super::{json_escape, read_vfs_file_nonblocking, DeferredAction};

const MAX_CTR_BODY_LEN: usize = 512;
const MAX_CTR_LOGS_LEN: usize = 4096;

#[derive(Clone)]
pub(in crate::syscall) struct ContainerRunReq {
    pub image: String,
    pub name: String,
    pub cmd: String,
}

#[derive(Clone)]
pub(in crate::syscall) enum ContainerWebAction {
    Run(ContainerRunReq),
}

impl ContainerWebAction {
    pub(in crate::syscall) fn execute(self) {
        match self {
            Self::Run(req) => {
                let mut args = Vec::new();
                args.push(String::from("/bin/docker"));
                args.push(String::from("run"));
                args.push(String::from("-d"));
                if !req.name.is_empty() {
                    args.push(String::from("--name"));
                    args.push(req.name);
                }
                args.push(req.image);
                for tok in split_cmd_args(&req.cmd) {
                    args.push(tok);
                }
                let envs = [
                    String::from("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
                    String::from("HOME=/root"),
                ];
                let _ = crate::syscall::spawn_sys::spawn_kernel_elf("/bin/docker", &args, &envs);
            }
        }
    }
}

fn json_trim(s: &str) -> &str {
    s.trim_matches([' ', '\t', '\r', '\n'])
}

fn split_cmd_args(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in cmd.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => cur.push(ch),
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch.is_ascii_whitespace() => {
                if !cur.is_empty() {
                    out.push(core::mem::take(&mut cur));
                }
            }
            None => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn parse_flat_json(text: &str) -> Option<Vec<(String, String, bool)>> {
    let inner = json_trim(text).strip_prefix('{')?.strip_suffix('}')?;
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    let mut pairs = Vec::new();
    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n' | b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] != b'"' {
            return None;
        }
        i += 1;
        let k_start = i;
        while i < bytes.len() && bytes[i] != b'"' {
            if bytes[i] < 0x20 || bytes[i] == b'\\' {
                return None;
            }
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let key = String::from(core::str::from_utf8(&bytes[k_start..i]).ok()?);
        i += 1;
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b':' {
            return None;
        }
        i += 1;
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        if bytes[i] == b'"' {
            i += 1;
            let mut val = String::new();
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' {
                    i += 1;
                    if i >= bytes.len() {
                        return None;
                    }
                    match bytes[i] {
                        b'"' => val.push('"'),
                        b'\\' => val.push('\\'),
                        b'n' => val.push('\n'),
                        b't' => val.push('\t'),
                        _ => return None,
                    }
                } else if bytes[i] < 0x20 {
                    return None;
                } else {
                    val.push(bytes[i] as char);
                }
                i += 1;
            }
            if i >= bytes.len() {
                return None;
            }
            i += 1;
            pairs.push((key, val, true));
        } else {
            let v_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            let raw = json_trim(core::str::from_utf8(&bytes[v_start..i]).ok()?);
            if raw.is_empty() {
                return None;
            }
            pairs.push((key, String::from(raw), false));
        }
    }
    Some(pairs)
}

fn parse_u32_opt(raw: &str) -> Option<u32> {
    let t = json_trim(raw);
    let s = t.strip_prefix('"').and_then(|x| x.strip_suffix('"')).unwrap_or(t);
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

/// Serializes active and stopped containers to JSON (`GET /api/containers`).
pub(super) fn build_containers_json() -> String {
    let items = container_runtime::snapshot_containers();
    let mut out = String::from("{\"containers\":[");
    for (i, c) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"id\":{},\"short_id\":\"{}\",\"name\":\"{}\",\"image\":\"{}\",\"status\":\"{}\",\"pid\":{},\"exit_code\":{},\"cmd\":\"{}\"}}",
            c.id,
            json_escape(&c.short_id),
            json_escape(&c.name),
            json_escape(&c.image),
            c.status_str(),
            c.init_pid,
            c.last_exit_code,
            json_escape(&c.cmd)
        );
    }
    out.push_str("]}\n");
    out
}

fn read_log_nonblocking(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let bytes = if crate::ext2::split_ext2_path(path).is_some() {
        let mut buf = alloc::vec![0u8; MAX_CTR_LOGS_LEN];
        crate::ext2::read_file(path, 0, &mut buf).ok().map(|n| {
            buf.truncate(n);
            buf
        })
    } else {
        read_vfs_file_nonblocking(path)
    };
    let Some(raw) = bytes else {
        return String::new();
    };
    let slice = if raw.len() > MAX_CTR_LOGS_LEN {
        &raw[raw.len() - MAX_CTR_LOGS_LEN..]
    } else {
        &raw[..]
    };
    String::from_utf8_lossy(slice).into_owned()
}

/// Handles `POST /api/containers/action` (`run` | `stop` | `rm` | `logs`).
pub(super) fn handle_container_action(
    body: &[u8],
    deferred: &mut Option<DeferredAction>,
) -> (&'static str, Vec<u8>) {
    if body.len() > MAX_CTR_BODY_LEN {
        return ("400 Bad Request", b"{\"error\":\"body_too_large\"}\n".to_vec());
    }
    let Ok(text) = core::str::from_utf8(body) else {
        return ("400 Bad Request", b"{\"error\":\"invalid_utf8\"}\n".to_vec());
    };
    let Some(pairs) = parse_flat_json(text) else {
        return ("400 Bad Request", b"{\"error\":\"invalid_json\"}\n".to_vec());
    };

    let mut action: Option<String> = None;
    let mut target: Option<String> = None;
    let mut id_num: u32 = 0;
    let mut image: Option<String> = None;
    let mut name: Option<String> = None;
    let mut cmd: Option<String> = None;
    let mut force = false;

    for (key, val, is_str) in pairs {
        match key.as_str() {
            "action" if is_str => action = Some(val),
            "target" if is_str => target = Some(val),
            "id" => {
                if let Some(n) = parse_u32_opt(&val) {
                    id_num = n;
                } else if is_str {
                    target = Some(val);
                }
            }
            "image" if is_str => image = Some(val),
            "name" if is_str => name = Some(val),
            "cmd" if is_str => cmd = Some(val),
            "force" => force = val == "true" || val == "1",
            _ => return ("400 Bad Request", b"{\"error\":\"unknown_field\"}\n".to_vec()),
        }
    }

    let key_str = target.as_deref().or(name.as_deref()).unwrap_or("");
    match action.as_deref() {
        Some("run") => {
            let Some(img) = image.as_deref().filter(|s| !s.is_empty() && !s.contains("..")) else {
                return ("400 Bad Request", b"{\"error\":\"missing_or_invalid_image\"}\n".to_vec());
            };
            let ctr_name = name.as_deref().unwrap_or("");
            let ctr_cmd = cmd.as_deref().unwrap_or("");
            *deferred = Some(DeferredAction::Container(ContainerWebAction::Run(
                ContainerRunReq {
                    image: String::from(img),
                    name: String::from(ctr_name),
                    cmd: String::from(ctr_cmd),
                },
            )));
            let resp = format!(
                "{{\"ok\":true,\"action\":\"run\",\"queued\":true,\"image\":\"{}\",\"name\":\"{}\"}}\n",
                json_escape(img),
                json_escape(ctr_name)
            );
            ("200 OK", resp.into_bytes())
        }
        Some("stop") => {
            if id_num == 0 && key_str.is_empty() {
                return ("400 Bad Request", b"{\"error\":\"missing_target\"}\n".to_vec());
            }
            match container_runtime::signal_container(id_num, key_str, if force { 9 } else { 15 }) {
                Ok(still_running) => {
                    let resp = format!(
                        "{{\"ok\":true,\"action\":\"stop\",\"still_running\":{}}}\n",
                        still_running
                    );
                    ("200 OK", resp.into_bytes())
                }
                Err(_) => ("404 Not Found", b"{\"error\":\"container_not_found\"}\n".to_vec()),
            }
        }
        Some("rm") => {
            if id_num == 0 && key_str.is_empty() {
                return ("400 Bad Request", b"{\"error\":\"missing_target\"}\n".to_vec());
            }
            match container_runtime::remove_container(id_num, key_str, force) {
                Ok(log_path) => {
                    if !log_path.is_empty() {
                        if crate::ext2::split_ext2_path(&log_path).is_some() {
                            let _ = crate::ext2::unlink(&log_path);
                        } else if let Some(mut vfs) = super::GLOBAL_VFS.try_lock() {
                            let _ = vfs.remove_node(&log_path);
                        }
                    }
                    ("200 OK", b"{\"ok\":true,\"action\":\"rm\"}\n".to_vec())
                }
                Err(-16) => ("409 Conflict", b"{\"error\":\"container_running\"}\n".to_vec()),
                Err(_) => ("404 Not Found", b"{\"error\":\"container_not_found\"}\n".to_vec()),
            }
        }
        Some("logs") => {
            if id_num == 0 && key_str.is_empty() {
                return ("400 Bad Request", b"{\"error\":\"missing_target\"}\n".to_vec());
            }
            match container_runtime::lookup_log_path(id_num, key_str) {
                Ok((cid, path)) => {
                    let text = read_log_nonblocking(&path);
                    let resp = format!(
                        "{{\"ok\":true,\"action\":\"logs\",\"id\":{},\"logs\":\"{}\"}}\n",
                        cid,
                        json_escape(&text)
                    );
                    ("200 OK", resp.into_bytes())
                }
                Err(_) => ("404 Not Found", b"{\"error\":\"container_not_found\"}\n".to_vec()),
            }
        }
        _ => ("400 Bad Request", b"{\"error\":\"invalid_action\"}\n".to_vec()),
    }
}
