#![forbid(unsafe_code)]

//! Authenticated `GET /api/containers` and `POST /api/containers/action` endpoints for the Web Panel.
//! Container `run` executes asynchronously as a deferred action so the HTTP loop never blocks or holds locks.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::container::{inside_root, MAX_CTR_BINDS};
use crate::container_config::{valid_image_tag, valid_name};
use crate::container_runtime;
use super::flat_json::{self, Value};
use super::{json_escape, json_escape_bounded, DeferredAction, GLOBAL_VFS};

const MAX_CTR_BODY_LEN: usize = 512;
const MAX_CTR_LOGS_LEN: usize = 4096;

#[derive(Clone)]
pub(in crate::syscall) struct ContainerRunReq {
    pub image: String,
    pub name: String,
    pub args: Vec<String>,
    pub volumes: Vec<String>,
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
                for volume in req.volumes {
                    args.push(String::from("-v"));
                    args.push(volume);
                }
                args.push(req.image);
                args.extend(req.args);
                let envs = [
                    String::from("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
                    String::from("HOME=/root"),
                ];
                if let Err(err) = crate::syscall::spawn_sys::spawn_kernel_elf("/bin/docker", &args, &envs) {
                    ostd::early_println!("[webpanel] No se pudo iniciar docker (errno={})", -err);
                }
            }
        }
    }
}

fn split_cmd_args(cmd: &str) -> Option<Vec<String>> {
    if cmd.len() >= 128 || cmd.chars().any(char::is_control) {
        return None;
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote = None;
    let mut started = false;
    for ch in cmd.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => cur.push(ch),
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
                started = true;
            }
            None if ch == ' ' => {
                if started {
                    out.push(core::mem::take(&mut cur));
                    started = false;
                }
            }
            None => {
                started = true;
                cur.push(ch);
            }
        }
    }
    if quote.is_some() {
        return None;
    }
    if started {
        out.push(cur);
    }
    if out.len() > 16 || out.first().is_some_and(|program| {
        program.is_empty() || program.starts_with('-')
            || program.split('/').any(|component| component == "..")
    }) {
        return None;
    }
    Some(out)
}

fn validate_volumes(volumes: Vec<String>) -> Option<Vec<String>> {
    if volumes.len() > MAX_CTR_BINDS {
        return None;
    }
    let mut result: Vec<(String, String)> = Vec::new();
    for volume in volumes {
        let (host, guest) = volume.split_once(':')?;
        let (host, guest) = container_runtime::validate_bind_pair(host, guest).ok()?;
        if !["/mnt/usb0", "/mnt/ext2/volumes"].iter().any(|root| inside_root(root, &host))
            || result.iter().any(|(h, g)| *h == host || *g == guest)
        {
            return None;
        }
        result.push((host, guest));
    }
    Some(result.into_iter().map(|(host, guest)| format!("{}:{}", host, guest)).collect())
}

fn bad_request(code: &str) -> (&'static str, Vec<u8>) {
    ("400 Bad Request", format!("{{\"error\":\"{}\"}}\n", code).into_bytes())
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
    if path.is_empty() || crate::vfs::links::reject_symlink_ancestors(path).is_err() {
        return String::new();
    }
    let mut bytes = alloc::vec![0u8; MAX_CTR_LOGS_LEN];
    let len = if crate::ext2::split_ext2_path(path).is_some() {
        crate::ext2::stat_path(path).and_then(|stat| {
            let start = (stat.size as usize).saturating_sub(bytes.len());
            crate::ext2::read_file(path, start, &mut bytes)
        })
    } else {
        GLOBAL_VFS.try_lock().ok_or(-11i64)
            .and_then(|vfs| vfs.read_registered_tail(path, &mut bytes))
    };
    let Ok(len) = len else { return String::new() };
    json_escape_bounded(&String::from_utf8_lossy(&bytes[..len]), MAX_CTR_LOGS_LEN)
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
    let Some(pairs) = flat_json::object(text) else {
        return bad_request("invalid_json");
    };
    let mut action = None;
    let mut target = None;
    let mut id = None;
    let mut image = None;
    let mut name = None;
    let mut cmd = None;
    let mut force = None;
    let mut volumes = None;
    for (key, value) in pairs {
        match (key.as_str(), value) {
            ("action", Value::Text(s)) => action = Some(s),
            ("target", Value::Text(s)) => target = Some(s),
            ("id", value) => {
                id = value.as_u32().filter(|&n| n != 0);
                if id.is_none() {
                    return bad_request("invalid_id");
                }
            }
            ("image", Value::Text(s)) => image = Some(s),
            ("name", Value::Text(s)) => name = Some(s),
            ("cmd", Value::Text(s)) => cmd = Some(s),
            ("force", Value::Bool(b)) => force = Some(b),
            ("volumes", Value::Strings(values)) => volumes = Some(values),
            _ => return bad_request("invalid_field"),
        }
    }
    let key_str = target.as_deref().or(name.as_deref()).unwrap_or("");
    let id_num = id.unwrap_or_default();
    let force_flag = force.unwrap_or_default();
    if action.as_deref() != Some("run") {
        let selectors = usize::from(id.is_some()) + usize::from(target.is_some()) + usize::from(name.is_some());
        if image.is_some() || cmd.is_some() || volumes.is_some()
            || selectors != 1 || (id.is_none() && !valid_name(key_str))
        {
            return bad_request("invalid_target_or_fields");
        }
    }
    match action.as_deref() {
        Some("run") => {
            if target.is_some() || id.is_some() || force.is_some() {
                return bad_request("invalid_run_fields");
            }
            let Some(img) = image.as_deref().filter(|tag| valid_image_tag(tag)) else {
                return bad_request("missing_or_invalid_image");
            };
            if !crate::container_img::is_web_image(img) {
                return bad_request("unknown_or_disallowed_image");
            }
            let ctr_name = name.as_deref().unwrap_or("");
            if !ctr_name.is_empty() && (!valid_name(ctr_name) || ctr_name.bytes().all(|b| b.is_ascii_digit())) {
                return bad_request("invalid_name");
            }
            let Some(args) = split_cmd_args(cmd.as_deref().unwrap_or("")) else {
                return bad_request("invalid_command");
            };
            let Some(volumes) = validate_volumes(volumes.unwrap_or_default()) else {
                return bad_request("invalid_volume");
            };
            *deferred = Some(DeferredAction::Container(ContainerWebAction::Run(
                ContainerRunReq {
                    image: String::from(img),
                    name: String::from(ctr_name),
                    args,
                    volumes,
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
            match container_runtime::signal_container(id_num, key_str, if force_flag { 9 } else { 15 }) {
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
            match container_runtime::remove_container(id_num, key_str, force_flag) {
                Ok(log_path) => {
                    if !log_path.is_empty() && crate::vfs::links::reject_symlink_ancestors(&log_path).is_ok() {
                        if crate::ext2::split_ext2_path(&log_path).is_some() {
                            if crate::ext2::unlink(&log_path).is_ok() {
                                if let Some((dir, _)) = log_path.rsplit_once('/') {
                                    let _ = crate::ext2::rmdir(dir);
                                }
                            }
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
            match container_runtime::lookup_log_path(id_num, key_str) {
                Ok((cid, path)) => {
                    let text = read_log_nonblocking(&path);
                    let resp = format!(
                        "{{\"ok\":true,\"action\":\"logs\",\"id\":{},\"logs\":\"{}\"}}\n",
                        cid,
                        text
                    );
                    ("200 OK", resp.into_bytes())
                }
                Err(_) => ("404 Not Found", b"{\"error\":\"container_not_found\"}\n".to_vec()),
            }
        }
        _ => ("400 Bad Request", b"{\"error\":\"invalid_action\"}\n".to_vec()),
    }
}
