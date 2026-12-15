#![forbid(unsafe_code)]

//! `/api/apps` manifest parser and serializer for the Web Panel.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use super::{json_escape, read_vfs_file_nonblocking};

struct AppEntry {
    title: String,
    exec: String,
    icon: String,
    keywords: String,
    caps: String,
}

fn parse_apps_conf_into(text: &str, out: &mut Vec<AppEntry>) {
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() < 4 || parts.len() > 5 {
            continue;
        }
        let title = parts[0].trim();
        let exec = parts[1].trim();
        let icon = parts[2].trim();
        let keywords = parts[3].trim();
        let caps = if parts.len() == 5 {
            parts[4].trim()
        } else {
            "all"
        };
        if title.is_empty() || !exec.starts_with('/') || caps.is_empty() {
            continue;
        }
        if let Some(existing) = out.iter_mut().find(|a| a.exec == exec) {
            existing.title = String::from(title);
            existing.icon = String::from(icon);
            existing.keywords = String::from(keywords);
            existing.caps = String::from(caps);
        } else if out.len() < 16 {
            out.push(AppEntry {
                title: String::from(title),
                exec: String::from(exec),
                icon: String::from(icon),
                keywords: String::from(keywords),
                caps: String::from(caps),
            });
        }
    }
}

pub(super) fn build_apps_json() -> String {
    let mut apps = Vec::<AppEntry>::new();
    for path in [
        "/etc/fipsos/apps.conf",
        "/mnt/ext2/etc/fipsos/apps.conf",
        "/disk/apps.conf",
    ] {
        if let Some(bytes) = read_vfs_file_nonblocking(path) {
            if let Ok(text) = core::str::from_utf8(&bytes) {
                parse_apps_conf_into(text, &mut apps);
            }
        }
    }
    let mut out = String::from("{\"apps\":[");
    for (i, app) in apps.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"title\":\"{}\",\"exec\":\"{}\",\"icon\":\"{}\",\"keywords\":\"{}\",\"caps\":\"{}\"}}",
            json_escape(&app.title),
            json_escape(&app.exec),
            json_escape(&app.icon),
            json_escape(&app.keywords),
            json_escape(&app.caps)
        );
    }
    out.push_str("]}\n");
    out
}
