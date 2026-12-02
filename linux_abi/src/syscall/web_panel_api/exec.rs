#![forbid(unsafe_code)]

//! Parsing and execution of the panel's read-only diagnostics.

use crate::syscall::sysinfo::KERNEL_RELEASE;
use alloc::format;
use alloc::string::String;
use core::fmt::Write as _;
use core::str::Chars;

use super::{devfs_sysfs, read_vfs_file_nonblocking, GLOBAL_VFS};
use crate::syscall::sandbox;

const MAX_CMD_BYTES: usize = 256;

pub(super) fn extract_exec_cmd(body: &[u8]) -> Option<String> {
    let text = core::str::from_utf8(body).ok()?.trim();
    let cmd = if let Some(object) = text.strip_prefix('{') {
        let value = object
            .trim_start()
            .strip_prefix("\"cmd\"")?
            .trim_start()
            .strip_prefix(':')?;
        let mut chars = value.trim_start().strip_prefix('"')?.chars();
        let mut cmd = String::new();
        loop {
            let c = match chars.next()? {
                '"' => break,
                '\\' => read_escape(&mut chars)?,
                c if c >= ' ' => c,
                _ => return None,
            };
            cmd.push(c);
        }
        if chars.as_str().trim() != "}" {
            return None;
        }
        cmd
    } else {
        String::from(text)
    };
    let clean = cmd.trim();
    (!clean.is_empty() && clean.len() <= MAX_CMD_BYTES).then(|| String::from(clean))
}

fn read_escape(chars: &mut Chars<'_>) -> Option<char> {
    Some(match chars.next()? {
        '"' => '"',
        '\\' => '\\',
        '/' => '/',
        'b' => '\u{8}',
        'f' => '\u{c}',
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        'u' => {
            let high = read_hex(chars)?;
            let code = if (0xd800..=0xdbff).contains(&high) {
                if chars.next()? != '\\' || chars.next()? != 'u' {
                    return None;
                }
                let low = read_hex(chars)?.checked_sub(0xdc00)?;
                if low >= 0x400 {
                    return None;
                }
                0x10000 + ((high - 0xd800) << 10) + low
            } else {
                high
            };
            char::from_u32(code)?
        }
        _ => return None,
    })
}

fn read_hex(chars: &mut Chars<'_>) -> Option<u32> {
    (0..4).try_fold(0, |value, _| Some(value * 16 + chars.next()?.to_digit(16)?))
}

pub(super) fn run_diagnostic_command(cmd: &str) -> (bool, i32, String) {
    let mut parts = cmd.split_whitespace();
    let Some(verb) = parts.next() else {
        return (false, 2, String::from("empty command\n"));
    };
    let arg = parts.next().unwrap_or("");
    match verb {
        "uname" => {
            if arg == "-a" {
                (
                    true,
                    0,
                    alloc::format!("FipSOs fipsos-node {KERNEL_RELEASE} #1 SMP Framekernel x86_64\n"),
                )
            } else if arg == "-r" {
                (true, 0, alloc::format!("{KERNEL_RELEASE}\n"))
            } else {
                (true, 0, String::from("FipSOs\n"))
            }
        }
        "hwmon" | "sensors" => (true, 0, devfs_sysfs::build_hwmon_text()),
        "caps" => (true, 0, sandbox::build_sys_caps_text()),
        "uptime" => (true, 0, devfs_sysfs::build_uptime_text()),
        "free" | "mem" => (true, 0, devfs_sysfs::build_meminfo_text()),
        "dmesg" => (true, 0, ostd::dmesg::snapshot_text()),
        "arp" => (true, 0, crate::vfs::procfs_extra::build_arp_text()),
        "bootcfg" => (true, 0, super::super::bootcfg_ctl::status_summary_text()),
        "ping" => {
            let mut parts = arg.split_ascii_whitespace();
            let ip_str = parts.next().unwrap_or("");
            let count = parts.next().and_then(|s| s.parse::<u16>().ok()).unwrap_or(2).clamp(1, 4);
            let dst_ip = if ip_str.is_empty() {
                ostd::net::current_gateway_ipv4()
            } else {
                let mut octs = [0u8; 4];
                let mut n = 0usize;
                for p in ip_str.split('.') {
                    if n < 4 {
                        if let Ok(v) = p.parse::<u8>() {
                            octs[n] = v;
                            n += 1;
                        }
                    }
                }
                if n != 4 || octs == [0; 4] || octs == [255; 4] {
                    return (false, 1, format!("ping: IPv4 invalida '{}'\n", ip_str));
                }
                octs
            };
            let mut out = format!("PING {}.{}.{}.{}: {} paquetes ICMP Echo\n", dst_ip[0], dst_ip[1], dst_ip[2], dst_ip[3], count);
            let mut rx = 0u16;
            for seq in 1..=count {
                let r = ostd::net::icmp::ping_ipv4(dst_ip, seq, 600);
                if r.received {
                    rx += 1;
                    let _ = writeln!(out, "64 bytes from {}.{}.{}.{}: icmp_seq={} ttl={} time={}.{:03} ms",
                        dst_ip[0], dst_ip[1], dst_ip[2], dst_ip[3], seq, r.ttl, r.rtt_us / 1000, r.rtt_us % 1000);
                } else {
                    let _ = writeln!(out, "Request timeout for icmp_seq={}", seq);
                }
            }
            let _ = writeln!(out, "{} packets transmitted, {} received", count, rx);
            (rx > 0, if rx > 0 { 0 } else { 1 }, out)
        }
        "ps" => {
            let slots = ostd::scheduler::occupied_slots_snapshot();
            let mut out = String::from("PID   | NAME               | CAPS\n");
            for s in slots {
                let name = if s.name_str().is_empty() { "?" } else { s.name_str() };
                let _ = writeln!(
                    out,
                    "{:<5} | {:<18} | {}",
                    s.pid,
                    name,
                    sandbox::format_cap_mask(s.cap_mask)
                );
            }
            (true, 0, out)
        }
        "net" | "ip" => {
            let ip = ostd::net::current_ipv4();
            let gw = ostd::net::current_gateway_ipv4();
            let dns = ostd::net::current_dns_ipv4();
            let snap = ostd::net::snapshot();
            let out = format!(
                "eth0: link={} ip={}.{}.{}.{} gw={}.{}.{}.{} dns={}.{}.{}.{} tx={} rx={}\n",
                if snap.link_up { "UP" } else { "DOWN" },
                ip[0], ip[1], ip[2], ip[3],
                gw[0], gw[1], gw[2], gw[3],
                dns[0], dns[1], dns[2], dns[3],
                snap.tx_packets,
                snap.rx_packets
            );
            (true, 0, out)
        }
        "cat" => {
            if arg.is_empty() || arg.contains("..") || !arg.starts_with('/') {
                return (false, 1, String::from("cat: ruta invalida o denegada\n"));
            }
            if arg == devfs_sysfs::PATH_SYS_CAPS {
                return (true, 0, sandbox::build_sys_caps_text());
            }
            if arg == "/sys/fipsos/hwmon" {
                return (true, 0, devfs_sysfs::build_hwmon_text());
            }
            if arg == "/proc/meminfo" {
                return (true, 0, devfs_sysfs::build_meminfo_text());
            }
            if arg == "/proc/uptime" {
                return (true, 0, devfs_sysfs::build_uptime_text());
            }
            if arg == "/proc/version" {
                return (true, 0, devfs_sysfs::build_version_text());
            }
            if arg == "/proc/interrupts" {
                return (true, 0, devfs_sysfs::build_interrupts_text());
            }
            if arg == "/proc/net/arp" {
                return (true, 0, crate::vfs::procfs_extra::build_arp_text());
            }
            if arg == "/proc/dmesg" {
                return (true, 0, ostd::dmesg::snapshot_text());
            }
            match read_vfs_file_nonblocking(arg) {
                Some(bytes) => {
                    let s = String::from_utf8_lossy(&bytes).into_owned();
                    (true, 0, s)
                }
                None => (false, 1, format!("cat: {}: No such file or busy\n", arg)),
            }
        }
        "ls" => {
            let target = if arg.is_empty() { "/etc/fipsos" } else { arg };
            if target.contains("..") || !target.starts_with('/') {
                return (false, 1, String::from("ls: ruta invalida\n"));
            }
            if let Some(vfs) = GLOBAL_VFS.try_lock() {
                let entries = vfs.list_directory(target);
                if entries.is_empty() {
                    return (false, 1, format!("ls: {}: empty or not found\n", target));
                }
                let mut out = String::new();
                for e in entries {
                    let _ = writeln!(out, "{} {}", if e.is_dir { "DIR " } else { "FILE" }, e.name);
                }
                return (true, 0, out);
            }
            (false, 1, String::from("ls: VFS busy\n"))
        }
        "help" => (
            true,
            0,
            String::from("Comandos permitidos: uname [-a|-r], cat <path>, hwmon, caps, ps, free, uptime, net, ls [dir], help\n"),
        ),
        _ => (
            false,
            127,
            format!(
                "comando no permitido: '{}' (usa: help, uname -a, cat <path>, hwmon, caps, ps, free, uptime, net, ls)\n",
                verb
            ),
        ),
    }
}
