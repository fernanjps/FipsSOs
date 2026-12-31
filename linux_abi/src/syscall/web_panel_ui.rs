#![forbid(unsafe_code)]

//! Self-contained OPNsense-style dark administrative web panel (`FipSOs v10.18.0 Hybrid Node`).
//! 100% offline: zero external CDNs, fonts, or scripts. HTML payload externalized via `include_str!`.

pub const FAVICON_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#1b1726"/><path d="M9 7h14v4H13v4h8v4h-8v6H9z" fill="#f59e0b"/></svg>"##;

pub const PANEL_HTML: &str = include_str!("web_panel_ui.html");
