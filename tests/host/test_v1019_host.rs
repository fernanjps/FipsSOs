#![forbid(unsafe_code)]

//! FipSOs v10.19.0 Host Unit Tests (`#![forbid(unsafe_code)]`):
//!   1. Live RO `ext2` container RAM overlay policy for `/etc/resolv.conf` and `/etc/hosts`
//!      (host view + active chroot view, dynamic DNS updates, negative cases, `-EROFS` guard).
//!   2. Exact PS/2 Set 1 and USB HID scancode/usage mapping for `Super+F1` (`MUTE`),
//!      `Super+F2` (`VOL_DOWN`), `Super+F3` (`VOL_UP`), and multimedia volume keys without
//!      spurious `GUI_EV_SUPER_TAP` leaks.

extern crate alloc;

#[allow(dead_code)]
#[path = "../../linux_abi/src/vfs/network_overlay.rs"]
mod network_overlay;

#[allow(dead_code)]
#[path = "../../ostd/src/arch/x86_64/keyboard_state.rs"]
mod keyboard_state;

use keyboard_state::*;
use network_overlay::{
    format_net_files, match_container_net_overlay_path, validate_overlay_open, ContainerNetOverlay,
};

static INPUT: std::sync::Mutex<KeyboardState> = std::sync::Mutex::new(KeyboardState::new());

mod arch {
    pub mod x86_64 {
        pub mod keyboard {
            pub use crate::keyboard_state::*;
            pub fn push_gui_event(ev: u16) {
                crate::INPUT.lock().unwrap().push_gui_ev(ev);
            }
        }
        pub mod input_events {
            pub fn push_usb_hid_report(_: u8, _: &[u8; 6], _: u8, _: &[u8]) {}
        }
    }
}
mod xhci_enum {
    pub struct HidPipe {
        pub prev_kbd_mod: u8,
        pub prev_kbd_keys: [u8; 6],
        pub super_combo_used: bool,
        pub caps_lock: bool,
        pub num_lock: bool,
    }
}
fn push_hid_bytes(bytes: &[u8]) {
    INPUT.lock().unwrap().push_bytes(bytes);
}
#[allow(dead_code)]
#[path = "../../ostd/src/bus/usb/descriptors.rs"]
mod descriptors;
#[allow(dead_code, unused_imports)]
#[path = "../../ostd/src/bus/usb/hid.rs"]
mod hid;

#[test]
fn live_ro_container_overlay_detection_and_negative_cases() {
    let ff_root = "/mnt/ext2/containers/alpine_firefox-rootfs";
    let ff_resolv = "/mnt/ext2/containers/alpine_firefox-rootfs/etc/resolv.conf";
    let ff_hosts = "/mnt/ext2/containers/alpine_firefox-rootfs/etc/hosts";

    // Host view (root="/") and active chroot view (root=ff_root) both match in Live RO.
    assert_eq!(
        match_container_net_overlay_path(ff_resolv, "/", true),
        Some(ContainerNetOverlay::ResolvConf)
    );
    assert_eq!(
        match_container_net_overlay_path(ff_hosts, "/", true),
        Some(ContainerNetOverlay::Hosts)
    );
    assert_eq!(
        match_container_net_overlay_path(ff_resolv, ff_root, true),
        Some(ContainerNetOverlay::ResolvConf)
    );
    assert_eq!(
        match_container_net_overlay_path(ff_hosts, ff_root, true),
        Some(ContainerNetOverlay::Hosts)
    );

    // Custom ext2 chroot root outside `/mnt/ext2/containers/...` matches when process is chrooted there.
    assert_eq!(
        match_container_net_overlay_path("/mnt/ext2/custom_ctr/etc/resolv.conf", "/mnt/ext2/custom_ctr", true),
        Some(ContainerNetOverlay::ResolvConf)
    );
    assert_eq!(
        match_container_net_overlay_path("/mnt/ext2/custom_ctr/etc/resolv.conf", "/", true),
        None
    );

    // Normalized redundant slashes / '.' still match cleanly.
    assert_eq!(
        match_container_net_overlay_path("//mnt/ext2/./containers/alpine_firefox-rootfs//etc/resolv.conf", "/", true),
        Some(ContainerNetOverlay::ResolvConf)
    );

    // RW mode MUST NOT activate the Live RO overlay (on-disk ext2 remains authoritative).
    assert_eq!(match_container_net_overlay_path(ff_resolv, "/", false), None);
    assert_eq!(match_container_net_overlay_path(ff_resolv, ff_root, false), None);

    // Non-container, host, traversal, NUL, nested, or hidden paths are strictly rejected.
    for bad in [
        "/etc/resolv.conf",
        "/etc/hosts",
        "/mnt/ext2/etc/resolv.conf",
        "/mnt/ext2/containers/alpine_firefox-rootfs/etc/passwd",
        "/mnt/ext2/containers/alpine_firefox-rootfs/etc/sub/resolv.conf",
        "/mnt/ext2/containers/.hidden/etc/resolv.conf",
        "/mnt/ext2/containers/../etc/resolv.conf",
        "/mnt/ext2/containers/alpine_firefox-rootfs/etc/resolv.conf\0",
        "mnt/ext2/containers/alpine_firefox-rootfs/etc/resolv.conf",
    ] {
        assert_eq!(match_container_net_overlay_path(bad, "/", true), None, "unexpected match for {bad:?}");
    }
    assert_eq!(match_container_net_overlay_path(ff_resolv, "/mnt/ext2/../root", true), None);
}

#[test]
fn live_ro_overlay_dynamic_dns_updates_and_erofs_guard() {
    // Initial QEMU NAT DNS.
    let (r0, h0) = format_net_files([10, 0, 2, 3], [0, 0, 0, 0], [10, 0, 2, 2]);
    assert_eq!(r0.as_bytes(), b"nameserver 10.0.2.3\n");
    assert_eq!(h0.as_bytes(), b"127.0.0.1 localhost\n10.0.2.2 host\n");

    // Hot DHCP / netcfg update to real dual DNS (no stale 10.0.2.3, exact st_size).
    let (r1, h1) = format_net_files([192, 168, 100, 181], [200, 63, 105, 194], [192, 168, 100, 1]);
    let expected = b"nameserver 192.168.100.181\nnameserver 200.63.105.194\n";
    assert_eq!(r1.as_bytes(), expected);
    assert_eq!(r1.len, expected.len());
    assert!(!core::str::from_utf8(r1.as_bytes()).unwrap().contains("10.0.2.3"));
    assert_eq!(h1.as_bytes(), b"127.0.0.1 localhost\n192.168.100.1 host\n");

    // Duplicate dns2 is deduplicated cleanly.
    let (r_dup, _) = format_net_files([1, 1, 1, 1], [1, 1, 1, 1], [0, 0, 0, 0]);
    assert_eq!(r_dup.as_bytes(), b"nameserver 1.1.1.1\n");

    // Open flag validation: O_RDONLY succeeds; any mutating flag returns -EROFS (-30); O_DIRECTORY -> -ENOTDIR (-20).
    assert_eq!(validate_overlay_open(0 /* O_RDONLY */, true), Ok(()));
    assert_eq!(validate_overlay_open(0x80000 /* O_CLOEXEC */, true), Ok(()));
    for mutating in [
        1u64,       // O_WRONLY
        2u64,       // O_RDWR
        0x40u64,    // O_CREAT
        0x200u64,   // O_TRUNC
        0x241u64,   // O_WRONLY | O_CREAT | O_TRUNC
        0x401u64,   // O_WRONLY | O_APPEND
    ] {
        assert_eq!(validate_overlay_open(mutating, true), Err(-30), "flag {mutating:#x} must fail -EROFS");
    }
    assert_eq!(validate_overlay_open(0x10000 /* O_DIRECTORY */, true), Err(-20));
}

#[test]
fn ps2_super_f1_f2_f3_and_multimedia_volume_keys() {
    let mut k = KeyboardState::new();

    // Left Super (E0 5B) + F1 (0x3B) / F2 (0x3C) / F3 (0x3D) -> MUTE / DOWN / UP, no SUPER_TAP on release.
    for &(super_make, super_break) in &[(0x5Bu8, 0xDBu8), (0x5Cu8, 0xDCu8)] {
        for &(fn_make, expected) in &[
            (0x3Bu8, GUI_EV_VOL_MUTE),
            (0x3Cu8, GUI_EV_VOL_DOWN),
            (0x3Du8, GUI_EV_VOL_UP),
        ] {
            k.handle_scancode(0xE0);
            k.handle_scancode(super_make);
            k.handle_scancode(fn_make);
            k.handle_scancode(fn_make | 0x80);
            k.handle_scancode(0xE0);
            k.handle_scancode(super_break);
            assert_eq!(k.pop_gui_or_byte(), Some(expected));
            assert_eq!(k.pop_gui_or_byte(), None, "Super release leaked GUI_EV_SUPER_TAP");
        }
    }

    // Standalone PS/2 multimedia volume keys: E0 20 (mute), E0 2E (down), E0 30 (up).
    for &(e0_code, expected) in &[
        (0x20u8, GUI_EV_VOL_MUTE),
        (0x2Eu8, GUI_EV_VOL_DOWN),
        (0x30u8, GUI_EV_VOL_UP),
    ] {
        k.handle_scancode(0xE0);
        k.handle_scancode(e0_code);
        assert_eq!(k.pop_gui_or_byte(), Some(expected));
    }

    // Fn-locked keyboards emitting E0 2E/30/20 while Super is held must not open Start Menu on Super release.
    for &(e0_code, expected) in &[
        (0x2Eu8, GUI_EV_VOL_DOWN),
        (0x30u8, GUI_EV_VOL_UP),
        (0x20u8, GUI_EV_VOL_MUTE),
    ] {
        k.handle_scancode(0xE0);
        k.handle_scancode(0x5B);
        k.handle_scancode(0xE0);
        k.handle_scancode(e0_code);
        k.handle_scancode(0xE0);
        k.handle_scancode(0xDB);
        assert_eq!(k.pop_gui_or_byte(), Some(expected));
        assert_eq!(k.pop_gui_or_byte(), None);
    }
}

#[test]
fn usb_hid_super_f1_f2_f3_and_media_keys() {
    let mut pipe = xhci_enum::HidPipe {
        prev_kbd_mod: 0,
        prev_kbd_keys: [0; 6],
        super_combo_used: false,
        caps_lock: false,
        num_lock: true,
    };

    // Full HID report path: Left GUI (0x08) and Right GUI (0x80) with F1/F2/F3 and media 0x7F/0x81/0x80.
    for gui_mod in [0x08u8, 0x80u8] {
        for &(usage, expected) in &[
            (0x3Au8, GUI_EV_VOL_MUTE), // Super+F1
            (0x3Bu8, GUI_EV_VOL_DOWN), // Super+F2
            (0x3Cu8, GUI_EV_VOL_UP),   // Super+F3
            (0x7Fu8, GUI_EV_VOL_MUTE), // Super+Mute
            (0x81u8, GUI_EV_VOL_DOWN), // Super+VolDown
            (0x80u8, GUI_EV_VOL_UP),   // Super+VolUp
        ] {
            let mut kbd = [(0u8, 0u8, false, false); 8];
            let mut kc = 0usize;
            let mut evs = [0u16; 8];
            let mut ec = 0usize;
            hid::handle_hid_kbd_report(&mut pipe, &[gui_mod, 0, usage, 0, 0, 0, 0, 0], &mut kbd, &mut kc, &mut evs, &mut ec);
            assert_eq!(kc, 0);
            assert_eq!(&evs[..ec], &[expected]);

            ec = 0;
            hid::handle_hid_kbd_report(&mut pipe, &[0, 0, 0, 0, 0, 0, 0, 0], &mut kbd, &mut kc, &mut evs, &mut ec);
            assert_eq!(ec, 0, "USB HID Super release leaked GUI_EV_SUPER_TAP for usage {usage:#x}");
        }
    }

    // Direct decoder path (`decode_hid_boot_keycode_with_locks`).
    let mut k = INPUT.lock().unwrap();
    while k.pop_gui_or_byte().is_some() {}
    drop(k);
    hid::decode_hid_boot_keycode_with_locks(0x08, 0x3A, false, true);
    hid::decode_hid_boot_keycode_with_locks(0x08, 0x3B, false, true);
    hid::decode_hid_boot_keycode_with_locks(0x80, 0x3C, false, true);
    hid::decode_hid_boot_keycode_with_locks(0x00, 0x7F, false, true);
    hid::decode_hid_boot_keycode_with_locks(0x00, 0x81, false, true);
    hid::decode_hid_boot_keycode_with_locks(0x00, 0x80, false, true);
    let mut k = INPUT.lock().unwrap();
    for expected in [
        GUI_EV_VOL_MUTE,
        GUI_EV_VOL_DOWN,
        GUI_EV_VOL_UP,
        GUI_EV_VOL_MUTE,
        GUI_EV_VOL_DOWN,
        GUI_EV_VOL_UP,
    ] {
        assert_eq!(k.pop_gui_or_byte(), Some(expected));
    }
    assert_eq!(k.pop_gui_or_byte(), None);
}
