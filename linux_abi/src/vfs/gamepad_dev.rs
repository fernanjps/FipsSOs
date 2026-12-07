#![forbid(unsafe_code)]

//! `/dev/js0` USB HID Gamepad Device (`#![forbid(unsafe_code)]`).

pub const PATH_JS0: &str = "/dev/js0";

/// Reads 16-byte gamepad capabilities (`version`, `num_buttons`, `num_axes`, `connected`, `events`).
pub const FIPSOS_IOCTL_JS_GET_CAPS: u64 = 0xC010_5020;
/// Injects a deterministic 16-byte gamepad report for QEMU/kernel verification.
pub const FIPSOS_IOCTL_JS_INJECT_TEST: u64 = 0xC010_5021;

/// Non-blocking read of the 16-byte `GamepadState` struct from `/dev/js0`.
pub fn read_js0(dst: &mut [u8]) -> Result<usize, i64> {
    if dst.len() < 16 {
        return Err(-22); // -EINVAL
    }
    ostd::bus::usb::xhci::poll_xhci_events();
    let st = ostd::bus::usb::hid_gamepad::snapshot();
    let raw = ostd::bus::usb::hid_gamepad::to_le_bytes(&st);
    dst[..16].copy_from_slice(&raw);
    Ok(16)
}

/// Transfers `/dev/js0` state directly to a validated userland buffer.
pub(crate) fn transfer_read(addr: u64, len: usize) -> isize {
    if len < 16 {
        return -22;
    }
    let mut buf = [0u8; 16];
    match read_js0(&mut buf) {
        Ok(n) => match ostd::arch::syscall::write_user_bytes(addr, &buf[..n]) {
            Ok(()) => n as isize,
            Err(_) => -14,
        },
        Err(e) => e as isize,
    }
}

/// Returns `true` if `request` is a `/dev/js0` ioctl command.
pub fn is_js_ioctl(request: u64) -> bool {
    matches!(request, FIPSOS_IOCTL_JS_GET_CAPS | FIPSOS_IOCTL_JS_INJECT_TEST)
}

/// Handles `/dev/js0` ioctl commands (`FIPSOS_IOCTL_JS_GET_CAPS`, `FIPSOS_IOCTL_JS_INJECT_TEST`).
pub fn ioctl_js0(request: u64, arg: u64) -> Result<u64, i64> {
    match request {
        FIPSOS_IOCTL_JS_GET_CAPS => {
            if arg == 0 {
                return Err(-14); // -EFAULT
            }
            let st = ostd::bus::usb::hid_gamepad::snapshot();
            let ev = ostd::bus::usb::hid_gamepad::events_count() as u32;
            let mut caps = [0u8; 16];
            caps[0..4].copy_from_slice(&1u32.to_le_bytes()); // version = 1
            caps[4..6].copy_from_slice(&12u16.to_le_bytes()); // num_buttons = 12
            caps[6..8].copy_from_slice(&4u16.to_le_bytes()); // num_axes = 4
            caps[8] = st.connected;
            caps[12..16].copy_from_slice(&ev.to_le_bytes());
            ostd::mm::write_user_bytes(arg, &caps).map_err(|_| -14i64)?;
            Ok(0)
        }
        FIPSOS_IOCTL_JS_INJECT_TEST => {
            if arg == 0 {
                return Err(-14);
            }
            let mut raw = [0u8; 16];
            ostd::arch::syscall::read_user_bytes(arg, &mut raw).map_err(|_| -14i64)?;
            let buttons_mask = u16::from_le_bytes([raw[0], raw[1]]);
            let dpad = raw[2];
            let connected = raw[3];
            if connected > 1 || dpad > 0x0F || buttons_mask > 0x0FFF {
                return Err(-22); // -EINVAL
            }
            let axis_lx = i16::from_le_bytes([raw[4], raw[5]]);
            let axis_ly = i16::from_le_bytes([raw[6], raw[7]]);
            let axis_rx = i16::from_le_bytes([raw[8], raw[9]]);
            let axis_ry = i16::from_le_bytes([raw[10], raw[11]]);
            let seq = ostd::bus::usb::hid_gamepad::inject_test_state(
                buttons_mask,
                dpad,
                connected,
                axis_lx,
                axis_ly,
                axis_rx,
                axis_ry,
            );
            Ok(u64::from(seq))
        }
        _ => Err(-25),
    }
}
