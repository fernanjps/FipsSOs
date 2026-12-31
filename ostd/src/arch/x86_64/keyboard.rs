use core::task::Waker;

use crate::sync::SpinLock;

/// PS/2 Controller I/O ports.
pub const PS2_DATA_PORT: u16 = 0x60;
pub const PS2_STATUS_PORT: u16 = 0x64;

#[path = "keyboard_state.rs"]
mod state;
pub use state::*;

static KEYBOARD: SpinLock<KeyboardState> = SpinLock::new(KeyboardState::new());

/// Drains any pending byte from the PS/2 controller output buffer at boot.
pub fn init() {
    // SAFETY: Reading PS/2 controller status (0x64) and data (0x60) in Ring 0.
    unsafe {
        for _ in 0..16 {
            if (inb(PS2_STATUS_PORT) & 0x01) != 0 {
                let _ = inb(PS2_DATA_PORT);
            } else {
                break;
            }
        }
    }
}

/// Invoked from `__rust_keyboard_irq_handler` (`IRQ1`, Vector `0x21`) when a key event arrives.
pub(crate) fn on_irq1() {
    defer_ps2();
}

// Leave the byte in the controller until the polling path can safely take
// input, scheduler and framebuffer locks. IRQ1 and IRQ12 share the same port.
static PS2_PENDING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub(crate) fn defer_ps2() {
    PS2_PENDING.store(true, core::sync::atomic::Ordering::Release);
}

pub(crate) fn ps2_pending() -> bool {
    PS2_PENDING.load(core::sync::atomic::Ordering::Acquire)
}

pub(crate) fn drain_pending_ps2() {
    if PS2_PENDING.swap(false, core::sync::atomic::Ordering::AcqRel) {
        drain_ps2(24);
    }
}

/// Serializes the shared 8042 status/data ports across IRQ and polling paths on all CPUs.
pub(crate) fn drain_ps2(limit: usize) {
    static DRAIN: SpinLock<()> = SpinLock::new(());
    let Some(_drain) = DRAIN.try_lock() else {
        defer_ps2();
        return;
    };
    for _ in 0..limit {
        // SAFETY: Both ports belong to the 8042, and DRAIN guards the status/data pair.
        let status = unsafe { inb(PS2_STATUS_PORT) };
        if status & 1 == 0 {
            return;
        }
        let byte = unsafe { inb(PS2_DATA_PORT) };
        if status & 0x20 != 0 {
            super::mouse::process_packet_byte(byte);
        } else {
            super::input_events::push_ps2_scancode(byte);
            let (waker, scroll) = {
                let mut k = KEYBOARD.lock();
                let wake = k.handle_scancode(byte);
                (wake, core::mem::take(&mut k.scroll))
            };
            match scroll {
                Scroll::None => {}
                Scroll::Back => crate::fb_console::scroll_history_backward(10),
                Scroll::Forward => crate::fb_console::scroll_history_forward(10),
                Scroll::Reset => crate::fb_console::reset_scroll(),
            }
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }
    defer_ps2();
}

/// Registers a `Waker` to be notified on the next keystroke.
pub fn register_waker(waker: Waker) {
    let old = KEYBOARD.lock().waker.replace(waker);
    drop(old);
}

/// Attempts a non-blocking read of a decoded ASCII character from the `IRQ1` keyboard buffer,
/// PCIe xHCI USB HID keyboard, TCP remote console (port 2222), or fallback serial console.
pub fn try_read_char() -> Option<u8> {
    crate::bus::xhci::poll_xhci_events();
    if let Some(ch) = KEYBOARD.lock().pop_byte() {
        return Some(ch);
    }
    crate::net::tcp::poll_remote_console_tcp();
    if let Some(ch) = crate::net::tcp::pop_remote_console_byte() {
        return Some(ch);
    }
    super::serial::try_read_byte()
}

/// Immediately extracts a single pending key from the `IRQ1` PS/2 ring buffer, USB HID xHCI,
/// TCP remote console, hardware PS/2 controller port (`0x60`), or fallback UART `0x3F8`.
pub fn try_pop_key_nonblocking() -> Option<u8> {
    crate::bus::xhci::poll_xhci_events();
    if let Some(ch) = KEYBOARD.lock().pop_byte() {
        return Some(ch);
    }
    crate::net::tcp::poll_remote_console_tcp();
    if let Some(ch) = crate::net::tcp::pop_remote_console_byte() {
        return Some(ch);
    }

    drain_ps2(4);

    if let Some(ch) = KEYBOARD.lock().pop_byte() {
        return Some(ch);
    }
    crate::net::tcp::poll_remote_console_tcp();
    if let Some(ch) = crate::net::tcp::pop_remote_console_byte() {
        return Some(ch);
    }

    super::serial::try_read_byte()
}

/// Enqueues a GUI-only key event (`GUI_EV_SUPER_TAP` or `GUI_EV_SUPER_COMBO_BASE | ch`)
/// from an external input driver such as USB xHCI HID.
pub fn push_gui_event(ev: u16) {
    if ev < 0x100 {
        push_hid_bytes(&[ev as u8]);
    } else {
        KEYBOARD.lock().push_gui_ev(ev);
    }
}

pub(crate) fn push_hid_bytes(bytes: &[u8]) {
    let wake = KEYBOARD.lock().push_bytes(bytes);
    if let Some(waker) = wake { waker.wake(); }
}

/// Whole decoded events rejected for lack of FIFO capacity.
pub fn dropped_events() -> u64 {
    KEYBOARD.lock().dropped
}

/// Pops the next GUI key event or decoded byte in strict chronological FIFO order
/// for `FB_IOCTL_POLL_KEY` (preventing shortcuts like `Ctrl+Shift+V` from jumping ahead
/// of or dropping previously typed characters).
pub fn try_pop_gui_key_event() -> Option<u32> {
    crate::bus::xhci::poll_xhci_events();
    if let Some(ev) = KEYBOARD.lock().pop_gui_or_byte() {
        return Some(ev as u32);
    }
    crate::net::tcp::poll_remote_console_tcp();
    if let Some(ch) = crate::net::tcp::pop_remote_console_byte() {
        return Some(ch as u32);
    }

    drain_ps2(4);

    if let Some(ev) = KEYBOARD.lock().pop_gui_or_byte() {
        return Some(ev as u32);
    }
    if let Some(ch) = crate::net::tcp::pop_remote_console_byte() {
        return Some(ch as u32);
    }
    super::serial::try_read_byte().map(|b| b as u32)
}

/// Non-blocking check returning `true` if a decoded key byte is queued in the PS/2 ring buffer.
pub fn has_pending_key() -> bool {
    KEYBOARD.try_lock().map_or(false, |k| k.has_byte())
}

/// Cooperatively waits for the next console/keyboard input event without 100% CPU busy-waiting,
/// polling PS/2, USB xHCI HID, TCP remote console, and UART COM1 between `sti; hlt; cli` cycles.
pub fn wait_for_input_event() -> u8 {
    loop {
        crate::net::poll_network_and_remote_console();
        if crate::scheduler::online_cpu_count() == 1 {
            crate::bus::xhci::service_hotplug();
        }
        crate::bus::xhci::poll_xhci_events();
        if let Some(ch) = try_pop_key_nonblocking() {
            return ch;
        }

        // Idle Power Governor: record idle tick on Core 0 while sleeping in HLT
        crate::scheduler::record_idle_tick(0);
        let rflags: u64;
        // SAFETY: Reading RFLAGS in Ring 0.
        unsafe {
            core::arch::asm!("pushfq", "pop {}", out(reg) rflags, options(nomem, preserves_flags));
        }
        let orig_if = (rflags & (1 << 9)) != 0;
        // SAFETY: Enabling interrupts and halting the CPU core until the next hardware IRQ
        // (`IRQ1` keyboard or `IRQ0` timer) wakes the processor, preserving caller IF state.
        unsafe {
            core::arch::asm!("sti", "hlt", options(nomem, nostack));
            if !orig_if {
                core::arch::asm!("cli", options(nomem, nostack));
            }
        }
    }
}

/// Blocks efficiently using `wait_for_input_event()` until an ASCII character arrives.
pub fn read_char_blocking() -> u8 {
    wait_for_input_event()
}

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    // SAFETY: Caller guarantees valid I/O port.
    unsafe {
        core::arch::asm!(
            "in al, dx",
            out("al") value,
            in("dx") port,
            options(nomem, nostack, preserves_flags)
        );
    }
    value
}
