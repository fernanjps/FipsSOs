#![forbid(unsafe_code)]
#![no_std]
#![no_main]

extern crate alloc;

use kernel_objects::Executor;
use ostd::sync::SpinLock;

static KERNEL_EXECUTOR: SpinLock<Option<Executor>> = SpinLock::new(None);

fn poll_kernel_executor() {
    let Some(mut executor) = KERNEL_EXECUTOR.lock().take() else {
        return;
    };
    executor.poll_ready();
    *KERNEL_EXECUTOR.lock() = Some(executor);
}

/// Prints to both the hardware serial port (`0x3F8`) and the visual Framebuffer console (`1280x800`).
#[macro_export]
macro_rules! dual_println {
    ($($arg:tt)*) => {{
        ostd::early_println!($($arg)*);
        ostd::fb_println!($($arg)*);
    }};
}

mod boot_checks;
mod process_launch;

ostd::kernel_main!(fipsos_main);

fn fipsos_main() {
    ostd::boot::init();
    linux_abi::init();
    linux_abi::syscall::bootcfg_ctl::load_and_apply_startup();
    if ostd::boot::is_quiet_boot() && !ostd::fb_console::is_splash_active() {
        ostd::fb_console::begin_boot_splash(100, "Iniciando sistema...");
    }
    ostd::fb_console::update_boot_splash(100, "Iniciando sistema...");
    ostd::scheduler::mark_boot_complete();
    dual_println!(
        "[FipSOs] Framekernel FipSOs v9.13.1 activo (BOOT_MODE={} | Direct FAT32 | CoW DiskFS | Cgroups | /proc | Decoupled WebPanel).",
        ostd::boot::boot_mode_str()
    );

    boot_checks::run_boot_diagnostics();
    let mut executor = Executor::new();
    boot_checks::run_kernel_objects_executor_check(&mut executor);
    *KERNEL_EXECUTOR.lock() = Some(executor);
    ostd::scheduler::register_executor_poll(poll_kernel_executor);
    ostd::fb_console::finish_boot_splash();
    process_launch::launch_system_processes();
}
