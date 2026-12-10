#[cfg(target_arch = "x86_64")]
pub mod x86_64;

#[cfg(target_arch = "aarch64")]
pub mod aarch64;

#[cfg(target_arch = "x86_64")]
pub use x86_64::{current_cpu_id, current_cpu_index, entropy, fpu, halt_loop, idt, init, input_events, keyboard, mouse, msr, perf, sensors, serial, sigframe, smp, syscall, topology, without_interrupts};

#[cfg(target_arch = "aarch64")]
pub use aarch64::{entropy, halt_loop, init, perf, serial, syscall, topology};
