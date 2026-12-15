#![forbid(unsafe_code)]

//! Linux `eventfd(2)` / `eventfd2(2)` counter/semaphore descriptor with `EPOLLET` epochs.

pub const EFD_SEMAPHORE: u64 = 1;
pub const EFD_NONBLOCK: u64 = 0x800;
pub const EFD_CLOEXEC: u64 = 0x80000;
pub const EFD_MAX_COUNTER: u64 = u64::MAX - 1;

const EFD_POLLIN: u32 = 0x0001;
const EFD_POLLOUT: u32 = 0x0004;

/// Pure state machine for `eventfd`/`eventfd2` (shared by kernel and host unit tests).
#[derive(Debug, Clone, Copy)]
pub struct EventFdCore {
    pub semaphore: bool,
    pub value: u64,
    pub readable_epoch: u64,
    pub writable_epoch: u64,
}

impl EventFdCore {
    pub const fn new(initval: u32, semaphore: bool) -> Self {
        Self {
            semaphore,
            value: initval as u64,
            readable_epoch: 0,
            writable_epoch: 0,
        }
    }

    /// Returns `(POLL_MASK, [readable_epoch, writable_epoch])`.
    #[inline]
    pub const fn readiness(&self) -> (u32, [u64; 2]) {
        let mut mask = 0u32;
        if self.value != 0 {
            mask |= EFD_POLLIN;
        }
        if self.value < EFD_MAX_COUNTER {
            mask |= EFD_POLLOUT;
        }
        (mask, [self.readable_epoch, self.writable_epoch])
    }

    /// Consumes the counter (full value in normal mode, `1` in `EFD_SEMAPHORE` mode).
    /// Returns `Ok(val)` or `Err(-11)` when counter is `0`.
    pub fn try_read(&mut self) -> Result<u64, i64> {
        if self.value == 0 {
            return Err(-11); // -EAGAIN
        }
        let result = if self.semaphore { 1 } else { self.value };
        if self.value == EFD_MAX_COUNTER {
            self.writable_epoch = self.writable_epoch.wrapping_add(1);
        }
        self.value -= result;
        Ok(result)
    }

    /// Adds `add_val` to the counter, rejecting `u64::MAX` (`-EINVAL`) and overflow (`-EAGAIN`).
    pub fn try_write(&mut self, add_val: u64) -> Result<(), i64> {
        if add_val == u64::MAX {
            return Err(-22); // -EINVAL
        }
        if add_val > EFD_MAX_COUNTER - self.value {
            return Err(-11); // -EAGAIN (would overflow)
        }
        self.value += add_val;
        if add_val != 0 {
            self.readable_epoch = self.readable_epoch.wrapping_add(1);
        }
        Ok(())
    }
}

#[cfg(not(test))]
mod kernel_impl {
    use core::sync::atomic::{AtomicU64, Ordering};
    use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
    use ostd::sync::SpinLock;

    use super::EventFdCore;
    use crate::syscall::fs::PIPE_RETRY_SENTINEL;

    pub struct EventFd {
        state: SpinLock<EventFdCore>,
        event_epoch: AtomicU64,
    }

    impl EventFd {
        pub fn new(initval: u32, semaphore: bool) -> Self {
            Self {
                state: SpinLock::new(EventFdCore::new(initval, semaphore)),
                event_epoch: AtomicU64::new(0),
            }
        }

        pub fn readiness(&self) -> (u32, [u64; 2]) {
            let (mask, [r_ep, w_ep]) = self.state.lock().readiness();
            let _ = self.event_epoch.load(Ordering::Acquire);
            (mask, [r_ep, w_ep])
        }

        pub fn read(&self, addr: u64, len: usize, nonblocking: bool) -> isize {
            if len < 8 {
                return -22; // -EINVAL
            }
            if ostd::mm::validate_user_buffer(addr, 8, true).is_err() {
                return -14; // -EFAULT
            }
            let result = {
                let mut st = self.state.lock();
                match st.try_read() {
                    Ok(v) => v,
                    Err(_) => return if nonblocking { -11 } else { PIPE_RETRY_SENTINEL },
                }
            };
            self.event_epoch.fetch_add(1, Ordering::Release);
            ostd::scheduler::wake_io_waiters();
            if write_user_bytes(addr, &result.to_le_bytes()).is_ok() {
                8
            } else {
                -14
            }
        }

        pub fn write(&self, addr: u64, len: usize, nonblocking: bool) -> isize {
            if len < 8 {
                return -22; // -EINVAL
            }
            let mut bytes = [0u8; 8];
            if read_user_bytes(addr, &mut bytes).is_err() {
                return -14; // -EFAULT
            }
            let value = u64::from_le_bytes(bytes);
            {
                let mut st = self.state.lock();
                match st.try_write(value) {
                    Ok(()) => {}
                    Err(-22) => return -22,
                    Err(_) => return if nonblocking { -11 } else { PIPE_RETRY_SENTINEL },
                }
            }
            if value != 0 {
                self.event_epoch.fetch_add(1, Ordering::Release);
                ostd::scheduler::wake_io_waiters();
            }
            8
        }
    }
}

#[cfg(not(test))]
pub use kernel_impl::EventFd;
