#![forbid(unsafe_code)]

//! Linux `timerfd_create(2)` / `timerfd_settime(2)` / `timerfd_gettime(2)` backed by real monotonic
//! nanosecond time (`ostd::time::monotonic_ns`) with `epoll`/`poll`/`select` deadline integration.

pub const CLOCK_REALTIME: u32 = 0;
pub const CLOCK_MONOTONIC: u32 = 1;

pub const TFD_NONBLOCK: u64 = 0x800;
pub const TFD_CLOEXEC: u64 = 0x80000;
pub const TFD_TIMER_ABSTIME: u64 = 0x1;
pub const TFD_TIMER_CANCEL_ON_SET: u64 = 0x2;

const TFD_POLLIN: u32 = 0x0001;
pub const NS_PER_SEC: u64 = 1_000_000_000;

/// Validated `struct itimerspec` in nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ItimerSpecNs {
    pub interval_ns: u64,
    pub value_ns: u64,
}

impl ItimerSpecNs {
    pub fn from_linux_bytes(raw: &[u8; 32]) -> Result<Self, i64> {
        let int_sec = i64::from_le_bytes(raw[0..8].try_into().unwrap());
        let int_nsec = i64::from_le_bytes(raw[8..16].try_into().unwrap());
        let val_sec = i64::from_le_bytes(raw[16..24].try_into().unwrap());
        let val_nsec = i64::from_le_bytes(raw[24..32].try_into().unwrap());
        if int_sec < 0
            || val_sec < 0
            || !(0..NS_PER_SEC as i64).contains(&int_nsec)
            || !(0..NS_PER_SEC as i64).contains(&val_nsec)
        {
            return Err(-22); // -EINVAL
        }
        let interval_ns = (int_sec as u64)
            .saturating_mul(NS_PER_SEC)
            .saturating_add(int_nsec as u64);
        let value_ns = (val_sec as u64)
            .saturating_mul(NS_PER_SEC)
            .saturating_add(val_nsec as u64);
        Ok(Self {
            interval_ns,
            value_ns,
        })
    }

    pub fn to_linux_bytes(self) -> [u8; 32] {
        let mut raw = [0u8; 32];
        let int_sec = (self.interval_ns / NS_PER_SEC) as i64;
        let int_nsec = (self.interval_ns % NS_PER_SEC) as i64;
        let val_sec = (self.value_ns / NS_PER_SEC) as i64;
        let val_nsec = (self.value_ns % NS_PER_SEC) as i64;
        raw[0..8].copy_from_slice(&int_sec.to_le_bytes());
        raw[8..16].copy_from_slice(&int_nsec.to_le_bytes());
        raw[16..24].copy_from_slice(&val_sec.to_le_bytes());
        raw[24..32].copy_from_slice(&val_nsec.to_le_bytes());
        raw
    }
}

/// Pure state machine for one-shot and periodic `timerfd` expiration accounting.
#[derive(Debug, Clone, Copy)]
pub struct TimerFdCore {
    pub clock_id: u32,
    pub armed: bool,
    pub next_exp_mono_ns: u64,
    pub interval_ns: u64,
    pub expirations: u64,
    pub event_epoch: u64,
}

impl TimerFdCore {
    pub const fn new(clock_id: u32) -> Self {
        Self {
            clock_id,
            armed: false,
            next_exp_mono_ns: 0,
            interval_ns: 0,
            expirations: 0,
            event_epoch: 0,
        }
    }

    /// Advances accumulated expirations up to `now_mono_ns`, returning total unread expirations.
    pub fn advance_at(&mut self, now_mono_ns: u64) -> u64 {
        if self.armed && now_mono_ns >= self.next_exp_mono_ns {
            if self.interval_ns == 0 {
                self.expirations = self.expirations.saturating_add(1);
                self.armed = false;
                self.next_exp_mono_ns = 0;
            } else {
                let elapsed = now_mono_ns - self.next_exp_mono_ns;
                let fired = (elapsed / self.interval_ns).saturating_add(1);
                self.expirations = self.expirations.saturating_add(fired);
                self.next_exp_mono_ns = self
                    .next_exp_mono_ns
                    .saturating_add(fired.saturating_mul(self.interval_ns));
            }
            self.event_epoch = self.event_epoch.wrapping_add(1);
        }
        self.expirations
    }

    /// Returns `(interval_ns, remaining_ns)` at `now_mono_ns` for `timerfd_gettime`.
    pub fn gettime_at(&mut self, now_mono_ns: u64) -> ItimerSpecNs {
        let _ = self.advance_at(now_mono_ns);
        if !self.armed {
            return ItimerSpecNs::default();
        }
        ItimerSpecNs {
            interval_ns: self.interval_ns,
            value_ns: self.next_exp_mono_ns.saturating_sub(now_mono_ns),
        }
    }

    /// Arms or disarms the timer, returning the previous remaining `ItimerSpecNs`.
    pub fn settime_at(
        &mut self,
        flags: u64,
        new_val: ItimerSpecNs,
        now_mono_ns: u64,
        now_real_ns: u64,
    ) -> Result<ItimerSpecNs, i64> {
        if (flags & !(TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET)) != 0 {
            return Err(-22); // -EINVAL
        }
        if (flags & TFD_TIMER_CANCEL_ON_SET) != 0 && (flags & TFD_TIMER_ABSTIME) == 0 {
            return Err(-22); // -EINVAL
        }
        let old = self.gettime_at(now_mono_ns);
        self.expirations = 0;
        if new_val.value_ns == 0 {
            self.armed = false;
            self.next_exp_mono_ns = 0;
            self.interval_ns = 0;
            return Ok(old);
        }
        let target_mono = if (flags & TFD_TIMER_ABSTIME) != 0 {
            if self.clock_id == CLOCK_REALTIME {
                if new_val.value_ns <= now_real_ns {
                    now_mono_ns
                } else {
                    now_mono_ns.saturating_add(new_val.value_ns - now_real_ns)
                }
            } else {
                new_val.value_ns
            }
        } else {
            now_mono_ns.saturating_add(new_val.value_ns)
        };
        self.armed = true;
        self.interval_ns = new_val.interval_ns;
        self.next_exp_mono_ns = target_mono;
        self.event_epoch = self.event_epoch.wrapping_add(1);
        Ok(old)
    }

    /// Consumes accumulated expirations at `now_mono_ns`, returning `Err(-11)` if none ready.
    pub fn try_read_at(&mut self, now_mono_ns: u64) -> Result<u64, i64> {
        let count = self.advance_at(now_mono_ns);
        if count == 0 {
            return Err(-11); // -EAGAIN
        }
        self.expirations = 0;
        Ok(count)
    }

    /// Returns `(POLL_MASK, [event_epoch, 0])` at `now_mono_ns`.
    pub fn readiness_at(&mut self, now_mono_ns: u64) -> (u32, [u64; 2]) {
        let count = self.advance_at(now_mono_ns);
        let mask = if count > 0 { TFD_POLLIN } else { 0 };
        (mask, [self.event_epoch, 0])
    }

    /// Returns the next monotonic nanosecond deadline if armed and not yet expired.
    pub fn next_deadline_mono_ns_at(&mut self, now_mono_ns: u64) -> Option<u64> {
        if self.advance_at(now_mono_ns) > 0 {
            return Some(now_mono_ns);
        }
        self.armed.then_some(self.next_exp_mono_ns)
    }
}

#[cfg(not(test))]
mod kernel_impl {
    use ostd::arch::syscall::write_user_bytes;
    use ostd::sync::SpinLock;

    use super::{ItimerSpecNs, TimerFdCore};
    use crate::syscall::fs::PIPE_RETRY_SENTINEL;

    pub struct TimerFd {
        state: SpinLock<TimerFdCore>,
    }

    impl TimerFd {
        pub fn new(clock_id: u32) -> Self {
            Self {
                state: SpinLock::new(TimerFdCore::new(clock_id)),
            }
        }

        pub fn settime(&self, flags: u64, new_val: ItimerSpecNs) -> Result<ItimerSpecNs, i64> {
            let now_mono = ostd::time::monotonic_ns();
            let now_real = ostd::time::realtime_ns();
            let (old, immediate) = {
                let mut st = self.state.lock();
                let old = st.settime_at(flags, new_val, now_mono, now_real)?;
                let imm = st.advance_at(now_mono) > 0;
                (old, imm)
            };
            if immediate {
                ostd::scheduler::wake_io_waiters();
            }
            Ok(old)
        }

        pub fn gettime(&self) -> ItimerSpecNs {
            let now_mono = ostd::time::monotonic_ns();
            self.state.lock().gettime_at(now_mono)
        }

        pub fn readiness(&self) -> (u32, [u64; 2]) {
            let now_mono = ostd::time::monotonic_ns();
            self.state.lock().readiness_at(now_mono)
        }

        pub fn next_deadline_mono_ns(&self) -> Option<u64> {
            let now_mono = ostd::time::monotonic_ns();
            self.state.lock().next_deadline_mono_ns_at(now_mono)
        }

        pub fn read(&self, addr: u64, len: usize, nonblocking: bool) -> isize {
            if len < 8 {
                return -22; // -EINVAL
            }
            if ostd::mm::validate_user_buffer(addr, 8, true).is_err() {
                return -14; // -EFAULT
            }
            let now_mono = ostd::time::monotonic_ns();
            let count = {
                let mut st = self.state.lock();
                match st.try_read_at(now_mono) {
                    Ok(c) => c,
                    Err(_) => return if nonblocking { -11 } else { PIPE_RETRY_SENTINEL },
                }
            };
            if write_user_bytes(addr, &count.to_le_bytes()).is_ok() {
                8
            } else {
                -14
            }
        }
    }
}

#[cfg(not(test))]
pub use kernel_impl::TimerFd;
