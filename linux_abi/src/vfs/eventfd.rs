#![forbid(unsafe_code)]

use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::sync::SpinLock;

use crate::syscall::epoll::{POLLIN, POLLOUT};
use crate::syscall::fs::PIPE_RETRY_SENTINEL;

const MAX_COUNTER: u64 = u64::MAX - 1;

struct Counter {
    value: u64,
    readable_epoch: u64,
    writable_epoch: u64,
}

pub struct EventFd {
    semaphore: bool,
    counter: SpinLock<Counter>,
}

impl EventFd {
    pub fn new(initval: u32, semaphore: bool) -> Self {
        Self {
            semaphore,
            counter: SpinLock::new(Counter {
                value: u64::from(initval),
                readable_epoch: 0,
                writable_epoch: 0,
            }),
        }
    }

    pub fn readiness(&self) -> (u32, [u64; 2]) {
        let counter = self.counter.lock();
        let mask = if counter.value != 0 { POLLIN } else { 0 }
            | if counter.value < MAX_COUNTER { POLLOUT } else { 0 };
        (mask, [counter.readable_epoch, counter.writable_epoch])
    }

    pub fn read(&self, addr: u64, len: usize, nonblocking: bool) -> isize {
        if len < 8 {
            return -22;
        }
        if ostd::mm::validate_user_buffer(addr, 8, true).is_err() {
            return -14;
        }
        let mut counter = self.counter.lock();
        if counter.value == 0 {
            return if nonblocking { -11 } else { PIPE_RETRY_SENTINEL };
        }
        let result = if self.semaphore { 1 } else { counter.value };
        if counter.value == MAX_COUNTER {
            counter.writable_epoch = counter.writable_epoch.wrapping_add(1);
        }
        counter.value -= result;
        drop(counter);
        ostd::scheduler::wake_io_waiters();
        if write_user_bytes(addr, &result.to_le_bytes()).is_ok() { 8 } else { -14 }
    }

    pub fn write(&self, addr: u64, len: usize, nonblocking: bool) -> isize {
        if len < 8 {
            return -22;
        }
        let mut bytes = [0; 8];
        if read_user_bytes(addr, &mut bytes).is_err() {
            return -14;
        }
        let value = u64::from_le_bytes(bytes);
        if value == u64::MAX {
            return -22;
        }
        let mut counter = self.counter.lock();
        if value > MAX_COUNTER - counter.value {
            return if nonblocking { -11 } else { PIPE_RETRY_SENTINEL };
        }
        if counter.value == 0 && value != 0 {
            counter.readable_epoch = counter.readable_epoch.wrapping_add(1);
        }
        counter.value += value;
        drop(counter);
        if value != 0 {
            ostd::scheduler::wake_io_waiters();
        }
        8
    }
}
