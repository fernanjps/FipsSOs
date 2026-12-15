#![forbid(unsafe_code)]

//! Linux `signalfd(2)` / `signalfd4(2)` signal-reading file descriptor integrated with `epoll`/`poll`/`select`.

use core::sync::atomic::{AtomicU64, Ordering};

pub const SFD_NONBLOCK: u64 = 0x800;
pub const SFD_CLOEXEC: u64 = 0x80000;
pub const SIGNALFD_SIGINFO_SIZE: usize = 128;

// SIGKILL (9, bit 8) and SIGSTOP (19, bit 18) can never be masked or consumed by signalfd.
const UNMASKABLE_SIGNALS: u64 = (1u64 << 8) | (1u64 << 18);
const SFD_POLLIN: u32 = 0x0001;

/// Encodes a 128-byte Linux x86_64 `struct signalfd_siginfo`.
pub fn encode_signalfd_siginfo(signo: u32, pid: u32, uid: u32, code: i32) -> [u8; SIGNALFD_SIGINFO_SIZE] {
    let mut raw = [0u8; SIGNALFD_SIGINFO_SIZE];
    raw[0..4].copy_from_slice(&signo.to_le_bytes()); // ssi_signo
    raw[4..8].copy_from_slice(&0i32.to_le_bytes()); // ssi_errno
    raw[8..12].copy_from_slice(&code.to_le_bytes()); // ssi_code
    raw[12..16].copy_from_slice(&pid.to_le_bytes()); // ssi_pid
    raw[16..20].copy_from_slice(&uid.to_le_bytes()); // ssi_uid
    raw
}

pub struct SignalFd {
    mask: AtomicU64,
    mask_epoch: AtomicU64,
}

impl SignalFd {
    pub fn new(mask: u64) -> Self {
        Self {
            mask: AtomicU64::new(mask & !UNMASKABLE_SIGNALS),
            mask_epoch: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn mask(&self) -> u64 {
        self.mask.load(Ordering::Acquire)
    }

    pub fn set_mask(&self, mask: u64) {
        self.mask.store(mask & !UNMASKABLE_SIGNALS, Ordering::Release);
        self.mask_epoch.fetch_add(1, Ordering::Release);
        #[cfg(not(test))]
        ostd::scheduler::wake_io_waiters();
    }

    #[cfg(not(test))]
    pub fn readiness(&self, slot: u64) -> (u32, [u64; 2]) {
        let mask = self.mask();
        let (pending, epoch) = ostd::scheduler::signalfd_readiness(slot, mask);
        let ev = if pending != 0 { SFD_POLLIN } else { 0 };
        let ep = epoch.wrapping_add(self.mask_epoch.load(Ordering::Acquire));
        (ev, [ep, 0])
    }

    #[cfg(not(test))]
    pub fn read(&self, slot: u64, addr: u64, len: usize, nonblocking: bool) -> isize {
        if len < SIGNALFD_SIGINFO_SIZE {
            return -22; // -EINVAL
        }
        // Exclude concurrent munmap/mprotect between validation and consuming signals.
        let _vm = crate::vfs::page_cache::lock_vm_operations();
        let max_records = (len / SIGNALFD_SIGINFO_SIZE).min(16);
        let check_bytes = max_records * SIGNALFD_SIGINFO_SIZE;
        if ostd::mm::validate_user_buffer(addr, check_bytes, true).is_err() {
            return -14; // -EFAULT
        }
        let mask = self.mask();
        let mut done = 0usize;
        for _ in 0..max_records {
            let Some((signo, pid, uid, code)) =
                ostd::scheduler::pop_pending_signal_for_signalfd(slot, mask)
            else {
                break;
            };
            let info = encode_signalfd_siginfo(signo, pid, uid, code);
            if ostd::arch::syscall::write_user_bytes(addr + done as u64, &info).is_err() {
                return if done > 0 { done as isize } else { -14 };
            }
            done += SIGNALFD_SIGINFO_SIZE;
        }
        if done > 0 {
            done as isize
        } else if nonblocking {
            -11 // -EAGAIN
        } else {
            crate::syscall::fs::PIPE_RETRY_SENTINEL
        }
    }
}
