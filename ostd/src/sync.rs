use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

static SPINLOCK_DEPTH: [AtomicU32; crate::scheduler::MAX_CPUS] =
    [const { AtomicU32::new(0) }; crate::scheduler::MAX_CPUS];

/// Returns the number of IRQ-disabling `SpinLockGuard`s currently held on this CPU.
#[inline]
pub fn current_cpu_spinlock_depth() -> u32 {
    let idx = crate::arch::current_cpu_index().min(crate::scheduler::MAX_CPUS - 1);
    SPINLOCK_DEPTH[idx].load(Ordering::Relaxed)
}

/// Safe mutual exclusion spinlock primitive provided by `ostd` for `#![forbid(unsafe_code)]` crates.
pub type SpinLock<T> = KernelMutex<T, true>;

/// Exclusive task-context access with interrupt service available during DMA.
pub type IoMutex<T> = KernelMutex<T, false>;

pub struct KernelMutex<T, const IRQ_SAVE: bool = true> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

// SAFETY: `SpinLock<T>` serializes all mutable access to `T` across threads/cores.
unsafe impl<T: Send, const IRQ: bool> Sync for KernelMutex<T, IRQ> {}
unsafe impl<T: Send, const IRQ: bool> Send for KernelMutex<T, IRQ> {}

#[inline]
fn save_flags_and_disable_irq() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        let rflags: u64;
        // SAFETY: Reading RFLAGS and disabling interrupts via `cli` in Ring 0.
        unsafe {
            core::arch::asm!(
                "pushfq",
                "pop {}",
                "cli",
                out(reg) rflags,
                options(nomem, nostack, preserves_flags)
            );
        }
        (rflags & (1 << 9)) != 0
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

#[inline]
fn restore_irq(was_enabled: bool) {
    #[cfg(target_arch = "x86_64")]
    if was_enabled {
        // SAFETY: Restoring IF=1 via `sti` only if interrupts were enabled prior to lock acquisition.
        unsafe {
            core::arch::asm!("sti", options(nomem, nostack, preserves_flags));
        }
    }
}

impl<T, const IRQ: bool> KernelMutex<T, IRQ> {
    /// Creates a new unlocked `SpinLock<T>`.
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(value),
        }
    }

    /// Acquires the lock with IRQ-save semantics (`cli` while held), returning an RAII `SpinLockGuard`.
    pub fn lock(&self) -> SpinLockGuard<'_, T, IRQ> {
        let irq_was_enabled = IRQ && save_flags_and_disable_irq();
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let holder_cpu = crate::arch::current_cpu_index().min(crate::scheduler::MAX_CPUS - 1) as u8;
        if IRQ { SPINLOCK_DEPTH[holder_cpu as usize].fetch_add(1, Ordering::Relaxed); }
        SpinLockGuard {
            lock: self,
            irq_was_enabled,
            holder_cpu,
            _local: core::marker::PhantomData,
        }
    }

    /// Attempts to acquire the lock without spinning (IRQ-safe).
    pub fn try_lock(&self) -> Option<SpinLockGuard<'_, T, IRQ>> {
        let irq_was_enabled = IRQ && save_flags_and_disable_irq();
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            let holder_cpu = crate::arch::current_cpu_index().min(crate::scheduler::MAX_CPUS - 1) as u8;
            if IRQ { SPINLOCK_DEPTH[holder_cpu as usize].fetch_add(1, Ordering::Relaxed); }
            Some(SpinLockGuard {
                lock: self,
                irq_was_enabled,
                holder_cpu,
                _local: core::marker::PhantomData,
            })
        } else {
            restore_irq(irq_was_enabled);
            None
        }
    }

    /// Forcibly releases the lock.
    ///
    /// # Safety
    /// Must only be used in emergency panics or exception handlers to avoid deadlock.
    pub unsafe fn force_unlock(&self) {
        self.locked.store(false, Ordering::Release);
    }
}

/// RAII guard that releases the `SpinLock` and restores previous `IF` state when dropped.
pub struct SpinLockGuard<'a, T, const IRQ: bool = true> {
    _local: core::marker::PhantomData<*mut T>,
    lock: &'a KernelMutex<T, IRQ>,
    irq_was_enabled: bool,
    holder_cpu: u8,
}

impl<T, const IRQ: bool> Deref for SpinLockGuard<'_, T, IRQ> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: Lock is exclusively held by this guard.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T, const IRQ: bool> DerefMut for SpinLockGuard<'_, T, IRQ> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: Lock is exclusively held by this guard.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T, const IRQ: bool> Drop for SpinLockGuard<'_, T, IRQ> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
        if IRQ { SPINLOCK_DEPTH[self.holder_cpu as usize].fetch_sub(1, Ordering::Relaxed); }
        restore_irq(self.irq_was_enabled);
    }
}
