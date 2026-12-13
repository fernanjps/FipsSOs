use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

#[cfg(not(target_arch = "x86_64"))]
static SPINLOCK_DEPTH: [AtomicU32; crate::scheduler::MAX_CPUS] =
    [const { AtomicU32::new(0) }; crate::scheduler::MAX_CPUS];

#[cfg(not(target_arch = "x86_64"))]
static SPINLOCK_SAVED_IF: [AtomicBool; crate::scheduler::MAX_CPUS] =
    [const { AtomicBool::new(false) }; crate::scheduler::MAX_CPUS];

static IRQ_DEPTH: [AtomicU32; crate::scheduler::MAX_CPUS] =
    [const { AtomicU32::new(0) }; crate::scheduler::MAX_CPUS];

/// Marks entry into a hardware IRQ handler on the calling CPU.
pub(crate) struct IrqDepthGuard(usize);

impl IrqDepthGuard {
    #[inline]
    pub(crate) fn enter() -> Self {
        let idx = crate::arch::current_cpu_index().min(crate::scheduler::MAX_CPUS - 1);
        IRQ_DEPTH[idx].fetch_add(1, Ordering::Relaxed);
        Self(idx)
    }
}

impl Drop for IrqDepthGuard {
    #[inline]
    fn drop(&mut self) {
        let _ = IRQ_DEPTH[self.0]
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |d| Some(d.saturating_sub(1)));
    }
}

/// Returns the active hardware IRQ nesting depth on the calling CPU (`0` in task/syscall context).
#[inline]
pub fn current_cpu_irq_depth() -> u32 {
    let idx = crate::arch::current_cpu_index().min(crate::scheduler::MAX_CPUS - 1);
    IRQ_DEPTH[idx].load(Ordering::Relaxed)
}

#[inline]
fn enter_irq_spinlock(cpu: usize, irq_was_enabled: bool) {
    #[cfg(target_arch = "x86_64")]
    crate::arch::x86_64::user_ctx::cpu_spinlock_enter(cpu, irq_was_enabled);
    #[cfg(not(target_arch = "x86_64"))]
    {
        if SPINLOCK_DEPTH[cpu].fetch_add(1, Ordering::Relaxed) == 0 {
            SPINLOCK_SAVED_IF[cpu].store(irq_was_enabled, Ordering::Relaxed);
        }
    }
}

#[inline]
fn exit_irq_spinlock(cpu: usize) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        crate::arch::x86_64::user_ctx::cpu_spinlock_exit(cpu)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let prev = SPINLOCK_DEPTH[cpu]
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |d| Some(d.saturating_sub(1)))
            .unwrap_or(0);
        if prev == 1 {
            SPINLOCK_SAVED_IF[cpu].swap(false, Ordering::Relaxed)
        } else {
            false
        }
    }
}

#[inline]
fn force_dec_irq_spinlock(cpu: usize) {
    #[cfg(target_arch = "x86_64")]
    crate::arch::x86_64::user_ctx::cpu_spinlock_force_dec(cpu);
    #[cfg(not(target_arch = "x86_64"))]
    {
        let prev = SPINLOCK_DEPTH[cpu]
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |d| Some(d.saturating_sub(1)))
            .unwrap_or(0);
        if prev <= 1 {
            SPINLOCK_SAVED_IF[cpu].store(false, Ordering::Relaxed);
        }
    }
}

/// Returns the number of IRQ-disabling `SpinLockGuard`s currently held on this CPU.
#[inline]
pub fn current_cpu_spinlock_depth() -> u32 {
    let idx = crate::arch::current_cpu_index().min(crate::scheduler::MAX_CPUS - 1);
    #[cfg(target_arch = "x86_64")]
    {
        crate::arch::x86_64::user_ctx::cpu_spinlock_depth(idx)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        SPINLOCK_DEPTH[idx].load(Ordering::Relaxed)
    }
}

/// Safe mutual exclusion spinlock primitive provided by `ostd` for `#![forbid(unsafe_code)]` crates.
pub type SpinLock<T> = KernelMutex<T, true>;

/// Exclusive task-context access with interrupt service available during DMA.
pub type IoMutex<T> = KernelMutex<T, false>;

pub struct KernelMutex<T, const IRQ_SAVE: bool = true> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

// SAFETY: `KernelMutex<T, IRQ>` serializes all mutable access to `T` across threads/cores.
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
        // SAFETY: Restoring IF=1 via `sti` only on outermost `SPINLOCK_DEPTH: 1 -> 0` transition.
        unsafe {
            core::arch::asm!("sti", options(nomem, nostack, preserves_flags));
        }
    }
}

impl<T, const IRQ: bool> KernelMutex<T, IRQ> {
    /// Creates a new unlocked `KernelMutex<T, IRQ>`.
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(value),
        }
    }

    /// Acquires the lock, saving per-CPU `IF` on `0 -> 1` when `IRQ == true`.
    pub fn lock(&self) -> SpinLockGuard<'_, T, IRQ> {
        let holder_cpu = if IRQ {
            let was_enabled = save_flags_and_disable_irq();
            let cpu = crate::arch::current_cpu_index().min(crate::scheduler::MAX_CPUS - 1);
            enter_irq_spinlock(cpu, was_enabled);
            cpu as u8
        } else {
            debug_assert!(
                current_cpu_irq_depth() == 0,
                "IoMutex::lock() must not be acquired inside an IRQ handler"
            );
            crate::arch::current_cpu_index().min(crate::scheduler::MAX_CPUS - 1) as u8
        };
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        SpinLockGuard {
            lock: self,
            holder_cpu,
            _local: core::marker::PhantomData,
        }
    }

    /// Attempts to acquire the lock without spinning (IRQ-safe).
    pub fn try_lock(&self) -> Option<SpinLockGuard<'_, T, IRQ>> {
        let was_enabled = IRQ && save_flags_and_disable_irq();
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            let holder_cpu = crate::arch::current_cpu_index().min(crate::scheduler::MAX_CPUS - 1) as u8;
            if IRQ {
                enter_irq_spinlock(holder_cpu as usize, was_enabled);
            }
            Some(SpinLockGuard {
                lock: self,
                holder_cpu,
                _local: core::marker::PhantomData,
            })
        } else {
            if IRQ {
                restore_irq(was_enabled);
            }
            None
        }
    }

    /// Forcibly releases the lock exclusively during terminal kernel panics / unrecoverable exceptions.
    ///
    /// # Safety
    /// Must only be used in terminal panic/exception handlers where another holder cannot continue.
    pub(crate) unsafe fn force_unlock_in_panic(&self) {
        if self.locked.swap(false, Ordering::Release) && IRQ {
            let cpu = crate::arch::current_cpu_index().min(crate::scheduler::MAX_CPUS - 1);
            force_dec_irq_spinlock(cpu);
        }
    }
}

/// RAII guard that releases the `KernelMutex` and restores `IF` only on `SPINLOCK_DEPTH: 1 -> 0`.
pub struct SpinLockGuard<'a, T, const IRQ: bool = true> {
    _local: core::marker::PhantomData<*mut T>,
    lock: &'a KernelMutex<T, IRQ>,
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
        if IRQ {
            let restore = exit_irq_spinlock(self.holder_cpu as usize);
            restore_irq(restore);
        }
    }
}
