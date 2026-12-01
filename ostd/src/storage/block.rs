//! Multi-Disk Block Device Registry & Interrupt-Driven I/O Primitives (`ostd::storage::block`).
//!
//! Unifies concurrent access to independent physical storage controllers (`/dev/sda` on SATA AHCI
//! and `/dev/nvme0n1` on PCIe NVMe) while providing lock-free MSI wakeup primitives (`0x42`/`0x43`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub const BLOCK_SECTOR_SIZE: usize = 512;

/// Logical identifier for an independent physical block device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockDeviceId {
    Sata0,
    Nvme0n1,
}

/// Consolidated live snapshot of a physical block device.
#[derive(Debug, Clone, Copy)]
pub struct BlockDeviceInfo {
    pub id: BlockDeviceId,
    pub name: &'static str,
    pub dev_path: &'static str,
    pub backend: &'static str,
    pub major: u32,
    pub minor: u32,
    pub sector_size: usize,
    pub total_sectors: u64,
    pub sectors_read: u64,
    pub sectors_written: u64,
    pub msi_irqs: u64,
    pub irq_wakeups: u64,
    pub ready: bool,
}

/// Hardware MSI IRQ & wakeup counters for storage controllers (`0x42` AHCI, `0x43` NVMe).
#[derive(Debug, Clone, Copy, Default)]
pub struct BlockIrqStats {
    pub ahci_msi_irqs: u64,
    pub ahci_irq_wakeups: u64,
    pub nvme_msi_irqs: u64,
    pub nvme_irq_wakeups: u64,
}

/// Interrupt-enabling per-controller I/O serialization guard (does NOT execute `cli`).
///
/// Allows hardware MSI interrupts (`0x42` AHCI / `0x43` NVMe / `0x41` e1000e) to fire
/// while serializing DMA command slot / bounce buffer ownership across threads.
pub struct BlockIoGuard<'a> {
    busy: &'a AtomicBool,
}

impl<'a> BlockIoGuard<'a> {
    pub fn lock(busy: &'a AtomicBool) -> Self {
        while busy
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        Self { busy }
    }
}

impl Drop for BlockIoGuard<'_> {
    fn drop(&mut self) {
        self.busy.store(false, Ordering::Release);
    }
}

/// Waits for hardware completion (`is_done()`) or an IRQ epoch bump up to `deadline_tsc`.
///
/// When kernel boot is complete and no `SpinLockGuard` is held (`current_cpu_spinlock_depth() == 0`),
/// executes atomic x86_64 `sti; hlt` so hardware MSI vectors wake the CPU instead of busy-spinning.
/// Restores the caller's original `IF` flag before returning.
pub fn wait_irq_epoch(
    epoch: &AtomicU64,
    prev_epoch: u64,
    deadline_tsc: u64,
    mut is_done: impl FnMut() -> bool,
) -> (bool, bool) {
    #[cfg(target_arch = "x86_64")]
    {
        let rflags: u64;
        // SAFETY: Reading RFLAGS in Ring 0.
        unsafe {
            core::arch::asm!("pushfq", "pop {}", out(reg) rflags, options(nomem, preserves_flags));
        }
        let orig_if = (rflags & (1 << 9)) != 0;
        // Hardware MSI vectors (0x41 e1000e, 0x42 AHCI, 0x43 NVMe) are routed to BSP (CPU 0).
        // Only CPU 0 should `hlt` awaiting an MSI; APs poll `is_done()`/`epoch` directly so
        // they never stall for an entire 10 ms LAPIC timer tick per sector or packet.
        let can_irq_wait = crate::arch::current_cpu_index() == 0
            && crate::scheduler::is_boot_complete()
            && crate::sync::current_cpu_spinlock_depth() == 0;

        if is_done() {
            if can_irq_wait && !orig_if && epoch.load(Ordering::Acquire) == prev_epoch {
                // SAFETY: Drain any latched IRR interrupt briefly while no SpinLock is held, then restore CLI.
                unsafe {
                    core::arch::asm!("sti", "nop", "cli", options(nomem, nostack, preserves_flags));
                }
            }
            return (true, epoch.load(Ordering::Acquire) != prev_epoch);
        }

        while !crate::time::tsc_expired(deadline_tsc) {
            if is_done() {
                if can_irq_wait && !orig_if && epoch.load(Ordering::Acquire) == prev_epoch {
                    // SAFETY: Flush pending IRR vector safely before restoring CLI.
                    unsafe {
                        core::arch::asm!("sti", "nop", "cli", options(nomem, nostack, preserves_flags));
                    }
                }
                if can_irq_wait && !orig_if { unsafe { core::arch::asm!("cli", options(nomem, nostack)); } }
                return (true, epoch.load(Ordering::Acquire) != prev_epoch);
            }
            if can_irq_wait {
                // SAFETY: Atomic interrupt-window check -> `sti; hlt` avoids lost IRQ wakeups.
                unsafe {
                    core::arch::asm!("cli", options(nomem, nostack, preserves_flags));
                    let woke_now = epoch.load(Ordering::Acquire) != prev_epoch;
                    if !woke_now && !is_done() {
                        core::arch::asm!("sti", "hlt", options(nomem, nostack, preserves_flags));
                    } else {
                        core::arch::asm!("sti", options(nomem, nostack, preserves_flags));
                    }
                }
            } else {
                core::hint::spin_loop();
            }
        }

        if can_irq_wait {
            if orig_if {
                // SAFETY: Restoring caller's IF=1.
                unsafe { core::arch::asm!("sti", options(nomem, nostack, preserves_flags)) };
            } else {
                // SAFETY: Restoring caller's IF=0.
                unsafe { core::arch::asm!("cli", options(nomem, nostack, preserves_flags)) };
            }
        }
        let done = is_done();
        let woke = epoch.load(Ordering::Acquire) != prev_epoch;
        (done, woke)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        while !crate::time::tsc_expired(deadline_tsc) {
            if is_done() {
                if can_irq_wait && !orig_if { unsafe { core::arch::asm!("cli", options(nomem, nostack)); } }
                return (true, epoch.load(Ordering::Acquire) != prev_epoch);
            }
            core::hint::spin_loop();
        }
        (is_done(), epoch.load(Ordering::Acquire) != prev_epoch)
    }
}

/// Returns live telemetry for all ready physical block devices (`sda` and `nvme0n1`).
pub fn list_block_devices() -> Vec<BlockDeviceInfo> {
    let mut devs = Vec::new();
    let ahci = super::ahci::ahci_snapshot();
    if ahci.present {
        devs.push(BlockDeviceInfo {
            id: BlockDeviceId::Sata0,
            name: "sda",
            dev_path: "/dev/sda",
            backend: "SATA AHCI",
            major: 8,
            minor: 0,
            sector_size: BLOCK_SECTOR_SIZE,
            total_sectors: super::ahci::total_sectors(),
            sectors_read: ahci.sectors_read,
            sectors_written: ahci.sectors_written,
            msi_irqs: super::ahci::msi_irq_count(),
            irq_wakeups: super::ahci::irq_wakeup_count(),
            ready: super::ahci::is_ahci_ready(),
        });
    }
    let nvme = super::nvme::nvme_snapshot();
    if nvme.present && nvme.io_queues_ready {
        devs.push(BlockDeviceInfo {
            id: BlockDeviceId::Nvme0n1,
            name: "nvme0n1",
            dev_path: "/dev/nvme0n1",
            backend: "PCIe NVMe",
            major: 259,
            minor: 0,
            sector_size: BLOCK_SECTOR_SIZE,
            total_sectors: super::nvme::total_sectors(),
            sectors_read: nvme.sectors_read,
            sectors_written: nvme.sectors_written,
            msi_irqs: super::nvme::msi_irq_count(),
            irq_wakeups: super::nvme::irq_wakeup_count(),
            ready: super::nvme::is_nvme_ready(),
        });
    }
    devs
}

#[inline]
pub fn is_device_ready(dev: BlockDeviceId) -> bool {
    match dev {
        BlockDeviceId::Sata0 => super::ahci::is_ahci_ready(),
        BlockDeviceId::Nvme0n1 => super::nvme::is_nvme_ready(),
    }
}

#[inline]
pub fn device_total_sectors(dev: BlockDeviceId) -> u64 {
    match dev {
        BlockDeviceId::Sata0 => super::ahci::total_sectors(),
        BlockDeviceId::Nvme0n1 => super::nvme::total_sectors(),
    }
}

#[inline]
pub fn device_size_bytes(dev: BlockDeviceId) -> u64 {
    device_total_sectors(dev).saturating_mul(BLOCK_SECTOR_SIZE as u64)
}

#[inline]
pub fn raw_read_device_sectors(dev: BlockDeviceId, lba: u64, sector_count: usize, dst: &mut [u8]) -> Result<(), &'static str> {
    match dev {
        BlockDeviceId::Sata0 => super::ahci::read_sectors(lba, sector_count, dst),
        BlockDeviceId::Nvme0n1 => super::nvme::read_sectors(lba, sector_count, dst),
    }
}

#[inline]
pub fn raw_write_device_sectors(dev: BlockDeviceId, lba: u64, sector_count: usize, src: &[u8]) -> Result<(), &'static str> {
    match dev {
        BlockDeviceId::Sata0 => super::ahci::write_sectors(lba, sector_count, src),
        BlockDeviceId::Nvme0n1 => super::nvme::write_sectors(lba, sector_count, src),
    }
}

pub fn read_device_sectors_cached(dev: BlockDeviceId, lba: u64, sector_count: usize, dst: &mut [u8]) -> Result<(), &'static str> {
    if sector_count == 0 {
        return Ok(());
    }
    if dst.len() < sector_count.saturating_mul(BLOCK_SECTOR_SIZE) {
        return Err("Buffer destino demasiado pequeno");
    }
    super::cache::read_cached_sectors_batch(dev, lba, sector_count, dst)
}

pub fn write_device_sectors_writeback(dev: BlockDeviceId, lba: u64, sector_count: usize, src: &[u8]) -> Result<(), &'static str> {
    if sector_count == 0 {
        return Ok(());
    }
    if src.len() < sector_count.saturating_mul(BLOCK_SECTOR_SIZE) {
        return Err("Buffer origen demasiado pequeno");
    }
    for i in 0..sector_count {
        let off = i * BLOCK_SECTOR_SIZE;
        let mut sec = [0u8; BLOCK_SECTOR_SIZE];
        sec.copy_from_slice(&src[off..off + BLOCK_SECTOR_SIZE]);
        super::cache::write_cached_sector(dev, lba + i as u64, &sec, false)?;
    }
    Ok(())
}

pub fn read_device_sectors(dev: BlockDeviceId, lba: u64, sector_count: usize, dst: &mut [u8]) -> Result<(), &'static str> {
    read_device_sectors_cached(dev, lba, sector_count, dst)
}

pub fn write_device_sectors(dev: BlockDeviceId, lba: u64, sector_count: usize, src: &[u8]) -> Result<(), &'static str> {
    if sector_count == 0 {
        return Ok(());
    }
    if src.len() < sector_count.saturating_mul(BLOCK_SECTOR_SIZE) {
        return Err("Buffer origen demasiado pequeno");
    }
    for i in 0..sector_count {
        let off = i * BLOCK_SECTOR_SIZE;
        let mut sec = [0u8; BLOCK_SECTOR_SIZE];
        sec.copy_from_slice(&src[off..off + BLOCK_SECTOR_SIZE]);
        super::cache::write_cached_sector(dev, lba + i as u64, &sec, true)?;
    }
    Ok(())
}

/// Reads arbitrary byte ranges (`byte_offset..byte_offset+dst.len()`) from block device `dev`.
pub fn read_device_bytes(dev: BlockDeviceId, byte_offset: u64, dst: &mut [u8]) -> Result<usize, &'static str> {
    if !is_device_ready(dev) {
        return Err("Dispositivo de bloques no disponible");
    }
    let total_bytes = device_size_bytes(dev);
    if byte_offset >= total_bytes || dst.is_empty() {
        return Ok(0);
    }
    let avail = (total_bytes - byte_offset).min(dst.len() as u64) as usize;
    let mut done = 0usize;
    let mut sec_buf = [0u8; BLOCK_SECTOR_SIZE];
    while done < avail {
        let cur_off = byte_offset + done as u64;
        let lba = cur_off / (BLOCK_SECTOR_SIZE as u64);
        let in_sec = (cur_off % (BLOCK_SECTOR_SIZE as u64)) as usize;
        let rem = avail - done;
        if in_sec == 0 && rem >= BLOCK_SECTOR_SIZE {
            let secs = (rem / BLOCK_SECTOR_SIZE).min(8);
            let bytes = secs * BLOCK_SECTOR_SIZE;
            read_device_sectors_cached(dev, lba, secs, &mut dst[done..done + bytes])?;
            done += bytes;
        } else {
            read_device_sectors_cached(dev, lba, 1, &mut sec_buf)?;
            let take = rem.min(BLOCK_SECTOR_SIZE - in_sec);
            dst[done..done + take].copy_from_slice(&sec_buf[in_sec..in_sec + take]);
            done += take;
        }
    }
    Ok(done)
}

/// Writes arbitrary byte ranges (`byte_offset..byte_offset+src.len()`) to block device `dev`
/// with writeback sector caching and read-modify-write for partial 512-byte sectors.
pub fn write_device_bytes(dev: BlockDeviceId, byte_offset: u64, src: &[u8]) -> Result<usize, &'static str> {
    if !is_device_ready(dev) {
        return Err("Dispositivo de bloques no disponible");
    }
    let total_bytes = device_size_bytes(dev);
    if byte_offset >= total_bytes || src.is_empty() {
        return Ok(0);
    }
    let avail = (total_bytes - byte_offset).min(src.len() as u64) as usize;
    let mut done = 0usize;
    let mut sec_buf = [0u8; BLOCK_SECTOR_SIZE];
    while done < avail {
        let cur_off = byte_offset + done as u64;
        let lba = cur_off / (BLOCK_SECTOR_SIZE as u64);
        let in_sec = (cur_off % (BLOCK_SECTOR_SIZE as u64)) as usize;
        let rem = avail - done;
        if in_sec == 0 && rem >= BLOCK_SECTOR_SIZE {
            let secs = (rem / BLOCK_SECTOR_SIZE).min(8);
            let bytes = secs * BLOCK_SECTOR_SIZE;
            write_device_sectors_writeback(dev, lba, secs, &src[done..done + bytes])?;
            done += bytes;
        } else {
            read_device_sectors_cached(dev, lba, 1, &mut sec_buf)?;
            let put = rem.min(BLOCK_SECTOR_SIZE - in_sec);
            sec_buf[in_sec..in_sec + put].copy_from_slice(&src[done..done + put]);
            write_device_sectors_writeback(dev, lba, 1, &sec_buf)?;
            done += put;
        }
    }
    Ok(done)
}

#[inline]
pub fn flush_device_cache(dev: BlockDeviceId) -> Result<usize, &'static str> {
    super::cache::flush_device(dev)
}

#[inline]
pub fn flush_all_caches() -> Result<usize, &'static str> {
    super::cache::flush_all()
}

#[inline]
pub fn block_cache_stats() -> super::cache::BlockCacheStats {
    super::cache::stats()
}

/// Yields or halts briefly until an interrupt arrives or `deadline_tsc` expires.
pub fn wait_brief_event(deadline_tsc: u64) {
    crate::scheduler::on_sys_sched_yield(0, 0);
    #[cfg(target_arch = "x86_64")]
    if !crate::time::tsc_expired(deadline_tsc)
        && crate::scheduler::is_boot_complete()
        && crate::sync::current_cpu_spinlock_depth() == 0
        && !crate::scheduler::has_ready_tasks_for_cpu(crate::arch::current_cpu_index())
    {
        let rflags: u64;
        // SAFETY: Reading RFLAGS in Ring 0.
        unsafe {
            core::arch::asm!("pushfq", "pop {}", out(reg) rflags, options(nomem, preserves_flags));
        }
        let orig_if = (rflags & (1 << 9)) != 0;
        // SAFETY: Brief interrupt-enabled halt with no spinlocks held; restores IF.
        unsafe {
            core::arch::asm!("sti", "hlt", options(nomem, nostack, preserves_flags));
            if !orig_if {
                core::arch::asm!("cli", options(nomem, nostack, preserves_flags));
            }
        }
    }
}

/// Returns combined hardware MSI & wakeup counters for AHCI (`0x42`) and NVMe (`0x43`).
pub fn block_irq_stats() -> BlockIrqStats {
    BlockIrqStats {
        ahci_msi_irqs: super::ahci::msi_irq_count(),
        ahci_irq_wakeups: super::ahci::irq_wakeup_count(),
        nvme_msi_irqs: super::nvme::msi_irq_count(),
        nvme_irq_wakeups: super::nvme::irq_wakeup_count(),
    }
}
