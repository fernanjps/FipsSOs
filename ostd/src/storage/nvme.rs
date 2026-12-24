//! Bare-Metal PCIe NVMe Storage Driver (`ostd::storage::nvme`).
//!
//! Supports 512e and 4Kn (`lbads=12`) namespaces via native LBA conversion and safe
//! read-modify-write, respects `CAP.MQES`/`CAP.TO`, discovers active namespaces
//! (`Identify CNS=0x02`), validates `CQE.CID`, uses `PRP2` for multi-page transfers,
//! and issues `NVM FLUSH (0x00)` on cache sync.

mod io;
pub use io::{flush, read_sector, read_sectors, write_sector, write_sectors};

use crate::bus::pcie::{enable_bus_master, enable_mmio_space, probe_nvme_controller, PciDevice};
use crate::mm::dma::DmaBuffer;
use crate::mm::{map_kernel_mmio, VirtAddr, PAGE_SIZE};
use crate::sync::SpinLock;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use super::nvme_queue::{
    create_io_queues, identify_controller_and_ns, mmio_read32, mmio_write32, mmio_write64,
    NvmeQueue, NVME_CMD_TIMEOUT_MS,
};

/// MMIO aperture size for NVMe BAR0 (16 KiB).
pub const NVME_MMIO_SIZE: usize = 0x4000;

/// Maximum Admin and I/O queue entry counts (64 entries fit inside one 4 KiB frame each).
pub const ADMIN_QUEUE_DEPTH: u16 = 64;
pub const IO_QUEUE_DEPTH: u16 = 64;
pub const NVME_SECTOR_SIZE: usize = 512;
/// 64 KiB data plus a separate page for the PRP list, owned by the serialized I/O queue.
const NVME_BOUNCE_BYTES: usize = 16 * PAGE_SIZE;

// NVMe MMIO Register Offsets
const REG_CAP: usize = 0x00;  // Controller Capabilities (64-bit)
const REG_VS: usize = 0x08;   // Version (32-bit)
const REG_CC: usize = 0x14;   // Controller Configuration (32-bit)
const REG_CSTS: usize = 0x1C; // Controller Status (32-bit)
const REG_AQA: usize = 0x24;  // Admin Queue Attributes (32-bit)
const REG_ASQ: usize = 0x28;  // Admin Submission Queue Base Address (64-bit)
const REG_ACQ: usize = 0x30;  // Admin Completion Queue Base Address (64-bit)

// NVMe NVM Opcodes
const NVM_OPC_FLUSH: u8 = 0x00;
const NVM_OPC_WRITE: u8 = 0x01;
const NVM_OPC_READ: u8 = 0x02;

/// Architectural telemetry snapshot for the NVMe controller.
#[derive(Debug, Clone, Copy)]
pub struct NvmeTelemetry {
    pub present: bool,
    pub vendor_id: u16,
    pub device_id: u16,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub bar0_phys: u64,
    pub version_major: u16,
    pub version_minor: u8,
    pub version_tertiary: u8,
    pub mqes: u16,
    pub admin_q_depth: u16,
    pub rdy: bool,
    pub cfs: bool,
    pub io_queues_ready: bool,
    pub active_nsid: u32,
    pub lba_shift: u8,
    pub total_sectors: u64,
    pub sectors_read: u64,
    pub sectors_written: u64,
}

struct NvmeState {
    _pci_dev: PciDevice,
    mmio_base: VirtAddr,
    dstrd: u8,
    irq_on: bool,
    cmd_timeout_ms: u64,
    admin_q: NvmeQueue,
    io_q: NvmeQueue,
    bounce_buf: DmaBuffer,
    active_nsid: u32,
    lba_shift: u8,
    max_xfer_bytes: usize,
    next_cid: u16,
    telemetry: NvmeTelemetry,
}

static NVME_READY: AtomicBool = AtomicBool::new(false);
static TOTAL_SECTORS: AtomicU64 = AtomicU64::new(0);
static SECTORS_READ: AtomicU64 = AtomicU64::new(0);
static SECTORS_WRITTEN: AtomicU64 = AtomicU64::new(0);
static NVME_FLUSHES: AtomicU64 = AtomicU64::new(0);
static NVME_MSI_IRQS: AtomicU64 = AtomicU64::new(0);
static NVME_IO_BUSY: AtomicBool = AtomicBool::new(false);

static NVME_STATE: SpinLock<Option<NvmeState>> = SpinLock::new(None);

const EMPTY_TELEMETRY: NvmeTelemetry = NvmeTelemetry {
    present: false, vendor_id: 0, device_id: 0, bus: 0, device: 0, function: 0, bar0_phys: 0,
    version_major: 0, version_minor: 0, version_tertiary: 0, mqes: 0, admin_q_depth: 0,
    rdy: false, cfs: false, io_queues_ready: false, active_nsid: 0, lba_shift: 9,
    total_sectors: 0, sectors_read: 0, sectors_written: 0,
};

/// Discovers, initializes, and brings up Admin + I/O Queue Pairs on the PCIe NVMe controller.
pub fn init() {
    let (pci_dev, bar0_phys, _pre_cmd) = match probe_nvme_controller() {
        Some(res) => res,
        None => {
            crate::early_println!("[ostd::storage::nvme] No se detecto controladora PCIe NVMe en el bus.");
            crate::fb_println!("[ostd::storage::nvme] No se detecto controladora PCIe NVMe en el bus.");
            return;
        }
    };

    // Enable MMIO Space only before disabling CC.EN so residual UEFI DMA cannot run.
    if enable_mmio_space(pci_dev) & 6 != 2 { return; }
    let mmio_base = map_kernel_mmio(bar0_phys, NVME_MMIO_SIZE);

    // SAFETY: Accessing valid mapped NVMe BAR0 MMIO aperture.
    let (cap, vs) = unsafe {
        let cap_val = core::ptr::read_volatile((mmio_base + REG_CAP as u64) as *const u64);
        let vs_val = mmio_read32(mmio_base, REG_VS);
        (cap_val, vs_val)
    };

    let mqes_entries = ((cap & 0xFFFF) as u32) + 1;
    let mqes = mqes_entries.min(u16::MAX as u32) as u16;
    let cap_to = ((cap >> 24) & 0xFF) as u64;
    let rdy_timeout_ms = if cap_to == 0 { NVME_CMD_TIMEOUT_MS } else { cap_to.saturating_mul(500) };
    let cmd_timeout_ms = rdy_timeout_ms.max(NVME_CMD_TIMEOUT_MS);
    let dstrd = ((cap >> 32) & 0x0F) as u8;
    let ver_major = ((vs >> 16) & 0xFFFF) as u16;
    let ver_minor = ((vs >> 8) & 0xFF) as u8;
    let ver_tert = (vs & 0xFF) as u8;

    if mqes < 2 || (cap >> 48) & 15 != 0 || 0x1000 + 3 * (4usize << dstrd) + 4 > NVME_MMIO_SIZE {
        crate::early_println!("[NVMe] CAP incompatible con colas, paginas o doorbells");
        return;
    }
    let admin_depth = ADMIN_QUEUE_DEPTH.min(mqes).max(2);
    let io_depth = IO_QUEUE_DEPTH.min(mqes).max(2);

    // 1. Disable controller and wait for CSTS.RDY == 0 honoring CAP.TO (multiples of 500 ms)
    // SAFETY: Resetting CC.EN before programming ASQ/ACQ registers.
    unsafe {
        let cc = mmio_read32(mmio_base, REG_CC);
        if (cc & 1) != 0 {
            mmio_write32(mmio_base, REG_CC, cc & !1);
            let dis_dl = crate::time::tsc_deadline_ms(rdy_timeout_ms);
            while !crate::time::tsc_expired(dis_dl) {
                if (mmio_read32(mmio_base, REG_CSTS) & 1) == 0 {
                    break;
                }
                core::hint::spin_loop();
            }
        }
    }

    // 2. Allocate Admin, I/O (QID=1), and contiguous DMA bounce buffer and PRP list
    // SAFETY: CSTS lies in the mapped controller BAR used for the reset above.
    if unsafe { mmio_read32(mmio_base, REG_CSTS) } & 1 != 0 { return; }
    // Enable Bus Master DMA strictly after controller reset (`CSTS.RDY == 0`).
    let pci_cmd = enable_bus_master(pci_dev);
    if pci_cmd & 6 != 6 { return; }
    crate::early_println!(
        "[ostd::storage::nvme] Dispositivo PCIe NVMe detectado en {:02x}:{:02x}.{} (Vendor={:#06x} Device={:#06x}, CMD={:#06x}) BAR0={:#x}",
        pci_dev.bus, pci_dev.device, pci_dev.function, pci_dev.vendor_id, pci_dev.device_id, pci_cmd, bar0_phys
    );
    let Some(mut admin_q) = NvmeQueue::new(0, admin_depth) else {
        crate::early_println!("[ostd::storage::nvme] Error: sin memoria fisica DMA para ASQ/ACQ.");
        return;
    };
    let Some(io_q) = NvmeQueue::new(1, io_depth) else {
        crate::early_println!("[ostd::storage::nvme] Error: sin memoria fisica DMA para IOSQ/IOCQ.");
        return;
    };
    let Ok(bounce_buf) = DmaBuffer::allocate(NVME_BOUNCE_BYTES + PAGE_SIZE) else {
        crate::early_println!("[ostd::storage::nvme] Error: sin memoria fisica DMA para buffer NVMe.");
        return;
    };

    // 3. Configure AQA, ASQ, ACQ and enable controller (IOSQES=6 -> 64B, IOCQES=4 -> 16B)
    let aqa = (((admin_depth - 1) as u32) << 16) | ((admin_depth - 1) as u32);
    let asq_paddr = admin_q.sq_frame.paddr();
    let acq_paddr = admin_q.cq_frame.paddr();

    // SAFETY: Programming valid DMA physical addresses into ASQ/ACQ and setting CC.EN=1.
    let (rdy, cfs) = unsafe {
        mmio_write32(mmio_base, REG_AQA, aqa);
        mmio_write64(mmio_base, REG_ASQ, asq_paddr);
        mmio_write64(mmio_base, REG_ACQ, acq_paddr);

        let cc = 1u32 | (6u32 << 16) | (4u32 << 20);
        mmio_write32(mmio_base, REG_CC, cc);

        let mut is_rdy = false;
        let mut is_cfs = false;
        let en_dl = crate::time::tsc_deadline_ms(rdy_timeout_ms);
        while !crate::time::tsc_expired(en_dl) {
            let csts = mmio_read32(mmio_base, REG_CSTS);
            if (csts & 0x02) != 0 {
                is_cfs = true;
                break;
            }
            if (csts & 0x01) != 0 {
                is_rdy = true;
                break;
            }
            core::hint::spin_loop();
        }
        (is_rdy, is_cfs)
    };

    // 4. Create I/O Queues & Identify Controller/Active Namespace
    let mut cid = 1u16;
    let mut io_queues_ready = false;
    let mut irq_on = false;
    let mut active_nsid = 1u32;
    let mut lba_shift = 9u8;
    let mut total_sectors = 0u64;
    let mut max_xfer_bytes = NVME_BOUNCE_BYTES;

    if rdy && !cfs {
        #[cfg(target_arch = "x86_64")]
        let dest_apic = crate::arch::x86_64::ioapic::bsp_apic_id();
        #[cfg(not(target_arch = "x86_64"))]
        let dest_apic = 0u8;
        irq_on = crate::bus::msi::enable_msi_or_msix(pci_dev, 0x43, dest_apic, true, "nvme-io").is_some();

        // SAFETY: Controller is RDY=1 and DMA rings/buffers are valid.
        unsafe {
            if create_io_queues(mmio_base, dstrd, &mut admin_q, &io_q, irq_on, &mut cid, cmd_timeout_ms) {
                if let Ok((nsid, shift, secs, max_xf)) = identify_controller_and_ns(
                    mmio_base, dstrd, &mut admin_q, &bounce_buf,
                    NVME_BOUNCE_BYTES, &mut cid, cmd_timeout_ms,
                ) {
                    (active_nsid, lba_shift, total_sectors, max_xfer_bytes) = (nsid, shift, secs, max_xf);
                    io_queues_ready = true;
                }
            }
        }
    }

    TOTAL_SECTORS.store(total_sectors, Ordering::Release);
    let telem = NvmeTelemetry {
        present: true, vendor_id: pci_dev.vendor_id, device_id: pci_dev.device_id,
        bus: pci_dev.bus, device: pci_dev.device, function: pci_dev.function, bar0_phys,
        version_major: ver_major, version_minor: ver_minor, version_tertiary: ver_tert,
        mqes, admin_q_depth: admin_depth, rdy, cfs, io_queues_ready, active_nsid, lba_shift,
        total_sectors, sectors_read: 0, sectors_written: 0,
    };

    *NVME_STATE.lock() = Some(NvmeState {
        _pci_dev: pci_dev, mmio_base, dstrd, irq_on, cmd_timeout_ms, admin_q, io_q,
        bounce_buf, active_nsid, lba_shift, max_xfer_bytes, next_cid: cid.max(1), telemetry: telem,
    });
    NVME_READY.store(io_queues_ready, Ordering::Release);

    if io_queues_ready && total_sectors > 0 {
        let mut boot_sec = [0u8; 512];
        let _ = read_sectors(0, 1, &mut boot_sec);
    }

    let cap_mib = total_sectors / 2048;
    crate::early_println!(
        "[ostd::storage::nvme] NVMe v{}.{}.{} | CSTS.RDY={} IO_QUEUES={} NSID={} LBA={}B Cap={} MiB ({} sect) (MQES={}, Q={}, TO={}ms)",
        ver_major, ver_minor, ver_tert, rdy as u8, io_queues_ready as u8, active_nsid,
        1usize << lba_shift, cap_mib, total_sectors, mqes, io_depth, rdy_timeout_ms
    );
    crate::fb_println!(
        "[NVMe] Controladora v{}.{}.{} RDY={} | NSID={} ({}B) | {} MiB | QID=1 {}",
        ver_major, ver_minor, ver_tert, rdy as u8, active_nsid, 1usize << lba_shift, cap_mib,
        if io_queues_ready { "OK" } else { "OFF" }
    );
}

/// Lock-free hardware MSI/MSI-X interrupt handler invoked on IDT vector `0x43`.
pub fn on_msi_irq() {
    super::nvme_queue::bump_irq_epoch();
    NVME_MSI_IRQS.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn msi_irq_count() -> u64 { NVME_MSI_IRQS.load(Ordering::Relaxed) }

#[inline]
pub fn irq_wakeup_count() -> u64 { super::nvme_queue::irq_wakeup_count() }

#[inline]
pub fn flush_count() -> u64 { NVME_FLUSHES.load(Ordering::Relaxed) }

/// Returns total addressable 512-byte sectors reported by the active NVMe namespace.
pub fn total_sectors() -> u64 { TOTAL_SECTORS.load(Ordering::Acquire) }

/// Returns `true` if the NVMe controller has active Admin + I/O queues ready for block DMA.
pub fn is_nvme_ready() -> bool { NVME_READY.load(Ordering::Acquire) }

/// Returns a thread-safe snapshot of the NVMe controller telemetry.
pub fn nvme_snapshot() -> NvmeTelemetry {
    let guard = NVME_STATE.lock();
    if let Some(ref st) = *guard {
        let mut telem = st.telemetry;
        telem.sectors_read = SECTORS_READ.load(Ordering::Relaxed);
        telem.sectors_written = SECTORS_WRITTEN.load(Ordering::Relaxed);
        telem
    } else {
        EMPTY_TELEMETRY
    }
}

/// Formats a compact status string for `/proc/hwmon` and diagnostics.
pub fn summary_text() -> alloc::string::String {
    let t = nvme_snapshot();
    if !t.present {
        return alloc::string::String::from("NO LINK (No detectado)");
    }
    alloc::format!(
        "LINK UP (PCIe {:02x}:{:02x}.{}, NVMe v{}.{}.{}, {}, NS={}, {}B, I/O={}, R={} W={} F={})",
        t.bus, t.device, t.function, t.version_major, t.version_minor, t.version_tertiary,
        if t.rdy { "RDY=1" } else { "NOT READY" }, t.active_nsid, 1usize << t.lba_shift,
        if t.io_queues_ready { "ON" } else { "OFF" }, t.sectors_read, t.sectors_written,
        NVME_FLUSHES.load(Ordering::Relaxed)
    )
}
