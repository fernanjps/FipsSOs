//! AHCI Slot-0 ATA Command Engine (`IDENTIFY`, `READ/WRITE DMA EXT`, `FLUSH CACHE EXT`)
//! with PRDBC write errata tolerance and automatic COMRESET recovery (`ostd::storage::ahci::cmd`).

use core::sync::atomic::{fence, Ordering};

use crate::mm::dma::DmaBuffer;
use crate::mm::VirtAddr;

use super::recovery::recover_port;
use super::{
    acquire_io_handles, AHCI_ABAR_VIRT, AHCI_CMD_TIMEOUT_MS, AHCI_FLUSHES, AHCI_IO_BUSY,
    AHCI_IRQ_EPOCH, AHCI_IRQ_WAKEUPS, AHCI_MAX_CHUNK_SECTORS, AHCI_PORT_IDX,
    AHCI_TRANSFER_TIMEOUT_MS, ATA_CMD_FLUSH_CACHE_EXT, ATA_CMD_IDENTIFY_DEVICE,
    ATA_CMD_READ_DMA_EXT, ATA_CMD_WRITE_DMA_EXT, ATA_DEV_BUSY, ATA_DEV_DF, ATA_DEV_DRQ,
    ATA_DEV_ERR, BYTES_TRANSFERRED, FIS_TYPE_REG_H2D, PORT_IS_TFES, PORT_REG_CI, PORT_REG_IS,
    PORT_REG_SERR, PORT_REG_TFD, REG_IS, SECTORS_READ, SECTORS_WRITTEN,
};

pub(super) unsafe fn identify_ata_device(
    port_mmio: VirtAddr,
    structs_vaddr: VirtAddr,
    structs_paddr: u64,
    bounce_buffer: &DmaBuffer,
) -> Result<u64, &'static str> {
    let mut id_buf = [0u8; 512];
    let _ = bounce_buffer.write_bytes(0, &id_buf);
    execute_slot0_command(
        port_mmio,
        structs_vaddr,
        structs_paddr,
        bounce_buffer.paddr(),
        ATA_CMD_IDENTIFY_DEVICE,
        0,
        0,
        512,
        false,
        0,
    )?;
    bounce_buffer
        .read_bytes(0, &mut id_buf)
        .map_err(|_| "SATA AHCI: Fallo al leer buffer IDENTIFY")?;

    let word83 = u16::from_le_bytes([id_buf[166], id_buf[167]]);
    let lba48 = if (word83 & (1 << 10)) != 0 {
        u64::from_le_bytes([
            id_buf[200], id_buf[201], id_buf[202], id_buf[203],
            id_buf[204], id_buf[205], id_buf[206], id_buf[207],
        ])
    } else {
        0
    };
    let lba28 = u32::from_le_bytes([id_buf[120], id_buf[121], id_buf[122], id_buf[123]]) as u64;
    let total = if lba48 > 0 { lba48 } else { lba28 };
    if total == 0 {
        return Err("SATA AHCI: IDENTIFY DEVICE devolvio 0 sectores");
    }
    Ok(total)
}

/// Executes an ATA command on slot 0 of the active AHCI port with MSI IRQ wakeups.
/// Supports zero-data commands (`ATA FLUSH CACHE EXT`) and tolerates PRDBC write errata.
#[allow(clippy::too_many_arguments)]
pub(super) unsafe fn execute_slot0_command(
    port_mmio: VirtAddr,
    structs_vaddr: VirtAddr,
    structs_paddr: u64,
    dma_buf_paddr: u64,
    cmd_code: u8,
    lba: u64,
    count: u16,
    transfer_bytes: u32,
    is_write: bool,
    device_reg: u8,
) -> Result<(), &'static str> {
    let tfd_ptr = (port_mmio + PORT_REG_TFD as u64) as *const u32;

    let busy_deadline = crate::time::tsc_deadline_ms(AHCI_CMD_TIMEOUT_MS);
    loop {
        let tfd = core::ptr::read_volatile(tfd_ptr);
        if (tfd & (ATA_DEV_BUSY | ATA_DEV_DRQ)) == 0 {
            break;
        }
        if crate::time::tsc_expired(busy_deadline) {
            return Err("SATA AHCI: Dispositivo ocupado (BSY/DRQ timeout 1500 ms)");
        }
        core::hint::spin_loop();
    }

    let cmd_header_ptr = structs_vaddr as *mut u32;
    let write_bit = if is_write { 1u32 << 6 } else { 0u32 };
    let prdtl = if transfer_bytes > 0 { 1u32 << 16 } else { 0u32 };
    core::ptr::write_volatile(cmd_header_ptr.add(0), 5u32 | write_bit | prdtl);
    core::ptr::write_volatile(cmd_header_ptr.add(1), 0);

    let ctba_paddr = structs_paddr + 2048;
    core::ptr::write_volatile(cmd_header_ptr.add(2), ctba_paddr as u32);
    core::ptr::write_volatile(cmd_header_ptr.add(3), (ctba_paddr >> 32) as u32);
    for j in 4..8 {
        core::ptr::write_volatile(cmd_header_ptr.add(j), 0);
    }

    let ct_vaddr = structs_vaddr + 2048;
    let cfis_ptr = ct_vaddr as *mut u8;
    core::ptr::write_bytes(cfis_ptr, 0, 64);

    core::ptr::write_volatile(cfis_ptr.add(0), FIS_TYPE_REG_H2D);
    core::ptr::write_volatile(cfis_ptr.add(1), 0x80);
    core::ptr::write_volatile(cfis_ptr.add(2), cmd_code);
    core::ptr::write_volatile(cfis_ptr.add(4), (lba & 0xFF) as u8);
    core::ptr::write_volatile(cfis_ptr.add(5), ((lba >> 8) & 0xFF) as u8);
    core::ptr::write_volatile(cfis_ptr.add(6), ((lba >> 16) & 0xFF) as u8);
    core::ptr::write_volatile(cfis_ptr.add(7), device_reg);
    core::ptr::write_volatile(cfis_ptr.add(8), ((lba >> 24) & 0xFF) as u8);
    core::ptr::write_volatile(cfis_ptr.add(9), ((lba >> 32) & 0xFF) as u8);
    core::ptr::write_volatile(cfis_ptr.add(10), ((lba >> 40) & 0xFF) as u8);
    core::ptr::write_volatile(cfis_ptr.add(12), (count & 0xFF) as u8);
    core::ptr::write_volatile(cfis_ptr.add(13), ((count >> 8) & 0xFF) as u8);

    if transfer_bytes > 0 {
        let prdt_ptr = (ct_vaddr + 0x80) as *mut u32;
        core::ptr::write_volatile(prdt_ptr.add(0), dma_buf_paddr as u32);
        core::ptr::write_volatile(prdt_ptr.add(1), (dma_buf_paddr >> 32) as u32);
        core::ptr::write_volatile(prdt_ptr.add(2), 0);
        core::ptr::write_volatile(prdt_ptr.add(3), (transfer_bytes - 1) | (1u32 << 31));
    }

    let serr_ptr = (port_mmio + PORT_REG_SERR as u64) as *mut u32;
    core::ptr::write_volatile(serr_ptr, 0xFFFF_FFFF);
    let is_ptr = (port_mmio + PORT_REG_IS as u64) as *mut u32;
    core::ptr::write_volatile(is_ptr, 0xFFFF_FFFF);
    let abar = AHCI_ABAR_VIRT.load(Ordering::Acquire);
    if abar != 0 {
        let port_bit = 1u32 << (AHCI_PORT_IDX.load(Ordering::Relaxed) as u32);
        core::ptr::write_volatile((abar + REG_IS as u64) as *mut u32, port_bit);
    }

    let prev_epoch = AHCI_IRQ_EPOCH.load(Ordering::Acquire);
    let ci_ptr = (port_mmio + PORT_REG_CI as u64) as *mut u32;
    fence(Ordering::SeqCst);
    core::ptr::write_volatile(ci_ptr, 1u32 << 0);

    let timeout_ms = if cmd_code == ATA_CMD_IDENTIFY_DEVICE {
        AHCI_CMD_TIMEOUT_MS
    } else {
        AHCI_TRANSFER_TIMEOUT_MS
    };
    let cmd_deadline = crate::time::tsc_deadline_ms(timeout_ms);
    let (done, woke_by_irq) = super::super::block::wait_irq_epoch(&AHCI_IRQ_EPOCH, prev_epoch, cmd_deadline, || {
        (core::ptr::read_volatile(ci_ptr) & 1) == 0
            || (core::ptr::read_volatile(is_ptr) & PORT_IS_TFES) != 0
    });
    if woke_by_irq {
        AHCI_IRQ_WAKEUPS.fetch_add(1, Ordering::Relaxed);
    }

    if (core::ptr::read_volatile(is_ptr) & PORT_IS_TFES) != 0 {
        return Err("SATA AHCI: Error en descriptor de tarea (PxIS.TFES)");
    }
    if !done {
        return Err("SATA AHCI: Timeout esperando completar operacion SATA");
    }
    let tfd = core::ptr::read_volatile(tfd_ptr);
    if (tfd & (ATA_DEV_ERR | ATA_DEV_DF | ATA_DEV_BUSY | ATA_DEV_DRQ)) != 0 {
        return Err("SATA AHCI: Error de disco en PxTFD (ERR/DF)");
    }

    fence(Ordering::SeqCst);
    let prdbc = core::ptr::read_volatile(cmd_header_ptr.add(1));
    // Many real AHCI controllers exhibit PRDBC errata on H2D DMA writes (leaving PRDBC=0).
    // On reads we enforce exact byte count; on writes we validate PxCI/TFES/PxTFD above.
    if transfer_bytes > 0 && !is_write && prdbc != transfer_bytes {
        return Err("SATA AHCI: Transferencia DMA de lectura incompleta");
    }
    Ok(())
}

unsafe fn ensure_slot0_idle(port_mmio: VirtAddr, structs_vaddr: VirtAddr, structs_paddr: u64) -> Result<(), &'static str> {
    let slot_busy = (core::ptr::read_volatile((port_mmio + PORT_REG_CI as u64) as *const u32) & 1) != 0;
    if slot_busy {
        recover_port(port_mmio, structs_vaddr, structs_paddr)?;
    }
    Ok(())
}

pub(super) fn transfer_sectors_dma(
    lba: u64,
    sector_count: usize,
    mut read_dst: Option<&mut [u8]>,
    write_src: Option<&[u8]>,
) -> Result<(), &'static str> {
    if sector_count == 0 {
        return Ok(());
    }
    let required_bytes = sector_count
        .checked_mul(512)
        .ok_or("Overflow en tamano de transferencia SATA")?;
    let is_write = write_src.is_some();
    if let Some(src) = write_src {
        if src.len() < required_bytes {
            return Err("Buffer origen insuficiente para sectores a escribir");
        }
    }
    if let Some(dst) = read_dst.as_ref() {
        if dst.len() < required_bytes {
            return Err("Buffer destino insuficiente para sectores solicitados");
        }
    }

    let _io = super::super::block::BlockIoGuard::lock(&AHCI_IO_BUSY);
    let h = acquire_io_handles()?;
    if h.total_sectors == 0
        || lba >= h.total_sectors
        || lba.checked_add(sector_count as u64).map_or(true, |end| end > h.total_sectors)
    {
        return Err("SATA AHCI: LBA fuera de rango (>= total_sectors)");
    }

    // SAFETY: `_io` owns the active port and DMA structs; recover slot 0 if wedged.
    unsafe {
        ensure_slot0_idle(h.port_mmio, h.structs_vaddr, h.structs_paddr)?;
    }

    let mut current_lba = lba;
    let mut offset = 0usize;
    let mut remaining = sector_count;
    while remaining > 0 {
        let chunk_sectors = remaining.min(AHCI_MAX_CHUNK_SECTORS);
        let chunk_bytes = chunk_sectors * 512;
        if let Some(src) = write_src {
            // SAFETY: `_io` owns `h.bounce_vaddr` and `chunk_bytes <= AHCI_DMA_BUF_SIZE`.
            unsafe {
                core::ptr::copy_nonoverlapping(src[offset..].as_ptr(), h.bounce_vaddr as *mut u8, chunk_bytes);
            }
        }
        // SAFETY: `_io` serializes DMA requests on slot 0.
        let step = unsafe {
            execute_slot0_command(
                h.port_mmio,
                h.structs_vaddr,
                h.structs_paddr,
                h.bounce_paddr,
                if is_write { ATA_CMD_WRITE_DMA_EXT } else { ATA_CMD_READ_DMA_EXT },
                current_lba,
                chunk_sectors as u16,
                chunk_bytes as u32,
                is_write,
                1 << 6,
            )
        };
        if let Err(err) = step {
            // SAFETY: Recover hung/errored port (`ST=0 -> COMRESET -> ST=1`) before returning error.
            unsafe {
                let _ = recover_port(h.port_mmio, h.structs_vaddr, h.structs_paddr);
            }
            return Err(err);
        }
        if let Some(dst) = read_dst.as_deref_mut() {
            // SAFETY: `_io` owns `h.bounce_vaddr`.
            unsafe {
                core::ptr::copy_nonoverlapping(h.bounce_vaddr as *const u8, dst[offset..].as_mut_ptr(), chunk_bytes);
            }
        }
        current_lba += chunk_sectors as u64;
        offset += chunk_bytes;
        remaining -= chunk_sectors;
    }

    if is_write {
        SECTORS_WRITTEN.fetch_add(sector_count as u64, Ordering::Relaxed);
    } else {
        SECTORS_READ.fetch_add(sector_count as u64, Ordering::Relaxed);
    }
    BYTES_TRANSFERRED.fetch_add(required_bytes as u64, Ordering::Relaxed);
    Ok(())
}

/// Issues `ATA FLUSH CACHE EXT (0xEA)` to commit volatile drive write cache to non-volatile media.
pub(super) fn flush_cache_ext() -> Result<(), &'static str> {
    let _io = super::super::block::BlockIoGuard::lock(&AHCI_IO_BUSY);
    let h = acquire_io_handles()?;
    // SAFETY: `_io` serializes slot 0 access on the active AHCI port.
    unsafe {
        ensure_slot0_idle(h.port_mmio, h.structs_vaddr, h.structs_paddr)?;
        let res = execute_slot0_command(
            h.port_mmio,
            h.structs_vaddr,
            h.structs_paddr,
            0,
            ATA_CMD_FLUSH_CACHE_EXT,
            0,
            0,
            0,
            false,
            1 << 6,
        );
        if let Err(err) = res {
            let _ = recover_port(h.port_mmio, h.structs_vaddr, h.structs_paddr);
            return Err(err);
        }
    }
    AHCI_FLUSHES.fetch_add(1, Ordering::Relaxed);
    Ok(())
}
