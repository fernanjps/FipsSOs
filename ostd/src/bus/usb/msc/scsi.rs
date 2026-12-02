use super::*;
use super::bot::Data;

impl MscDevice {
    /// Initializes the SCSI logical unit (`INQUIRY`, `TEST UNIT READY`, `READ CAPACITY (10)`).
    pub(in crate::bus::usb) unsafe fn init_scsi(&mut self, ctx: &mut XhciRingCtx) -> Result<(), &'static str> {
        let mut noop = |_: &Event| {};

        // 1. SCSI INQUIRY (36 bytes)
        let mut inq = [0u8; 36];
        let inq_cdb = [0x12u8, 0, 0, 0, 36, 0];
        if self.scsi_command(ctx, &inq_cdb, Data::In(&mut inq), &mut noop)? < 32 {
            return Err("xHCI MSC: SCSI INQUIRY fallo");
        }
        let mut vendor = [b' '; 8];
        let mut product = [b' '; 16];
        vendor.copy_from_slice(&inq[8..16]);
        product.copy_from_slice(&inq[16..32]);

        // 2. SCSI TEST UNIT READY (up to 4 attempts clearing initial Unit Attention)
        let tur_cdb = [0x00u8; 6];
        let mut ready = false;
        for _ in 0..4 {
            if self.scsi_command(ctx, &tur_cdb, Data::None, &mut noop).is_ok() {
                ready = true;
                break;
            }
            if self.retiring {
                break;
            }
            crate::time::tsc_delay_us(5_000);
        }
        if !ready {
            return Err("xHCI MSC: SCSI TEST UNIT READY fallo");
        }

        let cap_cdb = [0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut cap = [0u8; 8];
        if self.scsi_command(ctx, &cap_cdb, Data::In(&mut cap), &mut noop)? != cap.len() {
            return Err("xHCI MSC: SCSI READ CAPACITY(10) incompleto");
        }

        let last_lba = u32::from_be_bytes([cap[0], cap[1], cap[2], cap[3]]) as u64;
        let block_len = u32::from_be_bytes([cap[4], cap[5], cap[6], cap[7]]);
        if block_len != 512 || last_lba == u64::from(u32::MAX) {
            return Err("xHCI MSC: geometria SCSI no soportada (se requiere 512B/sector)");
        }
        self.sector_size = block_len;
        self.total_sectors = last_lba + 1;

        {
            let mut meta = MSC_META.lock();
            meta.vendor = vendor;
            meta.product = product;
        }
        MSC_SECTOR_SIZE.store(block_len, Ordering::Release);
        MSC_TOTAL_SECTORS.store(self.total_sectors, Ordering::Release);

        let mib = (self.total_sectors.saturating_mul(block_len as u64)) / (1024 * 1024);
        let v_str = trim_ascii(&vendor);
        let p_str = trim_ascii(&product);
        crate::early_println!(
            "[ostd::bus::xhci::msc] Puerto {} -> Slot {} enumerado: {} {} ({} sectores x {} B = {} MiB) -> /dev/usb0",
            self.port_num, self.slot_id, v_str, p_str, self.total_sectors, block_len, mib
        );
        crate::fb_println!(
            "[USB-MSC] {} {} ({} MiB) detectado en xHCI -> /dev/usb0",
            v_str, p_str, mib
        );
        Ok(())
    }

    pub(in crate::bus::usb) unsafe fn read_sectors_inner<F: FnMut(&Event)>(
        &mut self,
        ctx: &mut XhciRingCtx,
        lba: u64,
        sector_count: usize,
        dst: &mut [u8],
        on_other_event: &mut F,
    ) -> Result<(), &'static str> {
        self.validate_io(lba, sector_count, dst.len())?;
        let mut done = 0usize;
        while done < sector_count {
            let chunk = (sector_count - done).min(MAX_SECTORS_PER_IO);
            let cur_lba = (lba + done as u64) as u32;
            let bytes = chunk * 512;
            let mut cdb = [0u8; 10];
            cdb[0] = 0x28; // READ (10)
            cdb[2..6].copy_from_slice(&cur_lba.to_be_bytes());
            cdb[7..9].copy_from_slice(&(chunk as u16).to_be_bytes());
            let off = done * 512;
            if self.scsi_command(ctx, &cdb, Data::In(&mut dst[off..off + bytes]), on_other_event)? != bytes {
                return Err("xHCI MSC: SCSI READ(10) incompleto");
            }
            done += chunk;
        }
        MSC_SECTORS_READ.fetch_add(sector_count as u64, Ordering::Relaxed);
        Ok(())
    }

    pub(in crate::bus::usb) unsafe fn write_sectors_inner<F: FnMut(&Event)>(
        &mut self,
        ctx: &mut XhciRingCtx,
        lba: u64,
        sector_count: usize,
        src: &[u8],
        on_other_event: &mut F,
    ) -> Result<(), &'static str> {
        self.validate_io(lba, sector_count, src.len())?;
        let mut done = 0usize;
        while done < sector_count {
            let chunk = (sector_count - done).min(MAX_SECTORS_PER_IO);
            let cur_lba = (lba + done as u64) as u32;
            let bytes = chunk * 512;
            let mut cdb = [0u8; 10];
            cdb[0] = 0x2A; // WRITE (10)
            cdb[2..6].copy_from_slice(&cur_lba.to_be_bytes());
            cdb[7..9].copy_from_slice(&(chunk as u16).to_be_bytes());
            let off = done * 512;
            self.sync_pending = true;
            if self.scsi_command(ctx, &cdb, Data::Out(&src[off..off + bytes]), on_other_event)? != bytes {
                return Err("xHCI MSC: SCSI WRITE(10) incompleto");
            }
            done += chunk;
        }
        MSC_SECTORS_WRITTEN.fetch_add(sector_count as u64, Ordering::Relaxed);
        Ok(())
    }

    fn validate_io(&self, lba: u64, count: usize, buffer_len: usize) -> Result<(), &'static str> {
        if count.checked_mul(512).is_none_or(|bytes| bytes > buffer_len)
            || lba.checked_add(count as u64).is_none_or(|end| end > self.total_sectors)
        {
            return Err("xHCI MSC: LBA o buffer fuera de rango");
        }
        Ok(())
    }

    pub(in crate::bus::usb) unsafe fn synchronize_cache_inner(
        &mut self, ctx: &mut XhciRingCtx, on_event: &mut impl FnMut(&Event),
    ) -> Result<(), &'static str> {
        if self.sync_pending {
            self.scsi_command(ctx, &[0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0], Data::None, on_event)?;
            self.sync_pending = false;
        }
        Ok(())
    }
}
