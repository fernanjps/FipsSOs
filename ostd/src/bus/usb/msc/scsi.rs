use super::*;
use super::bot::Data;

/// Encodes a SCSI `READ(10)`/`WRITE(10)` or `READ(16)`/`WRITE(16)` CDB depending on LBA/block width.
pub(crate) fn encode_scsi_rw_cdb(is_write: bool, lba: u64, blocks: u32, force_16: bool) -> ([u8; 16], usize) {
    let mut cdb = [0u8; 16];
    let needs_16 = force_16
        || lba > u64::from(u32::MAX)
        || blocks > u32::from(u16::MAX)
        || lba.saturating_add(u64::from(blocks)) > u64::from(u32::MAX);
    if needs_16 {
        cdb[0] = if is_write { 0x8A } else { 0x88 }; // WRITE(16) / READ(16)
        cdb[2..10].copy_from_slice(&lba.to_be_bytes());
        cdb[10..14].copy_from_slice(&blocks.to_be_bytes());
        (cdb, 16)
    } else {
        cdb[0] = if is_write { 0x2A } else { 0x28 }; // WRITE(10) / READ(10)
        cdb[2..6].copy_from_slice(&(lba as u32).to_be_bytes());
        cdb[7..9].copy_from_slice(&(blocks as u16).to_be_bytes());
        (cdb, 10)
    }
}

impl MscDevice {
    /// Initializes the SCSI logical unit (`INQUIRY`, `TEST UNIT READY`, `READ CAPACITY (10)/(16)`).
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

        // 3. SCSI READ CAPACITY (10) with transparent READ CAPACITY (16) fallback for >2 TiB drives
        let cap10_cdb = [0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut cap10 = [0u8; 8];
        let (mut last_lba, mut block_len, mut use_rw16) =
            match self.scsi_command(ctx, &cap10_cdb, Data::In(&mut cap10), &mut noop) {
                Ok(8) => (
                    u32::from_be_bytes([cap10[0], cap10[1], cap10[2], cap10[3]]) as u64,
                    u32::from_be_bytes([cap10[4], cap10[5], cap10[6], cap10[7]]),
                    false,
                ),
                _ => (u64::from(u32::MAX), 0, true),
            };

        if last_lba == u64::from(u32::MAX) || block_len == 0 {
            let mut cap16_cdb = [0u8; 16];
            cap16_cdb[0] = 0x9E; // SERVICE ACTION IN (16)
            cap16_cdb[1] = 0x10; // READ CAPACITY (16)
            cap16_cdb[10..14].copy_from_slice(&32u32.to_be_bytes());
            let mut cap16 = [0u8; 32];
            if self.scsi_command(ctx, &cap16_cdb, Data::In(&mut cap16), &mut noop)? < 12 {
                return Err("xHCI MSC: SCSI READ CAPACITY(16) incompleto");
            }
            last_lba = u64::from_be_bytes([
                cap16[0], cap16[1], cap16[2], cap16[3],
                cap16[4], cap16[5], cap16[6], cap16[7],
            ]);
            block_len = u32::from_be_bytes([cap16[8], cap16[9], cap16[10], cap16[11]]);
            use_rw16 = last_lba > u64::from(u32::MAX);
        }

        if !(512..=4096).contains(&block_len) || !block_len.is_power_of_two() {
            return Err("xHCI MSC: tamano de bloque SCSI no soportado (requiere 512..4096 potencia de 2)");
        }
        let ratio = u64::from(block_len / 512);
        let native_blocks = last_lba.checked_add(1).ok_or("xHCI MSC: capacidad LBA desbordada")?;
        let logical_512_sectors = native_blocks
            .checked_mul(ratio)
            .ok_or("xHCI MSC: capacidad 512B desbordada")?;

        self.sector_size = block_len;
        self.use_rw16 = use_rw16;
        self.total_sectors = logical_512_sectors;

        {
            let mut meta = MSC_META.lock();
            meta.vendor = vendor;
            meta.product = product;
        }
        MSC_SECTOR_SIZE.store(512, Ordering::Release);
        MSC_TOTAL_SECTORS.store(self.total_sectors, Ordering::Release);

        let mib = (self.total_sectors.saturating_mul(512)) / (1024 * 1024);
        let v_str = trim_ascii(&vendor);
        let p_str = trim_ascii(&product);
        crate::early_println!(
            "[ostd::bus::xhci::msc] Puerto {} -> Slot {} enumerado: {} {} ({} blk x {} B, rw16={} = {} MiB) -> /dev/usb0",
            self.port_num, self.slot_id, v_str, p_str, native_blocks, block_len, use_rw16 as u8, mib
        );
        crate::fb_println!(
            "[USB-MSC] {} {} ({} MiB, {}B) detectado en xHCI -> /dev/usb0",
            v_str, p_str, mib, block_len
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
        if self.sector_size == 512 {
            let mut done = 0usize;
            while done < sector_count {
                let chunk = (sector_count - done).min(MAX_SECTORS_PER_IO);
                let cur_lba = lba + done as u64;
                let bytes = chunk * 512;
                let (cdb, cdb_len) = encode_scsi_rw_cdb(false, cur_lba, chunk as u32, self.use_rw16);
                let off = done * 512;
                if self.scsi_command(ctx, &cdb[..cdb_len], Data::In(&mut dst[off..off + bytes]), on_other_event)? != bytes {
                    return Err("xHCI MSC: SCSI READ incompleto");
                }
                done += chunk;
            }
        } else {
            let blk_bytes = self.sector_size as usize;
            let ratio = (self.sector_size / 512) as u64;
            let mut tmp = [0u8; 4096];
            let mut done = 0usize;
            while done < sector_count {
                let cur_512 = lba + done as u64;
                let native_lba = cur_512 / ratio;
                let sub_idx = (cur_512 % ratio) as usize;
                let take = (sector_count - done).min((ratio as usize) - sub_idx);
                let (cdb, cdb_len) = encode_scsi_rw_cdb(false, native_lba, 1, self.use_rw16);
                if self.scsi_command(ctx, &cdb[..cdb_len], Data::In(&mut tmp[..blk_bytes]), on_other_event)? != blk_bytes {
                    return Err("xHCI MSC: SCSI READ bloque nativo incompleto");
                }
                dst[done * 512..(done + take) * 512]
                    .copy_from_slice(&tmp[sub_idx * 512..(sub_idx + take) * 512]);
                done += take;
            }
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
        if self.sector_size == 512 {
            let mut done = 0usize;
            while done < sector_count {
                let chunk = (sector_count - done).min(MAX_SECTORS_PER_IO);
                let cur_lba = lba + done as u64;
                let bytes = chunk * 512;
                let (cdb, cdb_len) = encode_scsi_rw_cdb(true, cur_lba, chunk as u32, self.use_rw16);
                let off = done * 512;
                self.sync_pending = true;
                if self.scsi_command(ctx, &cdb[..cdb_len], Data::Out(&src[off..off + bytes]), on_other_event)? != bytes {
                    return Err("xHCI MSC: SCSI WRITE incompleto");
                }
                done += chunk;
            }
        } else {
            let blk_bytes = self.sector_size as usize;
            let ratio = (self.sector_size / 512) as u64;
            let mut tmp = [0u8; 4096];
            let mut done = 0usize;
            while done < sector_count {
                let cur_512 = lba + done as u64;
                let native_lba = cur_512 / ratio;
                let sub_idx = (cur_512 % ratio) as usize;
                let take = (sector_count - done).min((ratio as usize) - sub_idx);
                if sub_idx != 0 || take < (ratio as usize) {
                    let (rcdb, rlen) = encode_scsi_rw_cdb(false, native_lba, 1, self.use_rw16);
                    if self.scsi_command(ctx, &rcdb[..rlen], Data::In(&mut tmp[..blk_bytes]), on_other_event)? != blk_bytes {
                        return Err("xHCI MSC: SCSI RMW READ incompleto");
                    }
                }
                tmp[sub_idx * 512..(sub_idx + take) * 512]
                    .copy_from_slice(&src[done * 512..(done + take) * 512]);
                let (wcdb, wlen) = encode_scsi_rw_cdb(true, native_lba, 1, self.use_rw16);
                self.sync_pending = true;
                if self.scsi_command(ctx, &wcdb[..wlen], Data::Out(&tmp[..blk_bytes]), on_other_event)? != blk_bytes {
                    return Err("xHCI MSC: SCSI WRITE bloque nativo incompleto");
                }
                done += take;
            }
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
