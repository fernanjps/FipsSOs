//! Intel 82540EM / 82574L (`e1000` / `e1000e`) DMA TX/RX Ring Operations (`ostd::net::e1000::tx_rx`).

use super::{
    E1000Controller, E1000RxDesc, E1000TxDesc, DESC_STATUS_DD, DESC_STATUS_EOP, PKT_BUF_SIZE,
    REG_RDT, REG_STATUS, REG_TDH, REG_TDT, RX_RING_LEN, STATUS_LU, TX_CMD_EOP, TX_CMD_IFCS,
    TX_CMD_RS, TX_RING_LEN,
};

impl E1000Controller {
    /// Copies an Ethernet II frame into `TxDesc[tx_tail]`, rings hardware `TDT` (`0x3818`),
    /// and waits for Bus Master DMA completion (`DESC_STATUS_DD`) with recovery if ring stalls.
    pub fn transmit_frame(&mut self, frame: &[u8]) -> bool {
        if !self.present || self.mmio_virt == 0 || frame.is_empty() || frame.len() > PKT_BUF_SIZE {
            self.tx_drops = self.tx_drops.wrapping_add(1);
            return false;
        }
        let wire_len = frame.len().max(60);

        let mut idx = self.tx_tail;
        let tx_descs = self.tx_ring_virt as *mut E1000TxDesc;

        // Ensure target descriptor is free (`DD != 0`) before overwriting.
        let mut ready = false;
        let pre_dl = crate::time::tsc_deadline_ms(20);
        while !crate::time::tsc_expired(pre_dl) {
            // SAFETY: Polling volatile `TxDesc[idx].status` updated by PCIe Bus Master DMA.
            let desc_cur = unsafe { core::ptr::read_volatile(tx_descs.add(idx)) };
            if (desc_cur.status & DESC_STATUS_DD) != 0 {
                ready = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !ready {
            self.tx_drops = self.tx_drops.wrapping_add(1);
            idx = (self.read_reg(REG_TDH) as usize) % TX_RING_LEN;
            self.tx_tail = idx;
            for i in 0..TX_RING_LEN {
                // SAFETY: Re-arming stalled `TxDesc` slots inside owned 4 KiB DMA ring.
                unsafe {
                    let mut d = core::ptr::read_volatile(tx_descs.add(i));
                    d.status = DESC_STATUS_DD;
                    core::ptr::write_volatile(tx_descs.add(i), d);
                }
            }
        }

        let dst_ptr = self.tx_buf_virt[idx] as *mut u8;
        // SAFETY: Writing packet bytes to owned 2 KiB DMA buffer and updating `TxDesc[idx]`.
        unsafe {
            for i in 0..wire_len {
                let b = if i < frame.len() { frame[i] } else { 0 };
                core::ptr::write_volatile(dst_ptr.add(i), b);
            }

            let desc = E1000TxDesc {
                buffer_addr: self.tx_buf_phys[idx],
                length: wire_len as u16,
                cso: 0,
                cmd: TX_CMD_EOP | TX_CMD_IFCS | TX_CMD_RS,
                status: 0,
                css: 0,
                special: 0,
            };
            core::ptr::write_volatile(tx_descs.add(idx), desc);
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        }

        self.tx_tail = (idx + 1) % TX_RING_LEN;
        self.write_reg(REG_TDT, self.tx_tail as u32);

        let mut completed = false;
        let tx_dl = crate::time::tsc_deadline_ms(50);
        while !crate::time::tsc_expired(tx_dl) {
            // SAFETY: Polling volatile `status` byte updated by PCIe Bus Master DMA.
            let desc_now = unsafe { core::ptr::read_volatile(tx_descs.add(idx)) };
            if (desc_now.status & DESC_STATUS_DD) != 0 {
                completed = true;
                break;
            }
            core::hint::spin_loop();
        }

        if completed {
            self.tx_packets = self.tx_packets.wrapping_add(1);
            self.tx_bytes = self.tx_bytes.wrapping_add(wire_len as u64);
            self.link_up = (self.read_reg(REG_STATUS) & STATUS_LU) != 0;
            true
        } else {
            self.tx_drops = self.tx_drops.wrapping_add(1);
            // SAFETY: Mark timed-out descriptor done so the ring does not wedge on next TX.
            unsafe {
                let mut d = core::ptr::read_volatile(tx_descs.add(idx));
                d.status = DESC_STATUS_DD;
                core::ptr::write_volatile(tx_descs.add(idx), d);
            }
            false
        }
    }

    /// Polls `RxDesc` ring for a valid Ethernet II frame (`DD != 0`), skipping/rearming
    /// any errored, multi-descriptor, or oversized frames without stalling under bursts.
    pub fn receive_frame(&mut self, out: &mut [u8]) -> Option<usize> {
        if !self.present || self.mmio_virt == 0 {
            return None;
        }

        let rx_descs = self.rx_ring_virt as *mut E1000RxDesc;
        for _ in 0..RX_RING_LEN {
            let next_idx = (self.rx_tail + 1) % RX_RING_LEN;
            // SAFETY: Reading volatile `RxDesc` entry written by PCIe Bus Master DMA.
            let desc = unsafe { core::ptr::read_volatile(rx_descs.add(next_idx)) };
            if (desc.status & DESC_STATUS_DD) == 0 {
                return None;
            }

            let raw_len = desc.length as usize;
            let valid = desc.errors == 0
                && (desc.status & DESC_STATUS_EOP) != 0
                && raw_len >= 14
                && raw_len <= PKT_BUF_SIZE;

            let copy_len = if valid {
                let len = raw_len.min(out.len());
                let src_ptr = self.rx_buf_virt[next_idx] as *const u8;
                // SAFETY: Reading `len` bytes from owned 2 KiB DMA RX buffer.
                unsafe {
                    for (i, slot) in out.iter_mut().take(len).enumerate() {
                        *slot = core::ptr::read_volatile(src_ptr.add(i));
                    }
                }
                Some(len)
            } else {
                self.rx_drops = self.rx_drops.wrapping_add(1);
                None
            };

            // SAFETY: Re-arming `RxDesc[next_idx]` and advancing `RDT`.
            unsafe {
                let rearmed = E1000RxDesc {
                    buffer_addr: self.rx_buf_phys[next_idx],
                    length: 0,
                    checksum: 0,
                    status: 0,
                    errors: 0,
                    special: 0,
                };
                core::ptr::write_volatile(rx_descs.add(next_idx), rearmed);
                core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            }

            self.rx_tail = next_idx;
            self.write_reg(REG_RDT, self.rx_tail as u32);

            if let Some(len) = copy_len {
                self.rx_packets = self.rx_packets.wrapping_add(1);
                self.rx_bytes = self.rx_bytes.wrapping_add(raw_len as u64);
                return Some(len);
            }
        }
        None
    }
}
