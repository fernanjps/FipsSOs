//! Intel 82540EM / 82574L (`e1000` / `e1000e`) DMA TX/RX Ring Operations (`ostd::net::e1000::tx_rx`).
//!
//! Asynchronous non-blocking TX ring enqueue (`L0-25`): never busy-spins under `IF=0`.

use core::sync::atomic::{fence, Ordering};

use super::{
    E1000Controller, E1000RxDesc, E1000TxDesc, DESC_STATUS_DD, DESC_STATUS_EOP, PKT_BUF_SIZE,
    REG_RDT, REG_TDT, RX_RING_LEN, TX_CMD_EOP, TX_CMD_IFCS, TX_CMD_RS, TX_RING_LEN,
};

impl E1000Controller {
    /// Asynchronously enqueues an Ethernet II frame into `TxDesc[tx_tail]` and rings `TDT`
    /// without spinning under `IF=0`, reclaiming completed (`DD`) descriptors on subsequent sends.
    pub fn transmit_frame(&mut self, frame: &[u8]) -> bool {
        if !self.present || self.mmio_virt == 0 || frame.is_empty() || frame.len() > PKT_BUF_SIZE {
            self.tx_drops = self.tx_drops.wrapping_add(1);
            return false;
        }
        let wire_len = frame.len().max(60);

        let idx = self.tx_tail;
        let tx_descs = self.tx_ring_virt as *mut E1000TxDesc;

        // Reclaim asynchronously: if the next ring descriptor has not completed DMA yet (`DD == 0`),
        // fail immediately without blocking interrupts so upper layers can retry or rely on TCP RTO.
        // SAFETY: Reading volatile `TxDesc[idx].status` updated by PCIe Bus Master DMA.
        let status = unsafe { core::ptr::read_volatile(&raw const (*tx_descs.add(idx)).status) };
        // Leave one descriptor free so TDT cannot catch TDH on wrap.
        let next = (idx + 1) % TX_RING_LEN;
        // SAFETY: next is within the initialized DMA ring.
        let spare = unsafe { core::ptr::read_volatile(&raw const (*tx_descs.add(next)).status) };
        if status & spare & DESC_STATUS_DD == 0 {
            self.tx_drops = self.tx_drops.wrapping_add(1);
            return false;
        }

        fence(Ordering::Acquire);
        let dst_ptr = self.tx_buf_virt[idx] as *mut u8;
        // SAFETY: Copying frame bytes into owned 2 KiB DMA TX buffer and publishing `TxDesc[idx]`.
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), dst_ptr, frame.len());
            if wire_len > frame.len() {
                core::ptr::write_bytes(dst_ptr.add(frame.len()), 0, wire_len - frame.len());
            }
            fence(Ordering::Release);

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
            fence(Ordering::Release);
        }

        self.tx_tail = next;
        self.write_reg(REG_TDT, self.tx_tail as u32);
        self.tx_packets = self.tx_packets.wrapping_add(1);
        self.tx_bytes = self.tx_bytes.wrapping_add(wire_len as u64);
        true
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
            fence(Ordering::Acquire);

            let raw_len = desc.length as usize;
            let end_of_packet = desc.status & DESC_STATUS_EOP != 0;
            let valid = !self.rx_discard_chain
                && desc.errors == 0
                && end_of_packet
                && raw_len >= 14
                && raw_len <= PKT_BUF_SIZE
                && raw_len <= out.len();
            self.rx_discard_chain = !end_of_packet;

            let copy_len = if valid {
                let len = raw_len;
                let src_ptr = self.rx_buf_virt[next_idx] as *const u8;
                // SAFETY: Copying `len <= PKT_BUF_SIZE` bytes from owned 2 KiB DMA RX buffer.
                unsafe {
                    core::ptr::copy_nonoverlapping(src_ptr, out.as_mut_ptr(), len);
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
                fence(Ordering::Release);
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
