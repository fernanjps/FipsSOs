//! Pure RFC 9293 / RFC 7323 / RFC 6528 TCP options, sequence math, ISN mixing, and OOO reassembly.
//!
//! Re-exports `tcp_cong` (retransmission queue, RFC 6298 RTO, Fast Retransmit, AIMD).

use alloc::collections::VecDeque;
use alloc::vec::Vec;

#[path = "tcp_cong.rs"]
pub mod tcp_cong;
pub use tcp_cong::{
    AckAction, RtoAction, TcpTxEngine, INITIAL_RTO_MS, MAX_RETX_ATTEMPTS, MAX_RTO_MS, MIN_RTO_MS,
};

pub const TCP_DEFAULT_MSS: u16 = 536;
pub const TCP_LOCAL_MSS: u16 = 1460;
pub const TCP_MIN_MSS: u16 = 256;
pub const TCP_MAX_MSS: u16 = 1460;
pub const TCP_LOCAL_WSCALE: u8 = 2;

pub const TCP_RX_BUF_CAP_BASE: usize = 65_535;
// Scale 2 represents up to 262140 bytes. Clamp the empty 256 KiB queue
// to u16::MAX on the wire. Storage grows lazily as payload arrives.
pub const TCP_RX_BUF_CAP_SCALED: usize = 256 * 1024;

pub const MAX_OOO_SEGMENTS: usize = 128;
pub const MAX_OOO_BYTES: usize = 256 * 1024;

/// Parsed TCP header options from `SYN` / `SYN-ACK`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpOptions {
    pub mss: Option<u16>,
    pub window_scale: Option<u8>,
}

/// Parses RFC 9293 TCP header options (`MSS` kind 2, `Window Scale` kind 3).
pub fn parse_tcp_options(opts: &[u8]) -> TcpOptions {
    let mut parsed = TcpOptions::default();
    let mut i = 0usize;
    while i < opts.len() {
        let kind = opts[i];
        match kind {
            0 => break,
            1 => i += 1,
            _ => {
                let Some(&len) = opts.get(i + 1) else {
                    break;
                };
                let len = usize::from(len);
                if len < 2 || i.saturating_add(len) > opts.len() {
                    break;
                }
                if kind == 2 && len == 4 && parsed.mss.is_none() && opts[i + 2..i + 4] != [0, 0] {
                    parsed.mss = Some(u16::from_be_bytes([opts[i + 2], opts[i + 3]]));
                } else if kind == 3 && len == 3 && parsed.window_scale.is_none() {
                    parsed.window_scale = Some(opts[i + 2].min(14));
                }
                i += len;
            }
        }
    }
    parsed
}

/// Serializes `SYN` / `SYN-ACK` options (`MSS` + optional `Window Scale`) padded to a 4-byte boundary.
pub fn encode_syn_options(mss: u16, window_scale: Option<u8>, out: &mut [u8; 8]) -> usize {
    let mss_bytes = mss.clamp(TCP_MIN_MSS, TCP_MAX_MSS).to_be_bytes();
    out[0] = 2;
    out[1] = 4;
    out[2] = mss_bytes[0];
    out[3] = mss_bytes[1];
    if let Some(ws) = window_scale {
        out[4] = 1;
        out[5] = 3;
        out[6] = 3;
        out[7] = ws.min(14);
        8
    } else {
        4
    }
}

#[inline]
pub fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[inline]
pub fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

#[inline]
pub fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

#[inline]
pub fn seq_ge(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}

/// RFC 6528 style ISN mixing combining a secret seed, 4-tuple, and monotonic 4us clock.
pub fn mix_isn(
    local_ip: [u8; 4],
    local_port: u16,
    remote_ip: [u8; 4],
    remote_port: u16,
    clock_4us: u32,
    secret: [u8; 8],
) -> u32 {
    let mut h = u64::from_le_bytes(secret) ^ 0x9E37_79B9_7F4A_7C15;
    let words = [
        u32::from_be_bytes(local_ip),
        u32::from_be_bytes(remote_ip),
        (u32::from(local_port) << 16) | u32::from(remote_port),
    ];
    for w in words {
        h ^= u64::from(w);
        h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        h ^= h >> 27;
    }
    h = h.wrapping_mul(0x94D0_49BB_1331_11EB);
    h ^= h >> 31;
    clock_4us.wrapping_add((h as u32) ^ ((h >> 32) as u32))
}

struct OooSegment {
    seq: u32,
    data: Vec<u8>,
}

/// Bounded TCP Out-of-Order receive reassembly queue with overlap coalescing and FIN tracking.
pub struct OooBuffer {
    segments: Vec<OooSegment>,
    total_bytes: usize,
    fin_seq: Option<u32>,
}

impl Default for OooBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl OooBuffer {
    pub const fn new() -> Self {
        Self {
            segments: Vec::new(),
            total_bytes: 0,
            fin_seq: None,
        }
    }

    pub fn clear(&mut self) {
        self.segments.clear();
        self.total_bytes = 0;
        self.fin_seq = None;
    }

    #[inline]
    pub fn len_bytes(&self) -> usize {
        self.total_bytes
    }

    #[inline]
    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }

    #[inline]
    pub fn fin_seq(&self) -> Option<u32> {
        self.fin_seq
    }

    /// Records a peer `FIN` sequence number if it falls inside `[rcv_nxt, rcv_nxt + rcv_wnd)`.
    pub fn record_fin(&mut self, fin_seq: u32, rcv_nxt: u32, rcv_wnd: u32) {
        if fin_seq.wrapping_sub(rcv_nxt) < rcv_wnd && self.fin_seq.is_none() {
            self.fin_seq = Some(fin_seq);
        }
    }

    /// Inserts an in-window segment, trimming old/out-of-window edges and coalescing overlaps.
    pub fn insert_segment(&mut self, rcv_nxt: u32, rcv_wnd: u32, seq: u32, payload: &[u8]) -> bool {
        if payload.is_empty() || rcv_wnd == 0 {
            return false;
        }
        while self
            .segments
            .first()
            .is_some_and(|s| seq_le(s.seq.wrapping_add(s.data.len() as u32), rcv_nxt))
        {
            let removed = self.segments.remove(0);
            self.total_bytes = self.total_bytes.saturating_sub(removed.data.len());
        }
        if let Some(front) = self.segments.first_mut() {
            if seq_lt(front.seq, rcv_nxt) {
                let trim = rcv_nxt.wrapping_sub(front.seq) as usize;
                front.data.drain(..trim);
                front.seq = rcv_nxt;
                self.total_bytes = self.total_bytes.saturating_sub(trim);
            }
        }
        let (start_seq, slice) = if seq_lt(seq, rcv_nxt) {
            let skip = rcv_nxt.wrapping_sub(seq) as usize;
            if skip >= payload.len() {
                return false;
            }
            (rcv_nxt, &payload[skip..])
        } else {
            (seq, payload)
        };
        let rel_u32 = start_seq.wrapping_sub(rcv_nxt);
        if rel_u32 >= rcv_wnd {
            return false;
        }
        let new_off = rel_u32 as usize;
        let end = self.fin_seq.map_or(rcv_wnd, |f| f.wrapping_sub(rcv_nxt).min(rcv_wnd));
        let max_len = end.saturating_sub(rel_u32) as usize;
        let slice = &slice[..slice.len().min(max_len)];
        if slice.is_empty() {
            return false;
        }
        let new_end = new_off + slice.len();

        let mut first_overlap = None;
        let mut last_overlap = 0usize;
        let mut insert_pos = self.segments.len();
        let mut min_off = new_off;
        let mut max_end = new_end;
        let mut replaced_bytes = 0usize;

        for (idx, seg) in self.segments.iter().enumerate() {
            let seg_off = seg.seq.wrapping_sub(rcv_nxt) as usize;
            let seg_end = seg_off + seg.data.len();
            if seg_end < new_off {
                continue;
            }
            if seg_off > new_end {
                if first_overlap.is_none() {
                    insert_pos = idx;
                }
                break;
            }
            if first_overlap.is_none() {
                if seg_off <= new_off && seg_end >= new_end {
                    return true; // Already queued. Keep the first copy without allocating.
                }
                first_overlap = Some(idx);
            }
            last_overlap = idx;
            min_off = min_off.min(seg_off);
            max_end = max_end.max(seg_end);
            replaced_bytes += seg.data.len();
        }

        let merged_len = max_end - min_off;
        let next_total = self.total_bytes - replaced_bytes + merged_len;
        if next_total > MAX_OOO_BYTES || (first_overlap.is_none() && self.segments.len() >= MAX_OOO_SEGMENTS) {
            return false;
        }

        let mut merged = Vec::new();
        if merged.try_reserve_exact(merged_len).is_err() {
            return false;
        }
        merged.resize(merged_len, 0);

        if let Some(first) = first_overlap {
            let dst_new = new_off - min_off;
            merged[dst_new..dst_new + slice.len()].copy_from_slice(slice);
            for seg in &self.segments[first..=last_overlap] {
                let seg_off = seg.seq.wrapping_sub(rcv_nxt) as usize;
                let dst = seg_off - min_off;
                merged[dst..dst + seg.data.len()].copy_from_slice(&seg.data);
            }
            let new_seg = OooSegment {
                seq: rcv_nxt.wrapping_add(min_off as u32),
                data: merged,
            };
            self.segments.splice(first..=last_overlap, core::iter::once(new_seg));
        } else {
            merged.copy_from_slice(slice);
            if self.segments.try_reserve(1).is_err() {
                return false;
            }
            self.segments.insert(
                insert_pos,
                OooSegment {
                    seq: start_seq,
                    data: merged,
                },
            );
        }
        self.total_bytes = next_total;
        true
    }

    /// Deliver missing bytes directly even when both OOO budgets are exhausted.
    /// Already queued bytes win on overlap. FIN bounds both paths.
    pub fn receive(
        &mut self, nxt: &mut u32, wnd: u32, seq: u32, data: &[u8],
        rx: &mut VecDeque<u8>, cap: usize, discard: bool,
    ) -> (usize, bool) {
        if seq_gt(seq, *nxt) {
            self.insert_segment(*nxt, wnd, seq, data);
            return (0, false);
        }
        let start = *nxt;
        loop {
            let (_, fin) = self.drain_contiguous(nxt, rx, cap, discard);
            let advanced = nxt.wrapping_sub(start) as usize;
            if fin {
                return (advanced.saturating_sub(1), true);
            }
            let skip = nxt.wrapping_sub(seq) as usize;
            let gap = self.segments.first().map_or(wnd, |s| s.seq.wrapping_sub(*nxt));
            let before_fin = self.fin_seq.map_or(wnd, |f| f.wrapping_sub(*nxt));
            let take = data.len().saturating_sub(skip)
                .min((wnd as usize).saturating_sub(advanced))
                .min(gap.min(before_fin) as usize)
                .min(if discard { usize::MAX } else { cap.saturating_sub(rx.len()) });
            if take == 0 {
                return (advanced, false);
            }
            if !discard {
                if rx.try_reserve(take).is_err() {
                    return (advanced, false);
                }
                rx.extend(&data[skip..skip + take]);
            }
            *nxt = nxt.wrapping_add(take as u32);
        }
    }

    /// Drains contiguous bytes starting at `*rcv_nxt` into `rx_buf`, returning `(drained_bytes, fin_reached)`.
    pub fn drain_contiguous(
        &mut self,
        rcv_nxt: &mut u32,
        rx_buf: &mut VecDeque<u8>,
        max_rx_cap: usize,
        drop_payload: bool,
    ) -> (usize, bool) {
        let mut drained = 0usize;
        while let Some(front) = self.segments.first_mut() {
            if seq_gt(front.seq, *rcv_nxt) {
                break;
            }
            let skip = rcv_nxt.wrapping_sub(front.seq) as usize;
            if skip >= front.data.len() {
                let removed = self.segments.remove(0);
                self.total_bytes = self.total_bytes.saturating_sub(removed.data.len());
                continue;
            }
            let avail = &front.data[skip..];
            let space = if drop_payload {
                avail.len()
            } else {
                max_rx_cap.saturating_sub(rx_buf.len())
            };
            let before_fin = self.fin_seq.map_or(usize::MAX, |f| f.wrapping_sub(*rcv_nxt) as usize);
            let take = avail.len().min(space).min(before_fin);
            if take == 0 {
                break;
            }
            if !drop_payload {
                if rx_buf.try_reserve(take).is_err() {
                    break;
                }
                rx_buf.extend(&avail[..take]);
            }
            *rcv_nxt = rcv_nxt.wrapping_add(take as u32);
            drained += take;
            let consumed = skip + take;
            if consumed >= front.data.len() {
                let removed = self.segments.remove(0);
                self.total_bytes = self.total_bytes.saturating_sub(removed.data.len());
            } else {
                front.data.drain(..consumed);
                front.seq = *rcv_nxt;
                self.total_bytes = self.total_bytes.saturating_sub(consumed);
                break;
            }
        }

        let fin_reached = if self.fin_seq == Some(*rcv_nxt) {
            self.clear();
            *rcv_nxt = rcv_nxt.wrapping_add(1);
            true
        } else {
            false
        };
        (drained, fin_reached)
    }
}

/// A failed nonblocking connect completes for writers. SO_ERROR/recv consumes
/// the pending errno, while HUP remains a level condition until close.
pub fn closed_poll_mask(readable: bool, eof: bool, reset: bool, pending_error: bool) -> u32 {
    const IN: u32 = 0x0001;
    const OUT: u32 = 0x0004;
    const ERR: u32 = 0x0008;
    const HUP: u32 = 0x0010;
    const RDHUP: u32 = 0x2000;
    let mut mask = HUP;
    if readable || eof { mask |= IN; }
    if eof { mask |= RDHUP; }
    if reset || pending_error { mask |= OUT; }
    if pending_error { mask |= ERR; }
    mask
}
