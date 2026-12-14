//! Bounded TCP TX Retransmission Queue, RFC 6298 RTO, Fast Retransmit & Slow Start / AIMD.
//!
//! Pure `core + alloc` module tested directly on host via `test_v910_host.rs`.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use super::{seq_gt, seq_le, seq_lt, TCP_MAX_MSS, TCP_MIN_MSS};

pub const MAX_RETX_SEGMENTS: usize = 32;
pub const MAX_RETX_BYTES: usize = 64 * 1024;
pub const MAX_RETX_ATTEMPTS: u8 = 6;

pub const INITIAL_RTO_MS: u64 = 1_000;
pub const MIN_RTO_MS: u64 = 200;
pub const MAX_RTO_MS: u64 = 30_000;
const CLOCK_GRANULARITY_MS: u64 = 10;

/// Buffered unacknowledged TX segment eligible for RTO or Fast Retransmit.
pub struct TxSegment {
    pub seq: u32,
    pub data: Vec<u8>,
    pub has_fin: bool,
    pub sent_at_ms: u64,
    pub retransmits: u8,
}

impl TxSegment {
    #[inline]
    pub fn seq_len(&self) -> u32 {
        (self.data.len() as u32).wrapping_add(u32::from(self.has_fin))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckAction {
    None,
    Advanced(usize),
    FastRetransmit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtoAction {
    None,
    Retransmit,
    AbortTimeout,
}

/// Bounded TX retransmission queue with RFC 6298 RTO, Fast Retransmit, and Slow Start + AIMD.
pub struct TcpTxEngine {
    segments: VecDeque<TxSegment>,
    queued_bytes: usize,
    pub mss: usize,
    pub cwnd: usize,
    pub ssthresh: usize,
    pub srtt_ms: Option<u64>,
    pub rttvar_ms: u64,
    pub rto_ms: u64,
    pub rto_deadline_ms: Option<u64>,
    pub dup_acks: u8,
    pub retx_count: u64,
    pub fast_retx_count: u64,
    pub max_retx_exceeded: bool,
}

impl TcpTxEngine {
    pub fn new(mss: usize) -> Self {
        let clamped = mss.clamp(usize::from(TCP_MIN_MSS), usize::from(TCP_MAX_MSS));
        Self {
            segments: VecDeque::new(),
            queued_bytes: 0,
            mss: clamped,
            cwnd: (clamped * 4).min(14_600),
            ssthresh: 65_535,
            srtt_ms: None,
            rttvar_ms: 0,
            rto_ms: INITIAL_RTO_MS,
            rto_deadline_ms: None,
            dup_acks: 0,
            retx_count: 0,
            fast_retx_count: 0,
            max_retx_exceeded: false,
        }
    }

    pub fn set_mss(&mut self, mss: usize) {
        self.mss = mss.clamp(usize::from(TCP_MIN_MSS), usize::from(TCP_MAX_MSS));
        if self.segments.is_empty() && self.srtt_ms.is_none() {
            self.cwnd = (self.mss * 4).min(14_600);
        }
    }

    pub fn clear(&mut self) {
        self.segments.clear();
        self.queued_bytes = 0;
        self.rto_deadline_ms = None;
        self.dup_acks = 0;
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }

    #[inline]
    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }

    #[inline]
    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }

    /// Returns the number of new bytes allowed on the wire right now.
    pub fn effective_send_window(&self, snd_una: u32, snd_nxt: u32, peer_wnd: u32) -> usize {
        if self.segments.len() >= MAX_RETX_SEGMENTS - 1 {
            return 0;
        }
        let in_flight = snd_nxt.wrapping_sub(snd_una) as usize;
        let flow_and_cc = (peer_wnd as usize).min(self.cwnd).saturating_sub(in_flight);
        let queue_room = MAX_RETX_BYTES.saturating_sub(self.queued_bytes);
        flow_and_cc.min(queue_room)
    }

    /// Queues a freshly transmitted segment (or FIN) for retransmission tracking.
    pub fn enqueue(&mut self, seq: u32, payload: &[u8], has_fin: bool, now_ms: u64) -> bool {
        // Reserve a slot in advance for the final FIN.
        if self.segments.len() >= MAX_RETX_SEGMENTS - usize::from(!has_fin)
            || (payload.is_empty() && !has_fin)
            || self.queued_bytes.saturating_add(payload.len()) > MAX_RETX_BYTES
        {
            return false;
        }
        let mut data = Vec::new();
        if !payload.is_empty() {
            if data.try_reserve_exact(payload.len()).is_err() {
                return false;
            }
            data.extend_from_slice(payload);
        }
        if self.segments.try_reserve(if has_fin { 1 } else { 2 }).is_err() {
            return false;
        }
        self.queued_bytes += data.len();
        self.segments.push_back(TxSegment {
            seq,
            data,
            has_fin,
            sent_at_ms: now_ms,
            retransmits: 0,
        });
        if self.rto_deadline_ms.is_none() {
            self.rto_deadline_ms = Some(now_ms.saturating_add(self.rto_ms));
        }
        true
    }

    /// Returns the oldest unacknowledged segment for RTO or Fast Retransmit.
    pub fn head_segment(&self) -> Option<(u32, &[u8], bool)> {
        self.segments
            .front()
            .map(|seg| (seg.seq, seg.data.as_slice(), seg.has_fin))
    }

    /// Updates RFC 6298 SRTT, RTTVAR, and RTO from a non-retransmitted RTT sample (Karn's algorithm).
    fn update_rtt(&mut self, sample_ms: u64) {
        let r = sample_ms.clamp(1, MAX_RTO_MS);
        match self.srtt_ms {
            None => {
                self.srtt_ms = Some(r);
                self.rttvar_ms = (r / 2).max(1);
            }
            Some(srtt) => {
                let abs_diff = srtt.abs_diff(r);
                self.rttvar_ms = (3 * self.rttvar_ms + abs_diff) / 4;
                self.srtt_ms = Some((7 * srtt + r) / 8);
            }
        }
        let srtt = self.srtt_ms.unwrap_or(r);
        let k_rttvar = (4 * self.rttvar_ms).max(CLOCK_GRANULARITY_MS);
        self.rto_ms = srtt.saturating_add(k_rttvar).clamp(MIN_RTO_MS, MAX_RTO_MS);
    }

    /// Processes an incoming cumulative `ACK`, updating RTO, `cwnd`, and Fast Retransmit state.
    pub fn on_ack(
        &mut self,
        ack_num: u32,
        snd_una: u32,
        snd_nxt: u32,
        has_payload_or_fin: bool,
        now_ms: u64,
    ) -> AckAction {
        if seq_gt(ack_num, snd_una) && seq_le(ack_num, snd_nxt) {
            let acked = ack_num.wrapping_sub(snd_una) as usize;
            let recovering = self.dup_acks >= 3;
            self.dup_acks = 0;

            let mut rtt_sample = None;
            while let Some(front) = self.segments.front_mut() {
                let seg_end = front.seq.wrapping_add(front.seq_len());
                if seq_le(seg_end, ack_num) {
                    let removed = self.segments.pop_front().unwrap();
                    self.queued_bytes = self.queued_bytes.saturating_sub(removed.data.len());
                    if removed.retransmits == 0 {
                        rtt_sample = Some(now_ms.saturating_sub(removed.sent_at_ms).max(1));
                    }
                } else if seq_lt(front.seq, ack_num) {
                    let partial = ack_num.wrapping_sub(front.seq) as usize;
                    let drop_len = partial.min(front.data.len());
                    front.data.drain(..drop_len);
                    front.seq = ack_num;
                    self.queued_bytes = self.queued_bytes.saturating_sub(drop_len);
                    break;
                } else {
                    break;
                }
            }
            if let Some(sample) = rtt_sample {
                self.update_rtt(sample);
            }

            let max_cwnd = MAX_RETX_BYTES * 4;
            if recovering {
                self.cwnd = self.ssthresh;
            } else if self.cwnd < self.ssthresh {
                self.cwnd = self.cwnd.saturating_add(acked.min(self.mss * 2)).min(max_cwnd);
            } else {
                let inc = ((self.mss * self.mss) / self.cwnd.max(1)).max(1);
                self.cwnd = self.cwnd.saturating_add(inc).min(max_cwnd);
            }

            self.rto_deadline_ms = if self.segments.is_empty() {
                None
            } else {
                Some(now_ms.saturating_add(self.rto_ms))
            };
            return AckAction::Advanced(acked);
        }

        if ack_num == snd_una && !self.segments.is_empty() && !has_payload_or_fin {
            self.dup_acks = self.dup_acks.saturating_add(1);
            if self.dup_acks == 3 && self.segments[0].retransmits < MAX_RETX_ATTEMPTS {
                let flight = snd_nxt.wrapping_sub(snd_una) as usize;
                self.ssthresh = (flight / 2).max(2 * self.mss);
                self.cwnd = self.ssthresh.saturating_add(3 * self.mss);
                if let Some(front) = self.segments.front_mut() {
                    front.retransmits = front.retransmits.saturating_add(1);
                    front.sent_at_ms = now_ms;
                }
                self.fast_retx_count = self.fast_retx_count.saturating_add(1);
                self.rto_deadline_ms = Some(now_ms.saturating_add(self.rto_ms));
                return AckAction::FastRetransmit;
            } else if self.dup_acks > 3 {
                let max_cwnd = MAX_RETX_BYTES * 4;
                self.cwnd = self.cwnd.saturating_add(self.mss).min(max_cwnd);
            }
        }
        AckAction::None
    }

    /// Checks whether the RTO timer has expired, applying RFC 6298 exponential backoff and AIMD reset.
    pub fn check_rto(&mut self, now_ms: u64) -> RtoAction {
        let Some(dl) = self.rto_deadline_ms else {
            return RtoAction::None;
        };
        if now_ms < dl {
            return RtoAction::None;
        }
        let Some(front) = self.segments.front_mut() else {
            self.rto_deadline_ms = None;
            return RtoAction::None;
        };
        if front.retransmits >= MAX_RETX_ATTEMPTS {
            self.max_retx_exceeded = true;
            self.rto_deadline_ms = None;
            return RtoAction::AbortTimeout;
        }
        front.retransmits = front.retransmits.saturating_add(1);
        front.sent_at_ms = now_ms;
        self.retx_count = self.retx_count.saturating_add(1);
        self.dup_acks = 0;
        self.ssthresh = (self.cwnd / 2).max(2 * self.mss);
        self.cwnd = self.mss;
        self.rto_ms = self.rto_ms.saturating_mul(2).min(MAX_RTO_MS);
        self.rto_deadline_ms = Some(now_ms.saturating_add(self.rto_ms));
        RtoAction::Retransmit
    }
}
