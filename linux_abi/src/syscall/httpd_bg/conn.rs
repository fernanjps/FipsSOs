#![forbid(unsafe_code)]

//! Non-blocking HTTP/1.x connection state machine for `httpd_bg`.

use alloc::vec::Vec;
use ostd::net::tcp;
use ostd::time::{tsc_deadline_ms, tsc_expired};

use super::request::{self, Framing, MAX_REQUEST_BYTES};
use crate::syscall::web_panel_api::DeferredAction;

pub(super) const MAX_HTTP_CONNS: usize = 16;
pub(super) const READ_IDLE_TIMEOUT_MS: u64 = 5_000;
pub(super) const READ_TOTAL_TIMEOUT_MS: u64 = 15_000;
const WRITE_TOTAL_TIMEOUT_MS: u64 = 10_000;
const RETRANSMIT_MS: u64 = 250;
const MAX_RETRANSMITS: u8 = 4;
pub(super) const CLOSE_TIMEOUT_MS: u64 = 1_000;

pub(super) enum Phase {
    Reading(Reading),
    Dispatching { deadline: u64 },
    Writing(Writing),
    Closing { deadline: u64 },
}

pub(super) struct Reading {
    pub raw: Vec<u8>,
    pub framing: Option<Framing>,
    pub idle_deadline: u64,
    pub total_deadline: u64,
}

pub(super) struct Writing {
    data: Vec<u8>,
    pub(super) deferred: Option<DeferredAction>,
    start_seq: u32,
    sent: usize,
    acked: usize,
    retry_deadline: u64,
    retries: u8,
    deadline: u64,
}

pub(super) struct Connection {
    pub sid: u64,
    pub phase: Phase,
}

pub(super) struct PendingRequest {
    pub listener: u64,
    pub sid: u64,
    pub port: u16,
    pub active_conns: usize,
    pub raw: Vec<u8>,
    pub framing: Framing,
    pub number: u64,
}

pub(super) enum ReadStep {
    Wait,
    Closed,
    Reject(&'static str),
    Ready(Framing),
}

pub(super) enum WriteStep {
    Wait,
    FinSent,
    Done,
    Deferred(DeferredAction),
}

pub(super) fn read_request(sid: u64, read: &mut Reading) -> ReadStep {
    if tsc_expired(read.idle_deadline) || tsc_expired(read.total_deadline) {
        return ReadStep::Closed;
    }
    let mut chunk = [0u8; 1024];
    for _ in 0..4 {
        let room = MAX_REQUEST_BYTES - read.raw.len();
        let limit = chunk.len().min(room);
        match tcp::recv_with_mode(sid, &mut chunk[..limit], true) {
            Err(-11) => break,
            Err(_) | Ok(0) => return ReadStep::Closed,
            Ok(n) => {
                read.idle_deadline = tsc_deadline_ms(READ_IDLE_TIMEOUT_MS);
                if read.raw.try_reserve(n).is_err() {
                    return ReadStep::Closed;
                }
                read.raw.extend_from_slice(&chunk[..n]);
            }
        }
        if read.framing.is_none() {
            match request::frame_request(&read.raw) {
                Ok(framing) => read.framing = framing,
                Err(status) => return ReadStep::Reject(status),
            }
        }
        if let Some(framing) = read
            .framing
            .take_if(|framing| framing.is_complete(&read.raw))
        {
            return ReadStep::Ready(framing);
        }
    }
    ReadStep::Wait
}

impl Writing {
    pub(super) fn new(sid: u64, data: Vec<u8>, deferred: Option<DeferredAction>) -> Option<Self> {
        let status = tcp::tx_status(sid)?;
        status.open_for_write.then(|| Self {
            data,
            deferred,
            start_seq: status.snd_nxt,
            sent: 0,
            acked: 0,
            retry_deadline: tsc_deadline_ms(RETRANSMIT_MS),
            retries: 0,
            deadline: tsc_deadline_ms(WRITE_TOTAL_TIMEOUT_MS),
        })
    }

    pub(super) fn step(&mut self, sid: u64) -> WriteStep {
        let Some(status) = tcp::tx_status(sid) else {
            return WriteStep::Done;
        };
        if tsc_expired(self.deadline) {
            return WriteStep::Done;
        }
        let loopback = ostd::net::loopback::is_loopback_socket(sid);
        let acked = if loopback && self.deferred.is_some() {
            let Some(consumed) = ostd::net::loopback::tcp_consumed_by_peer(sid) else {
                return WriteStep::Done;
            };
            consumed as usize
        } else if loopback {
            self.sent
        } else {
            status.snd_una.wrapping_sub(self.start_seq) as usize
        };
        if acked > self.acked && acked <= self.sent {
            self.acked = acked;
            self.retries = 0;
            self.retry_deadline = tsc_deadline_ms(RETRANSMIT_MS);
        }
        if !status.open_for_write && (self.acked != self.data.len() || self.deferred.is_none()) {
            return WriteStep::Done;
        }
        if self.acked == self.data.len() {
            if let Some(action) = self.deferred.take() {
                if !loopback && status.open_for_write {
                    let _ = ostd::net::shutdown_any_socket(sid, false, true);
                }
                return WriteStep::Deferred(action);
            }
            if loopback {
                return WriteStep::Done;
            }
            if status.peer_wnd == 0 {
                return WriteStep::Wait;
            }
            return if ostd::net::shutdown_any_socket(sid, false, true).is_ok() {
                WriteStep::FinSent
            } else {
                WriteStep::Wait
            };
        }

        for _ in 0..4 {
            if self.sent == self.data.len() {
                break;
            }
            match tcp::send_segment_windowed(sid, &self.data[self.sent..]) {
                Ok(0) => break,
                Ok(n) => {
                    if self.sent == self.acked {
                        self.retry_deadline = tsc_deadline_ms(RETRANSMIT_MS);
                    }
                    self.sent += n;
                }
                Err(_) => return WriteStep::Done,
            }
        }

        if self.sent > self.acked && status.peer_wnd > 0 && tsc_expired(self.retry_deadline) {
            if self.retries >= MAX_RETRANSMITS {
                return WriteStep::Done;
            }
            let seq = self.start_seq.wrapping_add(self.acked as u32);
            match tcp::retransmit_segment(sid, seq, &self.data[self.acked..self.sent]) {
                Ok(true) => self.retries += 1,
                Ok(false) => {}
                Err(_) => return WriteStep::Done,
            }
            self.retry_deadline = tsc_deadline_ms(RETRANSMIT_MS);
        }
        WriteStep::Wait
    }
}
