#![forbid(unsafe_code)]

//! Decoupled Ring 0 worker/drain queue for `httpd_bg` (`L12-26`).
//!
//! Executes all heavy/blocking HTTP dispatch (`ext2`, `GLOBAL_VFS`, `FAT32`, `spawn_kernel_elf`,
//! and non-blocking incremental ICMP `ping`) strictly outside the synchronous `poll_rx` hook
//! with `IF=1` and zero spinlocks held.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::Poll;
use ostd::net::icmp::PingExchange;
use ostd::net::tcp;
use ostd::sync::SpinLock;

use super::conn::PendingRequest;
use super::request::{self, DispatchOutcome};
use crate::syscall::web_panel_api::{self, DeferredAction, PingSpec};

const MAX_WORKER_REQS: usize = 16;
const MAX_WORKER_DEFERRED: usize = 16;
const MAX_ACTIVE_PINGS: usize = 4;

struct ActivePingJob {
    listener: u64,
    sid: u64,
    cmd: String,
    dst_ip: [u8; 4],
    total_count: u16,
    current_seq: u16,
    rx_count: u16,
    out: String,
    exchange: PingExchange,
}

impl ActivePingJob {
    fn start(listener: u64, sid: u64, spec: PingSpec) -> Self {
        let ip = spec.dst_ip;
        let out = format!(
            "PING {}.{}.{}.{}: {} paquetes ICMP Echo\n",
            ip[0], ip[1], ip[2], ip[3], spec.count
        );
        Self {
            listener,
            sid,
            cmd: spec.cmd,
            dst_ip: ip,
            total_count: spec.count,
            current_seq: 1,
            rx_count: 0,
            out,
            exchange: PingExchange::start(ip, 1, 350),
        }
    }

    fn poll_step(&mut self) -> Option<Vec<u8>> {
        let Poll::Ready(r) = self.exchange.poll() else {
            return None;
        };
        let ip = self.dst_ip;
        if r.received {
            self.rx_count += 1;
            let _ = writeln!(
                self.out,
                "64 bytes from {}.{}.{}.{}: icmp_seq={} ttl={} time={}.{:03} ms",
                ip[0], ip[1], ip[2], ip[3], self.current_seq, r.ttl, r.rtt_us / 1000, r.rtt_us % 1000
            );
        } else {
            let _ = writeln!(self.out, "Request timeout for icmp_seq={}", self.current_seq);
        }
        if self.current_seq < self.total_count {
            self.current_seq += 1;
            self.exchange = PingExchange::start(self.dst_ip, self.current_seq, 350);
            return None;
        }
        let _ = writeln!(
            self.out,
            "{} packets transmitted, {} received",
            self.total_count, self.rx_count
        );
        let ok = self.rx_count > 0;
        let exit_code = if ok { 0 } else { 1 };
        let body = web_panel_api::format_exec_response(&self.cmd, ok, exit_code, core::mem::take(&mut self.out));
        Some(request::response("200 OK", "application/json; charset=utf-8", &body))
    }
}

struct WorkerQueues {
    requests: VecDeque<PendingRequest>,
    deferred: VecDeque<DeferredAction>,
    pings: Vec<ActivePingJob>,
}

impl WorkerQueues {
    const fn new() -> Self {
        Self {
            requests: VecDeque::new(),
            deferred: VecDeque::new(),
            pings: Vec::new(),
        }
    }
}

static WORK_QUEUE: SpinLock<WorkerQueues> = SpinLock::new(WorkerQueues::new());
static WORKER_BUSY: AtomicBool = AtomicBool::new(false);

struct BusyGuard;
impl Drop for BusyGuard {
    fn drop(&mut self) {
        WORKER_BUSY.store(false, Ordering::Release);
    }
}

pub(super) fn enqueue_request(req: PendingRequest) -> bool {
    let mut q = WORK_QUEUE.lock();
    if q.requests.len() >= MAX_WORKER_REQS || q.requests.try_reserve(1).is_err() {
        return false;
    }
    q.requests.push_back(req);
    true
}

/// SERVER serializes admission and ACK publication. Only the worker removes
/// actions and it preserves the capacity promised to outstanding responses.
pub(super) fn reserve_deferred(waiting: usize) -> bool {
    let mut q = WORK_QUEUE.lock();
    q.deferred.len() + waiting < MAX_WORKER_DEFERRED
        && q.deferred.try_reserve(waiting + 1).is_ok()
}

pub(super) fn enqueue_deferred(action: DeferredAction) {
    WORK_QUEUE.lock().deferred.push_back(action);
}

pub(super) fn cancel_listener(listener: u64) {
    let mut q = WORK_QUEUE.lock();
    q.requests.retain(|r| r.listener != listener);
    q.pings.retain(|p| p.listener != listener);
}

pub(super) fn has_pending_work() -> bool {
    if web_panel_api::has_pending_dhcp() {
        return true;
    }
    let Some(q) = WORK_QUEUE.try_lock() else {
        return true;
    };
    !q.requests.is_empty() || !q.deferred.is_empty() || !q.pings.is_empty()
}

/// Drains queued WebPanel requests, deferred actions, DHCP renewals, and incremental ICMP pings
/// outside the network poll hook in a safe Ring 0 context (`IF=1`, `irq_depth == 0`, `spinlock_depth == 0`).
pub fn drain_worker() {
    if ostd::sync::current_cpu_irq_depth() != 0 || ostd::sync::current_cpu_spinlock_depth() != 0 {
        return;
    }
    if WORKER_BUSY
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let _busy = BusyGuard;

    web_panel_api::poll_dhcp();

    // 1. Drain acknowledged deferred actions (power, netcfg, container spawn) without holding queue lock.
    let count = WORK_QUEUE.lock().deferred.len();
    for _ in 0..count {
        let action = WORK_QUEUE.lock().deferred.pop_front();
        if let Some(action) = action { action.execute(); }
    }

    let req_batch = {
        let mut q = WORK_QUEUE.lock();
        core::mem::take(&mut q.requests)
    };
    for req in req_batch {
        if !super::is_listener_active(req.listener) {
            continue;
        }
        if !tcp::tx_status(req.sid).is_some_and(|s| s.open_for_write) {
            super::drop_connection(req.listener, req.sid);
            continue;
        }
        let mut deferred = None;
        match request::dispatch(
            &req.raw,
            req.framing,
            req.port,
            req.active_conns,
            req.number,
            &mut deferred,
        ) {
            DispatchOutcome::Response(data) => {
                super::attach_response(req.listener, req.sid, data, deferred);
            }
            DispatchOutcome::AsyncPing(spec) => {
                let job = ActivePingJob::start(req.listener, req.sid, spec);
                let mut q = WORK_QUEUE.lock();
                if q.pings.len() < MAX_ACTIVE_PINGS && q.pings.try_reserve(1).is_ok() {
                    q.pings.push(job);
                } else {
                    drop(q);
                    let busy = request::response(
                        "503 Service Unavailable",
                        "application/json; charset=utf-8",
                        b"{\"error\":\"ping_queue_full\"}\n",
                    );
                    super::attach_response(req.listener, req.sid, busy, None);
                }
            }
        }
    }

    // 3. Advance active non-blocking ICMP ping jobs without holding WORK_QUEUE lock.
    let mut pings = {
        let mut q = WORK_QUEUE.lock();
        core::mem::take(&mut q.pings)
    };
    // Only the busy worker can add pings. Reuse the reserved vector so a
    // pending job cannot disappear on allocation failure and strand its socket.
    pings.retain_mut(|job| {
        if !super::is_listener_active(job.listener) {
            return false;
        }
        if !tcp::tx_status(job.sid).is_some_and(|s| s.open_for_write) {
            super::drop_connection(job.listener, job.sid);
            return false;
        }
        if let Some(resp_bytes) = job.poll_step() {
            super::attach_response(job.listener, job.sid, resp_bytes, None);
            return false;
        }
        true
    });
    WORK_QUEUE.lock().pings = pings;
}
