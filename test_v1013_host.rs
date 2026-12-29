#![forbid(unsafe_code)]

//! FipSOs v10.13.0 Host Unit Tests:
//!   1. Intel HDA `OutputRing`: >1200 consecutive BDL wraparounds (~204 s sustained playback),
//!      monotonic `delay_frames()`, LPIB backward-jitter rejection, missed full-wrap silence/drain,
//!      underrun/pause/seek/resume recovery, and 1000 ms wedged-cursor stall detection.
//!   2. `ConntrackTable`: 300 s TCP `ESTABLISHED` TTL (`CONNTRACK_TCP_TTL_TICKS = 30_000`)
//!      surviving long DASH/HLS buffer pauses while UDP expires at 60 s (`CONNTRACK_TTL_TICKS`),
//!      plus `u64::MAX` tick wraparound.
//!   3. Long-lived TCP keep-alive transport: 65 s idle pause without spurious abort, post-pause
//!      Range segment delivery + window reopen, graceful server `FIN` recycle (`POLLIN | POLLRDHUP`
//!      + `rx_epoch` bump for `EPOLLET`), and abrupt server `RST` (`POLLERR | POLLHUP`, `-ECONNRESET`).

extern crate alloc;
extern crate self as ostd;

#[allow(dead_code)]
#[path = "ostd/src/bus/intel_hda_ring.rs"]
mod intel_hda_ring;

#[allow(dead_code)]
#[path = "ostd/src/net/firewall/conntrack.rs"]
mod conntrack;

#[allow(dead_code)]
#[path = "ostd/src/net/arp_ipv4.rs"]
pub mod arp_ipv4;
#[allow(dead_code)]
#[path = "linux_abi/src/vfs/pipe.rs"]
pub mod pipe;
#[allow(dead_code, unused_imports)]
#[path = "ostd/src/net/tcp_client.rs"]
pub mod tcp_client;
#[allow(dead_code)]
#[path = "ostd/src/net/tcp_io.rs"]
pub mod tcp_io;
#[allow(dead_code)]
#[path = "ostd/src/net/tcp_lifecycle.rs"]
pub mod tcp_lifecycle;
#[allow(dead_code)]
#[path = "ostd/src/net/tcp_proto.rs"]
pub mod tcp_proto;
#[allow(dead_code)]
#[path = "ostd/src/net/tcp_rx.rs"]
pub mod tcp_rx;
#[allow(dead_code)]
#[path = "ostd/src/net/tcp_tx.rs"]
pub mod tcp_tx;

use core::cell::{Cell, RefCell};
use conntrack::{ConntrackTable, CONNTRACK_TCP_TTL_TICKS, CONNTRACK_TTL_TICKS};
use intel_hda_ring::{silence, spans, OutputRing, PlaybackSession, PERIOD_BYTES, RING_BYTES};
use tcp_client::{TcpState, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_REGISTRY};

thread_local! {
    static NOW_MS: Cell<u64> = const { Cell::new(0) };
    pub static WAKES: Cell<usize> = const { Cell::new(0) };
    pub static SENT: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

pub mod sync {
    use alloc::collections::BTreeMap;
    use core::ops::{Deref, DerefMut};
    type Registry = BTreeMap<u64, super::tcp_client::TcpConnection>;
    thread_local! {
        static TABLE: super::Cell<Option<Registry>> = const { super::Cell::new(Some(Registry::new())) };
    }
    pub struct SpinLock<T>(core::marker::PhantomData<T>);
    pub struct Guard(Registry);
    impl SpinLock<Registry> {
        pub const fn new(empty: Registry) -> Self {
            assert!(empty.is_empty());
            core::mem::forget(empty);
            Self(core::marker::PhantomData)
        }
        pub fn lock(&self) -> Guard {
            self.try_lock().expect("recursive registry lock")
        }
        pub fn try_lock(&self) -> Option<Guard> {
            TABLE.take().map(Guard)
        }
    }
    impl Deref for Guard {
        type Target = Registry;
        fn deref(&self) -> &Registry {
            &self.0
        }
    }
    impl DerefMut for Guard {
        fn deref_mut(&mut self) -> &mut Registry {
            &mut self.0
        }
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            TABLE.set(Some(core::mem::take(&mut self.0)));
        }
    }
}

pub mod time {
    pub fn read_tsc() -> u64 {
        monotonic_ns()
    }
    pub fn monotonic_ns() -> u64 {
        super::NOW_MS.get() * 1_000_000
    }
    pub fn tsc_hz() -> u64 {
        1_000_000_000
    }
    pub fn tsc_deadline_ms(ms: u64) -> u64 {
        read_tsc() + ms * 1_000_000
    }
    pub fn tsc_expired(dl: u64) -> bool {
        read_tsc() >= dl
    }
}

pub mod arch {
    pub mod x86_64 {
        pub mod entropy {
            pub fn fill_bytes(_: &mut [u8]) -> Result<(), ()> {
                Err(())
            }
        }
    }
}

pub mod scheduler {
    pub fn wake_io_waiters() {
        super::WAKES.set(super::WAKES.get() + 1);
    }
    pub fn has_pending_fatal_signal() -> bool {
        false
    }
    pub fn has_pending_caught_signal() -> bool {
        false
    }
}

pub mod hal {
    pub fn irq_epoch() -> u64 {
        super::NOW_MS.get()
    }
    pub struct ActiveNic;
    impl ActiveNic {
        pub fn transmit_frame(&mut self, bytes: &[u8]) -> bool {
            super::SENT.with_borrow_mut(|f| f.push(bytes.to_vec()));
            true
        }
    }
}

struct Capture {
    nic: hal::ActiveNic,
}
impl Capture {
    fn lock(&self) -> Self {
        Self { nic: hal::ActiveNic }
    }
}
static NET_STACK: Capture = Capture { nic: hal::ActiveNic };

fn current_ipv4() -> [u8; 4] {
    [10, 0, 2, 15]
}

pub mod config {
    pub fn arp_cache_insert(_: [u8; 4], _: [u8; 6]) {}
}

pub mod tcp_connect {
    pub fn advance_syn_sent(_id: u64) {}
    pub fn build_syn_frame(_: &super::tcp_client::TcpConnection, _: &mut [u8; 128]) -> usize {
        0
    }
    pub fn connect_with_mode(_: u64, _: [u8; 4], _: u16, _: bool) -> Result<(), i64> {
        Ok(())
    }
}

pub mod tcp_server {
    pub fn unbind(_: u64) {}
}

pub mod rx_dispatch {
    pub fn drain_nic_frames(_: usize) -> usize {
        0
    }
    pub fn wait_net_irq_brief(_: u64, _: u64) -> bool {
        false
    }
}

pub mod loopback {
    pub fn is_loopback_socket(_: u64) -> bool {
        false
    }
    pub fn tcp_addrs(_: u64) -> Option<(([u8; 4], u16), ([u8; 4], u16))> {
        None
    }
    pub fn tcp_shutdown(_: u64, _: bool, _: bool) -> Result<(), i64> {
        Err(-9)
    }
    pub fn tcp_close(_: u64) {}
    pub fn tcp_set_rcv_timeout_ms(_: u64, _: u64) {}
    pub fn tcp_has_readable(_: u64) -> bool {
        false
    }
    pub fn tcp_send(_: u64, _: &[u8]) -> Result<usize, i64> {
        Err(-9)
    }
    pub fn tcp_recv(_: u64, _: &mut [u8], _: bool) -> Result<usize, i64> {
        Err(-9)
    }
    pub use tcp_recv as tcp_peek;
}

fn peer_seg(port: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; 64 + payload.len()];
    let len = arp_ipv4::build_tcp_frame(
        [2; 6],
        [4; 6],
        [198, 51, 100, 10],
        current_ipv4(),
        443,
        port,
        seq,
        ack,
        flags,
        4096,
        payload,
        &mut bytes,
    );
    bytes.truncate(len);
    bytes
}

fn accept_cdn_conn(local_port: u16) -> u64 {
    let pkt = peer_seg(local_port, 1000, 5000, TCP_FLAG_ACK, &[]);
    let seg = arp_ipv4::parse_tcp_segment(&pkt).unwrap();
    tcp_client::insert_accepted_connection(&seg, [4; 6], [2; 6], 1460, 2, 2).unwrap()
}

fn advance_ms(ms: u64) {
    NOW_MS.set(NOW_MS.get() + ms);
    tcp_client::service_tcp_timers();
}

#[test]
fn hda_sustained_1200_wraps_monotonic_delay_no_freeze() {
    let mut ring = OutputRing::default();
    let mut dma = [0u8; RING_BYTES];
    let tsc_per_ms: u64 = 1_000_000;
    let mut tsc: u64 = 100 * tsc_per_ms;
    let step_bytes: usize = 1920; // 10 ms at 48 kHz 16-bit stereo
    let max_frames = RING_BYTES / 4;

    // Prime 3 periods of audio (3 * 4096 = 12288 B, keeping queued well above 0).
    for (pos, n) in spans(ring.write_offset(), 3 * PERIOD_BYTES) {
        dma[pos..pos + n].fill(0x5A);
    }
    ring.commit_at(3 * PERIOD_BYTES, tsc, tsc + 200 * tsc_per_ms);
    let mut raw_lpib: usize = 0;
    let mut total_retired: u64 = 0;
    let mut wraps: u64 = 0;

    // Simulate >204 seconds (>1200 full 32 KiB BDL wraps).
    for step in 0..20_500u64 {
        tsc += 10 * tsc_per_ms;
        let next_lpib = (raw_lpib + step_bytes) % RING_BYTES;
        if next_lpib < raw_lpib {
            wraps += 1;
        }
        raw_lpib = next_lpib;
        let old = ring.lpib;
        let rep = ring.consume_timed(raw_lpib, tsc, tsc_per_ms);
        assert!(!rep.stalled && !rep.full_wrap, "unexpected stall/wrap at step {step}");
        assert_eq!(rep.consumed, step_bytes);
        assert_eq!(rep.silence_offset, old);
        assert_eq!(rep.silence_len, step_bytes);
        total_retired += rep.consumed as u64;
        silence(rep.silence_offset, rep.silence_len, |pos, zeros| {
            dma[pos..pos + zeros.len()].copy_from_slice(zeros);
            Ok::<_, ()>(())
        })
        .unwrap();

        let delay = ring.delay_frames();
        assert!(delay <= max_frames, "delay overflow: {delay}");
        if ring.free() >= step_bytes {
            let woff = ring.write_offset();
            for (pos, n) in spans(woff, step_bytes) {
                dma[pos..pos + n].fill(0xA5);
            }
            ring.commit_at(step_bytes, tsc, tsc + 200 * tsc_per_ms);
            assert!(ring.delay_frames() >= delay, "delay regressed after commit");
        }
        assert!(ring.delay_frames() > 0 && ring.delay_frames() <= max_frames);
    }
    assert!(wraps >= 1200, "expected >=1200 wraps, got {wraps}");
    assert_eq!(total_retired, 20_500 * step_bytes as u64);
}

#[test]
fn hda_lpib_backward_jitter_rejected_without_corrupting_delay() {
    let mut ring = OutputRing::default();
    let tsc_per_ms = 1_000_000u64;
    let mut tsc = 1_000 * tsc_per_ms;
    ring.commit_at(8192, tsc, tsc + 500 * tsc_per_ms);

    // Normal advance to 4096.
    tsc += 20 * tsc_per_ms;
    let r1 = ring.consume_timed(4096, tsc, tsc_per_ms);
    assert_eq!(r1.consumed, 4096);
    assert!(!r1.stalled && !r1.full_wrap);
    let delay_before = ring.delay_frames();
    assert_eq!(delay_before, (3 * PERIOD_BYTES + 8192 - 4096) / 4);

    // Inject minor backward jitter (4096 -> 4080) 5 ms later: MUST be ignored!
    tsc += 5 * tsc_per_ms;
    let r_jit = ring.consume_timed(4080, tsc, tsc_per_ms);
    assert_eq!(r_jit.consumed, 0);
    assert_eq!(r_jit.silence_len, 0);
    assert!(!r_jit.stalled);
    assert_eq!(ring.lpib, 4096);
    assert_eq!(ring.delay_frames(), delay_before);

    // Advance cleanly past 0 wraparound, then test backward jitter across wrap (0 -> RING_BYTES - 16).
    let to_zero = RING_BYTES - 4096;
    ring.commit_at(4096, tsc, tsc + 500 * tsc_per_ms);
    tsc += 140 * tsc_per_ms;
    let r_wrap = ring.consume_timed(0, tsc, tsc_per_ms);
    assert_eq!(r_wrap.consumed, to_zero);
    assert_eq!(ring.lpib, 0);

    ring.commit_at(4096, tsc, tsc + 500 * tsc_per_ms);
    let d_zero = ring.delay_frames();
    tsc += 4 * tsc_per_ms;
    let r_wrap_jit = ring.consume_timed(RING_BYTES - 16, tsc, tsc_per_ms);
    assert_eq!(r_wrap_jit.consumed, 0);
    assert_eq!(r_wrap_jit.silence_len, 0);
    assert!(!r_wrap_jit.stalled);
    assert_eq!(ring.lpib, 0);
    assert_eq!(ring.delay_frames(), d_zero);
}

#[test]
fn hda_missed_full_wrap_silences_full_ring_and_drains_cleanly() {
    let mut ring = OutputRing::default();
    let tsc_per_ms = 1_000_000u64;
    let mut tsc = 500 * tsc_per_ms;
    ring.commit_at(8192, tsc, tsc + 500 * tsc_per_ms);

    // Simulate VM preemption stall of 200 ms (>= FULL_WRAP_MS = 170 ms) where raw_lpib aliases.
    tsc += 200 * tsc_per_ms;
    let rep = ring.consume_timed(1024, tsc, tsc_per_ms);
    assert!(rep.full_wrap);
    assert_eq!(rep.silence_len, RING_BYTES);
    assert!(!rep.stalled);
    assert_eq!(ring.queued, 0);
    assert_eq!(ring.delay_frames(), 0);
    assert_eq!(ring.lpib, 1024);
    assert_eq!(ring.write_offset(), 1024 + PERIOD_BYTES);

    // Resuming writes immediately after full wrap works without stream reset failure.
    ring.commit_at(4096, tsc, tsc + 500 * tsc_per_ms);
    assert_eq!(ring.delay_frames(), (PERIOD_BYTES + 4096) / 4);
}

#[test]
fn hda_underrun_pause_seek_resume_and_wedged_cursor_stall() {
    let mut ring = OutputRing::default();
    let session = PlaybackSession::begin();
    let tsc_per_ms = 1_000_000u64;
    let mut tsc = 100 * tsc_per_ms;

    // Start playing, then drain completely (network buffer stall / underrun).
    ring.commit_at(4096, tsc, tsc + 300 * tsc_per_ms);
    tsc += 90 * tsc_per_ms;
    let r1 = ring.consume_timed(16384, tsc, tsc_per_ms);
    assert_eq!(r1.consumed, 16384);
    assert_eq!(ring.queued, 0);
    assert_eq!(ring.delay_frames(), 0);
    // PlaybackSession is still open, so stream must NOT stop prematurely on network underrun.
    assert!(!ring.should_stop(tsc + 3000 * tsc_per_ms, 0, tsc_per_ms));

    // Resume after 3 s network pause: write_offset stays 1 period ahead of LPIB.
    tsc += 3000 * tsc_per_ms;
    let _ = ring.consume_timed(20480, tsc, tsc_per_ms);
    assert_eq!(ring.write_offset(), 20480 + PERIOD_BYTES);
    ring.commit_at(4096, tsc, tsc + 300 * tsc_per_ms);
    assert!(ring.delay_frames() > 0);

    // Explicit seek / pause stop -> clean reset to 0 -> immediate resume.
    ring.stop();
    assert!(!ring.running && ring.delay_frames() == 0);
    ring.commit_at(4096, tsc, tsc + 300 * tsc_per_ms);
    assert!(ring.running && ring.delay_frames() > 0);

    // Wedged LPIB cursor with queued > 0 polled every 20 ms: no stall before 1000 ms, stall at 1000 ms.
    let mut stalled_at_ms = None;
    for step in 1..=60u64 {
        let rep = ring.consume_timed(0, tsc + step * 20 * tsc_per_ms, tsc_per_ms);
        if rep.stalled {
            stalled_at_ms = Some(step * 20);
            break;
        }
    }
    assert_eq!(stalled_at_ms, Some(1020), "wedged cursor must trip stall after 1000 ms");
    drop(session);
}

#[test]
fn conntrack_tcp_survives_long_buffer_pauses_while_udp_expires_at_60s() {
    assert_eq!(CONNTRACK_TTL_TICKS, 6_000);
    assert_eq!(CONNTRACK_TCP_TTL_TICKS, 30_000);
    let mut ct = ConntrackTable::new();
    let local = [10, 0, 2, 15];
    let cdn = [142, 250, 190, 78];
    let dns = [10, 0, 2, 3];

    assert!(ct.track(6, local, 45000, cdn, 443, 1_000));
    assert!(ct.track(17, local, 53123, dns, 53, 1_000));
    assert_eq!(ct.active_count(1_000), 2);

    // After a 90 s (9000 ticks) video pause: UDP expired (>6000), TCP still tracked (<30000).
    let t_90s = 1_000 + 9_000;
    assert_eq!(ct.active_count(t_90s), 1);
    assert!(!ct.matches_reply(17, dns, local, 53, 53123, t_90s));
    assert!(ct.matches_reply(6, cdn, local, 443, 45000, t_90s));

    // Another 180 s pause (total 270 s since start, 180 s since refresh): TCP still alive!
    let t_270s = t_90s + 18_000;
    assert_eq!(ct.active_count(t_270s), 1);
    assert!(ct.matches_reply(6, cdn, local, 443, 45000, t_270s));

    // After >300 s (30_001 ticks) of complete silence: TCP expires cleanly.
    let t_expired = t_270s + CONNTRACK_TCP_TTL_TICKS + 1;
    assert_eq!(ct.active_count(t_expired), 0);
    assert!(!ct.matches_reply(6, cdn, local, 443, 45000, t_expired));

    // Wraparound across u64::MAX works identically for TCP TTL.
    ct.clear();
    let near_max = u64::MAX - 500;
    assert!(ct.track(6, local, 45001, cdn, 443, near_max));
    assert!(ct.matches_reply(6, cdn, local, 443, 45001, near_max.wrapping_add(25_000)));
    assert!(!ct.matches_reply(
        6,
        cdn,
        local,
        443,
        45001,
        near_max.wrapping_add(25_000 + CONNTRACK_TCP_TTL_TICKS + 1)
    ));
}

#[test]
fn tcp_keepalive_recycle_fin_and_rst_signal_eof_and_error() {
    NOW_MS.set(1_000);
    let id = accept_cdn_conn(46001);

    // Segment 1 (DASH Range response).
    let seg1 = b"HTTP/1.1 206 Partial Content\r\n\r\nSEG1";
    assert!(tcp_client::feed_client_socket(&peer_seg(
        46001,
        1000,
        5000,
        TCP_FLAG_ACK | TCP_FLAG_PSH,
        seg1
    )));
    let mut buf = [0u8; 64];
    let n1 = tcp_io::recv_with_mode(id, &mut buf, true).unwrap();
    assert_eq!(&buf[..n1], seg1);

    // 65-second paused-buffer keep-alive idle: must stay Established without spurious abort.
    for _ in 0..65 {
        advance_ms(1_000);
    }
    assert_eq!(TCP_REGISTRY.lock()[&id].state, TcpState::Established);

    // Segment 2 arrives cleanly after the 65 s pause.
    let (ev_pre, ep_pre) = tcp_lifecycle::poll_readiness_cached(id);
    assert_eq!(ev_pre & 0x2001, 0); // Neither POLLIN nor POLLRDHUP
    let seg2 = b"SEG2_AFTER_PAUSE";
    assert!(tcp_client::feed_client_socket(&peer_seg(
        46001,
        1000 + seg1.len() as u32,
        5000,
        TCP_FLAG_ACK | TCP_FLAG_PSH,
        seg2
    )));
    let (ev_seg2, ep_seg2) = tcp_lifecycle::poll_readiness_cached(id);
    assert_ne!(ev_seg2 & 0x0001, 0); // POLLIN
    assert_ne!(ep_seg2[0], ep_pre[0]);
    let n2 = tcp_io::recv_with_mode(id, &mut buf, true).unwrap();
    assert_eq!(&buf[..n2], seg2);

    // Server gracefully recycles idle keep-alive with FIN -> POLLIN | POLLRDHUP + rx_epoch bump!
    let (_ev_idle, ep_before_fin) = tcp_lifecycle::poll_readiness_cached(id);
    assert!(tcp_client::feed_client_socket(&peer_seg(
        46001,
        1000 + (seg1.len() + seg2.len()) as u32,
        5000,
        TCP_FLAG_ACK | TCP_FLAG_FIN,
        &[]
    )));
    let (ev_fin, ep_after_fin) = tcp_lifecycle::poll_readiness_cached(id);
    assert_eq!(ev_fin & 0x2001, 0x2001, "expected POLLIN | POLLRDHUP on peer FIN");
    assert_ne!(ep_after_fin[0], ep_before_fin[0], "rx_epoch must advance for EPOLLET");
    assert_eq!(tcp_io::recv_with_mode(id, &mut buf, true).unwrap(), 0);
    tcp_client::close_transport(id);

    // Second connection recycled abruptly with CDN RST -> POLLERR | POLLHUP + -ECONNRESET once.
    let id2 = accept_cdn_conn(46002);
    assert!(tcp_client::feed_client_socket(&peer_seg(
        46002,
        1000,
        5000,
        TCP_FLAG_RST,
        &[]
    )));
    let (ev_rst, _) = tcp_lifecycle::poll_readiness_cached(id2);
    assert_ne!(ev_rst & 0x0008, 0, "expected POLLERR on peer RST");
    assert_ne!(ev_rst & 0x0010, 0, "expected POLLHUP on peer RST");
    assert_eq!(tcp_io::recv_with_mode(id2, &mut buf, true), Err(-104)); // -ECONNRESET
    tcp_client::close_transport(id2);
}
