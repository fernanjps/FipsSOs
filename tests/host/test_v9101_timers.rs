#![forbid(unsafe_code)]

// Exercise the production transport with a deterministic clock and a capture-only NIC.
extern crate alloc;

#[path = "../../ostd/src/net/arp_ipv4.rs"]
pub mod arp_ipv4;
#[path = "../../linux_abi/src/vfs/pipe.rs"]
pub mod pipe;
#[path = "../../ostd/src/net/tcp_client.rs"]
pub mod tcp_client;
#[path = "../../ostd/src/net/tcp_io.rs"]
pub mod tcp_io;
#[path = "../../ostd/src/net/tcp_lifecycle.rs"]
pub mod tcp_lifecycle;
#[path = "../../ostd/src/net/tcp_proto.rs"]
pub mod tcp_proto;
#[path = "../../ostd/src/net/tcp_rx.rs"]
pub mod tcp_rx;
#[path = "../../ostd/src/net/tcp_tx.rs"]
pub mod tcp_tx;

use core::cell::{Cell, RefCell};
use tcp_client::{TcpState, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_RST, TCP_REGISTRY};

thread_local! {
    static NOW: Cell<u64> = const { Cell::new(0) };
    pub static TX_FULL: Cell<bool> = const { Cell::new(false) };
    pub static WAKES: Cell<usize> = const { Cell::new(0) };
    pub static SENT: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

// Each host test thread owns a separate registry. Taking the map also detects
// accidental recursive acquisition instead of deadlocking the host test runner.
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
        super::NOW.get() * 1_000_000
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
        assert!(super::TCP_REGISTRY.try_lock().is_some());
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
        super::NOW.get()
    }
    pub struct ActiveNic;
    impl ActiveNic {
        pub fn transmit_frame(&mut self, bytes: &[u8]) -> bool {
            assert!(super::TCP_REGISTRY.try_lock().is_some());
            let frame = super::arp_ipv4::parse_tcp_segment(bytes).expect("invalid TX");
            assert_eq!(frame.header.flags & super::TCP_FLAG_RST, 0);
            if super::TX_FULL.get() { return false; }
            super::SENT.with_borrow_mut(|frames| frames.push(bytes.to_vec()));
            true
        }
    }
}
struct Capture {
    nic: hal::ActiveNic,
}
impl Capture {
    fn lock(&self) -> Self {
        Self {
            nic: hal::ActiveNic,
        }
    }
}
static NET_STACK: Capture = Capture {
    nic: hal::ActiveNic,
};
fn current_ipv4() -> [u8; 4] {
    [192, 0, 2, 1]
}
pub mod config {
    pub fn arp_cache_insert(_: [u8; 4], _: [u8; 6]) {
        panic!("unexpected ARP");
    }
}
pub mod tcp_connect {
    pub fn advance_syn_sent(id: u64) {
        assert_ne!(
            super::TCP_REGISTRY.lock()[&id].state,
            super::TcpState::SynSent
        );
    }
    pub fn build_syn_frame(_: &super::tcp_client::TcpConnection, _: &mut [u8; 128]) -> usize {
        panic!("only accepted sockets in this fixture")
    }
    pub fn connect_with_mode(_: u64, _: [u8; 4], _: u16, _: bool) -> Result<(), i64> {
        panic!("only accepted sockets in this fixture")
    }
}
pub mod tcp_server {
    pub fn unbind(_: u64) {
        panic!("unexpected listener");
    }
}
pub mod rx_dispatch {
    pub fn drain_nic_frames(_: usize) -> usize {
        panic!("unexpected NIC drain");
    }
    pub fn wait_net_irq_brief(_: u64, _: u64) -> bool {
        panic!("unexpected sleep");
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
        panic!("loopback")
    }
    pub fn tcp_close(_: u64) {
        panic!("loopback")
    }
    pub fn tcp_set_rcv_timeout_ms(_: u64, _: u64) {
        panic!("loopback")
    }
    pub fn tcp_has_readable(_: u64) -> bool {
        panic!("loopback")
    }
    pub fn tcp_send(_: u64, _: &[u8]) -> Result<usize, i64> {
        panic!("loopback")
    }
    pub fn tcp_recv(_: u64, _: &mut [u8], _: bool) -> Result<usize, i64> {
        panic!("loopback")
    }
    pub use tcp_recv as tcp_peek;
}

fn peer(seq: u32, ack: u32, flags: u8, window: u16) -> Vec<u8> {
    let mut bytes = vec![0; 64];
    let len = arp_ipv4::build_tcp_frame(
        [2; 6],
        [4; 6],
        [192, 0, 2, 2],
        current_ipv4(),
        12345,
        80,
        seq,
        ack,
        flags,
        window,
        &[],
        &mut bytes,
    );
    bytes.truncate(len);
    bytes
}

pub fn last_ack(next: u32) -> u16 {
    SENT.with_borrow(|frames| {
        let ack = arp_ipv4::parse_tcp_segment(frames.last().unwrap()).unwrap();
        assert_eq!(ack.header.flags, tcp_client::TCP_FLAG_ACK);
        assert_eq!((ack.header.seq_num, ack.header.ack_num), (u32::MAX, next));
        assert!(ack.payload.is_empty());
        ack.header.window
    })
}

fn accepted() -> u64 {
    accepted_with_scale(2)
}

pub fn accepted_with_scale(shift: u8) -> u64 {
    let packet = peer(u32::MAX, u32::MAX, TCP_FLAG_ACK, 4096);
    let segment = arp_ipv4::parse_tcp_segment(&packet).unwrap();
    tcp_client::insert_accepted_connection(&segment, [4; 6], [2; 6], 1460, shift, shift).unwrap()
}

fn tick(ms: u64) {
    NOW.set(NOW.get() + ms);
    tcp_client::service_tcp_timers();
}

#[test]
fn orphaned_fin_wait_1_and_2_are_reaped_without_rst() {
    for ack in [false, true] {
        let id = accepted();
        tcp_client::close_transport(id);
        assert_eq!(TCP_REGISTRY.lock()[&id].state, TcpState::FinWait1);
        if ack {
            assert!(tcp_client::feed_client_socket(&peer(
                u32::MAX,
                0,
                TCP_FLAG_ACK,
                8
            )));
            assert_eq!(TCP_REGISTRY.lock()[&id].state, TcpState::FinWait2);
        }
        tick(tcp_client::CLOSING_TIMEOUT_MS - 1);
        assert!(TCP_REGISTRY.lock().contains_key(&id));
        tick(1);
        assert!(TCP_REGISTRY.lock().is_empty());
    }
}

#[test]
fn time_wait_only_restarts_on_repeated_fin() {
    let id = accepted();
    tcp_client::close_transport(id);
    let fin = peer(u32::MAX, 0, TCP_FLAG_ACK | TCP_FLAG_FIN, 8);
    assert!(tcp_client::feed_client_socket(&fin));
    assert_eq!(TCP_REGISTRY.lock()[&id].state, TcpState::TimeWait);
    tick(tcp_client::TIME_WAIT_MS - 1);
    assert!(tcp_client::feed_client_socket(&fin));
    tick(1);
    assert!(tcp_client::feed_client_socket(&peer(
        22,
        0,
        TCP_FLAG_FIN,
        8
    )));
    assert!(TCP_REGISTRY.lock().contains_key(&id));
    tick(tcp_client::TIME_WAIT_MS - 1);
    assert!(TCP_REGISTRY.lock().is_empty());
    SENT.with_borrow(|frames| assert_eq!(frames.len(), 3));
}

#[test]
fn scaled_window_updates_are_not_duplicate_acks() {
    let id = accepted();
    assert_eq!(tcp_client::send(id, b"abcd"), Ok(4));
    for win in [1, 2, 3, 4] {
        assert!(tcp_client::feed_client_socket(&peer(
            u32::MAX,
            u32::MAX,
            TCP_FLAG_ACK,
            win
        )));
    }
    assert_eq!(TCP_REGISTRY.lock()[&id].send_window(), 12);
    SENT.with_borrow(|frames| assert_eq!(frames.len(), 1));
    for _ in 0..3 {
        assert!(tcp_client::feed_client_socket(&peer(
            u32::MAX,
            u32::MAX,
            TCP_FLAG_ACK,
            4
        )));
    }
    SENT.with_borrow(|frames| assert_eq!(frames.len(), 2));
    assert!(tcp_client::feed_client_socket(&peer(
        u32::MAX,
        3,
        TCP_FLAG_ACK,
        4
    )));
    assert!(tcp_client::feed_client_socket(&peer(
        u32::MAX,
        3,
        TCP_FLAG_RST,
        4
    )));
    assert!(tcp_client::socket_reset(id));
    assert_eq!(tcp_client::take_last_error(id), 104);
    assert_eq!(tcp_client::take_last_error(id), 0);
    tcp_client::close_transport(id);
    assert!(TCP_REGISTRY.lock().is_empty());
}

#[test]
fn half_close_preserves_the_fd_until_close() {
    let id = accepted();
    assert_eq!(TCP_REGISTRY.lock()[&id].syn_isn, 0);
    assert_eq!(tcp_client::advertised_window(65536), 0);
    assert!(tcp_client::connected_on_port(80));
    assert_eq!(
        tcp_client::connected_peer(id),
        Some(([192, 0, 2, 2], 12345))
    );
    assert_eq!(tcp_client::shutdown(id, false, true), Ok(()));
    let fin = peer(u32::MAX, 0, TCP_FLAG_ACK | TCP_FLAG_FIN, 8);
    assert!(tcp_client::feed_client_socket(&fin));
    tick(tcp_client::TIME_WAIT_MS);
    assert_eq!(TCP_REGISTRY.lock()[&id].state, TcpState::Closed);
    assert_eq!(tcp_client::recv(id, &mut [0; 1]), Ok(0));
    tcp_client::close_transport(id);
    assert!(TCP_REGISTRY.lock().is_empty());
}

#[test]
#[cfg(target_arch = "x86_64")]
fn entropy_failure_cannot_generate_a_clock_only_isn() {
    assert!(tcp_client::generate_isn(current_ipv4(), 80, [192, 0, 2, 2], 12345).is_none());
}

#[test]
fn pipe_epochs_track_progress_in_each_direction() {
    let mut p = pipe::KernelPipe::new();
    assert_eq!(
        p.write(&vec![1; pipe::PIPE_CAPACITY]),
        Ok(pipe::PIPE_CAPACITY)
    );
    assert_eq!(p.write(b"x"), Ok(0));
    assert_eq!(p.epochs(), [1, 0]);
    assert_eq!(p.read(&mut [0; 7]), 7);
    assert_eq!(p.write(b"x"), Ok(1));
    assert_eq!(p.epochs(), [2, 1]);
    p.on_end_closed(false);
    assert_eq!(p.epochs(), [2, 2]);
    assert_eq!(p.write(b"x"), Err(-32));
}

#[test]
fn wire_header_checks_precede_option_parsing() {
    let src = [192, 0, 2, 2];
    let dst = current_ipv4();
    let options = [2, 4, 5, 180, 3, 3, 14, 0];
    let mut packet = [0u8; 64];
    let len = arp_ipv4::build_tcp_frame_with_options(
        [2; 6],
        [4; 6],
        src,
        dst,
        12345,
        80,
        u32::MAX,
        0,
        tcp_client::TCP_FLAG_SYN,
        4096,
        &options,
        &[],
        &mut packet,
    );
    for end in 0..len {
        assert!(arp_ipv4::parse_tcp_segment(&packet[..end]).is_none());
    }
    let parsed = arp_ipv4::parse_tcp_segment(&packet[..len]).unwrap();
    assert_eq!(parsed.header.options.mss, Some(1460));
    assert_eq!(parsed.header.options.window_scale, Some(14));
    for words in 0u8..=15 {
        let mut bad = packet;
        let tcp = &mut bad[34..len];
        tcp[12] = words << 4;
        tcp[16..18].fill(0);
        let sum = arp_ipv4::l4_pseudo_checksum(src, dst, arp_ipv4::IPPROTO_TCP, tcp);
        tcp[16..18].copy_from_slice(&sum.to_be_bytes());
        let segment = arp_ipv4::parse_tcp_segment(&bad[..len]);
        assert_eq!(segment.is_some(), (5..=7).contains(&words));
    }
}

#[test]
fn simultaneous_close_and_ack_wrap() {
    let id = accepted();
    tcp_client::close_transport(id);
    let fin = peer(u32::MAX, u32::MAX, TCP_FLAG_ACK | TCP_FLAG_FIN, 128);
    assert!(tcp_client::feed_client_socket(&fin));
    assert_eq!(TCP_REGISTRY.lock()[&id].state, TcpState::Closing);
    assert!(tcp_client::feed_client_socket(&peer(
        0,
        0,
        TCP_FLAG_ACK,
        128
    )));
    assert_eq!(TCP_REGISTRY.lock()[&id].state, TcpState::TimeWait);
    tick(tcp_client::TIME_WAIT_MS);
    assert!(TCP_REGISTRY.lock().is_empty());
}

#[test]
fn rto_aborts_after_bounded_retries_and_reports_error_once() {
    let id = accepted();
    assert_eq!(tcp_client::send(id, b"xyz"), Ok(3));
    for _ in 0..=tcp_proto::MAX_RETX_ATTEMPTS {
        let deadline = TCP_REGISTRY.lock()[&id].tx.rto_deadline_ms.unwrap();
        tick(deadline - NOW.get());
    }
    assert_eq!(TCP_REGISTRY.lock()[&id].state, TcpState::Closed);
    SENT.with_borrow(|frames| {
        assert_eq!(frames.len(), 1 + usize::from(tcp_proto::MAX_RETX_ATTEMPTS))
    });
    assert_eq!(tcp_client::take_last_error(id), 110);
    assert_eq!(tcp_client::take_last_error(id), 0);
    tcp_client::close_transport(id);
    assert!(TCP_REGISTRY.lock().is_empty());
}
