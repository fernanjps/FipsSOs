#![forbid(unsafe_code)]

//! Host unit tests for FipSOs v9.12 (Layer 0 audit closure — direct production module coverage):
//!   1. `ostd/src/bus/pcie_ids.rs`: `e1000` Device ID allowlist and rejection of 64-bit `BAR5`.
//!   2. `ostd/src/bus/usb/hid.rs`: 3..=8-byte Boot/Extended mouse reports + `CapsLock`/`NumLock`.
//!   3. `ostd/src/net/firewall.rs`: `default_deny` policy + 5-tuple outbound `conntrack` + TTL.
//!   4. `ostd/src/net/dhcp/lease.rs`: RFC 2131 `T1` (50%) / `T2` (87.5%) / `Expired` lease phases.
//!   5. `kernel_objects/src/{handle,channel,executor}.rs`: `Channel` `Arc` cycle rejection,
//!      `HandleTable` cap/wraparound/`Rights::DUPLICATE`, and `Executor` wake deduplication.

extern crate alloc;
extern crate self as ostd;
extern crate self as bitflags;

use alloc::sync::Arc;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll};

// --- Minimal safe host shims so real kernel modules compile verbatim under `#![forbid(unsafe_code)]` ---

mod test_cap_host_support;
pub use test_cap_host_support::{parser, process, service, sync, thread, vmo};

pub mod arch {
    pub mod idt {
        use core::sync::atomic::{AtomicU64, Ordering};
        pub static MOCK_TICKS: AtomicU64 = AtomicU64::new(100);
        pub fn timer_ticks() -> u64 {
            MOCK_TICKS.load(Ordering::Acquire)
        }
    }
    pub mod x86_64 {
        pub mod keyboard {
            pub const GUI_EV_SUPER_TAP: u16 = 0x0100;
            pub const GUI_EV_SUPER_COMBO_BASE: u16 = 0x0200;
            pub const GUI_EV_CTRL_SHIFT_C: u16 = 0x0301;
            pub const GUI_EV_CTRL_SHIFT_V: u16 = 0x0302;
            pub const GUI_EV_ALT_TAB: u16 = 0x1301;
            pub const GUI_EV_ALT_SHIFT_TAB: u16 = 0x1302;
            pub const GUI_EV_ALT_F4: u16 = 0x1303;
            pub const GUI_EV_CTRL_ALT_BKSP: u16 = 0x1304;
            pub const GUI_EV_VOL_MUTE: u16 = 0x1401;
            pub const GUI_EV_VOL_DOWN: u16 = 0x1402;
            pub const GUI_EV_VOL_UP: u16 = 0x1403;
            pub fn push_gui_event(_ev: u16) {}
        }
        pub mod input_events {
            pub fn push_usb_hid_report(_pm: u8, _pk: &[u8; 6], _m: u8, _k: &[u8]) {}
        }
    }
}

// --- Direct imports of real production kernel source files ---

#[path = "../../ostd/src/bus/pcie_ids.rs"]
mod pcie_ids;

#[allow(dead_code)]
#[path = "../../ostd/src/net/ipv4.rs"]
mod config;
mod test_v9121_dhcp;
#[path = "../../ostd/src/net/dhcp/lease.rs"]
mod dhcp_lease;

#[path = "../../ostd/src/bus/usb/descriptors.rs"]
pub mod descriptors;

pub mod xhci_enum {
    pub type HidPipe = XhciHidSlot;
    #[derive(Default)]
    pub struct XhciHidSlot {
        pub prev_kbd_mod: u8,
        pub prev_kbd_keys: [u8; 6],
        pub super_combo_used: bool,
        pub caps_lock: bool,
        pub num_lock: bool,
    }
}
pub fn push_hid_bytes(_bytes: &[u8]) {}

pub mod arp_ipv4 {
    pub const ETHERTYPE_IPV4: u16 = 0x0800;
    pub const IPPROTO_ICMP: u8 = 1;
    pub const IPPROTO_TCP: u8 = 6;
    pub const IPPROTO_UDP: u8 = 17;
}

#[allow(dead_code)]
#[path = "../../ostd/src/bus/usb/hid.rs"]
pub mod hid;

#[allow(dead_code)]
#[path = "../../ostd/src/audit.rs"]
pub mod audit;

#[allow(dead_code)]
#[path = "../../ostd/src/net/firewall.rs"]
pub mod firewall;

#[allow(dead_code)]
#[path = "../../kernel_objects/src/object.rs"]
mod object;

#[allow(dead_code)]
#[path = "../../kernel_objects/src/handle.rs"]
mod handle;

#[allow(dead_code)]
#[path = "../../kernel_objects/src/channel.rs"]
mod channel;

#[allow(dead_code)]
#[path = "../../kernel_objects/src/executor.rs"]
mod executor;

use arp_ipv4::{IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP};
use channel::{Channel, ChannelError, ChannelTransferError};
use dhcp_lease::{lease_phase_for_elapsed, LeasePhase};
use executor::{Executor, MAX_POLLS_PER_RUN};
use firewall::{FwAction, FwProto, CONNTRACK_TCP_TTL_TICKS, CONNTRACK_TTL_TICKS};
use handle::{HandleError, HandleId, HandleTable, Rights, MAX_HANDLES_PER_PROCESS};
use hid::{handle_hid_kbd_report, hid_keycode_to_ascii_with_locks, parse_hid_mouse_report};
use object::{KernelObject, Koid, ObjectType};
use pcie_ids::{decode_bar, is_supported_e1000_device};
use xhci_enum::XhciHidSlot;

#[derive(Debug)]
struct DummyObj(Koid);
impl DummyObj {
    fn new() -> Arc<Self> {
        Arc::new(Self(Koid::allocate()))
    }
}
impl KernelObject for DummyObj {
    fn koid(&self) -> Koid { self.0 }
    fn object_type(&self) -> ObjectType { ObjectType::Vmo }
}

// ================================ 1. PCIe e1000 IDs & BAR5 ================================

#[test]
fn pcie_e1000_allowlist_and_bar5_64bit_rejection() {
    // Known QEMU / VirtualBox / real Intel e1000 & e1000e NICs must be accepted.
    for dev_id in [0x100Eu16, 0x100F, 0x10D3, 0x1004, 0x10EA, 0x153A, 0x15B7, 0x15B8] {
        assert!(is_supported_e1000_device(0x8086, dev_id), "expected e1000 {dev_id:#06x}");
    }
    // Incompatible Intel families (igb/igc/ixgbe/i40e) and non-Intel vendors must be rejected.
    for dev_id in [0x1533u16, 0x15F3, 0x10FB, 0x1572, 0x1234] {
        assert!(!is_supported_e1000_device(0x8086, dev_id), "unexpected match {dev_id:#06x}");
    }
    assert!(!is_supported_e1000_device(0x10EC, 0x100E));

    // BAR5 (offset 0x24) claiming 64-bit type (bits[2:1] == 0b10) MUST be rejected so offset 0x28
    // (CardBus CIS Pointer) is never read as upper 32 address bits.
    assert_eq!(decode_bar(5, 0xFEB0_0004, Some(0x0000_0001)), None);
    assert_eq!(decode_bar(5, 0xFEB0_0004, None), None);
    // Valid 32-bit MMIO BAR5 succeeds.
    assert_eq!(decode_bar(5, 0xFEB0_0000, None), Some(0xFEB0_0000));
    // Valid 64-bit MMIO BAR0 succeeds.
    assert_eq!(decode_bar(0, 0x8000_0004, Some(0x0000_0002)), Some(0x0000_0002_8000_0000));
    // I/O BAR, zero BAR, all-ones BAR, and out-of-range index are rejected.
    assert_eq!(decode_bar(0, 0x0000_C001, None), None);
    assert_eq!(decode_bar(0, 0x0000_0000, None), None);
    assert_eq!(decode_bar(0, u32::MAX, None), None);
    assert_eq!(decode_bar(6, 0xFEB0_0000, None), None);
}

// ================================ 2. USB HID Mouse & CapsLock/NumLock ================================

#[test]
fn usb_hid_mouse_3_to_8_bytes_and_keyboard_caps_num_lock() {
    // Reports shorter than 3 bytes are invalid.
    assert_eq!(parse_hid_mouse_report(&[]), None);
    assert_eq!(parse_hid_mouse_report(&[1, 2]), None);

    // 3-byte Boot mouse report (no wheel).
    for n in 3..=8 {
        let m = parse_hid_mouse_report(&[5, 0x80, 0x7f, 0xff, 1, 2, 3, 4][..n]).unwrap();
        assert_eq!((m.buttons, m.dx, m.dy, m.wheel), (5, -128, 127, if n == 3 { 0 } else { -1 }));
    }
    let m3 = parse_hid_mouse_report(&[0x01, 0x0A, 0xFE]).expect("3-byte mouse");
    assert_eq!((m3.buttons, m3.dx, m3.dy, m3.wheel), (1, 10, -2, 0));

    // 4-byte mouse report with scroll wheel.
    let m4 = parse_hid_mouse_report(&[0x03, 0xFC, 0x05, 0xFF]).expect("4-byte mouse");
    assert_eq!((m4.buttons, m4.dx, m4.dy, m4.wheel), (3, -4, 5, -1));

    // Modern 5-byte and 8-byte extended mice decode cleanly using bytes 0..4.
    let m5 = parse_hid_mouse_report(&[0x02, 0x01, 0x02, 0x03, 0x99]).expect("5-byte mouse");
    assert_eq!((m5.buttons, m5.dx, m5.dy, m5.wheel), (2, 1, 2, 3));
    let m8 = parse_hid_mouse_report(&[0xFF, 0x7F, 0x80, 0x01, 0, 0, 0, 0]).expect("8-byte mouse");
    assert_eq!((m8.buttons, m8.dx, m8.dy, m8.wheel), (7, 127, -128, 1));

    // Keyboard CapsLock toggles letters (Shift ^ CapsLock) without altering digits; NumLock toggles keypad.
    let mut slot = XhciHidSlot { num_lock: true, ..Default::default() };
    let mut keys = [(0u8, 0u8, false, false); 8];
    let mut kcnt = 0usize;
    let mut guis = [0u16; 4];
    let mut gcnt = 0usize;

    // Press CapsLock (0x39), release, then press 'a' (0x04) and '1' (0x1E).
    handle_hid_kbd_report(&mut slot, &[0, 0, 0x39, 0, 0, 0, 0, 0], &mut keys, &mut kcnt, &mut guis, &mut gcnt);
    assert!(slot.caps_lock);
    assert_eq!(kcnt, 0);
    handle_hid_kbd_report(&mut slot, &[0, 0, 0, 0, 0, 0, 0, 0], &mut keys, &mut kcnt, &mut guis, &mut gcnt);
    handle_hid_kbd_report(&mut slot, &[0, 0, 0x04, 0x1E, 0, 0, 0, 0], &mut keys, &mut kcnt, &mut guis, &mut gcnt);
    assert_eq!(kcnt, 2);
    assert_eq!(hid_keycode_to_ascii_with_locks(keys[0].0, keys[0].1, keys[0].2, keys[0].3), Some(b'A'));
    assert_eq!(hid_keycode_to_ascii_with_locks(keys[1].0, keys[1].1, keys[1].2, keys[1].3), Some(b'1'));
    // Shift + CapsLock cancels back to lowercase 'a'.
    assert_eq!(hid_keycode_to_ascii_with_locks(0x02, 0x04, true, true), Some(b'a'));
    // Keypad '1' (0x59) produces '1' when NumLock is on and None when NumLock is toggled off.
    assert_eq!(hid_keycode_to_ascii_with_locks(0, 0x59, false, true), Some(b'1'));
    handle_hid_kbd_report(&mut slot, &[0, 0, 0x53, 0, 0, 0, 0, 0], &mut keys, &mut kcnt, &mut guis, &mut gcnt);
    assert!(!slot.num_lock);
    assert_eq!(hid_keycode_to_ascii_with_locks(0, 0x59, false, slot.num_lock), None);
}

// ================================ 3. Firewall default_deny + conntrack ================================

#[test]
fn rate_limit_closed_ports_preserves_services_and_tracked_replies() {
    let local = [10, 0, 2, 15];
    let peer = [10, 0, 2, 2];
    firewall::reset_rules();
    arch::idt::MOCK_TICKS.store(10, Ordering::Release);
    let initial = firewall::snapshot();
    firewall::configure_rate(2, 50, 100).unwrap();
    firewall::add_rule(FwAction::Allow, FwProto::Tcp, peer, 32, 8080).unwrap();
    let incoming = |port, closed| {
        firewall::evaluate_packet(IPPROTO_TCP, peer, local, Some(443), Some(port), closed)
    };
    for _ in 0..2 {
        assert!(!incoming(1111, true));
        assert!(incoming(8081, false));
    }
    assert!(!incoming(1112, true));
    assert!(!incoming(8081, false));
    assert!(incoming(8080, false));
    assert!(firewall::evaluate_ipv4_tx(IPPROTO_TCP, local, peer, Some(49152), Some(443)));
    assert!(incoming(49152, false));
    firewall::add_rule(FwAction::Deny, FwProto::Tcp, peer, 32, 49152).unwrap();
    assert!(!incoming(49152, false));
    let banned = firewall::snapshot();
    assert_eq!(banned.active_bans, 1);
    assert_eq!(banned.auto_bans - initial.auto_bans, 1);
    assert_eq!(banned.rate_drops - initial.rate_drops, 2);
    assert_eq!(banned.rx_dropped - initial.rx_dropped, 5);
    arch::idt::MOCK_TICKS.store(110, Ordering::Release);
    assert!(incoming(8081, false));
    assert_eq!(firewall::snapshot().active_bans, 0);
    firewall::configure_rate(initial.threshold, initial.window_ticks, initial.ban_ticks).unwrap();
    firewall::reset_rules();
}

#[test]
fn firewall_default_deny_stateful_conntrack_and_ttl() {
    arch::idt::MOCK_TICKS.store(1_000, Ordering::Release);
    firewall::reset_rules();
    firewall::set_default_allow(false);
    assert!(!firewall::default_allow());

    let local = [10, 0, 2, 15];
    let peer = [10, 0, 2, 2];
    let rogue = [192, 168, 1, 99];

    // Unsolicited inbound TCP/ICMP packets are dropped under default_deny.
    assert!(!firewall::evaluate_ipv4_rx_flow(IPPROTO_TCP, peer, local, Some(443), Some(49152)));
    assert!(!firewall::evaluate_ipv4_rx_flow(IPPROTO_ICMP, peer, local, Some(7), Some(7)));

    // Outbound TCP SYN records a 5-tuple conntrack entry; matching return traffic is allowed!
    assert!(firewall::evaluate_ipv4_tx(IPPROTO_TCP, local, peer, Some(49152), Some(443)));
    let hits0 = firewall::snapshot().conntrack_hits;
    assert!(firewall::evaluate_ipv4_rx_flow(IPPROTO_TCP, peer, local, Some(443), Some(49152)));
    assert_eq!(firewall::snapshot().conntrack_hits, hits0 + 1);

    // Mismatched port, protocol, or source IP must still be dropped.
    assert!(!firewall::evaluate_ipv4_rx_flow(IPPROTO_TCP, peer, local, Some(443), Some(49153)));
    assert!(!firewall::evaluate_ipv4_rx_flow(IPPROTO_UDP, peer, local, Some(443), Some(49152)));
    assert!(!firewall::evaluate_ipv4_rx_flow(IPPROTO_TCP, rogue, local, Some(443), Some(49152)));

    // Explicit DENY rule takes precedence over conntrack.
    let deny_id = firewall::add_rule(FwAction::Deny, FwProto::Tcp, peer, 32, 49152).expect("deny rule");
    assert!(!firewall::evaluate_ipv4_rx_flow(IPPROTO_TCP, peer, local, Some(443), Some(49152)));
    assert!(firewall::delete_rule(deny_id).is_ok());
    assert!(firewall::evaluate_ipv4_rx_flow(IPPROTO_TCP, peer, local, Some(443), Some(49152)));

    // Advancing ticks beyond CONNTRACK_TCP_TTL_TICKS expires the TCP flow.
    arch::idt::MOCK_TICKS.store(1_000 + CONNTRACK_TTL_TICKS + 10, Ordering::Release);
    assert!(firewall::evaluate_ipv4_rx_flow(IPPROTO_TCP, peer, local, Some(443), Some(49152)));
    arch::idt::MOCK_TICKS.store(1_000 + CONNTRACK_TTL_TICKS + 10 + CONNTRACK_TCP_TTL_TICKS + 10, Ordering::Release);
    assert!(!firewall::evaluate_ipv4_rx_flow(IPPROTO_TCP, peer, local, Some(443), Some(49152)));

    arch::idt::MOCK_TICKS.store(u64::MAX - 1, Ordering::Release);
    assert!(firewall::evaluate_ipv4_tx(IPPROTO_TCP, local, peer, Some(49152), Some(443)));
    arch::idt::MOCK_TICKS.store(CONNTRACK_TCP_TTL_TICKS - 2, Ordering::Release);
    assert_eq!(firewall::snapshot().conntrack_entries, 1);
    arch::idt::MOCK_TICKS.store(CONNTRACK_TCP_TTL_TICKS - 1, Ordering::Release);
    assert_eq!(firewall::snapshot().conntrack_entries, 0);
    assert!(!firewall::evaluate_ipv4_rx_flow(IPPROTO_TCP, peer, local, Some(443), Some(49152)));

    firewall::reset_rules();
    assert!(firewall::default_allow());
}

// ================================ 4. DHCP T1 / T2 Lease Timing ================================

#[test]
fn dhcp_lease_phase_t1_t2_and_expiry_transitions() {
    assert_eq!(lease_phase_for_elapsed(0, 0), LeasePhase::Unbound);
    assert_eq!(lease_phase_for_elapsed(100, 0), LeasePhase::Unbound);

    // Standard 86400s (24h) lease: T1 = 43200s (50%), T2 = 75600s (87.5%), Expired = 86400s.
    assert_eq!(lease_phase_for_elapsed(0, 86_400), LeasePhase::Bound);
    assert_eq!(lease_phase_for_elapsed(43_199, 86_400), LeasePhase::Bound);
    assert_eq!(lease_phase_for_elapsed(43_200, 86_400), LeasePhase::RenewingT1);
    assert_eq!(lease_phase_for_elapsed(75_599, 86_400), LeasePhase::RenewingT1);
    assert_eq!(lease_phase_for_elapsed(75_600, 86_400), LeasePhase::RebindingT2);
    assert_eq!(lease_phase_for_elapsed(86_399, 86_400), LeasePhase::RebindingT2);
    assert_eq!(lease_phase_for_elapsed(86_400, 86_400), LeasePhase::Expired);

    // Very short 1s lease must not underflow or panic.
    assert_eq!(lease_phase_for_elapsed(0, 1), LeasePhase::Bound);
    assert_eq!(lease_phase_for_elapsed(1, 1), LeasePhase::Expired);
}

// ================================ 5. Channel Cycles, HandleTable & Executor ================================

#[test]
fn channel_rejects_arc_cycles_and_handle_table_enforces_bounds_and_duplicate() {
    let mut tbl = HandleTable::new();
    let (ch_a, ch_b) = Channel::create_pair();
    let ha = tbl.try_insert(ch_a.clone() as Arc<dyn KernelObject>, Rights::ALL).expect("ha");
    let hb = tbl.try_insert(ch_b.clone() as Arc<dyn KernelObject>, Rights::ALL).expect("hb");

    // Self-transfer (ha over ch_a) and peer-transfer (hb over ch_a) MUST be rejected with SelfTransferCycle.
    assert_eq!(
        ch_a.send_transferred(&mut tbl, alloc::vec![], &[(ha, None)]),
        Err(ChannelTransferError::Channel(ChannelError::SelfTransferCycle))
    );
    assert_eq!(
        ch_a.send_transferred(&mut tbl, alloc::vec![], &[(hb, None)]),
        Err(ChannelTransferError::Channel(ChannelError::SelfTransferCycle))
    );
    // Both handles remain intact in table after rejected transfer.
    assert!(tbl.get(ha, Rights::READ).is_ok());
    assert!(tbl.get(hb, Rights::READ).is_ok());
    let _ = tbl.remove(ha);
    let _ = tbl.remove(hb);

    // clone_for_fork must drop handles lacking Rights::DUPLICATE.
    let o_dup = DummyObj::new();
    let o_nodup = DummyObj::new();
    let h_dup = tbl.try_insert(o_dup.clone() as Arc<dyn KernelObject>, Rights::READ | Rights::DUPLICATE).unwrap();
    let h_nodup = tbl.try_insert(o_nodup.clone() as Arc<dyn KernelObject>, Rights::READ).unwrap();
    let child = tbl.clone_for_fork();
    assert_eq!(child.len(), 1);
    assert!(child.get(h_dup, Rights::READ).is_ok());
    assert!(matches!(child.get(h_nodup, Rights::READ), Err(HandleError::NotFound(_))));
    let _ = tbl.remove(h_nodup);

    // HandleTable enforces MAX_HANDLES_PER_PROCESS (1024) and never returns HandleId(0).
    let mut extras = alloc::vec::Vec::new();
    for _ in 0..(MAX_HANDLES_PER_PROCESS - 1) {
        let h = tbl.duplicate(h_dup, Rights::READ).expect("dup within cap");
        assert_ne!(h, HandleId::null());
        extras.push(h);
    }
    assert_eq!(tbl.len(), MAX_HANDLES_PER_PROCESS);
    assert_eq!(tbl.duplicate(h_dup, Rights::READ), Err(HandleError::TableFull));
    for h in extras {
        let _ = tbl.remove(h);
    }
    let _ = tbl.remove(h_dup);
    assert!(tbl.is_empty());
}

#[test]
fn executor_deduplicates_wakes_and_bounds_run_until_idle() {
    struct MultiWakeFuture {
        polls: Arc<AtomicUsize>,
        target: usize,
        wakes_per_poll: usize,
    }
    impl Future for MultiWakeFuture {
        type Output = ();
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            let n = self.polls.fetch_add(1, Ordering::Relaxed) + 1;
            if n >= self.target {
                return Poll::Ready(());
            }
            // Storm wake_by_ref() multiple times per poll to verify `is_queued` deduplication.
            for _ in 0..self.wakes_per_poll {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        }
    }

    // 1. Storming 64 wakes per poll should still leave ready_queue bounded (<= 1 entry per task).
    let mut exec = Executor::new();
    let polls = Arc::new(AtomicUsize::new(0));
    exec.spawn(MultiWakeFuture { polls: polls.clone(), target: 5, wakes_per_poll: 64 });
    let ran = exec.run_until_idle();
    assert_eq!(polls.load(Ordering::Relaxed), 5);
    assert_eq!(ran, 5);
    assert_eq!(exec.ready_queue_len(), 0);
    assert_eq!(exec.active_task_count(), 0);

    // 2. Perpetually self-waking task must be bounded to MAX_POLLS_PER_RUN per round (no livelock).
    let endless_polls = Arc::new(AtomicUsize::new(0));
    exec.spawn(MultiWakeFuture {
        polls: endless_polls.clone(),
        target: MAX_POLLS_PER_RUN + 50,
        wakes_per_poll: 8,
    });
    let ran_round1 = exec.run_until_idle();
    assert_eq!(ran_round1, MAX_POLLS_PER_RUN);
    assert_eq!(endless_polls.load(Ordering::Relaxed), MAX_POLLS_PER_RUN);
    assert_eq!(exec.ready_queue_len(), 1); // deduplicated to exactly 1 queued entry!
    let ran_round2 = exec.run_until_idle();
    assert_eq!(ran_round2, 50);
    assert_eq!(exec.active_task_count(), 0);
}

#[test]
fn bridge_cycles_overlapping_ranges_and_bus_255() {
    let mut walk = pcie_ids::BusWalk::new();
    walk.push(0, 0);
    assert_eq!(walk.pop(), Some(0));
    walk.push(1, 255);
    for id in 1..=255 {
        assert_eq!(walk.pop(), Some(id));
        walk.push(0, id);
        walk.push(id, 255);
    }
    assert_eq!(walk.pop(), None);
}

#[path = "../../ostd/src/bus/usb/msc/cdb.rs"]
mod cdb;

#[test]
fn scsi_rw_at_lba_and_block_count_boundaries() {
    let last = u64::from(u32::MAX);
    for write in [false, true] {
        let (short, len) = cdb::encode_scsi_rw_cdb(write, last, 1, false);
        assert_eq!((short[0], len), (if write { 0x2a } else { 0x28 }, 10));
        assert_eq!(&short[2..6], &[255; 4]);
        for (lba, blocks, force) in [(last, 2, false), (1, 65536, false),
                                     (u64::MAX - 1, 1, false), (1, 1, true)] {
            let (long, len) = cdb::encode_scsi_rw_cdb(write, lba, blocks, force);
            assert_eq!((long[0], len), (if write { 0x8a } else { 0x88 }, 16));
            assert_eq!(&long[2..10], &lba.to_be_bytes());
            assert_eq!(&long[10..14], &blocks.to_be_bytes());
        }
    }
}

#[test]
fn conntrack_evicts_oldest_unrefreshed_flow_then_expires() {
    firewall::reset_rules();
    firewall::set_default_allow(false);
    let cap = firewall::MAX_CONNTRACK_ENTRIES as u16;
    let (local, peer) = ([10, 0, 2, 15], [10, 0, 2, 2]);
    let reply = |p| firewall::evaluate_ipv4_rx_flow(IPPROTO_UDP, peer, local, Some(53), Some(p));
    for p in 1000..=(1000 + cap) {
        arch::idt::MOCK_TICKS.store(u64::from(p), Ordering::Release);
        if p == 1000 + cap { assert!(reply(1000)); }
        assert!(firewall::evaluate_ipv4_tx(IPPROTO_UDP, local, peer, Some(p), Some(53)));
    }
    assert_eq!(firewall::snapshot().conntrack_entries, usize::from(cap));
    assert!(reply(1000) && !reply(1001) && reply(1000 + cap));
    arch::idt::MOCK_TICKS.store(u64::from(1001 + cap) + CONNTRACK_TTL_TICKS, Ordering::Release);
    assert_eq!(firewall::snapshot().conntrack_entries, 0);
    // Missing ICMP identifiers are not echo replies, even when ID zero was used.
    assert!(firewall::evaluate_ipv4_tx(IPPROTO_ICMP, local, peer, Some(0), Some(0)));
    assert!(!firewall::evaluate_ipv4_rx_flow(IPPROTO_ICMP, peer, local, None, None));
    for port in 2000..(2000 + cap * 2) {
        firewall::evaluate_ipv4_tx(IPPROTO_UDP, local, peer, Some(port), Some(53));
    }
    for port in 2000..(2000 + cap * 2) { assert_eq!(reply(port), port >= 2000 + cap); }
    assert!(!reply(1000 + cap));
    firewall::reset_rules();
}

#[test]
fn handle_wrap_skips_null_and_live_entries() {
    let mut t = HandleTable::new();
    let original = DummyObj::new();
    let first = t.try_insert(original.clone(), Rights::ALL).unwrap();
    t.set_next_for_test(u32::MAX);
    assert_eq!(t.duplicate(first, Rights::READ).unwrap().raw(), u32::MAX);
    assert_eq!(t.duplicate(first, Rights::READ).unwrap().raw(), 2);
    assert_eq!(t.get(first, Rights::ALL).unwrap().koid(), original.koid());
}

#[test]
fn channel_drop_releases_only_unread_inbound_bytes() {
    use channel::{global_channel_bytes_in_flight as bytes, MessagePacket};
    let start = bytes();
    let (a, b) = Channel::create_pair();
    for n in [7, 13, 65536] {
        a.write_msg(MessagePacket::new(vec![1; n], vec![])).unwrap();
    }
    b.write_msg(MessagePacket::new(vec![2; 5], vec![])).unwrap();
    assert_eq!(bytes(), start + 65561);
    assert_eq!(b.try_read_msg().unwrap().unwrap().data.len(), 7);
    assert_eq!(bytes(), start + 65554);
    drop(b);
    assert_eq!(bytes(), start + 5);
    assert_eq!(a.write_msg(MessagePacket::new(vec![3; 9], vec![])), Err(ChannelError::PeerClosed));
    assert_eq!(bytes(), start + 5);
    drop(a);
    assert_eq!(bytes(), start);
}

#[test]
fn three_channel_cycle_preserves_sender_handle() {
    let mut t = HandleTable::new();
    let (a, ar) = Channel::create_pair();
    let (b, br) = Channel::create_pair();
    let (c, cr) = Channel::create_pair();
    let ha = t.try_insert(ar, Rights::ALL).unwrap();
    let hb = t.try_insert(br, Rights::ALL).unwrap();
    let hc = t.try_insert(cr, Rights::ALL).unwrap();
    a.send_transferred(&mut t, vec![], &[(hb, None)]).unwrap();
    b.send_transferred(&mut t, vec![], &[(hc, None)]).unwrap();
    assert_eq!(c.send_transferred(&mut t, vec![], &[(ha, None)]),
        Err(ChannelTransferError::Channel(ChannelError::SelfTransferCycle)));
    assert!(t.get(ha, Rights::ALL).is_ok());
}

#[test]
fn listener_permissions_quota_and_pending_cycle() {
    use service::{ServiceError, ServiceListener as L, MAX_REGISTERED_SERVICES, MAX_SERVICE_BACKLOG};
    for name in ["sys.test", "kernel.test", "fipsos.wm.test"] {
        assert_eq!(L::register_with_authority(name, false).unwrap_err(), ServiceError::AccessDenied);
    }
    let listeners: Vec<_> = (0..MAX_REGISTERED_SERVICES).map(|i| {
        L::register_with_authority(&format!("app{i}"), false).unwrap()
    }).collect();
    assert_eq!(L::register("extra").unwrap_err(), ServiceError::RegistryFull);
    let clients: Vec<_> = (0..MAX_SERVICE_BACKLOG).map(|i| L::connect("app0", i as u64).unwrap()).collect();
    assert_eq!(L::connect("app0", 99).unwrap_err(), ServiceError::QueueFull);
    let mut t = HandleTable::new();
    let h = t.try_insert(listeners[0].clone(), Rights::TRANSFER).unwrap();
    assert_eq!(clients[0].send_transferred(&mut t, vec![], &[(h, None)]),
        Err(ChannelTransferError::Channel(ChannelError::SelfTransferCycle)));
    assert_eq!(listeners[0].try_accept().unwrap().1, 0);
    drop(t);
    drop(listeners);
    assert!(L::register("extra").is_ok());
}

#[test]
fn executor_caps_combined_poll_rounds() {
    let mut exec = Executor::new();
    for _ in 0..3 {
        exec.spawn(async { for _ in 0..400 { executor::yield_now().await; } });
    }
    assert_eq!(exec.run_until_idle(), MAX_POLLS_PER_RUN);
    assert_eq!(exec.run_until_idle(), 3 * 401 - MAX_POLLS_PER_RUN);
}

#[test]
fn opposite_channel_transfers_cannot_both_publish() {
    use std::sync::Barrier;
    for _ in 0..16 {
        let (a, ar) = Channel::create_pair();
        let (b, br) = Channel::create_pair();
        let gate = Barrier::new(2);
        let send = |ch: &Channel, obj: &Arc<Channel>| {
            let mut t = HandleTable::new();
            let h = t.try_insert(obj.clone(), Rights::TRANSFER).unwrap();
            gate.wait();
            ch.send_transferred(&mut t, vec![], &[(h, None)])
        };
        std::thread::scope(|scope| {
            let one = scope.spawn(|| send(&a, &br));
            let two = send(&b, &ar);
            let one = one.join().unwrap();
            let cycle = Err(ChannelTransferError::Channel(ChannelError::SelfTransferCycle));
            assert!((one.is_ok() && two == cycle) || (one == cycle && two.is_ok()));
        });
    }
}
