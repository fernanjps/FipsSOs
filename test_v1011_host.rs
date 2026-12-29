#![forbid(unsafe_code)]
//! FipSOs v10.11.0 Host Unit Tests for Red Team / Blue Team invariants:
//! - CrashRing sanitization, rollover, no kernel-pointer leaks, and < 8 KiB JSON budget
//! - Firewall 512-entry conntrack saturation + attacker AutoBan without banning gateway/DNS
//! - Ring 3 rt_sigreturn CS/SS/RFLAGS/RIP/RSP validation
//! - Live RO storage policy blocking internal SATA/NVMe without invoking hardware callbacks
//! - Lazy VmFrame-backed KernelPipe ring-buffer wrap-around and frame reclamation

extern crate alloc;

#[path = "linux_abi/src/security_audit.rs"]
mod security_audit;
#[path = "linux_abi/src/security_audit_crashes.rs"]
mod crashes;
#[path = "ostd/src/net/firewall/conntrack.rs"]
mod conntrack;
#[path = "ostd/src/net/firewall/rate.rs"]
mod rate;
#[path = "ostd/src/arch/x86_64/user_address.rs"]
mod user_address;
#[path = "ostd/src/arch/x86_64/sig_policy.rs"]
mod sig_policy;
#[path = "ostd/src/storage/policy.rs"]
mod storage_policy;
#[path = "linux_abi/src/vfs/pipe.rs"]
mod pipe;

use conntrack::{ConntrackTable, CONNTRACK_TTL_TICKS, MAX_CONNTRACK_ENTRIES};
use crashes::{sanitize_name, CrashRing, CRASH_CAPACITY, CRASH_JSON_RECENT};
use rate::{Decision::*, Limiter};
use security_audit::{Category::*, Ring, RECENT};
use storage_policy::{allow_internal, check_write, submit_write, BlockDeviceId};

#[test]
fn crash_ring_sanitizes_names_and_rolls_over_cleanly() {
    let (name, len) = sanitize_name(b"/usr/lib/firefox/content\"\\\n\x01tab_very_long_name");
    let s = core::str::from_utf8(&name[..len as usize]).unwrap();
    assert_eq!(s, "content____tab_");
    assert!(!s.contains('"') && !s.contains('\\') && !s.contains('/'));

    let (empty, elen) = sanitize_name(b"");
    assert_eq!(&empty[..elen as usize], b"user");

    let mut ring = CrashRing::new();
    for i in 1..=(CRASH_CAPACITY as u64 + 10) {
        ring.push(i * 10, 2000 + i, 11, 17, "PF_NX", b"/bin/firefox");
    }
    let snap = ring.tail::<CRASH_JSON_RECENT>();
    assert_eq!(snap.total, CRASH_CAPACITY as u64 + 10);
    assert_eq!(snap.recent().len(), CRASH_JSON_RECENT);
    assert_eq!(snap.recent()[0].id, CRASH_CAPACITY as u64 + 5);
    assert_eq!(snap.recent()[CRASH_JSON_RECENT - 1].id, CRASH_CAPACITY as u64 + 10);

    let mut json = String::new();
    snap.write_json(&mut json).unwrap();
    assert!(json.contains("\"total\":42") && json.contains("\"name\":\"firefox\""));
    assert!(!json.contains("0xffff"));

    let mut table = String::new();
    ring.tail::<CRASH_CAPACITY>().write_table(&mut table).unwrap();
    assert!(table.contains("PF_NX") && table.contains("firefox"));
}

#[test]
fn combined_security_json_with_crashes_fits_8k_snapshot_cap() {
    let mut ring = Ring::near_rollover();
    let cats = [Seccomp, SigreturnAbi, Isolation, MemoryAbi, Firewall];
    for i in 0..RECENT {
        ring.push(u64::MAX, 1000 + i as u64, cats[i % cats.len()], "LIVE_RO", -30);
    }
    let snap = ring.tail::<RECENT>();
    assert_eq!(snap.counts.iter().sum::<u64>(), RECENT as u64);
    assert_eq!(snap.seq, u64::MAX.wrapping_add((RECENT - 1) as u64));
    let mut cr = CrashRing::new();
    for i in 0..CRASH_JSON_RECENT {
        cr.push(u64::MAX, 2000 + i as u64, 11, 17, "SIGRETURN_REJECT", b"firefox_tab_123");
    }
    let mut out = String::from(
        "{\n  \"seq\":18446744073709551615,\"capacity\":256,\n  \
         \"categories\":{\"SECCOMP\":1,\"SIGRETURN_ABI\":1,\"ISOLATION\":1,\"MEMORY_ABI\":1,\"FIREWALL\":1},\n  \
         \"policy\":{\"live_ro\":true,\"wx_strict\":true,\"fw_default\":\"DENY\"},\n  \
         \"firewall\":{\"rules\":32,\"drops\":999999,\"auto_bans\":99,\"rate_drops\":9999,\"active_bans\":32,\"threshold\":32,\"window_ticks\":360000,\"ban_ticks\":360000},\n  \
         \"seccomp\":{\"installs\":99,\"tsync\":99,\"traps\":99,\"errnos\":99,\"kills\":99,\"verifier_rejects\":99},\n  \"crashes\":",
    );
    cr.tail::<CRASH_JSON_RECENT>().write_json(&mut out).unwrap();
    out.push_str(",\n  \"events\":[");
    snap.write_events(&mut out).unwrap();
    out.push_str("\n  ]\n}\n");
    assert!(out.len() < 8192, "JSON size {} >= 8192", out.len());
    assert!(out.ends_with("\n  ]\n}\n"));
}

#[test]
fn conntrack_saturation_and_attacker_autoban_preserve_gateway() {
    let mut ct = ConntrackTable::new();
    let local = [10, 0, 2, 15];
    let gw = [10, 0, 2, 2];
    let attacker = [203, 0, 113, 77];

    /* Saturate beyond 512 conntrack entries and verify bounded deterministic rollover. */
    for i in 0..(MAX_CONNTRACK_ENTRIES + 64) {
        assert!(ct.track(6, local, 40000 + (i as u16), [198, 51, 100, (i & 255) as u8], 443, 100 + i as u64));
    }
    assert_eq!(ct.active_count(100 + MAX_CONNTRACK_ENTRIES as u64 + 64), MAX_CONNTRACK_ENTRIES);

    /* Fresh outbound flow to gateway matches cleanly and expires after TTL. */
    assert!(ct.track(1, local, 42, gw, 42, 1000));
    assert!(ct.matches_reply(1, gw, local, 42, 42, 1005));
    assert!(!ct.matches_reply(1, gw, local, 42, 42, 1005 + CONNTRACK_TTL_TICKS + 1));
    ct.clear();
    assert_eq!(ct.active_count(1005), 0);

    /* Attacker port-scan triggers AutoBan while legitimate gateway stays completely unbanned. */
    let mut lim = Limiter::new();
    lim.configure(6, 200, 400).unwrap();
    for t in 0..6 {
        assert_eq!(lim.check(attacker, 10 + t, true), Deny);
    }
    assert_eq!(lim.check(attacker, 16, true), Ban);
    assert_eq!(lim.check(attacker, 17, false), RateDrop);
    assert!(!lim.is_banned(gw, 17));
    assert_eq!(lim.check(gw, 17, false), Pass);
    assert_eq!(lim.active_bans(17), 1);
    assert_eq!(lim.active_bans(417), 0);
}

#[test]
fn sigreturn_policy_rejects_kernel_targets_and_sanitizes_rflags() {
    const LOW: u64 = 0x0040_0000;
    /* Forged CS=0x08/SS=0x10 and IOPL=3/IF=0 with valid Ring 3 RIP/RSP -> strictly sanitized. */
    let (cs, ss, rflags) = sig_policy::signal_return(0x0040_1000, 0x0080_1000, (3 << 12) | (1 << 14), LOW).unwrap();
    assert_eq!((cs, ss), (0x23, 0x1b));
    assert_eq!(rflags & (3 << 12), 0); // IOPL == 0
    assert_ne!(rflags & (1 << 9), 0);  // IF == 1

    /* Ring 0 HHDM, kernel text, non-canonical, and low-null RIP/RSP must all be rejected. */
    for bad in [0xffff_8000_0000_0000, 0xffff_ffff_8000_0000, 0x0000_8000_0000_0000, 0x1000] {
        assert!(sig_policy::signal_return(bad, 0x0080_1000, 0x202, LOW).is_none());
        assert!(sig_policy::signal_return(0x0040_1000, bad, 0x202, LOW).is_none());
    }
    assert!(sig_policy::is_sync_deliverable_vector(14) && !sig_policy::is_sync_deliverable_vector(8));
    assert!(sig_policy::should_break_sync_recursion(0x401000, 0x401000, 0x4000_0000, 0x4000_0000));
    assert_eq!(sig_policy::sync_fault_si_code(14, 0x11, true), 2);
    assert!(sig_policy::compute_sigframe_addrs(0xffff_8000_0000_0000, false, 0, 0, false, 1024, LOW).is_none());
}

#[test]
fn live_ro_policy_never_submits_internal_disk_writes() {
    use storage_policy::{find_linux_fs, BlockPartition, GUID_EFI_SYSTEM, GUID_LINUX_FS, GUID_MS_BASIC_DATA, LIVE_ORDER};
    assert!(!allow_internal("quiet splash"));
    assert!(allow_internal("quiet fipsos.rw_internal=1"));
    assert_eq!(check_write(BlockDeviceId::Sata0, false), Err(-30));
    assert_eq!(check_write(BlockDeviceId::Nvme0n1, false), Err(-30));
    assert_eq!(check_write(BlockDeviceId::Usb0, false), Ok(()));
    assert_eq!(LIVE_ORDER[0], BlockDeviceId::Usb0);
    assert_ne!(GUID_EFI_SYSTEM, GUID_MS_BASIC_DATA);
    let parts = [BlockPartition {
        dev: BlockDeviceId::Nvme0n1,
        index: 2,
        start_lba: 2048,
        total_sectors: 32768,
        type_guid: GUID_LINUX_FS,
        is_gpt: true,
    }];
    assert_eq!(
        find_linux_fs(&parts, None, |p| Some((p.index, p.start_lba, p.total_sectors, p.is_gpt))),
        Some((2, 2048, 32768, true))
    );

    let mut invoked = false;
    assert_eq!(
        submit_write(BlockDeviceId::Nvme0n1, false, || { invoked = true; Ok(()) }),
        Err("EROFS")
    );
    assert!(!invoked, "Live RO must never invoke hardware write callback");
}

#[test]
fn kernel_pipe_allocates_lazily_wraps_cleanly_and_reclaims_frames() {
    let mut p = pipe::KernelPipe::new();
    assert_eq!(p.allocated_pages(), 0);
    assert!(!p.is_eof());

    let chunk_a: Vec<u8> = (0..5000).map(|i| (i & 0xff) as u8).collect();
    assert_eq!(p.write(&chunk_a), Ok(5000));
    assert_eq!(p.allocated_pages(), 2);

    let mut out = vec![0u8; 3000];
    assert_eq!(p.read(&mut out), 3000);
    assert_eq!(&out[..], &chunk_a[..3000]);

    /* Wrap across end of 16 KiB ring back into page 0. */
    let chunk_b: Vec<u8> = (0..14384).map(|i| ((i * 7 + 3) & 0xff) as u8).collect();
    assert_eq!(p.write(&chunk_b), Ok(14384));
    assert_eq!(p.allocated_pages(), 4);
    assert_eq!(p.write(b"Z"), Ok(0));

    let mut rem = vec![0u8; 16384];
    assert_eq!(p.read(&mut rem), 16384);
    assert_eq!(&rem[..2000], &chunk_a[3000..]);
    assert_eq!(&rem[2000..], &chunk_b[..]);
    assert_eq!(p.allocated_pages(), 1);

    p.on_end_closed(true);
    assert!(p.is_eof());
    p.on_end_closed(false);
    assert_eq!(p.allocated_pages(), 0);
    assert_eq!(p.epochs()[0] > 0 && p.epochs()[1] > 0, true);
}
