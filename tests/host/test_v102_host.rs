#![forbid(unsafe_code)]

#[path = "../../ostd/src/arch/x86_64/user_address.rs"]
mod user_address;
#[path = "../../ostd/src/mm/vm_space/frame_bitmap.rs"]
mod frame_bitmap;
#[path = "../../ostd/src/bus/pci_policy.rs"]
mod pci_policy;
#[path = "../../linux_abi/src/syscall/waitid.rs"]
mod waitid;
#[path = "../../linux_abi/src/ext2/runs.rs"]
mod runs;

#[test]
fn arch_set_gs_rejects_hole_and_high_half() {
    use user_address::is_canonical_user_addr as valid;
    assert!(valid(0) && valid((1 << 47) - 1));
    for addr in [1 << 47, 1 << 48, 0xffff_8000_0000_0000, u64::MAX] {
        assert!(!valid(addr));
    }
}

#[test]
fn waitid_selectors_flags_and_siginfo() {
    use waitid::*;
    assert_eq!(selector(0, 0, WEXITED | WNOHANG, 7), Ok((-1, None)));
    assert_eq!(selector(1, 2, WEXITED | WNOWAIT, 7), Ok((2, None)));
    assert_eq!(selector(2, 0, WEXITED, 7), Ok((-1, Some(7))));
    assert_eq!(selector(2, 1, WEXITED, 7), Ok((-1, Some(1))));
    for (kind, id, flags) in [(1, 0, 4), (1, u64::MAX, 4), (0, 1, 1), (0, 1, 20), (4, 1, 4)] {
        assert_eq!(selector(kind, id, flags, 7), Err(-22));
    }
    for (status, code, value) in [(42 << 8, 1, 42), (9, 2, 9), (139, 3, 11)] {
        let si = siginfo(513, status);
        assert_eq!((si[0], si[8], si[24]), (17, code, value));
        assert_eq!(si[16..20], 513i32.to_le_bytes());
    }
}

#[test]
fn shared_frame_bitmap_boundaries() {
    let mut words = [0; 2];
    for n in [0, 63, 64, 127, 128, u64::MAX] {
        assert!(!frame_bitmap::duplicate(&mut words, n));
        assert_eq!(frame_bitmap::duplicate(&mut words, n), n < 128);
    }
    assert_eq!(words, [(1 << 63) | 1; 2]);
}

#[test]
fn ext2_run_limits_holes_and_overflow() {
    use runs::contiguous_run as run;
    for bs in [1024, 2048, 4096] {
        assert_eq!(run(0, 10, 131072, bs, |n| Ok(Some(10+n))), Ok(65536/bs));
    }
    assert_eq!(run(0, 10, 65536, 4096, |n| Ok((n != 5).then_some(10+n))), Ok(5));
    assert_eq!(run(0, 10, 65536, 4096, |_| Ok(Some(99))), Ok(1));
    assert_eq!(run(0, u32::MAX, 65536, 4096, |_| Ok(None)), Ok(1));
    assert_eq!(run(0, 10, 65536, 4096, |_| Err(-5)), Err(-5));
}

#[test]
fn empty_ecam_requires_legacy() {
    use pci_policy::*;
    assert!(!valid_vendor(0) && !valid_vendor(0xffff) && valid_vendor(0x80ee));
    assert!(needs_legacy(0, 0) && needs_legacy(2, 0));
    assert!(!needs_legacy(2, 1));
}

#[path = "../../linux_abi/src/vfs/page_cache/private_range.rs"]
mod private_range;

#[test]
fn private_snapshot_tail_and_read_boundaries() {
    use private_range::{missing_run, visible};
    assert_eq!(visible(8193, 4096, 8192), (4097, 2));
    assert_eq!(visible(8193, 0, 4097), (4097, 1));
    assert_eq!(visible(4096, 4096, 4096), (0, 0));
    assert_eq!(visible(10, usize::MAX, 8192), (0, 0));
    assert_eq!(missing_run(4, 30, 16, |i| i == 7), 3);
    assert_eq!(missing_run(4, 30, 16, |_| false), 16);
    assert_eq!(missing_run(4, 30, 16, |_| true), 0);
}

#[path = "../../linux_abi/src/syscall/msg_size.rs"]
mod msg_size;

#[test]
fn stream_prefix_and_atomic_packet_limits() {
    use msg_size::{send_len, MAX_MSG_TOTAL};
    let chunk = 128 * 1024;
    assert_eq!(MAX_MSG_TOTAL, chunk);
    let packet = Some(2 * chunk);
    for n in [0, chunk - 1, chunk, chunk + 1, 2 * chunk, 2 * chunk + 1, usize::MAX] {
        let v = [(0, 0), (1, n / 3), (2, n - n / 3)];
        assert_eq!(send_len(&v, None), Ok(n.min(chunk)));
        assert_eq!(send_len(&v, packet), if n > 2 * chunk { Err(-90) } else { Ok(n) });
    }
    assert_eq!(send_len(&[(1, 1), (2, usize::MAX)], packet), Err(-90));
    assert_eq!(send_len(&[(1, 1472), (2, 1)], Some(1472)), Err(-90));
}
