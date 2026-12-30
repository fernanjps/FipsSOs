#![forbid(unsafe_code)]

//! Host unit tests for FipSOs v10.0 modern Linux IPC primitives (direct production module coverage):
//!   1. `linux_abi/src/syscall/unix_cmsg.rs`: `CMSG_ALIGN`/`CMSG_LEN`/`CMSG_SPACE` arithmetic,
//!      `SCM_RIGHTS` parsing, 64-FD cap, `MSG_CTRUNC` planning, and rollback accounting.
//!   2. `linux_abi/src/vfs/memfd.rs`: `memfd_create` seal state machine (`F_SEAL_SEAL`,
//!      `F_SEAL_SHRINK`, `F_SEAL_GROW`, `F_SEAL_WRITE`, `-EBUSY` on active writable shared map).
//!   3. `linux_abi/src/vfs/eventfd.rs`: counter/overflow/semaphore/`u64::MAX`/`EPOLLET` epoch logic.
//!   4. `linux_abi/src/vfs/timerfd.rs`: one-shot & periodic expiration calculation, `ABSTIME`, `gettime`.

extern crate alloc;

#[allow(dead_code)]
#[path = "../../linux_abi/src/syscall/unix_cmsg.rs"]
mod unix_cmsg;

#[allow(dead_code)]
#[path = "../../linux_abi/src/vfs/memfd.rs"]
mod memfd;

#[allow(dead_code)]
#[path = "../../linux_abi/src/vfs/eventfd.rs"]
mod eventfd;

#[allow(dead_code)]
#[path = "../../linux_abi/src/vfs/timerfd.rs"]
mod timerfd;

#[allow(dead_code)]
#[path = "../../linux_abi/src/vfs/signalfd.rs"]
mod signalfd;

use eventfd::{EventFdCore, EFD_MAX_COUNTER};
use memfd::{
    check_mmap_seals, check_truncate_seals, check_write_seals, initial_seals, validate_add_seals,
    F_SEAL_GROW, F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_WRITE,
};
use timerfd::{
    ItimerSpecNs, TimerFdCore, CLOCK_MONOTONIC, CLOCK_REALTIME, NS_PER_SEC, TFD_TIMER_ABSTIME,
    TFD_TIMER_CANCEL_ON_SET,
};
use unix_cmsg::{
    cmsg_align, cmsg_len, cmsg_space, encode_cmsg_rights, parse_cmsg_rights_bytes,
    plan_cmsg_rights_write, CMSG_HDRLEN, MAX_SCM_RIGHTS_FDS, SCM_RIGHTS, SOL_SOCKET,
};

#[test]
fn test_cmsg_align_and_scm_rights_parse_encode() {
    assert_eq!(cmsg_align(0), 0);
    assert_eq!(cmsg_align(1), 8);
    assert_eq!(cmsg_align(8), 8);
    assert_eq!(cmsg_align(20), 24);
    assert_eq!(cmsg_len(4), 20);
    assert_eq!(cmsg_space(4), 24);
    assert_eq!(cmsg_len(8), 24);
    assert_eq!(cmsg_space(8), 24);
    assert_eq!(cmsg_len(12), 28);
    assert_eq!(cmsg_space(12), 32);

    // Round-trip 3 FDs (28-byte cmsg_len, 32-byte padded CMSG_SPACE)
    let mut buf = [0xEEu8; 64];
    let (written, clen) = encode_cmsg_rights(&[3, 7, 42], 64, &mut buf);
    assert_eq!(clen, 28);
    assert_eq!(written, 32);
    assert_eq!(&buf[28..32], &[0, 0, 0, 0]); // Alignment padding must be zeroed
    let parsed = parse_cmsg_rights_bytes(&buf[..written]).expect("valid cmsg");
    assert_eq!(parsed, vec![3, 7, 42]);

    // Multiple concatenated cmsghdr blocks aligned to 8 bytes
    let mut multi = [0u8; 48];
    let (w1, _) = encode_cmsg_rights(&[5], 24, &mut multi[0..24]);
    let (w2, _) = encode_cmsg_rights(&[9], 24, &mut multi[24..48]);
    assert_eq!((w1, w2), (24, 24));
    assert_eq!(parse_cmsg_rights_bytes(&multi).unwrap(), vec![5, 9]);

    // Reject negative FD (-EBADF), unknown level/type (-EINVAL), truncated header (-EINVAL)
    let mut bad_fd = [0u8; 24];
    encode_cmsg_rights(&[-1], 24, &mut bad_fd);
    assert_eq!(parse_cmsg_rights_bytes(&bad_fd), Err(-9));
    assert_eq!(parse_cmsg_rights_bytes(&bad_fd[..12]), Err(-22));

    let mut bad_type = [0u8; 24];
    bad_type[0..8].copy_from_slice(&20u64.to_le_bytes());
    bad_type[8..12].copy_from_slice(&SOL_SOCKET.to_le_bytes());
    bad_type[12..16].copy_from_slice(&(SCM_RIGHTS + 1).to_le_bytes());
    assert_eq!(parse_cmsg_rights_bytes(&bad_type), Err(-22));

    assert_eq!(MAX_SCM_RIGHTS_FDS, 64);
    for n in [17, 64, 65] {
        let fds: Vec<i32> = (0..n as i32).collect();
        let mut buf = vec![0u8; cmsg_space(n * 4)];
        let (written, _) = encode_cmsg_rights(&fds, buf.len(), &mut buf);
        let parsed = parse_cmsg_rights_bytes(&buf[..written]);
        assert_eq!(parsed, if n <= 64 { Ok(fds) } else { Err(-22) });
    }
    let mut block = vec![0; cmsg_space(33 * 4)];
    encode_cmsg_rights(&[1; 33], block.len(), &mut block);
    assert_eq!(parse_cmsg_rights_bytes(&block.repeat(2)), Err(-22));
}

#[test]
fn test_cmsg_truncation_and_rollback_plan() {
    // No FDs
    assert_eq!(plan_cmsg_rights_write(0, 64), (0, 0, false));
    // Buffer too small even for 1 FD (< 20 bytes) -> MSG_CTRUNC, 0 delivered
    assert_eq!(plan_cmsg_rights_write(2, CMSG_HDRLEN), (0, 0, true));
    assert_eq!(plan_cmsg_rights_write(2, 19), (0, 0, true));
    // Exact unpadded CMSG_LEN(4) = 20 fits 1 of 3 FDs -> MSG_CTRUNC, written_controllen = 20
    assert_eq!(plan_cmsg_rights_write(3, 20), (1, 20, true));
    // 24 bytes fits 2 of 3 FDs -> MSG_CTRUNC, written_controllen = 24
    assert_eq!(plan_cmsg_rights_write(3, 24), (2, 24, true));
    // 32 bytes fits all 3 FDs -> no MSG_CTRUNC, written_controllen = 32
    assert_eq!(plan_cmsg_rights_write(3, 64), (3, 32, false));
}

#[test]
fn recvmsg_null_control_discards_all_rights() {
    use alloc::sync::Arc;
    let sender = Arc::new(());
    for result in [Ok(()), Err(-14)] {
        let mut inflight = [Some(sender.clone()), Some(sender.clone())];
        let rc = unix_cmsg::with_recvmsg_rights(&[0, 1], 0, 64, |selected, len, flags| {
            assert!(selected.is_empty());
            assert_eq!((len, flags), (0, unix_cmsg::MSG_CTRUNC));
            result
        }, |ids| {
            for &id in ids {
                assert!(inflight[id as usize].take().is_some());
            }
        });
        assert_eq!(rc, result);
        assert_eq!(Arc::strong_count(&sender), 1);
    }
}

#[test]
fn recvmsg_fd_collision_replans_without_double_release() {
    for (failures, error, attempts, expected) in [
        (1, -11, 2, Ok(())), (9, -11, 8, Err(-11)), (1, -14, 1, Err(-14)),
    ] {
        let mut calls = 0;
        let mut released = Vec::new();
        let result = unix_cmsg::with_recvmsg_rights(&[7, 8], 1, 20, |selected, len, flags| {
            assert_eq!(selected, &[7]);
            assert_eq!((len, flags), (20, unix_cmsg::MSG_CTRUNC));
            calls += 1;
            if calls <= failures { Err(error) } else { Ok(()) }
        }, |ids| released.extend_from_slice(ids));
        assert_eq!((result, calls), (expected, attempts));
        assert_eq!(released, if result.is_ok() { vec![8] } else { vec![7, 8] });
    }
}

#[test]
fn test_memfd_seal_state_machine() {
    // Without MFD_ALLOW_SEALING: starts with F_SEAL_SEAL and rejects every F_ADD_SEALS with -EPERM
    let s0 = initial_seals(false);
    assert_eq!(s0, F_SEAL_SEAL);
    assert_eq!(validate_add_seals(s0, u64::from(F_SEAL_SHRINK), false), Err(-1));
    assert_eq!(validate_add_seals(s0, u64::from(F_SEAL_WRITE), false), Err(-1));

    // With MFD_ALLOW_SEALING: starts at 0
    let mut s = initial_seals(true);
    assert_eq!(s, 0);
    // Unknown seal bit -> -EINVAL
    assert_eq!(validate_add_seals(s, 0x100, false), Err(-22));

    // Add F_SEAL_SHRINK
    s = validate_add_seals(s, u64::from(F_SEAL_SHRINK), true).unwrap();
    assert_eq!(s, F_SEAL_SHRINK);
    assert_eq!(check_truncate_seals(s, 8192, 4096), Err(-1));
    assert_eq!(check_truncate_seals(s, 8192, 8192), Ok(()));
    assert_eq!(check_truncate_seals(s, 8192, 16384), Ok(()));

    // Adding F_SEAL_WRITE while writable MAP_SHARED exists -> -EBUSY (-16)
    assert_eq!(validate_add_seals(s, u64::from(F_SEAL_WRITE), true), Err(-16));
    // After unmap (has_writable_shared_maps = false) -> succeeds
    s = validate_add_seals(s, u64::from(F_SEAL_WRITE), false).unwrap();
    assert_eq!(s, F_SEAL_SHRINK | F_SEAL_WRITE);
    assert_eq!(check_write_seals(s, 8192, 100), Err(-1));
    assert_eq!(check_mmap_seals(s, true, true), Err(-1));
    assert_eq!(check_mmap_seals(s, false, true), Ok(())); // RO shared allowed
    assert_eq!(check_mmap_seals(s, true, false), Ok(())); // MAP_PRIVATE allowed

    // Add F_SEAL_GROW and lock with F_SEAL_SEAL
    s = validate_add_seals(s, u64::from(F_SEAL_GROW | F_SEAL_SEAL), false).unwrap();
    assert_eq!(check_truncate_seals(s, 8192, 16384), Err(-1));
    assert_eq!(validate_add_seals(s, u64::from(F_SEAL_WRITE), false), Err(-1));
}

#[test]
fn test_eventfd_normal_semaphore_and_overflow() {
    // Normal mode
    let mut e = EventFdCore::new(0, false);
    assert_eq!(e.readiness().0, 0x0004); // POLLOUT only
    assert_eq!(e.try_read(), Err(-11));
    assert_eq!(e.try_write(u64::MAX), Err(-22)); // -EINVAL

    assert_eq!(e.try_write(5), Ok(()));
    let (m1, ep1) = e.readiness();
    assert_eq!(m1, 0x0001 | 0x0004);
    assert_eq!(ep1[0], 1);
    assert_eq!(e.try_write(7), Ok(()));
    assert_eq!(e.readiness().1[0], 2); // Edge epoch advanced on second write
    assert_eq!(e.try_read(), Ok(12));
    assert_eq!(e.try_read(), Err(-11));

    // Overflow protection at u64::MAX - 1
    assert_eq!(e.try_write(EFD_MAX_COUNTER), Ok(()));
    assert_eq!(e.readiness().0, 0x0001); // Not POLLOUT at max
    assert_eq!(e.try_write(1), Err(-11)); // Overflow -> -EAGAIN
    assert_eq!(e.try_read(), Ok(EFD_MAX_COUNTER));
    assert_eq!(e.readiness().0, 0x0004); // POLLOUT restored
    assert_eq!(e.readiness().1[1], 1); // Writable epoch incremented

    // EFD_SEMAPHORE mode
    let mut sem = EventFdCore::new(2, true);
    assert_eq!(sem.try_write(1), Ok(()));
    assert_eq!(sem.try_read(), Ok(1));
    assert_eq!(sem.try_read(), Ok(1));
    assert_eq!(sem.try_read(), Ok(1));
    assert_eq!(sem.try_read(), Err(-11));
}

#[test]
fn test_timerfd_oneshot_periodic_and_abstime() {
    let mut t = TimerFdCore::new(CLOCK_MONOTONIC);
    assert_eq!(t.readiness_at(100), (0, [0, 0]));
    assert_eq!(t.try_read_at(100), Err(-11));

    // One-shot 50 ms relative from t = 1_000_000_000 ns
    let base = 1 * NS_PER_SEC;
    let spec = ItimerSpecNs {
        interval_ns: 0,
        value_ns: 50_000_000,
    };
    let old = t.settime_at(0, spec, base, base + 10 * NS_PER_SEC).unwrap();
    assert_eq!(old, ItimerSpecNs::default());
    assert_eq!(t.readiness_at(base + 49_999_999).0, 0);
    assert_eq!(t.gettime_at(base + 20_000_000).value_ns, 30_000_000);
    assert_eq!(t.readiness_at(base + 50_000_000).0, 0x0001);
    assert_eq!(t.try_read_at(base + 80_000_000), Ok(1));
    assert_eq!(t.try_read_at(base + 100_000_000), Err(-11)); // Disarmed after one-shot

    // Periodic 20 ms with multi-period overrun
    let pspec = ItimerSpecNs {
        interval_ns: 20_000_000,
        value_ns: 20_000_000,
    };
    t.settime_at(0, pspec, base, base).unwrap();
    // Advance 65 ms -> expires at +20, +40, +60 => 3 expirations, next at +80ms (15ms left)
    assert_eq!(t.try_read_at(base + 65_000_000), Ok(3));
    let rem = t.gettime_at(base + 65_000_000);
    assert_eq!(rem.interval_ns, 20_000_000);
    assert_eq!(rem.value_ns, 15_000_000);

    // Invalid flag: CANCEL_ON_SET without ABSTIME -> -EINVAL
    assert_eq!(t.settime_at(TFD_TIMER_CANCEL_ON_SET, pspec, base, base), Err(-22));

    // CLOCK_REALTIME ABSTIME conversion
    let mut rt = TimerFdCore::new(CLOCK_REALTIME);
    let wall = 1_700_000_000 * NS_PER_SEC;
    let abs_spec = ItimerSpecNs {
        interval_ns: 0,
        value_ns: wall + 25_000_000,
    };
    rt.settime_at(TFD_TIMER_ABSTIME, abs_spec, base, wall).unwrap();
    assert_eq!(rt.try_read_at(base + 24_999_999), Err(-11));
    assert_eq!(rt.try_read_at(base + 25_000_000), Ok(1));

    // signalfd_siginfo 128-byte ABI encoding check
    let si = signalfd::encode_signalfd_siginfo(10, 42, 0, 0);
    assert_eq!(si.len(), 128);
    assert_eq!(u32::from_le_bytes(si[0..4].try_into().unwrap()), 10);
    assert_eq!(u32::from_le_bytes(si[12..16].try_into().unwrap()), 42);
}

#[path = "../../linux_abi/src/vfs/unix_graph.rs"]
mod unix_graph;

#[test]
fn unix_cycles_include_queued_fds_and_pending_children() {
    let edges = [(1, 2), (2, 3), (2, 4), (4, 5)];
    for fd in [1, 2, 4, 5] {
        assert_eq!(unix_graph::check_transfer(5, vec![8, fd], edges.into_iter()), Err(-22));
    }
    assert_eq!(unix_graph::check_transfer(5, vec![3, 8], edges.into_iter()), Ok(()));
    assert_eq!(unix_graph::check_transfer(5, vec![1], edges[..2].iter().copied()), Ok(()));
}

#[test]
fn malformed_control_and_all_ctrunc_boundaries() {
    let mut buf = [0u8; 48];
    encode_cmsg_rights(&[1], 24, &mut buf);
    encode_cmsg_rights(&[2], 24, &mut buf[24..]);
    for len in [0, 15, 17, 25, u64::MAX - 6, u64::MAX] {
        buf[24..32].copy_from_slice(&len.to_le_bytes());
        assert_eq!(parse_cmsg_rights_bytes(&buf), Err(-22));
    }
    assert_eq!(parse_cmsg_rights_bytes(&[0; unix_cmsg::MAX_CONTROL_BYTES + 1]), Err(-22));
    for cap in 0..=32 {
        let (n, size, trunc) = plan_cmsg_rights_write(3, cap);
        assert_eq!(n, (cap.saturating_sub(16) / 4).min(3));
        assert_eq!(trunc, n < 3);
        let mut out = [0xa5; 32];
        assert_eq!(encode_cmsg_rights(&[4, 5, 6][..n], cap, &mut out).0, size);
        assert!(out[size..].iter().all(|b| *b == 0xa5));
        assert_eq!(parse_cmsg_rights_bytes(&out[..size]).unwrap().len(), n);
    }
    assert_eq!(encode_cmsg_rights(&[1], 24, &mut [0; 19]), (0, 0));
}

#[test]
fn mprotect_and_growth_guards() {
    assert_eq!(memfd::check_mprotect(true, true, true), Err(-1));
    assert_eq!(memfd::check_mprotect(true, false, true), Err(-1));
    assert_eq!(memfd::check_mprotect(false, false, true), Err(-13));
    assert_eq!(memfd::check_mprotect(true, true, false), Ok(()));
    assert_eq!(memfd::check_mprotect(false, true, true), Ok(()));
    assert_eq!(check_write_seals(F_SEAL_GROW, 4096, 4097), Err(-1));
    assert_eq!(check_write_seals(F_SEAL_GROW, 4096, 4096), Ok(()));
}

#[test]
fn timer_past_disarm_saturation_and_invalid_nsec() {
    for clock in [CLOCK_MONOTONIC, CLOCK_REALTIME] {
        let mut timer = TimerFdCore::new(clock);
        let mut spec = ItimerSpecNs { interval_ns: 0, value_ns: 1 };
        timer.settime_at(TFD_TIMER_ABSTIME, spec, 100, 200).unwrap();
        assert_eq!(timer.try_read_at(100), Ok(1));
        assert_eq!(timer.try_read_at(100), Err(-11));
        spec.interval_ns = u64::MAX;
        timer.settime_at(0, spec, 100, 200).unwrap();
        assert_eq!(timer.try_read_at(101), Ok(1));
        assert_eq!(timer.next_deadline_mono_ns_at(101), Some(u64::MAX));
        assert_eq!(timer.try_read_at(u64::MAX), Ok(1));
        assert_eq!(timer.try_read_at(u64::MAX), Err(-11));
        timer.settime_at(0, spec, 100, 200).unwrap();
        timer.settime_at(0, ItimerSpecNs::default(), 102, 202).unwrap();
        assert_eq!(timer.next_deadline_mono_ns_at(103), None);
    }
    for off in [8, 24] {
        let mut raw = [0; 32];
        raw[off..off+8].copy_from_slice(&NS_PER_SEC.to_le_bytes());
        assert_eq!(ItimerSpecNs::from_linux_bytes(&raw), Err(-22));
    }
}

#[test]
fn signalfd_mask_replaced_and_unmaskable_filtered() {
    let fd = signalfd::SignalFd::new(1 << 9);
    fd.set_mask((1 << 8) | (1 << 11) | (1 << 18));
    assert_eq!(fd.mask(), 1 << 11);
    fd.set_mask(0);
    assert_eq!(fd.mask(), 0);
}
