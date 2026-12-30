#![forbid(unsafe_code)]

use super::{anon_policy::*, vma_policy::*, wx_policy::*, MMAP_BASE, PAGE_SIZE};
use core::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Barrier, Mutex};

fn page(i: u64, kind: VmaKind) -> UserVmRegion {
    UserVmRegion {
        start_vaddr: MMAP_BASE + i * PAGE_SIZE,
        size_bytes: PAGE_SIZE as usize, readable: true, writable: true,
        executable: false, kind, backing_id: 0, file_offset: 0,
    }
}

#[test]
fn simultaneous_faults_one_charge_one_frame_preserve_first_write() {
    let lock = Mutex::new((0, 0u8));
    let gate = Barrier::new(4);
    let charges = AtomicUsize::new(0);
    let allocations = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for id in 1..=4 {
            let (gate, lock, charges, allocations) = (&gate, &lock, &charges, &allocations);
            s.spawn(move || {
                gate.wait();
                let mut state = lock.lock().unwrap();
                let result = fault(page(0, VmaKind::AnonPrivate), true, state.0,
                    |d| { assert_eq!(d, 1); charges.fetch_add(1, SeqCst) == 0 },
                    |w| {
                        assert!(w);
                        allocations.fetch_add(1, SeqCst);
                        *state = (PTE_USER | PTE_PRESENT | PTE_WRITABLE | PTE_NX_BIT, 0);
                        Ok(())
                    }).unwrap();
                if result == Fault::Installed { state.1 = id; }
                else { assert_eq!(result, Fault::Present); assert_ne!(state.1, 0); }
            });
        }
    });
    assert_eq!((charges.load(SeqCst), allocations.load(SeqCst)), (1, 1));
    assert!(lock.try_lock().is_ok());
}

#[test]
fn partial_fork_cow_protection_and_clean_oom() {
    let r = page(0, VmaKind::AnonPrivate);
    let charged = core::cell::Cell::new(0);
    let charge = |d| { charged.set(charged.get() + d); true };
    let lock = Mutex::new(());
    for write in [true, false] {
        let _guard = lock.try_lock().unwrap();
        assert!(fault(r, write, 0, charge, |_| Err("out of frames")).is_err());
        assert_eq!(charged.get(), 0);
        assert!(fault(r, write, 0, |_| false, |_| panic!("quota denied")).is_err());
    }
    assert!(lock.try_lock().is_ok());
    let rw = 0x3000 | PTE_PRESENT | PTE_USER | PTE_WRITABLE | PTE_NX_BIT;
    let mut parent = [0, rw, 0];
    parent[1] = (parent[1] & !PTE_WRITABLE) | PTE_COW;
    let child = parent;
    assert_eq!(fault(r, true, child[1], charge, |_| unreachable!()), Ok(Fault::Cow));
    assert_eq!(fault(r, false, child[0], charge, |_| Ok(())), Ok(Fault::Installed));
    assert_eq!(charged.get(), 1);
    assert_eq!(parent[0], 0);
    let none = compute_mprotect_leaf(rw, false, false, false).unwrap();
    assert_eq!(fault(r, false, none, charge, |_| unreachable!()), Ok(Fault::Denied));
    assert!(compute_mprotect_leaf(0, true, false, true).is_err());
    assert!(compute_mprotect_leaf(rw, true, true, true).is_err());
    for leaf in [rw, none] {
        let barrier = barrier_leaf(leaf);
        assert_eq!(barrier & PTE_WRITABLE, 0);
        assert_ne!(barrier & PTE_NX_BIT, 0);
        assert!(!can_commit(&[leaf], false, |_| Some(barrier)));
        assert!(!can_commit(&[leaf], true, |_| Some(barrier ^ 0x1000)));
        assert!(can_commit(&[leaf], true, |_| Some(barrier)));
        let rx = compute_mprotect_leaf(barrier, true, false, true).unwrap();
        assert_eq!(rx & (PTE_WRITABLE | PTE_NX_BIT | PTE_PRESENT | 0x3000), 0x3001);
    }
}

#[test]
fn discard_preflight_skips_other_backings_and_fails_before_a_gap() {
    use VmaKind::*;
    let kinds = [AnonPrivate, AnonShared, FilePrivate, FileShared, Mmio, VmoDma,
                 Stack, BrkHeap, ElfSegment, Trampoline, AnonPrivate, AnonPrivate];
    let mut r: Vec<_> = kinds.iter().enumerate().map(|(i, &k)| page(i as u64, k)).collect();
    r[10].executable = true;
    r[10].writable = false;
    r[11].backing_id = 5;
    let end = r.last().unwrap().end_vaddr();
    let mut ranges = Vec::new();
    discard_ranges(&r, MMAP_BASE, end, |a,b| { ranges.push((a,b)); Ok(()) }).unwrap();
    assert_eq!(ranges, [(MMAP_BASE, MMAP_BASE + PAGE_SIZE)]);
    r.remove(2);
    assert_eq!(discard_ranges(&r, MMAP_BASE, end, |_,_| panic!("partial mutation")), Err(-12));
}

#[test]
fn discard_keeps_cow_pin_until_ack_and_quarantines_on_timeout() {
    for ack in [false, true] {
        let parent = Arc::new(0xabu8);
        let mut pte = Some(parent.clone());
        let retired = vec![pte.take().unwrap()];
        let pending = Mutex::new(Vec::new());
        let phase = AtomicUsize::new(0);
        let done = retire(retired, || {
            assert!(pte.is_none());
            assert_eq!(Arc::strong_count(&parent), 2);
            phase.store(1, SeqCst);
            ack
        }, |f| {
            assert!(ack);
            assert_eq!(phase.swap(2, SeqCst), 1);
            drop(f);
        }, |f| {
            assert!(!ack);
            assert_eq!(phase.swap(3, SeqCst), 1);
            pending.lock().unwrap().push(f);
        });
        assert_eq!(done, ack);
        assert_eq!(phase.load(SeqCst), if ack { 2 } else { 3 });
        assert_eq!(Arc::strong_count(&parent), if ack { 1 } else { 2 });
        assert_eq!(*parent, 0xab);
        pending.lock().unwrap().clear();
        assert_eq!(Arc::strong_count(&parent), 1);
    }
}
