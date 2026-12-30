#![forbid(unsafe_code)]

//! Host backing for the actual paged VMO, quota and RAM pre-growth paths.
//! Deterministic scheduling forces a shrink after prepare and before commit.
use super::{ram_vmo, vmo_paged};
use core::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Barrier};
use vmo::Vmo;

pub mod sync {
    pub use crate::test_cap_host_support::sync::*;
    pub fn can_run_diagnostics() -> bool { true }
}
pub mod page_cache {
    pub fn reclaim_private() { super::RECLAIMS.fetch_add(1, super::SeqCst); }
    pub fn reclaim_orphans() { super::RECLAIMS.fetch_add(1, super::SeqCst); }
}
pub fn max_paged_vmo_bytes() -> usize { 1 << 20 }
static CHARGES: AtomicUsize = AtomicUsize::new(0);
static RECLAIMS: AtomicUsize = AtomicUsize::new(0);
static FREE: AtomicUsize = AtomicUsize::new(65536);
pub mod container {
    use super::*;
    pub fn charge_extra_cgroup_pages(n: usize) -> Result<(), i64> {
        CHARGES.fetch_add(n, SeqCst);
        Ok(())
    }
    pub fn uncharge_extra_cgroup_pages(n: usize) { CHARGES.fetch_sub(n, SeqCst); }
    pub fn record_vmo_charge(v: &Vmo, first: usize) { assert!(v.size_bytes() > first * 4096); }
}

pub mod mm {
    use super::*;
    pub const PAGE_SIZE: usize = 4096;
    pub struct Stats { pub total_usable_frames: usize, pub free_frames: usize }
    pub fn memory_stats() -> Stats {
        Stats { total_usable_frames: 65536, free_frames: FREE.load(SeqCst) }
    }
    pub fn frame_refcount(_: usize) -> u32 { 1 }
    #[derive(Debug)]
    pub enum DmaError { OutOfContiguousMemory }
    pub struct VmFrame(sync::SpinLock<[u8; PAGE_SIZE]>);
    impl VmFrame {
        pub fn allocate_user() -> Result<Self, DmaError> {
            FREE.fetch_sub(1, SeqCst);
            Ok(Self(sync::SpinLock::new([0; PAGE_SIZE])))
        }
        pub fn paddr(&self) -> usize { self as *const _ as usize }
        pub fn write_bytes(&self, off: usize, data: &[u8]) -> Result<(), DmaError> {
            self.0.lock()[off..off+data.len()].copy_from_slice(data);
            Ok(())
        }
        pub fn read_bytes(&self, off: usize, data: &mut [u8]) -> Result<(), DmaError> {
            data.copy_from_slice(&self.0.lock()[off..off+data.len()]);
            Ok(())
        }
    }
    impl Drop for VmFrame {
        fn drop(&mut self) { FREE.fetch_add(1, SeqCst); }
    }
}

pub mod vmo {
    use super::*;
    pub use super::max_paged_vmo_bytes;
    pub use vmo_paged::PreparedGrowth;
    #[derive(Debug)]
    pub enum VmoError {
        OutOfBounds { offset: usize, len: usize, size: usize },
        AllocationFailed(mm::DmaError),
    }
    impl From<mm::DmaError> for VmoError {
        fn from(e: mm::DmaError) -> Self { Self::AllocationFailed(e) }
    }
    pub struct Vmo(pub sync::SpinLock<Vec<Arc<mm::VmFrame>>>);
    impl Vmo {
        pub fn size_bytes(&self) -> usize { self.0.lock().len() * 4096 }
        pub fn planned_paged_len(&self, n: usize) -> usize { n.next_multiple_of(4096) }
        pub fn ensure_paged_len(&self, n: usize) -> Result<(), VmoError> {
            vmo_paged::grow_dynamic_frames(&self.0, n)
        }
        pub fn ensure_paged_len_exact(&self, n: usize) -> Result<(), VmoError> {
            self.ensure_paged_len(n)
        }
        pub fn prepare_growth(&self, first: usize, end: usize) -> Result<Option<PreparedGrowth>, VmoError> {
            vmo_paged::prepare_growth(first, end).map(Some)
        }
        pub fn publish_growth(&self, plan: PreparedGrowth) -> Result<(), VmoError> {
            vmo_paged::publish_growth(&self.0, plan)
        }
        pub fn write(&self, off: usize, src: &[u8]) -> Result<(), VmoError> {
            vmo_paged::write_frame_slice(&self.0.lock(), off, src)
        }
        pub fn shrink(&self, end: usize) {
            let old = self.size_bytes() / 4096;
            let keep = vmo_paged::shrink_dynamic_frames(&self.0, end);
            container::uncharge_extra_cgroup_pages(old - keep);
        }
    }
}

#[test]
fn pregrow_hidden_until_commit_rechecks_concurrent_truncate_and_pinned_tail() {
    let v = Vmo(sync::SpinLock::new(Vec::new()));
    ram_vmo::grow_ram_vmo_charged(&v, 8192, true).unwrap();
    v.write(0, &[0x77; 8192]).unwrap();
    let gate = Barrier::new(2);
    std::thread::scope(|s| {
        s.spawn(|| {
            let plan = ram_vmo::Pregrow::prepare(&v, 12288).unwrap().unwrap();
            gate.wait();
            gate.wait();
            let old = v.size_bytes();
            plan.commit(&v, 12288).unwrap();
            ram_vmo::zero_vmo_existing_tail(&v, 31, 12288, old).unwrap();
        });
        gate.wait();
        assert_eq!(v.size_bytes(), 8192);
        v.shrink(31);
        v.write(1, &[0x88]).unwrap();
        gate.wait();
    });
    assert_eq!(v.size_bytes(), 12288);
    assert_eq!(CHARGES.load(SeqCst), 3);
    let mut data = vec![0; 12288];
    vmo_paged::read_frame_slice(&v.0.lock(), 0, &mut data).unwrap();
    assert_eq!((data[0],data[1]), (0x77,0x88));
    assert!(data[31..].iter().all(|&x| x == 0));
    let shared = vmo_paged::clone_frame_range(&v.0.lock(), 1, 1).unwrap();
    v.shrink(31);
    assert_eq!(v.size_bytes(), 8192);
    shared[0].write_bytes(0, &[1]).unwrap();
    ram_vmo::zero_vmo_existing_tail(&v, 31, 8192, 8192).unwrap();
    shared[0].read_bytes(0, &mut data[..1]).unwrap();
    assert_eq!(data[0], 0);
    drop(shared);
    assert_eq!(ram_vmo::zero_vmo_range(&v, usize::MAX, 1), Err(-27));
    assert_eq!(ram_vmo::grow_ram_vmo_charged(&v, usize::MAX, true), Err(-27));
    assert_eq!(FREE.swap(4096, SeqCst), 65534);
    assert!(matches!(ram_vmo::Pregrow::prepare(&v, 12288), Err(-12)));
    assert_eq!(RECLAIMS.load(SeqCst), 2);
    assert_eq!(CHARGES.load(SeqCst), 2);
    FREE.store(65534, SeqCst);
    v.shrink(0);
    assert_eq!(FREE.load(SeqCst), 65536);
    assert_eq!(CHARGES.load(SeqCst), 0);
}
