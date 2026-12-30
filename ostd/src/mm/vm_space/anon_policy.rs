#![forbid(unsafe_code)]
//! Fallible operations shared by the page fault handler and the VM regression tests.
use super::vma_policy::{UserVmRegion, VmaKind};
use super::wx_policy::{PTE_COW, PTE_PRESENT, PTE_PROT_NONE, PTE_USER, PTE_WRITABLE};

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Fault {
    Installed,
    Present,
    Cow,
    Denied,
}

/// Run only under the VMA and page locks. Never charge or allocate a
/// speculative loser, including when fork has already marked the page CoW.
pub(super) fn fault(
    region: UserVmRegion,
    write: bool,
    leaf: u64,
    charge: impl Fn(i64) -> bool,
    install: impl FnOnce(bool) -> Result<(), &'static str>,
) -> Result<Fault, &'static str> {
    if region.kind != VmaKind::AnonPrivate || !region.readable || region.executable
        || (write && !region.writable) || leaf & PTE_PROT_NONE != 0
    {
        return Ok(Fault::Denied);
    }
    if leaf & PTE_PRESENT != 0 {
        return Ok(if leaf & PTE_USER == 0 {
            Fault::Denied
        } else if !write || leaf & PTE_WRITABLE != 0 {
            Fault::Present
        } else if leaf & PTE_COW != 0 {
            Fault::Cow
        } else {
            Fault::Denied
        });
    }
    if !charge(1) {
        return Err("Limite de memoria del proceso");
    }
    if let Err(err) = install(region.writable) {
        charge(-1);
        return Err(err);
    }
    Ok(Fault::Installed)
}

/// Validate complete VMA coverage before collecting even the first PTE.
/// Mixed ranges leave all other backings and active executable pages intact.
pub(super) fn discard_ranges(
    regions: &[UserVmRegion], start: u64, end: u64,
    mut collect: impl FnMut(u64, u64) -> Result<(), i64>,
) -> Result<(), i64> {
    let first = regions.partition_point(|r| r.end_vaddr() <= start);
    let last = regions.partition_point(|r| r.start_vaddr < end);
    let mut cursor = start;
    for r in &regions[first..last] {
        if r.start_vaddr > cursor { return Err(-12); }
        cursor = r.end_vaddr();
    }
    if cursor < end { return Err(-12); }
    for r in &regions[first..last] {
        if r.kind == VmaKind::AnonPrivate && !r.executable && r.backing_id == 0 {
            collect(r.start_vaddr.max(start), r.end_vaddr().min(end))?;
        }
    }
    Ok(())
}

/// Detached references stay owned through the synchronous SMP barrier.
/// A timeout transfers ownership to quarantine, never to the allocator.
pub(super) fn retire<T>(
    frames: alloc::vec::Vec<T>,
    shootdown: impl FnOnce() -> bool,
    mut release: impl FnMut(T),
    mut quarantine: impl FnMut(T),
) -> bool {
    if frames.is_empty() { return true; }
    let acked = shootdown();
    for frame in frames {
        if acked { release(frame); } else { quarantine(frame); }
    }
    acked
}
