#![forbid(unsafe_code)]

//! Charged RAM/tmpfs `Vmo` growth and zero-extension helpers (`linux_abi::vfs::ram_vmo`).
//!
//! Ensures page-cache reclamation only runs when no IRQ-masking `SpinLock` is held and skips
//! redundant zeroing of freshly allocated `VmFrame`s (which `VmFrame::allocate()` already zeroes).

use kernel_objects::Vmo;

/// Triggers safe page-cache reclamation when called outside IRQ-masking spinlocks (`IF=1`).
#[inline]
pub(crate) fn reclaim_if_unlocked() {
    if ostd::sync::current_cpu_spinlock_depth() == 0 && ostd::sync::current_cpu_irq_depth() == 0 {
        super::page_cache::reclaim_private();
        super::page_cache::reclaim_orphans();
    }
}

/// Zeroes `[start, end)` inside `vmo` in bounded 4 KiB chunks.
pub(crate) fn zero_vmo_range(vmo: &Vmo, start: usize, len: usize) -> Result<(), i64> {
    if len == 0 {
        return Ok(());
    }
    let zeros = [0u8; 4096];
    let mut off = start;
    let end = start.saturating_add(len).min(vmo.size_bytes());
    while off < end {
        let take = (end - off).min(zeros.len());
        vmo.write(off, &zeros[..take]).map_err(|_| -5i64)?;
        off += take;
    }
    Ok(())
}

/// Zeroes only the pre-existing capacity tail `[old_len, new_len.min(old_cap))` when growing a
/// RAM/memfd VMO; bytes at or beyond `old_cap` live in newly allocated zeroed `VmFrame`s.
#[inline]
pub(crate) fn zero_vmo_existing_tail(
    vmo: &Vmo,
    old_len: usize,
    new_len: usize,
    old_cap: usize,
) -> Result<(), i64> {
    let tail_end = new_len.min(old_cap);
    if tail_end > old_len {
        zero_vmo_range(vmo, old_len, tail_end - old_len)?;
    }
    Ok(())
}

/// Grows a RAM/tmpfs `Vmo` charging the REAL allocated capacity delta against container cgroup quota (`L12-29`).
pub(crate) fn grow_ram_vmo_charged(vmo: &Vmo, write_end: usize, is_ram: bool) -> Result<(), i64> {
    if write_end <= vmo.size_bytes() {
        return Ok(());
    }
    if !is_ram {
        return vmo.ensure_paged_len(write_end).map_err(|_| -12i64);
    }
    let old_pages = vmo.size_bytes().div_ceil(4096);
    let planned_pages = vmo.planned_paged_len(write_end).div_ceil(4096);
    let exact_pages = write_end.div_ceil(4096);
    let planned_delta = planned_pages.saturating_sub(old_pages);
    let exact_delta = exact_pages.saturating_sub(old_pages);

    if planned_delta > 0 && crate::container::charge_extra_cgroup_pages(planned_delta).is_ok() {
        let mut ok = vmo.ensure_paged_len(write_end).is_ok();
        if !ok {
            reclaim_if_unlocked();
            ok = vmo.ensure_paged_len(write_end).is_ok();
        }
        if ok {
            crate::container::record_vmo_charge(vmo, old_pages);
            let actual_delta = vmo.size_bytes().div_ceil(4096).saturating_sub(old_pages);
            if planned_delta > actual_delta {
                crate::container::uncharge_extra_cgroup_pages(planned_delta - actual_delta);
            }
            return Ok(());
        }
        crate::container::uncharge_extra_cgroup_pages(planned_delta);
        crate::security_audit::record(crate::security_audit::Category::MemoryAbi, "OOM_LIMIT", -12);
        return Err(-12i64);
    }
    if exact_delta > 0 {
        crate::container::charge_extra_cgroup_pages(exact_delta)?;
    }
    if vmo.ensure_paged_len_exact(write_end).is_err() {
        reclaim_if_unlocked();
        if vmo.ensure_paged_len_exact(write_end).is_err() {
            if exact_delta > 0 {
                crate::container::uncharge_extra_cgroup_pages(exact_delta);
            }
            crate::security_audit::record(crate::security_audit::Category::MemoryAbi, "OOM_LIMIT", -12);
            return Err(-12i64);
        }
    }
    crate::container::record_vmo_charge(vmo, old_pages);
    Ok(())
}
