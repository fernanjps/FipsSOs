#![forbid(unsafe_code)]

//! Charged RAM/tmpfs `Vmo` growth and zero-extension helpers (`linux_abi::vfs::ram_vmo`).
//!
//! Ensures page-cache reclamation only runs when no IRQ-masking `SpinLock` is held and skips
//! redundant zeroing of freshly allocated `VmFrame`s (which `VmFrame::allocate()` already zeroes).

use kernel_objects::Vmo;

/// Triggers safe page-cache reclamation when called outside IRQ-masking spinlocks (`IF=1`).
#[inline]
pub(crate) fn reclaim_if_unlocked() {
    if ostd::sync::can_run_diagnostics() {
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
    let end = start.checked_add(len).ok_or(-27i64)?;
    if end > vmo.size_bytes() { return Err(-5); }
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
    if new_len > vmo.size_bytes() { return Err(-5); }
    let tail_end = new_len.min(old_cap);
    if tail_end > old_len {
        zero_vmo_range(vmo, old_len, tail_end - old_len)?;
    }
    Ok(())
}

/// Grows a RAM/tmpfs `Vmo` charging the REAL allocated capacity delta against container cgroup quota (`L12-29`).
pub(crate) fn grow_ram_vmo_charged(vmo: &Vmo, write_end: usize, is_ram: bool) -> Result<(), i64> {
    if write_end.checked_next_multiple_of(4096).is_none() { return Err(-27); }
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

/// Keep provisional quota and frames private until the VFS lock is reacquired.
/// Only GLOBAL_VFS -> VMO is allowed. Neither path takes VM_OPERATIONS.
pub(crate) struct Pregrow {
    plan: Option<kernel_objects::vmo::PreparedGrowth>,
    first: usize,
    charged: usize,
}

impl Drop for Pregrow {
    fn drop(&mut self) {
        crate::container::uncharge_extra_cgroup_pages(self.charged);
    }
}

impl Pregrow {
    pub(crate) fn prepare(vmo: &Vmo, end: usize) -> Result<Option<Self>, i64> {
        let first = vmo.size_bytes().div_ceil(4096);
        let charged = end.div_ceil(4096).saturating_sub(first);
        if charged == 0 { return Ok(None); }
        if end > kernel_objects::max_paged_vmo_bytes() { return Err(-12); }
        crate::container::charge_extra_cgroup_pages(charged)?;
        let mut guard = Self { plan: None, first, charged };
        guard.plan = vmo.prepare_growth(first, end).or_else(|_| {
            reclaim_if_unlocked();
            vmo.prepare_growth(first, end)
        }).map_err(|_| -12i64)?;
        Ok(guard.plan.is_some().then_some(guard))
    }

    pub(crate) fn commit(mut self, vmo: &Vmo, end: usize) -> Result<(), i64> {
        // Recheck the capacity under GLOBAL_VFS. On a racing write or
        // truncate, drop the stale plan and charge only the current delta.
        if vmo.size_bytes().div_ceil(4096) != self.first {
            drop(self);
            return grow_ram_vmo_charged(vmo, end, true);
        }
        vmo.publish_growth(self.plan.take().ok_or(-12i64)?).map_err(|_| -12i64)?;
        crate::container::record_vmo_charge(vmo, self.first);
        self.charged = 0;
        Ok(())
    }
}
