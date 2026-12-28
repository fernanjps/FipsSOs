//! Read-only walks for frame accounting and VMA snapshots.

use super::{
    master_kernel_cr3, phys_to_virt, COW_PAGE_LOCK, PAGE_SIZE, PROCESS_VM_SPACES,
    PTE_ADDR_MASK, PTE_COW, PTE_PRESENT, PTE_PROT_NONE,
};
use crate::mm::vm_space::{frame_bitmap, service_pending_tlb_shootdown, VmSpaceToken};
use alloc::vec::Vec;

/// Counts live mapped 4 KiB pages (`PTE_PRESENT` or `PTE_PROT_NONE`) in the Lower-Half of `token`.
pub fn count_user_pages(token: VmSpaceToken) -> usize {
    walk_user_pages(token, |_| {})
}

/// Count shared fork pages once until a write actually breaks CoW. Keep the
/// frame numbers private to ostd and allocate scratch space outside page locks.
pub fn count_unique_user_pages(tokens: &[VmSpaceToken]) -> usize {
    // Even a single CR3 can alias a clean file page or a zero-filled tail.
    // Use one bit per physical frame for dense mappings. Keep the sorted
    // fallback for sparse high addresses (e.g. MMIO) so scratch memory never
    // exceeds the original one-word-per-mapping budget.
    let mut highest = 0;
    let upper: usize = tokens.iter().map(|&token| {
        walk_user_pages(token, |frame| highest = highest.max(frame))
    }).fold(0, usize::saturating_add);
    let words = highest as usize / PAGE_SIZE / 64 + 1;
    if words <= upper {
        let mut seen = Vec::<u64>::new();
        if seen.try_reserve_exact(words).is_ok() {
            seen.resize(words, 0);
            let mut duplicates = 0;
            let mut total = 0;
            for &token in tokens {
                total += walk_user_pages(token, |frame| {
                    if frame_bitmap::duplicate(&mut seen, frame / PAGE_SIZE as u64) {
                        duplicates += 1;
                    }
                });
            }
            return total - duplicates;
        }
    }
    let mut frames = alloc::vec::Vec::new();
    if frames.try_reserve_exact(upper).is_err() { return upper; }
    let mut total = 0;
    for &token in tokens {
        total += walk_user_pages(token, |frame| {
            if frames.len() < frames.capacity() { frames.push(frame); }
        });
    }
    let untracked = total - frames.len();
    frames.sort_unstable();
    frames.dedup();
    untracked + frames.len()
}

/// Number of distinct candidate frames already mapped by this cgroup.
/// The input is sorted and contains one frame per distinct file page.
pub fn resident_candidates(tokens: &[VmSpaceToken], candidates: &[u64]) -> usize {
    let mut seen = Vec::new();
    if seen.try_reserve_exact(candidates.len()).is_err() { return 0; }
    seen.resize(candidates.len(), false);
    for &token in tokens {
        walk_user_pages(token, |frame| {
            if let Ok(i) = candidates.binary_search(&frame) { seen[i] = true; }
        });
    }
    seen.into_iter().filter(|&hit| hit).count()
}

fn walk_user_pages(token: VmSpaceToken, mut visit: impl FnMut(u64)) -> usize {
    let pml4_phys = token.phys_addr();
    if pml4_phys == 0 || pml4_phys == master_kernel_cr3() {
        return 0;
    }

    // Snapshot active `(p4_i, p3_i)` 1 GiB chunks briefly so we never hold `PROCESS_VM_SPACES`
    // + `COW_PAGE_LOCK` (`IF=0`) continuously across an entire multi-hundred-MiB process.
    let mut chunks: Vec<(usize, usize)> = Vec::new();
    {
        let spaces = PROCESS_VM_SPACES.lock();
        if !spaces.iter().any(|space| token.matches(space)) {
            return 0;
        }
        let _pages = COW_PAGE_LOCK.lock();
        let pml4 = unsafe { &*(phys_to_virt(pml4_phys) as *const [u64; 512]) };
        for (p4_i, &pml4_e) in pml4[0..256].iter().enumerate() {
            if (pml4_e & PTE_PRESENT) == 0 {
                continue;
            }
            let pdpt_phys = pml4_e & PTE_ADDR_MASK;
            if pdpt_phys == 0 {
                continue;
            }
            let pdpt = unsafe { &*(phys_to_virt(pdpt_phys) as *const [u64; 512]) };
            for (p3_i, &pdpt_e) in pdpt.iter().enumerate() {
                if (pdpt_e & PTE_PRESENT) != 0 {
                    chunks.push((p4_i, p3_i));
                }
            }
        }
    }

    let mut pages = 0usize;
    for (p4_i, p3_i) in chunks {
        let spaces = PROCESS_VM_SPACES.lock();
        if !spaces.iter().any(|space| token.matches(space)) {
            return pages;
        }
        let _pages = COW_PAGE_LOCK.lock();
        let pml4 = unsafe { &*(phys_to_virt(pml4_phys) as *const [u64; 512]) };
        let pml4_e = pml4[p4_i];
        if (pml4_e & PTE_PRESENT) == 0 {
            continue;
        }
        let pdpt_phys = pml4_e & PTE_ADDR_MASK;
        if pdpt_phys == 0 {
            continue;
        }
        let pdpt = unsafe { &*(phys_to_virt(pdpt_phys) as *const [u64; 512]) };
        let pdpt_e = pdpt[p3_i];
        if (pdpt_e & PTE_PRESENT) == 0 {
            continue;
        }
        if (pdpt_e & (1 << 7)) != 0 {
            pages += 512 * 512;
            continue;
        }
        let pd_phys = pdpt_e & PTE_ADDR_MASK;
        if pd_phys == 0 {
            continue;
        }
        let pd = unsafe { &*(phys_to_virt(pd_phys) as *const [u64; 512]) };
        for &pd_e in pd.iter() {
            if (pd_e & PTE_PRESENT) == 0 {
                continue;
            }
            if (pd_e & (1 << 7)) != 0 {
                pages += 512;
                continue;
            }
            let pt_phys = pd_e & PTE_ADDR_MASK;
            if pt_phys == 0 {
                continue;
            }
            let pt = unsafe { &*(phys_to_virt(pt_phys) as *const [u64; 512]) };
            service_pending_tlb_shootdown();
            for &pt_e in pt.iter() {
                if (pt_e & (PTE_PRESENT | PTE_PROT_NONE)) != 0 {
                    pages += 1;
                    let frame = pt_e & PTE_ADDR_MASK;
                    if frame != 0 {
                        visit(frame);
                    }
                }
            }
        }
    }
    pages
}

/// Snapshots contiguous Lower-Half user virtual memory mappings `(start, end, read, write, exec)`
/// for `/proc/<pid>/maps` (capped at 2048 merged ranges for heavy dynamic binaries like libxul.so).
pub fn snapshot_user_vma_ranges(
    token: VmSpaceToken,
) -> alloc::vec::Vec<(u64, u64, bool, bool, bool)> {
    const MAX_RANGES: usize = 2048;
    const PTE_WRITABLE: u64 = 1 << 1;
    const PTE_NX: u64 = 1 << 63;
    let mut ranges: alloc::vec::Vec<(u64, u64, bool, bool, bool)> = alloc::vec::Vec::new();
    let spaces = PROCESS_VM_SPACES.lock();
    if !spaces.iter().any(|space| token.matches(space)) {
        return ranges;
    }
    let _pages = COW_PAGE_LOCK.lock();
    let pml4_phys = token.phys_addr();
    if pml4_phys == 0 || pml4_phys == master_kernel_cr3() {
        return ranges;
    }
    let pml4 = unsafe { &*(phys_to_virt(pml4_phys) as *const [u64; 512]) };
    for (p4_i, &pml4_e) in pml4[0..256].iter().enumerate() {
        if (pml4_e & PTE_PRESENT) == 0 {
            continue;
        }
        let pdpt_phys = pml4_e & PTE_ADDR_MASK;
        if pdpt_phys == 0 {
            continue;
        }
        let pdpt = unsafe { &*(phys_to_virt(pdpt_phys) as *const [u64; 512]) };
        for (p3_i, &pdpt_e) in pdpt.iter().enumerate() {
            if (pdpt_e & PTE_PRESENT) == 0 || (pdpt_e & (1 << 7)) != 0 {
                continue;
            }
            let pd_phys = pdpt_e & PTE_ADDR_MASK;
            if pd_phys == 0 {
                continue;
            }
            let pd = unsafe { &*(phys_to_virt(pd_phys) as *const [u64; 512]) };
            for (p2_i, &pd_e) in pd.iter().enumerate() {
                if (pd_e & PTE_PRESENT) == 0 || (pd_e & (1 << 7)) != 0 {
                    continue;
                }
                let pt_phys = pd_e & PTE_ADDR_MASK;
                if pt_phys == 0 {
                    continue;
                }
                let pt = unsafe { &*(phys_to_virt(pt_phys) as *const [u64; 512]) };
                for (p1_i, &pt_e) in pt.iter().enumerate() {
                    if (pt_e & (PTE_PRESENT | PTE_PROT_NONE)) == 0 {
                        continue;
                    }
                    let vaddr = ((p4_i as u64) << 39)
                        | ((p3_i as u64) << 30)
                        | ((p2_i as u64) << 21)
                        | ((p1_i as u64) << 12);
                    let prot_none = (pt_e & PTE_PROT_NONE) != 0 && (pt_e & PTE_PRESENT) == 0;
                    let r = !prot_none;
                    let w = !prot_none && ((pt_e & (PTE_WRITABLE | PTE_COW)) != 0);
                    let x = !prot_none && ((pt_e & PTE_NX) == 0);
                    let end = vaddr + 4096;
                    if let Some(last) = ranges.last_mut() {
                        if last.1 == vaddr && last.2 == r && last.3 == w && last.4 == x {
                            last.1 = end;
                            continue;
                        }
                    }
                    if ranges.len() >= MAX_RANGES {
                        return ranges;
                    }
                    ranges.push((vaddr, end, r, w, x));
                }
            }
        }
    }
    ranges
}
