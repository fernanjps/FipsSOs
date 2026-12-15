#![forbid(unsafe_code)]

//! Track charged ranges on the backing object, including files unlinked while still open.
use alloc::vec::Vec;
use ostd::sync::SpinLock;

struct Charge {
    cid: u32,
    first: usize,
    end: usize,
    release: fn(u32, usize),
}

pub struct VmoQuota(SpinLock<Vec<Charge>>);

impl VmoQuota {
    pub fn new() -> Self {
        Self(SpinLock::new(Vec::new()))
    }

    pub fn record(&self, cid: u32, first: usize, end: usize, release: fn(u32, usize)) {
        if cid == 0 || first >= end { return; }
        let mut charges = self.0.lock();
        if let Some(last) = charges.last_mut().filter(|c| c.cid == cid && c.end == first) {
            last.end = end;
        } else {
            charges.push(Charge { cid, first, end, release });
        }
    }

    pub fn shrink(&self, pages: usize) {
        let mut charges = self.0.lock();
        while let Some(last) = charges.last_mut() {
            if last.end <= pages { break; }
            (last.release)(last.cid, last.end - pages.max(last.first));
            if pages > last.first {
                last.end = pages;
                break;
            }
            charges.pop();
        }
    }
}

impl Drop for VmoQuota {
    fn drop(&mut self) {
        self.shrink(0);
    }
}
