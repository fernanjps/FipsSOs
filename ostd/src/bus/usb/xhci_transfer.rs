//! State transitions that do not access controller memory.

/// Short packets report the untransferred bytes once, on the Data Stage.
pub fn short_data(actual: &mut Option<usize>, requested: usize, residual: usize) -> bool {
    if actual.is_some() { return false; }
    *actual = requested.checked_sub(residual);
    actual.is_some()
}

#[derive(Default)]
pub struct BulkProgress {
    stalls: [u8; 2],
    tx_deadline: Option<u64>,
}

impl BulkProgress {
    pub fn arm_tx(&mut self, deadline: u64) { self.tx_deadline = Some(deadline); }

    // An idle Bulk IN is allowed to NAK indefinitely.
    pub fn expired(&self, now: u64) -> bool {
        self.tx_deadline.is_some_and(|end| now >= end)
    }

    /// Called only for the matching TRB. Count consecutive STALLs per direction.
    pub fn complete(&mut self, rx: bool, stalled: bool) -> bool {
        if !rx { self.tx_deadline = None; }
        let count = &mut self.stalls[usize::from(rx)];
        *count = if stalled { count.saturating_add(1) } else { 0 };
        *count <= 3
    }
}
