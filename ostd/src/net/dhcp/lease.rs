//! Pure RFC 2131 DHCPv4 lease phase (`T1` = 50% renewal, `T2` = 87.5% rebinding) calculation (`L0-27`).

/// RFC 2131 DHCPv4 lease lifecycle phase (`T1` = 50% renewal, `T2` = 87.5% rebinding).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeasePhase {
    Unbound,
    Bound,
    RenewingT1,
    RebindingT2,
    Expired,
}

/// Computes the RFC 2131 lease phase from `elapsed_secs` and `lease_secs` (`T1 = 50%`, `T2 = 87.5%`).
pub const fn lease_phase_for_elapsed(elapsed_secs: u64, lease_secs: u32) -> LeasePhase {
    if lease_secs == 0 {
        return LeasePhase::Unbound;
    }
    let lease = lease_secs as u64;
    let t1 = if lease / 2 == 0 { 1 } else { lease / 2 };
    let t2_raw = lease.saturating_mul(7) / 8;
    let t2 = if t2_raw < t1 { t1 } else { t2_raw };
    if elapsed_secs >= lease {
        LeasePhase::Expired
    } else if elapsed_secs >= t2 {
        LeasePhase::RebindingT2
    } else if elapsed_secs >= t1 {
        LeasePhase::RenewingT1
    } else {
        LeasePhase::Bound
    }
}
