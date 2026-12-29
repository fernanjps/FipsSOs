#![forbid(unsafe_code)]

//! Validate the snapshot under the instance lock after an unlocked readiness probe.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Action { Ignore, Remove, Apply }

pub(super) fn validate(snapshot: u64, current: u64, armed: bool, present: bool) -> Action {
    if snapshot != current || !armed {
        Action::Ignore
    } else if present {
        Action::Apply
    } else {
        Action::Remove
    }
}
