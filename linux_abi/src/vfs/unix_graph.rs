#![forbid(unsafe_code)]

//! A queue owns the sockets it receives. A listener also owns its unaccepted children.
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

/// Adding receiver -> passed is safe iff no passed endpoint already reaches receiver.
pub fn check_transfer(
    receiver: u64,
    mut passed: Vec<u64>,
    edges: impl Iterator<Item = (u64, u64)>,
) -> Result<(), i64> {
    let mut graph = BTreeMap::<u64, Vec<u64>>::new();
    for (owner, held) in edges {
        graph.entry(owner).or_default().push(held);
    }
    let mut seen = BTreeSet::new();
    while let Some(id) = passed.pop() {
        if id == receiver { return Err(-22); }
        if seen.insert(id) {
            if let Some(children) = graph.remove(&id) {
                passed.extend(children);
            }
        }
    }
    Ok(())
}
