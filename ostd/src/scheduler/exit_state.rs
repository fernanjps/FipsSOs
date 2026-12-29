//! Per-generation exit reservations. The scheduler serializes enqueue, claim
//! and allocation. Only the current cleaner can release its bits unlocked.
use super::slot_bits::{slot_word_and_bit, SlotBitset, SLOT_BITSET_WORDS};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

type Words = [AtomicU64; SLOT_BITSET_WORDS];

pub(super) struct Cleanup {
    reclaimed: Words,
    cleaning: Words,
}

impl Cleanup {
    pub const fn new() -> Self {
        Self {
            reclaimed: [const { AtomicU64::new(0) }; SLOT_BITSET_WORDS],
            cleaning: [const { AtomicU64::new(0) }; SLOT_BITSET_WORDS],
        }
    }

    pub fn queued(&self) -> bool {
        self.reclaimed.iter().any(|w| w.load(Ordering::Acquire) != 0)
    }

    pub fn enqueue(&self, slot: u64) {
        if let Some((word, bit)) = slot_word_and_bit(slot) {
            self.reclaimed[word].fetch_or(bit, Ordering::Release);
        }
    }

    pub fn reserved(&self, slot: u64) -> bool {
        slot_word_and_bit(slot).is_some_and(|(w, bit)| {
            (self.reclaimed[w].load(Ordering::Acquire)
                | self.cleaning[w].load(Ordering::Acquire)) & bit != 0
        })
    }

    pub fn pin(&self, slot: u64) -> bool {
        slot_word_and_bit(slot).is_some_and(|(w, bit)| {
            self.cleaning[w].fetch_or(bit, Ordering::AcqRel) & bit == 0
        })
    }

    pub fn unpin(&self, slot: u64) {
        if let Some((w, bit)) = slot_word_and_bit(slot) {
            self.cleaning[w].fetch_and(!bit, Ordering::Release);
        }
    }

    pub fn claim(&self, live_owners: impl Iterator<Item = u64>) -> SlotBitset {
        let mut claim = core::array::from_fn(|w| self.reclaimed[w].load(Ordering::Acquire)
            & !self.cleaning[w].load(Ordering::Acquire));
        for owner in live_owners {
            if let Some((w, bit)) = slot_word_and_bit(owner) {
                claim[w] &= !bit;
            }
        }
        for (w, &bits) in claim.iter().enumerate() {
            if bits != 0 {
                self.cleaning[w].fetch_or(bits, Ordering::AcqRel);
                self.reclaimed[w].fetch_and(!bits, Ordering::AcqRel);
            }
        }
        claim
    }

    pub fn finish(&self, claim: SlotBitset) {
        for (word, bits) in self.cleaning.iter().zip(claim) {
            if bits != 0 {
                word.fetch_and(!bits, Ordering::Release);
            }
        }
    }
}

/// The Release store of the synthetic SIGKILL must publish the victim marker too.
pub(super) fn publish_victim(flag: &AtomicBool, publish_kill: impl FnOnce()) {
    flag.store(true, Ordering::Release);
    publish_kill();
}

pub(super) fn can_exec(victim: bool, fatal: u8, status: Option<i32>) -> bool {
    !victim && fatal == 0 && status.is_none()
}

/// All members observe the same cause, including a leader that exited first.
pub(super) fn group_status(previous: Option<i32>, requested: i32) -> i32 {
    previous.unwrap_or(requested)
}

pub(super) fn last_vm_user(root: u64, registered: u64, mut peers: impl Iterator<Item = u64>) -> bool {
    root != 0 && root == registered && !peers.any(|peer| peer == root)
}
