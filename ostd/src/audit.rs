#![forbid(unsafe_code)]
//! One-way notification of Ring 0 decisions and abnormal user process crashes.
//! No raw user addresses or kernel pointers cross this API.
#[cfg(not(test))]
use core::sync::atomic::{AtomicBool, Ordering};
use crate::sync::SpinLock;

#[derive(Clone, Copy)]
pub enum Event {
    InvalidStack,
    SanitizedContext,
    UserNx,
    UserWrite,
    UserPageFault,
    LiveRoBlock,
    RuleDrop,
    ClosedPort,
    AutoBan,
    RateDrop,
}

type Sink = fn(Event, i64);
static SINK: SpinLock<Option<Sink>> = SpinLock::new(None);

#[cfg(not(test))]
const CRASH_SLOTS: usize = 256;
#[cfg(not(test))]
const _: () = assert!(CRASH_SLOTS == crate::scheduler::MAX_PROCESS_SLOTS);

#[cfg(not(test))]
type CrashSink = fn(u64, u64, u8, i64, &'static str) -> bool;
#[cfg(not(test))]
static CRASH_SINK: SpinLock<Option<CrashSink>> = SpinLock::new(None);
#[cfg(not(test))]
static SLOT_CRASH_LOGGED: [AtomicBool; CRASH_SLOTS] =
    [const { AtomicBool::new(false) }; CRASH_SLOTS];

pub fn register(sink: Sink) {
    SINK.lock().get_or_insert(sink);
}

#[cfg(not(test))]
pub fn register_crash(sink: CrashSink) {
    CRASH_SINK.lock().get_or_insert(sink);
}

pub(crate) fn emit(event: Event, code: i64) {
    let sink = SINK.try_lock().and_then(|g| *g);
    if let Some(record) = sink {
        record(event, code);
    }
}

/// Clears the per-slot crash deduplication flag when a process slot is recycled.
#[cfg(not(test))]
#[inline]
pub(crate) fn clear_slot_crash_flag(slot: u64) {
    if let Some(flag) = SLOT_CRASH_LOGGED.get(slot as usize) {
        flag.store(false, Ordering::Release);
    }
}

/// Records an abnormal user process termination once per exiting slot without leaking raw pointers.
#[cfg(not(test))]
pub fn emit_slot_crash_once(slot: u64, pid: u64, sig: u8, code: i64, cause: &'static str) {
    let Some(record) = CRASH_SINK.try_lock().and_then(|g| *g) else { return; };
    let Some(flag) = SLOT_CRASH_LOGGED.get(slot as usize) else { return; };
    if !flag.swap(true, Ordering::AcqRel) && !record(slot, pid, sig, code, cause) {
        // A later exit notification may retry a missed exception.
        flag.store(false, Ordering::Release);
    }
}

#[cfg(test)]
#[test]
fn irq_during_sink_registration_skips_without_waiting() {
    let guard = SINK.lock();
    emit(Event::UserNx, 17);
    drop(guard);
    assert!(SINK.try_lock().is_some());
}
