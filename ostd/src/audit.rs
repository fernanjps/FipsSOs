#![forbid(unsafe_code)]
//! One-way notification of Ring 0 decisions. No strings or raw user addresses cross this API.
use crate::sync::SpinLock;

#[derive(Clone, Copy)]
pub enum Event {
    InvalidStack,
    SanitizedContext,
    UserNx,
    UserWrite,
    UserPageFault,
    RuleDrop,
    ClosedPort,
    AutoBan,
    RateDrop,
}

type Sink = fn(Event, i64);
static SINK: SpinLock<Option<Sink>> = SpinLock::new(None);

pub fn register(sink: Sink) {
    SINK.lock().get_or_insert(sink);
}

pub(crate) fn emit(event: Event, code: i64) {
    let sink = *SINK.lock();
    if let Some(record) = sink {
        record(event, code);
    }
}
