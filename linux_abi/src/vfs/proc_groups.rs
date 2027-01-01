#![forbid(unsafe_code)]

//! Derive process rows from one scheduler snapshot, independent of slot order.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use ostd::scheduler::{ProcessSlotDescriptor as Slot, TaskSlotState as State};

pub(super) fn leader_key(s: &Slot) -> (bool, u64) {
    (s.is_thread, s.slot)
}

fn rank(state: State) -> u8 {
    match state {
        State::Exited | State::Free => 0,
        State::Zombie => 1,
        State::Blocked => 2,
        State::Starting | State::Ready | State::Running => 3,
    }
}

pub(super) fn labels(state: State) -> (&'static str, char) {
    match rank(state) {
        0 => ("X (dead)", 'X'),
        1 => ("Z (zombie)", 'Z'),
        2 => ("S (sleeping)", 'S'),
        _ => ("R (running)", 'R'),
    }
}

/// For /task/<tid> only the state is per-thread. Threads always counts the group.
pub(super) fn summary(slots: &[Slot], pid: u64, task: Option<u64>) -> (State, usize) {
    let mut state = State::Exited;
    let mut live = 0;
    for s in slots.iter().filter(|s| s.pid == pid) {
        live += usize::from(rank(s.state) >= 2);
        if task.map_or(rank(s.state) > rank(state), |slot| s.slot == slot) {
            state = s.state;
        }
    }
    (state, live.max(1))
}

pub(super) fn groups(slots: &mut [Slot]) -> impl Iterator<Item = &[Slot]> {
    slots.sort_unstable_by_key(|s| (s.pid, leader_key(s)));
    slots.chunk_by(|a, b| a.pid == b.pid).filter(|g| g[0].pid != 0)
}

/// Legacy LIST_PROCESSES takes one 4 KiB buffer. Emit whole rows and a single NUL.
pub(super) fn ioctl_table(slots: &mut [Slot], bg: Option<u64>) -> Vec<u8> {
    let mut text = String::from("   PID   PPID STAT  COMMAND\n");
    let mut background = bg.filter(|&pid| pid != 0 && !slots.iter().any(|s| s.pid == pid));
    for group in groups(slots) {
        let s = &group[0];
        let (_, state) = labels(summary(group, s.pid, None).0);
        let start = text.len();
        let _ = writeln!(text, "{:>6} {:>6} {:<5} {}", s.pid, s.ppid, state, s.name_str());
        if text.len() >= 4096 {
            text.truncate(start);
            background = None;
            break;
        }
    }
    if let Some(pid) = background {
        let start = text.len();
        let _ = writeln!(text, "{pid:>6} {:>6} S     fipsos_httpd", 0);
        if text.len() >= 4096 { text.truncate(start); }
    }
    text.push('\0');
    text.into_bytes()
}
