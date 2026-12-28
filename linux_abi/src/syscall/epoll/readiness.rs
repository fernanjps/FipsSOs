#![forbid(unsafe_code)]

//! Readiness & `EPOLLET` epoch probing for `poll`, `select`, and `epoll` bound strictly to
//! per-process FDs and open file description IDs (`L12-01`, `L12-28`).

use alloc::sync::Weak;
use alloc::vec::Vec;

use crate::vfs::eventfd::EventFd;
use crate::vfs::get_process_node;
use crate::vfs::inotify::InotifyFd;
use crate::vfs::input_dev::InputFile;
use crate::vfs::pipe::PIPE_CAPACITY;
use crate::vfs::signalfd::SignalFd;
use crate::vfs::timerfd::TimerFd;

use super::{EPOLL_INSTANCES, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum WatchSource {
    Descriptor,
    Socket(u64),
    EventFd(usize),
    TimerFd(usize),
    SignalFd(usize),
    Inotify(usize),
    Input(usize),
}

#[derive(Clone)]
pub(super) enum WatchFile {
    EventFd(Weak<EventFd>),
    TimerFd(Weak<TimerFd>),
    SignalFd(Weak<SignalFd>),
    Inotify(Weak<InotifyFd>),
    Input(Weak<InputFile>),
}

impl WatchFile {
    pub(super) fn is_open(&self) -> bool {
        match self {
            Self::EventFd(file) => file.strong_count() != 0,
            Self::TimerFd(file) => file.strong_count() != 0,
            Self::SignalFd(file) => file.strong_count() != 0,
            Self::Inotify(file) => file.strong_count() != 0,
            Self::Input(file) => file.strong_count() != 0,
        }
    }

    pub(super) fn readiness(&self, slot: u64) -> Option<(u32, [u64; 2])> {
        match self {
            Self::EventFd(file) => Some(file.upgrade()?.readiness()),
            Self::TimerFd(file) => Some(file.upgrade()?.readiness()),
            Self::SignalFd(file) => Some(file.upgrade()?.readiness(slot)),
            Self::Inotify(file) => Some(file.upgrade()?.readiness()),
            Self::Input(file) => Some(file.upgrade()?.readiness()),
        }
    }

    pub(super) fn next_timer_deadline_ns(&self) -> Option<u64> {
        match self {
            Self::TimerFd(file) => file.upgrade()?.next_deadline_mono_ns(),
            _ => None,
        }
    }
}

/// Epoll watch key combining the virtual FD, the open file description ID, and backend source.
pub(super) type WatchKey = (i32, u64, WatchSource);

pub(super) fn active_epoll_id(slot: u64, epfd: u64) -> Option<u64> {
    get_process_node(slot, epfd).and_then(|n| n.epoll_id)
}

pub(super) fn fd_exists(slot: u64, fd: i32) -> bool {
    if fd < 0 {
        return false;
    }
    get_process_node(slot, fd as u64).is_some()
}

/// Polls `(POLL_MASK, [rx_epoch, tx_epoch])` for `fd`, verifying `expected_desc_id` when given.
/// Returns `None` when `expected_desc_id` no longer matches any open descriptor.
pub(super) fn poll_fd_checked(
    slot: u64,
    fd: i32,
    expected_desc_id: Option<u64>,
    depth: u8,
) -> Option<(u32, [u64; 2])> {
    if fd < 0 {
        return Some((0, [0, 0]));
    }
    let current = get_process_node(slot, fd as u64);
    let node = if let Some(id) = expected_desc_id {
        current.filter(|n| n.open_desc_id() == id).or_else(|| {
            crate::vfs::PROCESS_FD_MAP
                .lock()
                .values()
                .flat_map(|table| table.values())
                .find(|n| n.open_desc_id() == id)
                .cloned()
        })?
    } else if let Some(node) = current {
        node
    } else {
        return Some((POLLNVAL, [0, 0]));
    };

    if let Some(sid) = node.socket_id {
        return Some(ostd::net::socket_poll_readiness_cached(sid));
    }
    if let Some(ep) = node.pty {
        return Some(crate::vfs::pty::poll_readiness(ep));
    }
    if let Some(event) = &node.eventfd {
        return Some(event.readiness());
    }
    if let Some(timer) = &node.timerfd {
        return Some(timer.readiness());
    }
    if let Some(sigfd) = &node.signalfd {
        return Some(sigfd.readiness(slot));
    }
    if let Some(inotify) = &node.inotify {
        return Some(inotify.readiness());
    }
    if let Some(input) = &node.input_file {
        ostd::arch::x86_64::input_events::poll_hardware();
        return Some(input.readiness());
    }
    if let Some(ref pipe) = node.pipe {
        let p = pipe.lock();
        let mut ev = 0u32;
        if node.is_pipe_write {
            if p.readers_count == 0 {
                ev |= POLLERR;
            } else if p.count < PIPE_CAPACITY {
                ev |= POLLOUT;
            }
        } else {
            if p.count > 0 {
                ev |= POLLIN;
            }
            if p.writers_count == 0 {
                ev |= POLLHUP;
            }
        }
        return Some((ev, p.epochs()));
    }
    if let Some(uid) = node.unix_sock_id {
        return Some(crate::vfs::unix_sock::poll_readiness(uid));
    }
    if let Some(eid) = node.epoll_id {
        if depth >= 1 {
            return Some((0, [0, 0]));
        }
        let watched: Vec<_> = EPOLL_INSTANCES
            .lock()
            .get(&eid)
            .map(|inst| {
                inst.entries
                    .iter()
                    .filter(|(_, entry)| entry.armed)
                    .map(|(&key, entry)| {
                        (
                            key,
                            (entry.events & 0x0FFF_FFFF) | POLLERR | POLLHUP,
                            entry.file.clone(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        for ((wfd, desc_id, source), mask, file) in watched {
            if matches!(source, WatchSource::Input(_)) {
                ostd::arch::x86_64::input_events::poll_hardware();
            }
            let ready = match source {
                WatchSource::Descriptor => {
                    poll_fd_checked(slot, wfd, Some(desc_id), depth + 1).map_or(0, |(m, _)| m)
                }
                WatchSource::Socket(sid) => ostd::net::socket_poll_events_cached(sid),
                WatchSource::EventFd(_)
                | WatchSource::TimerFd(_)
                | WatchSource::SignalFd(_)
                | WatchSource::Inotify(_)
                | WatchSource::Input(_) => {
                    file.and_then(|file| file.readiness(slot)).map_or(0, |(mask, _)| mask)
                }
            };
            if ready & mask != 0 {
                return Some((POLLIN, [0, 0]));
            }
        }
        return Some((0, [0, 0]));
    }
    if node.is_device && node.path == "stdin" {
        let ev = if ostd::arch::x86_64::keyboard::has_pending_key() {
            POLLIN
        } else {
            0
        };
        return Some((ev, [0, 0]));
    }
    if node.is_device && (node.path == "stdout" || node.path == "stderr") {
        return Some((POLLOUT, [0, 0]));
    }
    Some((POLLIN | POLLOUT, [0, 0]))
}

pub(super) fn poll_fd_inner(slot: u64, fd: i32, depth: u8) -> u32 {
    poll_fd_checked(slot, fd, None, depth).map_or(POLLNVAL, |(mask, _)| mask)
}
