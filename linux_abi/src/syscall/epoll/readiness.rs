#![forbid(unsafe_code)]

//! Readiness probing for `poll`, `select`, and `epoll` bound strictly to per-process FDs
//! and open file description IDs (preventing monitoring of recycled FDs, `L12-01`).

use alloc::sync::Weak;
use alloc::vec::Vec;

use crate::vfs::eventfd::EventFd;
use crate::vfs::input_dev::InputFile;
use crate::vfs::get_process_node;

use super::{EPOLL_INSTANCES, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum WatchSource {
    Descriptor,
    Socket(u64),
    EventFd(usize),
    Input(usize),
}

#[derive(Clone)]
pub(super) enum WatchFile {
    EventFd(Weak<EventFd>),
    Input(Weak<InputFile>),
}

impl WatchFile {
    pub(super) fn is_open(&self) -> bool {
        match self {
            Self::EventFd(file) => file.strong_count() != 0,
            Self::Input(file) => file.strong_count() != 0,
        }
    }

    pub(super) fn readiness(&self) -> Option<(u32, [u64; 2])> {
        match self {
            Self::EventFd(file) => Some(file.upgrade()?.readiness()),
            Self::Input(file) => Some(file.upgrade()?.readiness()),
        }
    }
}

/// Epoll watch key combining the virtual FD, the open file description ID, and backend source
/// so closing and recycling an FD never aliases a previous watch.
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

/// Polls readiness for `fd` in `slot`, optionally verifying that it still refers to `expected_desc_id`.
/// Returns `None` when `expected_desc_id` no longer matches (closed/recycled FD).
pub(super) fn poll_fd_checked(
    slot: u64,
    fd: i32,
    expected_desc_id: Option<u64>,
    depth: u8,
) -> Option<u32> {
    if fd < 0 {
        return Some(0);
    }
    let current = get_process_node(slot, fd as u64);
    let node = if let Some(id) = expected_desc_id {
        // A watch survives close of the registered number while dup/fork still
        // owns this description. Never poll the replacement at a recycled fd.
        current.filter(|n| n.open_desc_id() == id).or_else(|| {
            crate::vfs::PROCESS_FD_MAP.lock().values()
                .flat_map(|table| table.values())
                .find(|n| n.open_desc_id() == id).cloned()
        })?
    } else if let Some(node) = current {
        node
    } else {
        return Some(POLLNVAL);
    };

    if let Some(sid) = node.socket_id {
        return Some(ostd::net::socket_poll_events(sid));
    }
    if let Some(ep) = node.pty {
        return Some(crate::vfs::pty::poll_mask(ep));
    }
    if let Some(event) = &node.eventfd {
        return Some(event.readiness().0);
    }
    if let Some(input) = &node.input_file {
        ostd::arch::x86_64::input_events::poll_hardware();
        return Some(input.readiness().0);
    }
    if let Some(ref pipe) = node.pipe {
        let p = pipe.lock();
        let mut ev = 0u32;
        if node.is_pipe_write {
            if p.readers_count == 0 {
                ev |= POLLERR;
            } else if p.count < 4096 {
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
        return Some(ev);
    }
    if let Some(uid) = node.unix_sock_id {
        return Some(crate::vfs::unix_sock::poll_mask(uid));
    }
    if let Some(eid) = node.epoll_id {
        if depth >= 1 {
            return Some(0);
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
                    poll_fd_checked(slot, wfd, Some(desc_id), depth + 1).unwrap_or(0)
                }
                WatchSource::Socket(sid) => ostd::net::socket_poll_events(sid),
                WatchSource::EventFd(_) | WatchSource::Input(_) => {
                    file.and_then(|file| file.readiness()).map_or(0, |(mask, _)| mask)
                }
            };
            if ready & mask != 0 {
                return Some(POLLIN);
            }
        }
        return Some(0);
    }
    if node.is_device && node.path == "stdin" {
        return Some(if ostd::arch::x86_64::keyboard::has_pending_key() {
            POLLIN
        } else {
            0
        });
    }
    if node.is_device && (node.path == "stdout" || node.path == "stderr") {
        return Some(POLLOUT);
    }
    Some(POLLIN | POLLOUT)
}

pub(super) fn poll_fd_inner(slot: u64, fd: i32, depth: u8) -> u32 {
    poll_fd_checked(slot, fd, None, depth).unwrap_or(POLLNVAL)
}
