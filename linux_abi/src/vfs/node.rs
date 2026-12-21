#![forbid(unsafe_code)]

use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_objects::HandleId;
use ostd::sync::SpinLock;
use super::pty::PtyEndpoint;
use super::{KernelPipe, FD_STDIN};

static NEXT_OPEN_DESC_ID: AtomicU64 = AtomicU64::new(1);

#[inline]
fn next_desc_id() -> u64 {
    NEXT_OPEN_DESC_ID.fetch_add(1, Ordering::Relaxed)
}

/// Metadata for a virtual device node, file, directory, or pipe backed by a Vmo or kernel circular pipe.
#[derive(Clone)]
pub struct VfsDeviceNode {
    pub fd: u64,
    desc_id: u64,
    pub(super) fat_generation: Option<Arc<AtomicU64>>,
    pub fat32_vol: Option<u32>,
    pub fat32_cluster: Option<Arc<core::sync::atomic::AtomicU32>>,
    pub path: String,
    pub ram_ino: Option<u64>,
    pub handle: HandleId,
    pub file_size: usize,
    pub is_device: bool,
    cursor: Arc<core::sync::atomic::AtomicUsize>,
    status: Arc<core::sync::atomic::AtomicU64>,
    pub flags: u64,
    pub is_dir: bool,
    pub dirty: bool,
    pub memfd: Option<Arc<super::memfd::MemFd>>,
    pub eventfd: Option<Arc<super::eventfd::EventFd>>,
    pub timerfd: Option<Arc<super::timerfd::TimerFd>>,
    pub signalfd: Option<Arc<super::signalfd::SignalFd>>,
    pub inotify: Option<Arc<super::inotify::InotifyFd>>,
    pub dsp_session: Option<Arc<super::audio_dev::DspSession>>,
    pub input_file: Option<Arc<super::input_dev::InputFile>>,
    pub ext2_inode: Option<Arc<crate::ext2::OpenInode>>,
    pub pipe: Option<Arc<SpinLock<KernelPipe>>>,
    pub is_pipe_write: bool,
    pub socket_id: Option<u64>,
    pub netns: u64,
    pub epoll_id: Option<u64>,
    pub perf_id: Option<u64>,
    pub unix_sock_id: Option<u64>,
    pub pty: Option<PtyEndpoint>,
    pub dir_snapshot: Option<Arc<SpinLock<Option<alloc::vec::Vec<super::DirEntryInfo>>>>>,
}

impl core::fmt::Debug for VfsDeviceNode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VfsDeviceNode")
            .field("fd", &self.fd)
            .field("path", &self.path)
            .field("handle", &self.handle)
            .field("file_size", &self.file_size)
            .field("is_device", &self.is_device)
            .field("offset", &self.position())
            .field("flags", &self.flags)
            .field("is_dir", &self.is_dir)
            .field("is_pipe_write", &self.is_pipe_write)
            .field("socket_id", &self.socket_id)
            .field("epoll_id", &self.epoll_id)
            .field("perf_id", &self.perf_id)
            .field("unix_sock_id", &self.unix_sock_id)
            .field("pty", &self.pty)
            .finish()
    }
}

impl VfsDeviceNode {
    /// Socket descriptors can cross namespace boundaries via fork and SCM_RIGHTS.
    pub fn check_socket_namespace(&self) -> Result<(), i64> {
        if self.socket_id.is_some()
            && self.netns != crate::seccomp::ns::net_namespace(ostd::scheduler::active_slot())
        {
            return Err(-101);
        }
        Ok(())
    }

    pub(super) fn matches_fat_generation(&self, generation: u64) -> bool {
        self.fat_generation.as_ref().is_none_or(|g| g.load(Ordering::Acquire) == generation)
    }

    pub(super) fn stale_fat_path(&self) -> bool {
        self.fat_generation.is_some() && super::page_cache::fat_path_generation(&self.path)
            .is_none_or(|g| !self.matches_fat_generation(g))
    }

    pub fn position(&self) -> usize { self.cursor.load(Ordering::Relaxed) }
    pub fn seek_to(&self, offset: usize) { self.cursor.store(offset, Ordering::Relaxed); }
    pub fn advance(&self, bytes: usize) { self.cursor.fetch_add(bytes, Ordering::Relaxed); }
    pub fn reset_dir_snapshot(&self) {
        if let Some(ref snap) = self.dir_snapshot {
            *snap.lock() = None;
        }
    }

    // pread/pwrite operate on a private cursor and never modify the shared file description.
    pub fn positional_io(&mut self, offset: usize) {
        self.cursor = Arc::new(core::sync::atomic::AtomicUsize::new(offset));
        self.flags = self.status_flags() & !0x400;
        self.status = Arc::new(core::sync::atomic::AtomicU64::new(u64::MAX));
    }

    pub fn status_flags(&self) -> u64 {
        let flags = self.flags & !(0x80000 | 0x40 | 0x80 | 0x200);
        let mutable = self.status.load(Ordering::Relaxed);
        if mutable == u64::MAX { flags } else { (flags & !0xc00) | mutable }
    }

    pub fn set_status_flags(&self, flags: u64) {
        self.status.store(flags & 0xc00, Ordering::Relaxed);
    }

    pub fn set_nonblocking(&self, enabled: bool) {
        const O_NONBLOCK: u64 = 0x800;
        let mut status = self.status.load(Ordering::Relaxed);
        loop {
            let flags = if status == u64::MAX { self.flags & 0xc00 } else { status };
            let next = (flags & !O_NONBLOCK) | if enabled { O_NONBLOCK } else { 0 };
            match self.status.compare_exchange_weak(status, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return,
                Err(observed) => status = observed,
            }
        }
    }

    pub(super) fn description_id(&self) -> usize {
        Arc::as_ptr(&self.cursor) as usize
    }

    /// Monotonic 64-bit open file description ID shared across `dup`/`dup2`/`fork`,
    /// immune to allocator address reuse when FD numbers are recycled (`L12-01`).
    #[inline]
    pub fn open_desc_id(&self) -> u64 {
        self.desc_id
    }

    pub fn same_description(&self, other: &Self) -> bool {
        self.desc_id == other.desc_id && Arc::ptr_eq(&self.cursor, &other.cursor)
    }

    pub fn new_vmo(
        fd: u64,
        path: String,
        handle: HandleId,
        file_size: usize,
        is_device: bool,
    ) -> Self {
        Self {
            fd,
            desc_id: next_desc_id(),
            fat_generation: None,
            fat32_vol: None,
            fat32_cluster: None,
            path,
            handle,
            file_size,
            is_device,
            cursor: Arc::default(),
            status: Arc::new(core::sync::atomic::AtomicU64::new(u64::MAX)),
            flags: 0,
            is_dir: false,
            dirty: false,
            memfd: None,
            eventfd: None,
            timerfd: None,
            signalfd: None,
            inotify: None,
            dsp_session: None,
            input_file: None,
            ext2_inode: None,
            pipe: None,
            is_pipe_write: false,
            socket_id: None,
            netns: 0,
            epoll_id: None,
            perf_id: None,
            unix_sock_id: None,
            pty: None,
            ram_ino: None,
            dir_snapshot: None,
        }
    }

    pub fn new_dir(fd: u64, path: String) -> Self {
        Self {
            fd,
            desc_id: next_desc_id(),
            fat_generation: None,
            fat32_vol: None,
            fat32_cluster: None,
            path,
            handle: HandleId::null(),
            file_size: 0,
            is_device: false,
            cursor: Arc::default(),
            status: Arc::new(core::sync::atomic::AtomicU64::new(u64::MAX)),
            flags: 0,
            is_dir: true,
            dirty: false,
            memfd: None,
            eventfd: None,
            timerfd: None,
            signalfd: None,
            inotify: None,
            dsp_session: None,
            input_file: None,
            ext2_inode: None,
            pipe: None,
            is_pipe_write: false,
            socket_id: None,
            netns: 0,
            epoll_id: None,
            perf_id: None,
            unix_sock_id: None,
            pty: None,
            ram_ino: None,
            dir_snapshot: Some(Arc::new(SpinLock::new(None))),
        }
    }

    pub fn new_socket(fd: u64, socket_id: u64) -> Self {
        Self {
            fd,
            desc_id: next_desc_id(),
            fat_generation: None,
            fat32_vol: None,
            fat32_cluster: None,
            path: alloc::format!("socket:[{}]", socket_id),
            handle: HandleId::null(),
            file_size: 0,
            is_device: false,
            cursor: Arc::default(),
            status: Arc::new(core::sync::atomic::AtomicU64::new(u64::MAX)),
            flags: 2, // O_RDWR so sendfile() and POSIX checks treat sockets as readable+writable
            is_dir: false,
            dirty: false,
            memfd: None,
            eventfd: None,
            timerfd: None,
            signalfd: None,
            inotify: None,
            dsp_session: None,
            input_file: None,
            ext2_inode: None,
            pipe: None,
            is_pipe_write: false,
            socket_id: Some(socket_id),
            netns: crate::seccomp::ns::net_namespace(ostd::scheduler::active_slot()),
            epoll_id: None,
            perf_id: None,
            unix_sock_id: None,
            pty: None,
            ram_ino: None,
            dir_snapshot: None,
        }
    }

    pub fn new_epoll(fd: u64, epoll_id: u64) -> Self {
        Self {
            fd,
            desc_id: next_desc_id(),
            fat_generation: None,
            fat32_vol: None,
            fat32_cluster: None,
            path: alloc::format!("anon_inode:[eventpoll:{}]", epoll_id),
            handle: HandleId::null(),
            file_size: 0,
            is_device: false,
            cursor: Arc::default(),
            status: Arc::new(core::sync::atomic::AtomicU64::new(u64::MAX)),
            flags: 0,
            is_dir: false,
            dirty: false,
            memfd: None,
            eventfd: None,
            timerfd: None,
            signalfd: None,
            inotify: None,
            dsp_session: None,
            input_file: None,
            ext2_inode: None,
            pipe: None,
            is_pipe_write: false,
            socket_id: None,
            netns: 0,
            epoll_id: Some(epoll_id),
            perf_id: None,
            unix_sock_id: None,
            pty: None,
            ram_ino: None,
            dir_snapshot: None,
        }
    }

    pub fn new_perf(fd: u64, perf_id: u64) -> Self {
        Self {
            fd,
            desc_id: next_desc_id(),
            fat_generation: None,
            fat32_vol: None,
            fat32_cluster: None,
            path: alloc::format!("anon_inode:[perf_event:{}]", perf_id),
            handle: HandleId::null(),
            file_size: 0,
            is_device: false,
            cursor: Arc::default(),
            status: Arc::new(core::sync::atomic::AtomicU64::new(u64::MAX)),
            flags: 0,
            is_dir: false,
            dirty: false,
            memfd: None,
            eventfd: None,
            timerfd: None,
            signalfd: None,
            inotify: None,
            dsp_session: None,
            input_file: None,
            ext2_inode: None,
            pipe: None,
            is_pipe_write: false,
            socket_id: None,
            netns: 0,
            epoll_id: None,
            perf_id: Some(perf_id),
            unix_sock_id: None,
            pty: None,
            ram_ino: None,
            dir_snapshot: None,
        }
    }

    pub fn new_unix_socket(fd: u64, unix_sock_id: u64, flags: u64) -> Self {
        Self {
            fd,
            desc_id: next_desc_id(),
            fat_generation: None,
            fat32_vol: None,
            fat32_cluster: None,
            path: alloc::format!("unix:[{}]", unix_sock_id),
            handle: HandleId::null(),
            file_size: 0,
            is_device: false,
            cursor: Arc::default(),
            status: Arc::new(core::sync::atomic::AtomicU64::new(u64::MAX)),
            flags: (flags & (0x800 | 0x80000)) | 2, // O_RDWR | optional O_NONBLOCK/O_CLOEXEC
            is_dir: false,
            dirty: false,
            memfd: None,
            eventfd: None,
            timerfd: None,
            signalfd: None,
            inotify: None,
            dsp_session: None,
            input_file: None,
            ext2_inode: None,
            pipe: None,
            is_pipe_write: false,
            socket_id: None,
            netns: 0,
            epoll_id: None,
            perf_id: None,
            unix_sock_id: Some(unix_sock_id),
            pty: None,
            ram_ino: None,
            dir_snapshot: None,
        }
    }

    pub fn new_pty(fd: u64, path: String, pty: PtyEndpoint, flags: u64) -> Self {
        Self {
            fd,
            desc_id: next_desc_id(),
            fat_generation: None,
            fat32_vol: None,
            fat32_cluster: None,
            path,
            handle: HandleId::null(),
            file_size: 0,
            is_device: true,
            cursor: Arc::default(),
            status: Arc::new(core::sync::atomic::AtomicU64::new(u64::MAX)),
            flags,
            is_dir: false,
            dirty: false,
            memfd: None,
            eventfd: None,
            timerfd: None,
            signalfd: None,
            inotify: None,
            dsp_session: None,
            input_file: None,
            ext2_inode: None,
            pipe: None,
            is_pipe_write: false,
            socket_id: None,
            netns: 0,
            epoll_id: None,
            perf_id: None,
            unix_sock_id: None,
            pty: Some(pty),
            ram_ino: None,
            dir_snapshot: None,
        }
    }

    pub fn new_console(fd: u64, name: &str) -> Self {
        Self {
            fd,
            desc_id: next_desc_id(),
            fat_generation: None,
            fat32_vol: None,
            fat32_cluster: None,
            path: String::from(name),
            handle: HandleId::null(),
            file_size: 0,
            is_device: true,
            cursor: Arc::default(),
            status: Arc::new(core::sync::atomic::AtomicU64::new(u64::MAX)),
            flags: 0,
            is_dir: false,
            dirty: false,
            memfd: None,
            eventfd: None,
            timerfd: None,
            signalfd: None,
            inotify: None,
            dsp_session: None,
            input_file: None,
            ext2_inode: None,
            pipe: None,
            is_pipe_write: fd != FD_STDIN,
            socket_id: None,
            netns: 0,
            epoll_id: None,
            perf_id: None,
            unix_sock_id: None,
            pty: None,
            ram_ino: None,
            dir_snapshot: None,
        }
    }

    pub fn new_pipe(fd: u64, pipe: Arc<SpinLock<KernelPipe>>, is_pipe_write: bool) -> Self {
        Self {
            fd,
            desc_id: next_desc_id(),
            fat_generation: None,
            fat32_vol: None,
            fat32_cluster: None,
            path: alloc::format!("pipe:[{}]", fd),
            handle: HandleId::null(),
            file_size: 0,
            is_device: false,
            cursor: Arc::default(),
            status: Arc::new(core::sync::atomic::AtomicU64::new(u64::MAX)),
            flags: 0,
            is_dir: false,
            dirty: false,
            memfd: None,
            eventfd: None,
            timerfd: None,
            signalfd: None,
            inotify: None,
            dsp_session: None,
            input_file: None,
            ext2_inode: None,
            pipe: Some(pipe),
            is_pipe_write,
            socket_id: None,
            netns: 0,
            epoll_id: None,
            perf_id: None,
            unix_sock_id: None,
            pty: None,
            ram_ino: None,
            dir_snapshot: None,
        }
    }
}
