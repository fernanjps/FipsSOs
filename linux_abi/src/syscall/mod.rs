#![forbid(unsafe_code)]

use kernel_objects::SchedulerRegistry;
use ostd::arch::syscall::{SyscallAction, TrapFrame};
use ostd::sync::IoMutex;

use crate::vfs::CapabilityVfs;

pub mod bootcfg_ctl;
mod cap_chan;
pub mod cap_ipc;
pub mod cap_sys;
mod cap_vmo;
pub mod compat;
pub mod dispatch_ext;
pub mod epoll;
pub mod event_fds;
mod exec_stream;
pub mod exec_sys;
pub mod fd_ops;
pub mod file_mmap;
pub mod file_pos_io;
pub mod firewall_ctl;
pub mod fs;
pub mod fs_dir;
pub mod fs_entries;
mod fs_ioctl;
mod fs_lifecycle;
pub mod fs_meta;
mod fs_open;
pub mod futex_sig;
pub mod gecko_compat;
pub mod httpd_bg;
pub mod iovec_sys;
mod iov_bounds;
pub mod web_panel_api;
pub mod web_panel_ui;
pub mod link_sys;
pub mod mem;
pub mod musl_compat;
pub mod net_sys;
pub mod netcfg_ctl;
pub mod perf_sys;
pub mod process;
mod waitid;
pub mod sandbox;
mod sock_io;
mod msg_size;
pub mod sock_ipc;
pub mod sockopt;
pub mod spawn_sys;
pub mod stat_sys;
pub mod sysinfo;
pub mod tty_sys;
pub mod unix_cmsg;

pub use cap_ipc::*;
pub use cap_sys::*;
pub use compat::*;
pub use epoll::*;
pub use event_fds::*;
pub use exec_sys::*;
pub use fd_ops::*;
pub use file_pos_io::*;
pub use fs::*;
pub use futex_sig::*;
pub use link_sys::*;
pub use mem::*;
pub use net_sys::*;
pub use perf_sys::*;
pub use process::*;
pub use sandbox::*;
pub use sock_ipc::*;
pub use sockopt::{sys_getsockopt, sys_setsockopt};
pub use spawn_sys::*;
pub use sysinfo::*;

/// Enables verbose serial/framebuffer trace logging on hot syscall paths (`L12-11`).
/// Disabled by default to avoid UART/FB overhead under heavy POSIX workloads.
pub const SYSCALL_TRACE_VERBOSE: bool = false;

/// Linux `x86_64` canonical syscall numbers.
pub const SYS_READ: u64 = 0;
pub const SYS_WRITE: u64 = 1;
pub const SYS_OPEN: u64 = 2;
pub const SYS_CLOSE: u64 = 3;
pub const SYS_STAT: u64 = 4;
pub const SYS_FSTAT: u64 = 5;
pub const SYS_LSTAT: u64 = 6;
pub const SYS_POLL: u64 = 7;
pub const SYS_LSEEK: u64 = 8;
pub const SYS_MMAP: u64 = 9;
pub const SYS_MPROTECT: u64 = 10;
pub const SYS_MUNMAP: u64 = 11;
pub const SYS_BRK: u64 = 12;
pub const SYS_RT_SIGACTION: u64 = 13;
pub const SYS_RT_SIGPROCMASK: u64 = 14;
pub const SYS_RT_SIGRETURN: u64 = 15;
pub const SYS_IOCTL: u64 = 16;
pub const SYS_PREAD64: u64 = 17;
pub const SYS_PWRITE64: u64 = 18;
pub const SYS_READV: u64 = 19;
pub const SYS_WRITEV: u64 = 20;
pub const SYS_ACCESS: u64 = 21;
pub const SYS_PIPE: u64 = 22;
pub const SYS_SELECT: u64 = 23;
pub const SYS_SCHED_YIELD: u64 = 24;
pub const SYS_MREMAP: u64 = 25;
pub const SYS_MSYNC: u64 = 26;
pub const SYS_DUP: u64 = 32;
pub const SYS_DUP2: u64 = 33;
pub const SYS_NANOSLEEP: u64 = 35;
pub const SYS_SETITIMER: u64 = 38;
pub const SYS_GETPID: u64 = 39;
pub const SYS_SENDFILE: u64 = 40;
pub const SYS_SOCKET: u64 = 41;
pub const SYS_CONNECT: u64 = 42;
pub const SYS_ACCEPT: u64 = 43;
pub const SYS_SENDTO: u64 = 44;
pub const SYS_RECVFROM: u64 = 45;
pub const SYS_SENDMSG: u64 = 46;
pub const SYS_RECVMSG: u64 = 47;
pub const SYS_SHUTDOWN: u64 = 48;
pub const SYS_BIND: u64 = 49;
pub const SYS_LISTEN: u64 = 50;
pub const SYS_GETSOCKNAME: u64 = 51;
pub const SYS_GETPEERNAME: u64 = 52;
pub const SYS_SOCKETPAIR: u64 = 53;
pub const SYS_SETSOCKOPT: u64 = 54;
pub const SYS_GETSOCKOPT: u64 = 55;
pub const SYS_CLONE: u64 = 56;
pub const SYS_FORK: u64 = 57;
pub const SYS_VFORK: u64 = 58;
pub const SYS_EXECVE: u64 = 59;
pub const SYS_EXIT: u64 = 60;
pub const SYS_WAIT4: u64 = 61;
pub const SYS_KILL: u64 = 62;
pub const SYS_UNAME: u64 = 63;
pub const SYS_FCNTL: u64 = 72;
pub const SYS_FSYNC: u64 = 74;
pub const SYS_FDATASYNC: u64 = 75;
pub const SYS_TRUNCATE: u64 = 76;
pub const SYS_FTRUNCATE: u64 = 77;
pub const SYS_GETCWD: u64 = 79;
pub const SYS_CHDIR: u64 = 80;
pub const SYS_RENAME: u64 = 82;
pub const SYS_MKDIR: u64 = 83;
pub const SYS_RMDIR: u64 = 84;
pub const SYS_LINK: u64 = 86;
pub const SYS_UNLINK: u64 = 87;
pub const SYS_SYMLINK: u64 = 88;
pub const SYS_READLINK: u64 = 89;
pub const SYS_CHMOD: u64 = 90;
pub const SYS_FCHMOD: u64 = 91;
pub const SYS_SYSINFO: u64 = 99;
pub const SYS_GETUID: u64 = 102;
pub const SYS_GETGID: u64 = 104;
pub const SYS_GETEUID: u64 = 107;
pub const SYS_GETEGID: u64 = 108;
pub const SYS_GETPPID: u64 = 110;
pub const SYS_GETPGRP: u64 = 111;
pub const SYS_RT_SIGPENDING: u64 = 127;
pub const SYS_RT_SIGSUSPEND: u64 = 130;
pub const SYS_SIGALTSTACK: u64 = 131;
pub const SYS_STATFS: u64 = 137;
pub const SYS_FSTATFS: u64 = 138;
pub const SYS_ARCH_PRCTL: u64 = 158;
pub const SYS_SYNC: u64 = 162;
pub const SYS_REBOOT: u64 = 169;
pub const SYS_GETTID: u64 = 186;
pub const SYS_TKILL: u64 = 200;
pub const SYS_FUTEX: u64 = 202;
pub const SYS_SCHED_GETAFFINITY: u64 = 204;
pub const SYS_EPOLL_CREATE: u64 = 213;
pub const SYS_GETDENTS64: u64 = 217;
pub const SYS_SET_TID_ADDRESS: u64 = 218;
pub const SYS_CLOCK_GETTIME: u64 = 228;
pub const SYS_CLOCK_NANOSLEEP: u64 = 230;
pub const SYS_EXIT_GROUP: u64 = 231;
pub const SYS_EPOLL_WAIT: u64 = 232;
pub const SYS_EPOLL_CTL: u64 = 233;
pub const SYS_TGKILL: u64 = 234;
pub const SYS_OPENAT: u64 = 257;
pub const SYS_MKDIRAT: u64 = 258;
pub const SYS_NEWFSTATAT: u64 = 262;
pub const SYS_UNLINKAT: u64 = 263;
pub const SYS_RENAMEAT: u64 = 264;
pub const SYS_LINKAT: u64 = 265;
pub const SYS_SYMLINKAT: u64 = 266;
pub const SYS_READLINKAT: u64 = 267;
pub const SYS_FCHMODAT: u64 = 268;
pub const SYS_FACCESSAT: u64 = 269;
pub const SYS_PSELECT6: u64 = 270;
pub const SYS_PPOLL: u64 = 271;
pub const SYS_SET_ROBUST_LIST: u64 = 273;
pub const SYS_EPOLL_PWAIT: u64 = 281;
pub const SYS_ACCEPT4: u64 = 288;
pub const SYS_EVENTFD2: u64 = 290;
pub const SYS_EPOLL_CREATE1: u64 = 291;
pub const SYS_DUP3: u64 = 292;
pub const SYS_PIPE2: u64 = 293;
pub const SYS_PRLIMIT64: u64 = 302;
pub const SYS_GETCPU: u64 = 309;
pub const SYS_GETRANDOM: u64 = 318;
pub const SYS_RSEQ: u64 = 334;

pub const TCGETS: u64 = 0x5401;
pub const TIOCGWINSZ: u64 = 0x5413;


pub(crate) static GLOBAL_VFS: IoMutex<CapabilityVfs> = IoMutex::new(CapabilityVfs::new());

pub(crate) fn get_cwd() -> alloc::string::String {
    crate::vfs::get_process_cwd(ostd::scheduler::active_slot())
}

pub(crate) fn set_cwd(new_path: alloc::string::String) {
    crate::vfs::set_process_cwd(ostd::scheduler::active_slot(), new_path);
}

pub(crate) fn get_active_program_name() -> alloc::string::String {
    crate::vfs::get_process_program_name(ostd::scheduler::active_slot())
}

pub(crate) fn set_active_program_name(name: alloc::string::String) {
    crate::vfs::set_process_program_name(ostd::scheduler::active_slot(), name);
}

pub(crate) fn try_resolve_path(path: &str) -> Result<alloc::string::String, i64> {
    let slot = ostd::scheduler::active_slot();
    let root = crate::vfs::get_process_root(slot);
    let cwd = get_cwd();
    crate::vfs::links::resolve_path_follow(&root, &cwd, path, true)
}


fn drain_layer12_deferred_reap() {
    if ostd::mm::vm_space::take_retired_vm_notification() {
        crate::vfs::page_cache::reclaim_private();
    }
    if ostd::scheduler::has_reclaimed_slots() {
        fs::reclaim_dead_process_fds();
    }
    crate::ext2::drain_deferred_open_inodes();
    crate::vfs::page_cache::drain_deferred_cleanups();
    crate::container_lifecycle::drain_deferred_container_exits();
    httpd_bg::drain_worker();
}

/// Initializes the capability VFS and registers the Linux `x86_64` syscall dispatcher with `ostd`.
pub fn init() {
    ostd::audit::register(crate::security_audit::from_kernel);
    ostd::audit::register_crash(crate::security_audit::record_crash_from_kernel);
    GLOBAL_VFS.lock().mount_default_nodes();
    ostd::mm::register_cow_cgroup_charge_hook(crate::container_cgroup::cow_cgroup_charge_hook);
    ostd::scheduler::reap::register_deferred_reap_hook(drain_layer12_deferred_reap);
    ostd::scheduler::register_terminal_exit_hooks(ostd::scheduler::TerminalExitHooks {
        close_fds: crate::vfs::fd_table::close_process_pipes,
        detach_session: crate::vfs::pty::detach_session,
        deliver_hangups: crate::vfs::pty::deliver_hangups,
        cleanup_vm: crate::vfs::page_cache::cleanup_process_mappings,
        finish_foreground: SchedulerRegistry::finish_child_exec,
    });
    ostd::arch::syscall::register_dispatcher(dispatch_syscall);
}


/// Reads bytes directly from a mounted VFS device node's underlying `Vmo` (`fd=3` or `fd=4`).
pub fn read_device_vmo(fd: u64, offset: usize, dst: &mut [u8]) -> Result<(), i64> {
    GLOBAL_VFS.lock().read_device_vmo(fd, offset, dst)
}


/// Reads the entire contents of a file from the VFS by path (e.g. `/bin/fipsos_sh.elf`).
pub fn read_all_by_path(path: &str) -> Result<alloc::vec::Vec<u8>, i64> {
    GLOBAL_VFS.lock().read_all_by_path(path)
}


pub(super) fn pipe_retry_action(rc: i64, epoch: u64, start: Option<u64>) -> SyscallAction {
    if rc == fs::PIPE_RETRY_SENTINEL as i64 {
        // Sleep::finish also handles a signal already pending before park.
        let deadline = ostd::arch::idt::timer_ticks().saturating_add(1);
        let sleep = ostd::scheduler::Sleep::retry_read_or_io(deadline, epoch, start);
        return SyscallAction::Sleep(sleep);
    }
    SyscallAction::Continue(rc as u64)
}

/// Top-level Linux `x86_64` ABI syscall dispatcher invoked from `ostd::arch::syscall`.
pub fn dispatch_syscall(frame: &mut TrapFrame) -> SyscallAction {
    let action = dispatch_inner(frame);
    crate::vfs::pty::deliver_hangups();
    action
}

fn dispatch_inner(frame: &mut TrapFrame) -> SyscallAction {
    let syscall_num = frame.rax;
    ostd::scheduler::record_syscall_frame(frame.user_rip, frame.user_rsp);

    if ostd::scheduler::has_reclaimed_slots() {
        fs::reclaim_dead_process_fds();
    }

    if let Some(action) = crate::seccomp::check_syscall(frame) {
        return action;
    }

    // Attribute EFAULT only to an actual syscall, never a synthetic seccomp ERRNO.
    let result = dispatch_allowed(frame);
    if let SyscallAction::Continue(value) = &result {
        use crate::security_audit::{record, Category::*};
        let errno = *value as i64;
        match (syscall_num, errno) {
            (_, -14) => record(MemoryAbi, "EFAULT", syscall_num as i64),
            (crate::container::SYS_CHROOT, -1 | -13) => record(Isolation, "CHROOT", errno),
            (SYS_OPEN | SYS_OPENAT, -13) => record(Isolation, "OPENAT", errno),
            (crate::seccomp::ns::SYS_CAPSET, -1) => record(Isolation, "CAPSET", errno),
            (_, -101 | -99) if crate::seccomp::ns::net_namespace(ostd::scheduler::active_slot()) != 0 =>
                record(Isolation, "NEWNET", errno),
            _ => {}
        }
    }
    result
}

fn dispatch_allowed(frame: &mut TrapFrame) -> SyscallAction {
    let syscall_num = frame.rax;
    let arg0 = frame.rdi;
    let arg1 = frame.rsi;
    let arg2 = frame.rdx;
    let arg3 = frame.r10;
    let arg4 = frame.r8;
    let arg5 = frame.r9;
    let needs_fd = matches!(syscall_num, SYS_READ | SYS_WRITE | SYS_CLOSE | SYS_FSTAT | SYS_LSEEK
        | SYS_IOCTL | SYS_PREAD64 | SYS_PWRITE64 | SYS_READV | SYS_WRITEV | SYS_FSYNC
        | SYS_FDATASYNC | SYS_FTRUNCATE | SYS_FCHMOD | SYS_GETDENTS64 | SYS_SENDFILE
        | SYS_SENDTO | SYS_RECVFROM | SYS_BIND | SYS_CONNECT | SYS_ACCEPT | SYS_ACCEPT4 | SYS_LISTEN
        | SYS_SHUTDOWN | SYS_SENDMSG | SYS_RECVMSG | SYS_GETSOCKOPT | SYS_SETSOCKOPT
        | SYS_GETSOCKNAME | SYS_GETPEERNAME | SYS_FSTATFS
        | SYS_FALLOCATE | SYS_TIMERFD_SETTIME | SYS_TIMERFD_GETTIME);
    let owns = |fd| crate::vfs::get_process_node(ostd::scheduler::active_slot(), fd).is_some();
    if (needs_fd && !owns(arg0)) || (syscall_num == SYS_SENDFILE && !owns(arg1))
        || (syscall_num == SYS_MMAP && arg3 & 0x20 == 0 && !owns(arg4))
    {
        return SyscallAction::Continue((-9i64) as u64);
    }
    let pipe_io = |run: fn(u64, u64, u64) -> i64| {
        let epoch = ostd::scheduler::io_wake_epoch();
        let start = matches!(syscall_num, SYS_READ | SYS_READV).then(|| {
            let tick = ostd::scheduler::take_poll_deadline(frame).unwrap_or_else(ostd::arch::idt::timer_ticks);
            tty_sys::begin_read(tick);
            tick
        });
        pipe_retry_action(run(arg0, arg1, arg2), epoch, start)
    };
    match syscall_num {
        SYS_EPOLL_WAIT => epoll::sys_epoll_wait(frame),
        SYS_EPOLL_PWAIT => epoll::sys_epoll_pwait(frame),
        SYS_POLL => epoll::sys_poll(frame, arg2 as i32 as i64),
        SYS_SELECT => epoll::sys_select(frame),
        SYS_PSELECT6 => epoll::sys_pselect6(frame),
        SYS_PPOLL => epoll::sys_ppoll(frame),
        SYS_READ => pipe_io(|fd, buf, len| sys_read(fd, buf, len as usize) as i64),
        SYS_WRITE => pipe_io(|fd, buf, len| sys_write(fd, buf, len as usize) as i64),
        SYS_SENDFILE => {
            let epoch = ostd::scheduler::io_wake_epoch();
            pipe_retry_action(sys_sendfile(arg0, arg1, arg2, arg3 as usize) as i64, epoch, None)
        }
        SYS_OPEN => SyscallAction::Continue(sys_open(arg0, arg1, arg2) as u64),
        SYS_CLOSE => SyscallAction::Continue(sys_close(arg0) as u64),
        SYS_STAT => {
            SyscallAction::Continue(sys_newfstatat(-100 /* AT_FDCWD */, arg0, arg1, 0) as u64)
        }
        SYS_LSTAT => SyscallAction::Continue(sys_lstat(arg0, arg1) as u64),
        SYS_FSTAT => SyscallAction::Continue(sys_fstat(arg0, arg1) as u64),
        SYS_LSEEK => SyscallAction::Continue(sys_lseek(arg0, arg1 as i64, arg2) as u64),
        SYS_MMAP => {
            SyscallAction::Continue(sys_mmap(arg0, arg1 as usize, arg2, arg3, arg4, arg5 as usize) as u64)
        }
        SYS_MPROTECT => {
            SyscallAction::Continue(sys_mprotect(arg0, arg1 as usize, arg2) as u64)
        }
        SYS_MUNMAP => SyscallAction::Continue(sys_munmap(arg0, arg1 as usize) as u64),
        SYS_MREMAP => {
            SyscallAction::Continue(sys_mremap(arg0, arg1 as usize, arg2 as usize, arg3, arg4) as u64)
        }
        SYS_BRK => SyscallAction::Continue(sys_brk(arg0) as u64),
        SYS_IOCTL => SyscallAction::Continue(sys_ioctl(arg0, arg1, arg2) as u64),
        SYS_PREAD64 => SyscallAction::Continue(sys_pread64(arg0, arg1, arg2 as usize, arg3 as i64) as u64),
        SYS_PWRITE64 => SyscallAction::Continue(sys_pwrite64(arg0, arg1, arg2 as usize, arg3 as i64) as u64),
        SYS_READV => pipe_io(sys_readv),
        SYS_WRITEV => pipe_io(sys_writev),
        SYS_ACCESS => SyscallAction::Continue(sys_access(arg0, arg1) as u64),
        SYS_FACCESSAT => {
            SyscallAction::Continue(musl_compat::sys_faccessat(arg0 as i64, arg1, arg2, 0) as u64)
        }
        SYS_PIPE => SyscallAction::Continue(sys_pipe2(arg0, 0) as u64),
        SYS_PIPE2 => SyscallAction::Continue(sys_pipe2(arg0, arg1) as u64),
        SYS_EVENTFD2 => SyscallAction::Continue(sys_eventfd2(arg0 as u32, arg1) as u64),
        SYS_DUP => SyscallAction::Continue(sys_dup(arg0) as u64),
        SYS_DUP2 => SyscallAction::Continue(sys_dup2(arg0, arg1) as u64),
        SYS_DUP3 => SyscallAction::Continue(sys_dup3(arg0, arg1, arg2) as u64),
        SYS_FSYNC | SYS_FDATASYNC => {
            let ret = fs_dir::sys_fsync(arg0);
            SyscallAction::Continue(ret as u64)
        }
        SYS_TRUNCATE => {
            let ret = fs_dir::sys_truncate(arg0, arg1 as i64);
            SyscallAction::Continue(ret as u64)
        }
        SYS_FTRUNCATE => {
            let ret = fs_dir::sys_ftruncate(arg0, arg1 as i64);
            SyscallAction::Continue(ret as u64)
        }
        SYS_CHMOD => {
            let ret = fs_dir::sys_chmod(arg0, arg1);
            SyscallAction::Continue(ret as u64)
        }
        SYS_FCHMOD => {
            let ret = fs_dir::sys_fchmod(arg0, arg1);
            SyscallAction::Continue(ret as u64)
        }
        SYS_FCHMODAT => {
            let ret = fs_dir::sys_fchmodat(arg0 as i64, arg1, arg2);
            SyscallAction::Continue(ret as u64)
        }
        SYS_UNLINKAT => {
            let ret = fs_dir::sys_unlinkat(arg0 as i64, arg1, arg2);
            SyscallAction::Continue(ret as u64)
        }
        SYS_WAIT4 => sys_wait4(arg0 as i64, arg1, arg2, arg3),
        SYS_GETCWD => {
            let ret = sys_getcwd(arg0, arg1 as usize);
            SyscallAction::Continue(ret as u64)
        }
        SYS_CHDIR => {
            let ret = sys_chdir(arg0);
            SyscallAction::Continue(ret as u64)
        }
        SYS_MKDIR => {
            let ret = sys_mkdir(arg0, arg1);
            SyscallAction::Continue(ret as u64)
        }
        SYS_MKDIRAT => {
            let ret = musl_compat::sys_mkdirat(arg0 as i64, arg1, arg2);
            SyscallAction::Continue(ret as u64)
        }
        SYS_RMDIR => {
            let ret = sys_rmdir(arg0);
            SyscallAction::Continue(ret as u64)
        }
        SYS_GETDENTS64 => {
            let ret = sys_getdents64(arg0, arg1, arg2 as usize);
            SyscallAction::Continue(ret as u64)
        }
        SYS_SCHED_YIELD => {
            if ostd::scheduler::has_ready_tasks_for_cpu(ostd::arch::current_cpu_index()) {
                let _ = ostd::scheduler::on_sys_sched_yield(frame.user_rip, frame.user_rsp);
                SyscallAction::YieldOrBlock { mark_blocked: false }
            } else {
                let ret = sys_sched_yield(frame.user_rip, frame.user_rsp);
                SyscallAction::Continue(ret as u64)
            }
        }
        SYS_RT_SIGRETURN => sys_rt_sigreturn(frame),
        SYS_RT_SIGPENDING => SyscallAction::Continue(sys_rt_sigpending(arg0, arg1) as u64),
        SYS_RT_SIGSUSPEND => sys_rt_sigsuspend(arg0, arg1),
        SYS_SIGALTSTACK => {
            SyscallAction::Continue(sys_sigaltstack(arg0, arg1, frame.user_rsp) as u64)
        }
        SYS_FUTEX => sys_futex(arg0, arg1, arg2 as u32, arg3, arg4, arg5 as u32, frame),
        SYS_GETPID => {
            let ret = sys_getpid(frame.user_rip);
            SyscallAction::Continue(ret as u64)
        }
        SYS_KILL => SyscallAction::Continue(sys_kill(arg0, arg1) as u64),
        SYS_FCNTL => sys_fcntl(arg0, arg1, arg2),
        SYS_UNLINK => {
            let ret = sys_unlink(arg0);
            SyscallAction::Continue(ret as u64)
        }
        SYS_READLINK => {
            let ret = sys_readlink(arg0, arg1, arg2 as usize);
            SyscallAction::Continue(ret as u64)
        }
        SYS_OPENAT => {
            // Linux openat(dirfd, pathname, flags, mode)
            let ret = sys_openat(arg0 as i64, arg1, arg2, arg3);
            SyscallAction::Continue(ret as u64)
        }
        SYS_NEWFSTATAT => {
            let ret = sys_newfstatat(arg0 as i64, arg1, arg2, arg3);
            SyscallAction::Continue(ret as u64)
        }
        SYS_READLINKAT => {
            let ret = sys_readlinkat(arg0 as i64, arg1, arg2, arg3 as usize);
            SyscallAction::Continue(ret as u64)
        }
        SYS_CLONE => sys_clone(arg0, arg1, arg2, arg3, arg4, frame),
        SYS_FORK => sys_fork(frame),
        SYS_VFORK => sys_vfork(frame),
        SYS_EXECVE => sys_execve(arg0, arg1, arg2),
        SYS_EXIT => handle_exit_syscall(arg0 as i32, false),
        SYS_EXIT_GROUP => handle_exit_syscall(arg0 as i32, true),
        unknown => {
            if let Some(action) =
                dispatch_ext::dispatch_ext_syscall(unknown, arg0, arg1, arg2, arg3, arg4, arg5)
            {
                return action;
            }
            musl_compat::trace_enosys(unknown, frame.user_rip);
            SyscallAction::Continue((-38i64) as u64) // -ENOSYS
        }
    }
}

fn handle_exit_syscall(exit_code: i32, is_group: bool) -> SyscallAction {
    if is_group {
        ostd::scheduler::terminate_thread_group_peers(
            ostd::scheduler::active_pid(),
            ostd::scheduler::active_slot(),
            (exit_code & 0xff) << 8,
        );
    }
    SyscallAction::ExitUser(exit_code)
}
