#![forbid(unsafe_code)]

use ostd::arch::syscall::SyscallAction;

use super::gecko_compat::{
    sys_fadvise64, sys_getpriority, sys_inotify_add_watch, sys_inotify_init1,
    sys_inotify_rm_watch, sys_ioprio_get, sys_ioprio_set, sys_membarrier, sys_mlock_range,
    sys_mlockall,
    sys_prctl_ext, sys_sched_get_priority_max, sys_sched_get_priority_min, sys_sched_getparam,
    sys_sched_getscheduler, sys_sched_setaffinity, sys_sched_setparam, sys_sched_setscheduler,
    sys_setpriority, SYS_CLONE3, SYS_FADVISE64, SYS_GETPRIORITY, SYS_INOTIFY_ADD_WATCH,
    SYS_INOTIFY_INIT, SYS_INOTIFY_INIT1, SYS_INOTIFY_RM_WATCH, SYS_IOPRIO_GET, SYS_IOPRIO_SET,
    SYS_IO_URING_SETUP, SYS_LANDLOCK_ADD_RULE, SYS_LANDLOCK_CREATE_RULESET,
    SYS_LANDLOCK_RESTRICT_SELF, SYS_LISTMOUNT, SYS_MEMBARRIER, SYS_MLOCK, SYS_MLOCK2,
    SYS_MLOCKALL, SYS_MUNLOCK, SYS_MUNLOCKALL, SYS_PREADV, SYS_PREADV2, SYS_PWRITEV, SYS_PWRITEV2,
    SYS_SCHED_GETPARAM, SYS_SCHED_GETSCHEDULER, SYS_SCHED_GET_PRIORITY_MAX,
    SYS_SCHED_GET_PRIORITY_MIN, SYS_SCHED_SETAFFINITY, SYS_SCHED_SETPARAM,
    SYS_SCHED_SETSCHEDULER, SYS_SECCOMP, SYS_SETPRIORITY, SYS_STATMOUNT, SYS_WAITID,
    SYS_GET_MEMPOLICY,
};
use super::iovec_sys::{sys_preadv, sys_preadv2, sys_pwritev, sys_pwritev2};
use super::musl_compat::{
    sys_chown_at, sys_faccessat, sys_fchdir, sys_fchown, sys_flock, sys_getresid,
    sys_gettimeofday, sys_madvise, sys_mknodat, sys_setgroups, sys_statx, sys_umask,
    sys_utimensat, SYS_CHOWN, SYS_CLOCK_GETRES, SYS_FACCESSAT2, SYS_FCHDIR, SYS_FCHOWN,
    SYS_FCHOWNAT, SYS_FGETXATTR, SYS_FLISTXATTR, SYS_FLOCK, SYS_FREMOVEXATTR, SYS_FSETXATTR,
    SYS_GETGROUPS, SYS_GETPGID, SYS_GETRESGID, SYS_GETRESUID, SYS_GETRLIMIT, SYS_GETRUSAGE,
    SYS_GETSID, SYS_GETTIMEOFDAY, SYS_GETXATTR, SYS_LCHOWN, SYS_LGETXATTR, SYS_LISTXATTR,
    SYS_LLISTXATTR, SYS_LREMOVEXATTR, SYS_LSETXATTR, SYS_MADVISE, SYS_MKNOD, SYS_MKNODAT,
    SYS_PRCTL, SYS_REMOVEXATTR, SYS_RENAMEAT2, SYS_SETGID, SYS_SETGROUPS, SYS_SETPGID,
    SYS_SETREGID, SYS_SETRESGID, SYS_SETRESUID, SYS_SETREUID, SYS_SETRLIMIT, SYS_SETSID,
    SYS_SETUID, SYS_SETXATTR, SYS_STATX, SYS_UMASK, SYS_UTIMENSAT,
};
use super::tty_sys::{sys_getpgid, sys_getpgrp, sys_getsid, sys_setpgid, sys_setsid};
use super::{
    pipe_retry_action, sys_accept, sys_accept4, sys_arch_prctl, sys_bind, sys_clock_getres,
    sys_clock_gettime, sys_clock_nanosleep, sys_connect, sys_epoll_create, sys_epoll_create1,
    sys_epoll_ctl, sys_eventfd, sys_fallocate, sys_fips_sandbox, sys_fstatfs, sys_getcpu,
    sys_getpeername, sys_getrandom, sys_getrusage, sys_getsockname, sys_getsockopt, sys_gettid,
    sys_link, sys_linkat, sys_listen, sys_memfd_create, sys_msync, sys_nanosleep,
    sys_perf_event_open, sys_prlimit64, sys_reboot, sys_recvfrom, sys_rename, sys_renameat,
    sys_renameat2, sys_rt_sigaction, sys_rt_sigprocmask, sys_sched_getaffinity, sys_sendto,
    sys_set_robust_list, sys_set_tid_address, sys_setsockopt, sys_signalfd, sys_signalfd4,
    sys_socket, sys_statfs, sys_symlink, sys_symlinkat, sys_sync, sys_sysinfo, sys_tgkill,
    sys_timerfd_create, sys_timerfd_gettime, sys_timerfd_settime, sys_tkill, sys_uname,
    SYS_ACCEPT, SYS_ACCEPT4, SYS_ARCH_PRCTL, SYS_BIND, SYS_CLOCK_GETTIME, SYS_CLOCK_NANOSLEEP,
    SYS_CONNECT, SYS_EPOLL_CREATE, SYS_EPOLL_CREATE1, SYS_EPOLL_CTL, SYS_EVENTFD, SYS_FALLOCATE,
    SYS_FIPS_SANDBOX, SYS_FSTATFS, SYS_GETCPU, SYS_GETEGID, SYS_GETEUID, SYS_GETGID,
    SYS_GETPEERNAME, SYS_GETPGRP, SYS_GETPPID, SYS_GETRANDOM, SYS_GETSOCKNAME, SYS_GETSOCKOPT,
    SYS_GETTID, SYS_GETUID, SYS_LINK, SYS_LINKAT, SYS_LISTEN, SYS_MEMFD_CREATE, SYS_MSYNC,
    SYS_NANOSLEEP, SYS_PERF_EVENT_OPEN, SYS_PRLIMIT64, SYS_REBOOT, SYS_RECVFROM, SYS_RECVMSG,
    SYS_RENAME, SYS_RENAMEAT, SYS_RSEQ, SYS_RT_SIGACTION, SYS_RT_SIGPROCMASK,
    SYS_SCHED_GETAFFINITY, SYS_SENDMSG, SYS_SENDTO, SYS_SETITIMER, SYS_SETSOCKOPT,
    SYS_SET_ROBUST_LIST, SYS_SET_TID_ADDRESS, SYS_SHUTDOWN, SYS_SIGNALFD, SYS_SIGNALFD4,
    SYS_SOCKET, SYS_SOCKETPAIR, SYS_STATFS, SYS_SYMLINK, SYS_SYMLINKAT, SYS_SYNC, SYS_SYSINFO,
    SYS_TGKILL, SYS_TIMERFD_CREATE, SYS_TIMERFD_GETTIME, SYS_TIMERFD_SETTIME, SYS_TKILL, SYS_UNAME,
};

/// Dispatches auxiliary POSIX, networking, signal, time, and sandbox syscalls.
pub fn dispatch_ext_syscall(
    syscall_num: u64,
    arg0: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
    arg5: u64,
) -> Option<SyscallAction> {
    let action = match syscall_num {
        SYS_RT_SIGACTION => {
            SyscallAction::Continue(sys_rt_sigaction(arg0, arg1, arg2, arg3) as u64)
        }
        SYS_RT_SIGPROCMASK => {
            SyscallAction::Continue(sys_rt_sigprocmask(arg0 as i32, arg1, arg2, arg3) as u64)
        }
        SYS_NANOSLEEP => sys_nanosleep(arg0, arg1),
        SYS_SETITIMER => SyscallAction::Continue(0),
        SYS_EPOLL_CREATE => SyscallAction::Continue(sys_epoll_create(arg0 as i64) as u64),
        SYS_EPOLL_CREATE1 => SyscallAction::Continue(sys_epoll_create1(arg0) as u64),
        SYS_EPOLL_CTL => SyscallAction::Continue(sys_epoll_ctl(arg0, arg1, arg2 as i32, arg3) as u64),
        SYS_EVENTFD => SyscallAction::Continue(sys_eventfd(arg0 as u32) as u64),
        SYS_TIMERFD_CREATE => SyscallAction::Continue(sys_timerfd_create(arg0, arg1) as u64),
        SYS_TIMERFD_SETTIME => {
            SyscallAction::Continue(sys_timerfd_settime(arg0, arg1, arg2, arg3) as u64)
        }
        SYS_TIMERFD_GETTIME => SyscallAction::Continue(sys_timerfd_gettime(arg0, arg1) as u64),
        SYS_SIGNALFD => SyscallAction::Continue(sys_signalfd(arg0 as i32, arg1, arg2) as u64),
        SYS_SIGNALFD4 => {
            SyscallAction::Continue(sys_signalfd4(arg0 as i32, arg1, arg2, arg3) as u64)
        }
        SYS_MEMFD_CREATE => SyscallAction::Continue(sys_memfd_create(arg0, arg1) as u64),
        SYS_FALLOCATE => {
            SyscallAction::Continue(sys_fallocate(arg0, arg1, arg2 as i64, arg3 as i64) as u64)
        }
        SYS_SYNC => SyscallAction::Continue(sys_sync() as u64),
        SYS_SOCKET => SyscallAction::Continue(sys_socket(arg0, arg1, arg2) as u64),
        SYS_CONNECT => {
            let epoch = ostd::scheduler::io_wake_epoch();
            pipe_retry_action(sys_connect(arg0, arg1, arg2), epoch, None)
        }
        SYS_ACCEPT => {
            let epoch = ostd::scheduler::io_wake_epoch();
            pipe_retry_action(sys_accept(arg0, arg1, arg2), epoch, None)
        }
        SYS_ACCEPT4 => {
            let epoch = ostd::scheduler::io_wake_epoch();
            pipe_retry_action(sys_accept4(arg0, arg1, arg2, arg3), epoch, None)
        }
        SYS_SENDTO => {
            let epoch = ostd::scheduler::io_wake_epoch();
            pipe_retry_action(sys_sendto(arg0, arg1, arg2 as usize, arg3, arg4, arg5), epoch, None)
        }
        SYS_RECVFROM => {
            let epoch = ostd::scheduler::io_wake_epoch();
            pipe_retry_action(sys_recvfrom(arg0, arg1, arg2 as usize, arg3, arg4, arg5), epoch, None)
        }
        SYS_SENDMSG => {
            let epoch = ostd::scheduler::io_wake_epoch();
            pipe_retry_action(super::sock_ipc::sys_sendmsg(arg0, arg1, arg2), epoch, None)
        }
        SYS_RECVMSG => {
            let epoch = ostd::scheduler::io_wake_epoch();
            pipe_retry_action(super::sock_ipc::sys_recvmsg(arg0, arg1, arg2), epoch, None)
        }
        SYS_SHUTDOWN => SyscallAction::Continue(super::sock_ipc::sys_shutdown(arg0, arg1) as u64),
        SYS_SOCKETPAIR => {
            SyscallAction::Continue(super::sock_ipc::sys_socketpair(arg0, arg1, arg2, arg3) as u64)
        }
        SYS_BIND => SyscallAction::Continue(sys_bind(arg0, arg1, arg2) as u64),
        SYS_LISTEN => SyscallAction::Continue(sys_listen(arg0, arg1) as u64),
        SYS_GETSOCKNAME => SyscallAction::Continue(sys_getsockname(arg0, arg1, arg2) as u64),
        SYS_GETPEERNAME => SyscallAction::Continue(sys_getpeername(arg0, arg1, arg2) as u64),
        SYS_SETSOCKOPT => {
            SyscallAction::Continue(sys_setsockopt(arg0, arg1, arg2, arg3, arg4) as u64)
        }
        SYS_GETSOCKOPT => {
            SyscallAction::Continue(sys_getsockopt(arg0, arg1, arg2, arg3, arg4) as u64)
        }
        SYS_GETUID | SYS_GETEUID => {
            SyscallAction::Continue(crate::seccomp::ns::mapped_uid(ostd::scheduler::active_slot()))
        }
        SYS_GETGID | SYS_GETEGID => {
            SyscallAction::Continue(crate::seccomp::ns::mapped_gid(ostd::scheduler::active_slot()))
        }
        SYS_GETPPID => SyscallAction::Continue(ostd::scheduler::get_active_ppid()),
        SYS_GETPGRP => SyscallAction::Continue(sys_getpgrp() as u64),
        SYS_UMASK => SyscallAction::Continue(sys_umask(arg0) as u64),
        SYS_FLOCK => sys_flock(arg0, arg1),
        SYS_GETTIMEOFDAY => SyscallAction::Continue(sys_gettimeofday(arg0, arg1) as u64),
        SYS_GETRUSAGE => SyscallAction::Continue(sys_getrusage(arg0 as i32, arg1) as u64),
        SYS_CLOCK_GETRES => SyscallAction::Continue(sys_clock_getres(arg0, arg1) as u64),
        SYS_SETXATTR | SYS_LSETXATTR | SYS_FSETXATTR | SYS_GETXATTR | SYS_LGETXATTR
        | SYS_FGETXATTR | SYS_LISTXATTR | SYS_LLISTXATTR | SYS_FLISTXATTR | SYS_REMOVEXATTR
        | SYS_LREMOVEXATTR | SYS_FREMOVEXATTR => {
            SyscallAction::Continue((-95i64) as u64) // -EOPNOTSUPP
        }
        SYS_RENAMEAT2 => SyscallAction::Continue(
            sys_renameat2(arg0 as i64, arg1, arg2 as i64, arg3, arg4) as u64,
        ),
        SYS_MKNOD => SyscallAction::Continue(sys_mknodat(-100, arg0, arg1, arg2) as u64),
        SYS_MKNODAT => SyscallAction::Continue(sys_mknodat(arg0 as i64, arg1, arg2, arg3) as u64),
        SYS_GETRLIMIT => SyscallAction::Continue(sys_prlimit64(0, arg0, 0, arg1) as u64),
        SYS_SETRLIMIT => SyscallAction::Continue(sys_prlimit64(0, arg0, arg1, 0) as u64),
        SYS_SETPGID => SyscallAction::Continue(sys_setpgid(arg0 as i64, arg1 as i64) as u64),
        SYS_GETPGID => SyscallAction::Continue(sys_getpgid(arg0 as i64) as u64),
        SYS_SETSID => SyscallAction::Continue(sys_setsid() as u64),
        SYS_GETSID => SyscallAction::Continue(sys_getsid(arg0 as i64) as u64),
        SYS_GETGROUPS => SyscallAction::Continue(0),
        SYS_SETGROUPS => SyscallAction::Continue(sys_setgroups(arg0 as usize, arg1) as u64),
        SYS_SETUID | SYS_SETGID | SYS_SETREUID | SYS_SETREGID | SYS_SETRESUID | SYS_SETRESGID => {
            SyscallAction::Continue(0)
        }
        SYS_GETRESUID | SYS_GETRESGID => {
            SyscallAction::Continue(sys_getresid(arg0, arg1, arg2, syscall_num == SYS_GETRESGID) as u64)
        }
        SYS_FCHDIR => SyscallAction::Continue(sys_fchdir(arg0) as u64),
        SYS_STATX => SyscallAction::Continue(sys_statx(arg0 as i64, arg1, arg2, arg3, arg4) as u64),
        SYS_FACCESSAT2 => {
            SyscallAction::Continue(sys_faccessat(arg0 as i64, arg1, arg2, arg3) as u64)
        }
        SYS_MADVISE => SyscallAction::Continue(sys_madvise(arg0, arg1 as usize, arg2 as i32) as u64),
        SYS_PRCTL => SyscallAction::Continue(sys_prctl_ext(arg0, arg1, arg2, arg3, arg4) as u64),
        SYS_GETPRIORITY => SyscallAction::Continue(sys_getpriority(arg0, arg1 as i64) as u64),
        SYS_SETPRIORITY => SyscallAction::Continue(sys_setpriority(arg0, arg1 as i64, arg2 as i64) as u64),
        SYS_SCHED_SETPARAM => SyscallAction::Continue(sys_sched_setparam(arg0 as i64, arg1) as u64),
        SYS_SCHED_GETPARAM => SyscallAction::Continue(sys_sched_getparam(arg0 as i64, arg1) as u64),
        SYS_SCHED_SETSCHEDULER => {
            SyscallAction::Continue(sys_sched_setscheduler(arg0 as i64, arg1 as i64, arg2) as u64)
        }
        SYS_SCHED_GETSCHEDULER => SyscallAction::Continue(sys_sched_getscheduler(arg0 as i64) as u64),
        SYS_SCHED_GET_PRIORITY_MAX => {
            SyscallAction::Continue(sys_sched_get_priority_max(arg0 as i64) as u64)
        }
        SYS_SCHED_GET_PRIORITY_MIN => {
            SyscallAction::Continue(sys_sched_get_priority_min(arg0 as i64) as u64)
        }
        SYS_SCHED_SETAFFINITY => {
            SyscallAction::Continue(sys_sched_setaffinity(arg0 as i64, arg1 as usize, arg2) as u64)
        }
        SYS_MLOCK | SYS_MUNLOCK => {
            SyscallAction::Continue(sys_mlock_range(arg0, arg1 as usize, 0) as u64)
        }
        SYS_MLOCK2 => SyscallAction::Continue(sys_mlock_range(arg0, arg1 as usize, arg2) as u64),
        SYS_MLOCKALL => SyscallAction::Continue(sys_mlockall(arg0) as u64),
        SYS_MUNLOCKALL => SyscallAction::Continue(0),
        SYS_FADVISE64 => {
            SyscallAction::Continue(sys_fadvise64(arg0, arg1 as i64, arg2 as i64, arg3) as u64)
        }
        SYS_WAITID => super::process::sys_waitid(arg0, arg1, arg2, arg3, arg4),
        SYS_IOPRIO_SET => {
            SyscallAction::Continue(sys_ioprio_set(arg0 as i32, arg1 as i32, arg2 as i32) as u64)
        }
        SYS_IOPRIO_GET => {
            SyscallAction::Continue(sys_ioprio_get(arg0 as i32, arg1 as i32) as u64)
        }
        SYS_PREADV => {
            SyscallAction::Continue(sys_preadv(arg0, arg1, arg2, arg3, arg4) as u64)
        }
        SYS_PWRITEV => {
            SyscallAction::Continue(sys_pwritev(arg0, arg1, arg2, arg3, arg4) as u64)
        }
        SYS_PREADV2 => {
            SyscallAction::Continue(sys_preadv2(arg0, arg1, arg2, arg3, arg4, arg5) as u64)
        }
        SYS_PWRITEV2 => {
            SyscallAction::Continue(sys_pwritev2(arg0, arg1, arg2, arg3, arg4, arg5) as u64)
        }
        SYS_INOTIFY_INIT => SyscallAction::Continue(sys_inotify_init1(0) as u64),
        SYS_INOTIFY_INIT1 => SyscallAction::Continue(sys_inotify_init1(arg0) as u64),
        SYS_INOTIFY_ADD_WATCH => {
            SyscallAction::Continue(sys_inotify_add_watch(arg0, arg1, arg2) as u64)
        }
        SYS_INOTIFY_RM_WATCH => {
            SyscallAction::Continue(sys_inotify_rm_watch(arg0, arg1 as i32) as u64)
        }
        SYS_UTIMENSAT => {
            SyscallAction::Continue(sys_utimensat(arg0 as i64, arg1, arg2, arg3) as u64)
        }
        SYS_CHOWN => SyscallAction::Continue(sys_chown_at(-100, arg0, arg1 as u32, arg2 as u32, 0) as u64),
        SYS_LCHOWN => SyscallAction::Continue(sys_chown_at(-100, arg0, arg1 as u32, arg2 as u32, 0x100) as u64),
        SYS_FCHOWN => SyscallAction::Continue(sys_fchown(arg0, arg1 as u32, arg2 as u32) as u64),
        SYS_FCHOWNAT => SyscallAction::Continue(
            sys_chown_at(arg0 as i64, arg1, arg2 as u32, arg3 as u32, arg4) as u64,
        ),
        SYS_SCHED_GETAFFINITY => {
            SyscallAction::Continue(sys_sched_getaffinity(arg0 as i64, arg1 as usize, arg2) as u64)
        }
        SYS_UNAME => SyscallAction::Continue(sys_uname(arg0) as u64),
        SYS_SYSINFO => SyscallAction::Continue(sys_sysinfo(arg0) as u64),
        SYS_STATFS => SyscallAction::Continue(sys_statfs(arg0, arg1) as u64),
        SYS_FSTATFS => SyscallAction::Continue(sys_fstatfs(arg0, arg1) as u64),
        SYS_MSYNC => SyscallAction::Continue(sys_msync(arg0, arg1 as usize, arg2) as u64),
        SYS_RENAME => SyscallAction::Continue(sys_rename(arg0, arg1) as u64),
        SYS_RENAMEAT => {
            SyscallAction::Continue(sys_renameat(arg0 as i64, arg1, arg2 as i64, arg3) as u64)
        }
        SYS_LINK => SyscallAction::Continue(sys_link(arg0, arg1) as u64),
        SYS_LINKAT => SyscallAction::Continue(
            sys_linkat(arg0 as i64, arg1, arg2 as i64, arg3, arg4) as u64,
        ),
        SYS_SYMLINK => SyscallAction::Continue(sys_symlink(arg0, arg1) as u64),
        SYS_SYMLINKAT => {
            SyscallAction::Continue(sys_symlinkat(arg0, arg1 as i64, arg2) as u64)
        }
        SYS_PERF_EVENT_OPEN => SyscallAction::Continue(
            sys_perf_event_open(arg0, arg1 as i64, arg2 as i64, arg3 as i64, arg4) as u64,
        ),
        SYS_ARCH_PRCTL => SyscallAction::Continue(sys_arch_prctl(arg0, arg1) as u64),
        crate::container::SYS_CHROOT => {
            SyscallAction::Continue(crate::container::sys_chroot(arg0) as u64)
        }
        SYS_REBOOT => SyscallAction::Continue(sys_reboot(arg0, arg1, arg2, arg3) as u64),
        crate::container::SYS_SETHOSTNAME => {
            SyscallAction::Continue(crate::container::sys_sethostname(arg0, arg1 as usize) as u64)
        }
        SYS_SET_TID_ADDRESS => SyscallAction::Continue(sys_set_tid_address(arg0) as u64),
        SYS_CLOCK_GETTIME => SyscallAction::Continue(sys_clock_gettime(arg0, arg1) as u64),
        SYS_CLOCK_NANOSLEEP => {
            sys_clock_nanosleep(arg0, arg1, arg2, arg3)
        }
        SYS_SET_ROBUST_LIST => {
            SyscallAction::Continue(sys_set_robust_list(arg0, arg1 as usize) as u64)
        }
        SYS_PRLIMIT64 => {
            SyscallAction::Continue(sys_prlimit64(arg0 as i64, arg1, arg2, arg3) as u64)
        }
        SYS_GETRANDOM => SyscallAction::Continue(sys_getrandom(arg0, arg1 as usize, arg2) as u64),
        super::cap_sys::SYS_FIPS_CAP => SyscallAction::Continue(
            super::cap_sys::sys_fips_cap(arg0, arg1, arg2, arg3, arg4, arg5) as u64,
        ),
        super::spawn_sys::SYS_FIPS_SPAWN => SyscallAction::Continue(
            super::spawn_sys::sys_fips_spawn(arg0, arg1, arg2, arg3) as u64,
        ),
        SYS_GETTID => SyscallAction::Continue(sys_gettid() as u64),
        SYS_TKILL => SyscallAction::Continue(sys_tkill(arg0 as i64, arg1) as u64),
        SYS_TGKILL => SyscallAction::Continue(sys_tgkill(arg0 as i64, arg1 as i64, arg2) as u64),
        SYS_GETCPU => SyscallAction::Continue(sys_getcpu(arg0, arg1) as u64),
        crate::seccomp::ns::SYS_CAPGET => {
            SyscallAction::Continue(crate::seccomp::ns::sys_capget(arg0, arg1) as u64)
        }
        crate::seccomp::ns::SYS_CAPSET => {
            SyscallAction::Continue(crate::seccomp::ns::sys_capset(arg0, arg1) as u64)
        }
        crate::seccomp::ns::SYS_UNSHARE => {
            SyscallAction::Continue(crate::seccomp::ns::sys_unshare(arg0) as u64)
        }
        SYS_SECCOMP => {
            SyscallAction::Continue(crate::seccomp::sys_seccomp(arg0, arg1, arg2) as u64)
        }
        SYS_MEMBARRIER => {
            SyscallAction::Continue(sys_membarrier(arg0 as i32, arg1 as u32, arg2 as i32) as u64)
        }
        SYS_RSEQ | SYS_CLONE3 | SYS_IO_URING_SETUP | SYS_GET_MEMPOLICY
        | SYS_LANDLOCK_CREATE_RULESET | SYS_LANDLOCK_ADD_RULE | SYS_LANDLOCK_RESTRICT_SELF
        | SYS_STATMOUNT | SYS_LISTMOUNT => SyscallAction::Continue((-38i64) as u64),
        SYS_FIPS_SANDBOX => SyscallAction::Continue(sys_fips_sandbox(arg0, arg1) as u64),
        _ => return None,
    };
    Some(action)
}
