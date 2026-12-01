#![forbid(unsafe_code)]

use ostd::arch::syscall::SyscallAction;

use super::musl_compat::{
    active_pgid, sys_chown_at, sys_faccessat, sys_fchdir, sys_fchown, sys_flock, sys_getpgid,
    sys_getresuid, sys_gettimeofday, sys_madvise, sys_prctl, sys_setpgid, sys_setsid, sys_statx,
    sys_umask, sys_utimensat, SYS_CHOWN, SYS_FACCESSAT2, SYS_FCHDIR, SYS_FCHOWN, SYS_FCHOWNAT,
    SYS_FGETXATTR, SYS_FLISTXATTR, SYS_FLOCK, SYS_FSETXATTR, SYS_GETGROUPS, SYS_GETPGID,
    SYS_GETRESGID, SYS_GETRESUID, SYS_GETRLIMIT, SYS_GETSID, SYS_GETTIMEOFDAY, SYS_LCHOWN,
    SYS_MADVISE, SYS_PRCTL, SYS_RENAMEAT2, SYS_SETGID, SYS_SETPGID, SYS_SETSID, SYS_SETUID,
    SYS_STATX, SYS_UMASK, SYS_UTIMENSAT,
};
use super::{
    sys_accept, sys_arch_prctl, sys_bind, sys_clock_gettime, sys_clock_nanosleep, sys_connect,
    sys_epoll_create, sys_epoll_create1, sys_epoll_ctl, sys_epoll_wait, sys_fips_sandbox,
    sys_fstatfs, sys_getcpu, sys_getpeername, sys_getrandom, sys_getsockname, sys_getsockopt,
    sys_gettid, sys_link, sys_linkat, sys_listen, sys_msync, sys_nanosleep, sys_perf_event_open,
    sys_poll, sys_ppoll, sys_prlimit64, sys_pselect6, sys_reboot, sys_recvfrom, sys_rename,
    sys_renameat, sys_rt_sigaction, sys_rt_sigprocmask, sys_sched_getaffinity, sys_select,
    sys_sendfile, sys_sendto, sys_set_robust_list, sys_set_tid_address, sys_setsockopt,
    sys_socket, sys_statfs, sys_symlink, sys_symlinkat, sys_sync, sys_sysinfo, sys_tgkill,
    sys_tkill, sys_uname, SYS_ACCEPT, SYS_ARCH_PRCTL, SYS_BIND, SYS_CLOCK_GETTIME,
    SYS_CLOCK_NANOSLEEP, SYS_CONNECT, SYS_EPOLL_CREATE, SYS_EPOLL_CREATE1, SYS_EPOLL_CTL,
    SYS_EPOLL_PWAIT, SYS_EPOLL_WAIT, SYS_FIPS_SANDBOX, SYS_FSTATFS, SYS_GETCPU, SYS_GETEGID,
    SYS_GETEUID, SYS_GETGID, SYS_GETPEERNAME, SYS_GETPGRP, SYS_GETPPID, SYS_GETRANDOM,
    SYS_GETSOCKNAME, SYS_GETSOCKOPT, SYS_GETTID, SYS_GETUID, SYS_LINK, SYS_LINKAT, SYS_LISTEN,
    SYS_MSYNC, SYS_NANOSLEEP, SYS_PERF_EVENT_OPEN, SYS_POLL, SYS_PPOLL, SYS_PRLIMIT64,
    SYS_PSELECT6, SYS_REBOOT, SYS_RECVFROM, SYS_RECVMSG, SYS_RENAME, SYS_RENAMEAT, SYS_RSEQ,
    SYS_RT_SIGACTION, SYS_RT_SIGPROCMASK, SYS_SCHED_GETAFFINITY, SYS_SELECT, SYS_SENDFILE,
    SYS_SENDMSG, SYS_SENDTO, SYS_SETITIMER, SYS_SETSOCKOPT, SYS_SET_ROBUST_LIST,
    SYS_SET_TID_ADDRESS, SYS_SHUTDOWN, SYS_SOCKET, SYS_SOCKETPAIR, SYS_STATFS, SYS_SYMLINK,
    SYS_SYMLINKAT, SYS_SYNC, SYS_SYSINFO, SYS_TGKILL, SYS_TKILL, SYS_UNAME,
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
        SYS_POLL => SyscallAction::Continue(sys_poll(arg0, arg1, arg2 as i64) as u64),
        SYS_PPOLL => SyscallAction::Continue(sys_ppoll(arg0, arg1, arg2) as u64),
        SYS_SELECT => SyscallAction::Continue(sys_select(arg0, arg1, arg2, arg3, arg4) as u64),
        SYS_PSELECT6 => SyscallAction::Continue(sys_pselect6(arg0, arg1, arg2, arg3, arg4) as u64),
        SYS_EPOLL_CREATE => SyscallAction::Continue(sys_epoll_create(arg0 as i64) as u64),
        SYS_EPOLL_CREATE1 => SyscallAction::Continue(sys_epoll_create1(arg0) as u64),
        SYS_EPOLL_CTL => SyscallAction::Continue(sys_epoll_ctl(arg0, arg1, arg2 as i32, arg3) as u64),
        SYS_EPOLL_WAIT | SYS_EPOLL_PWAIT => {
            SyscallAction::Continue(sys_epoll_wait(arg0, arg1, arg2 as i32, arg3 as i32) as u64)
        }
        SYS_SYNC => SyscallAction::Continue(sys_sync() as u64),
        SYS_SENDFILE => {
            SyscallAction::Continue(sys_sendfile(arg0, arg1, arg2, arg3 as usize) as u64)
        }
        SYS_SOCKET => SyscallAction::Continue(sys_socket(arg0, arg1, arg2) as u64),
        SYS_CONNECT => SyscallAction::Continue(sys_connect(arg0, arg1, arg2) as u64),
        SYS_ACCEPT => SyscallAction::Continue(sys_accept(arg0, arg1, arg2) as u64),
        SYS_SENDTO => {
            SyscallAction::Continue(sys_sendto(arg0, arg1, arg2 as usize, arg3, arg4, arg5) as u64)
        }
        SYS_RECVFROM => {
            SyscallAction::Continue(sys_recvfrom(arg0, arg1, arg2 as usize, arg3, arg4, arg5) as u64)
        }
        SYS_SENDMSG => SyscallAction::Continue(super::sock_ipc::sys_sendmsg(arg0, arg1, arg2) as u64),
        SYS_RECVMSG => SyscallAction::Continue(super::sock_ipc::sys_recvmsg(arg0, arg1, arg2) as u64),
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
        SYS_GETUID | SYS_GETEUID | SYS_GETGID | SYS_GETEGID => SyscallAction::Continue(0),
        SYS_GETPPID => SyscallAction::Continue(ostd::scheduler::get_active_ppid()),
        SYS_GETPGRP => SyscallAction::Continue(active_pgid()),
        SYS_UMASK => SyscallAction::Continue(sys_umask(arg0) as u64),
        SYS_FLOCK => SyscallAction::Continue(sys_flock(arg0, arg1) as u64),
        SYS_GETTIMEOFDAY => SyscallAction::Continue(sys_gettimeofday(arg0, arg1) as u64),
        SYS_FSETXATTR | SYS_FGETXATTR | SYS_FLISTXATTR => {
            SyscallAction::Continue((-95i64) as u64) // -EOPNOTSUPP
        }
        SYS_RENAMEAT2 => SyscallAction::Continue(if arg4 == 0 {
            sys_renameat(arg0 as i64, arg1, arg2 as i64, arg3) as u64
        } else {
            (-22i64) as u64
        }),
        SYS_GETRLIMIT => SyscallAction::Continue(sys_prlimit64(0, arg0, 0, arg1) as u64),
        SYS_SETPGID => SyscallAction::Continue(sys_setpgid(arg0 as i64, arg1 as i64) as u64),
        SYS_GETPGID => SyscallAction::Continue(sys_getpgid(arg0 as i64) as u64),
        SYS_SETSID => SyscallAction::Continue(sys_setsid() as u64),
        SYS_GETSID => SyscallAction::Continue(sys_getpgid(arg0 as i64) as u64),
        SYS_GETGROUPS => SyscallAction::Continue(0),
        SYS_SETUID | SYS_SETGID => SyscallAction::Continue(if arg0 == 0 { 0 } else { (-1i64) as u64 }),
        SYS_GETRESUID | SYS_GETRESGID => {
            SyscallAction::Continue(sys_getresuid(arg0, arg1, arg2) as u64)
        }
        SYS_FCHDIR => SyscallAction::Continue(sys_fchdir(arg0) as u64),
        SYS_STATX => SyscallAction::Continue(sys_statx(arg0 as i64, arg1, arg2, arg3, arg4) as u64),
        SYS_FACCESSAT2 => {
            SyscallAction::Continue(sys_faccessat(arg0 as i64, arg1, arg2, arg3) as u64)
        }
        SYS_MADVISE => SyscallAction::Continue(sys_madvise(arg0, arg1 as usize, arg2 as i32) as u64),
        SYS_PRCTL => SyscallAction::Continue(sys_prctl(arg0, arg1) as u64),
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
        SYS_RSEQ => SyscallAction::Continue((-38i64) as u64),
        SYS_FIPS_SANDBOX => SyscallAction::Continue(sys_fips_sandbox(arg0, arg1) as u64),
        _ => return None,
    };
    Some(action)
}
