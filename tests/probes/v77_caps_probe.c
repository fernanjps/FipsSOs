/*
 * FipSOs v7.7 Probe: ext2 256B inode metadata persistence + per-app capability enforcement.
 * Compiled with: gcc $(CFLAGS) -Werror c_std_userland/v77_caps_probe.c -o build/v77_caps_probe.elf
 */
#include <stdint.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define SYS_OPENAT     257L
#define SYS_SOCKET     41L
#define SYS_FORK       57L
#define SYS_VFORK      58L
#define SYS_EXECVE     59L
#define SYS_WAIT4      61L
#define SYS_RENAME     82L
#define SYS_MKDIR      83L
#define SYS_UNLINK     87L
#define SYS_CHOWN      92L
#define SYS_FCHOWN     93L
#define SYS_SYNC       162L
#define SYS_NEWFSTATAT 262L
#define SYS_UTIMENSAT  280L
#define SYS_FIPS_SANDBOX 450L
#define SYS_FIPS_CAP   501L
#define SYS_FIPS_SPAWN 502L

#define AT_FDCWD_VAL   (-100L)
#define EACCES_NEG     (-13L)
#define FIPS_CAP_SVC_CONNECT 17L
#define FIPS_CAP_COUNT 9L
#define FIPS_CAP_SVC_REGISTER 15L

#define CAP_FS_RO  (1UL << 0)
#define CAP_FS_RW  (1UL << 1)
#define CAP_SPAWN  (1UL << 3)
#define CAP_ALL    0x3FUL
#define SPAWN_CAP_MASK_PRESENT (1UL << 1)
#define SPAWN_CAP_SHIFT        8U

static inline long raw_sc6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
    const long ret = syscall(n, a0, a1, a2, a3, a4, a5);
    return ret == -1 ? -errno : ret;
}

struct linux_stat {
    uint64_t st_dev;
    uint64_t st_ino;
    uint64_t st_nlink;
    uint32_t st_mode;
    uint32_t st_uid;
    uint32_t st_gid;
    uint32_t __pad0;
    uint64_t st_rdev;
    int64_t  st_size;
    int64_t  st_blksize;
    int64_t  st_blocks;
    int64_t  k_atime_sec;
    int64_t  k_atime_nsec;
    int64_t  k_mtime_sec;
    int64_t  k_mtime_nsec;
    int64_t  k_ctime_sec;
    int64_t  k_ctime_nsec;
    int64_t  __unused[3];
};

struct linux_timespec {
    int64_t tv_sec;
    int64_t tv_nsec;
};

static int run_ext2_meta(void) {
    const char *path = "/mnt/ext2/v77_meta.txt";
    const char *payload = "FIPSOS_V771_EXT2_OK\n";
    long fd = raw_sc6(SYS_OPENAT, AT_FDCWD_VAL, (long)path, O_CREAT | O_RDWR | O_TRUNC, 0644, 0, 0);
    if (fd < 0) {
        printf("[v77_probe] FAIL open create rc=%ld\n", fd);
        return 1;
    }
    ssize_t wn = write((int)fd, payload, strlen(payload));
    close((int)fd);
    if (wn != (ssize_t)strlen(payload)) {
        printf("[v77_probe] FAIL write wn=%ld\n", (long)wn);
        return 1;
    }

    long rc = raw_sc6(SYS_CHOWN, (long)path, 71001L, 72003L, 0, 0, 0);
    if (rc == 0) rc = raw_sc6(SYS_CHOWN, (long)path, 71002L, -1L, 0, 0, 0);
    if (rc != 0) {
        printf("[v77_probe] FAIL chown rc=%ld\n", rc);
        return 1;
    }

    struct linux_timespec ts[2];
    ts[0].tv_sec = 1700001111LL;
    ts[0].tv_nsec = 0;
    ts[1].tv_sec = 1700002222LL;
    ts[1].tv_nsec = 0;
    rc = raw_sc6(SYS_UTIMENSAT, AT_FDCWD_VAL, (long)path, (long)ts, 0, 0, 0);
    if (rc != 0) {
        printf("[v77_probe] FAIL utimensat rc=%ld\n", rc);
        return 1;
    }

    struct linux_stat st;
    memset(&st, 0, sizeof(st));
    rc = raw_sc6(SYS_NEWFSTATAT, AT_FDCWD_VAL, (long)path, (long)&st, 0, 0, 0);
    if (rc != 0 || st.st_uid != 71002U || st.st_gid != 72003U ||
        st.k_atime_sec != 1700001111LL || st.k_mtime_sec != 1700002222LL ||
        st.st_size != (int64_t)strlen(payload)) {
        printf("[v77_probe] FAIL stat1 rc=%ld uid=%u gid=%u atime=%lld mtime=%lld sz=%lld\n",
               rc, st.st_uid, st.st_gid, (long long)st.k_atime_sec, (long long)st.k_mtime_sec, (long long)st.st_size);
        return 1;
    }

    long rfd = raw_sc6(SYS_OPENAT, AT_FDCWD_VAL, (long)path, O_RDONLY, 0, 0, 0);
    if (rfd < 0) {
        printf("[v77_probe] FAIL open rdonly rc=%ld\n", rfd);
        return 1;
    }
    rc = raw_sc6(SYS_FCHOWN, rfd, -1L, 72004L, 0, 0, 0);
    close((int)rfd);
    if (rc != 0) {
        printf("[v77_probe] FAIL fchown rc=%ld\n", rc);
        return 1;
    }

    memset(&st, 0, sizeof(st));
    ts[0] = (struct linux_timespec){-1, 0x3fffffffL}; // UTIME_NOW
    ts[1].tv_nsec = 0x3ffffffeL; // UTIME_OMIT
    if (raw_sc6(SYS_UTIMENSAT, AT_FDCWD_VAL, (long)path, (long)ts, 0, 0, 0) != 0) return 1;
    rc = raw_sc6(SYS_NEWFSTATAT, AT_FDCWD_VAL, (long)path, (long)&st, 0, 0, 0);
    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) != 0 || rc != 0 || st.k_atime_sec > now.tv_sec
        || st.k_atime_sec < now.tv_sec - 5 || st.k_mtime_sec != 1700002222LL) {
        printf("[v77_probe] FAIL UTIME_NOW/OMIT rc=%ld atime=%lld mtime=%lld\n",
               rc, (long long)st.k_atime_sec, (long long)st.k_mtime_sec);
        return 1;
    }
    ts[0] = (struct linux_timespec){1700001111LL, 0};
    if (raw_sc6(SYS_UTIMENSAT, AT_FDCWD_VAL, (long)path, (long)ts, 0, 0, 0) != 0) return 1;
    rc = raw_sc6(SYS_NEWFSTATAT, AT_FDCWD_VAL, (long)path, (long)&st, 0, 0, 0);
    if (rc != 0 || st.st_uid != 71002U || st.st_gid != 72004U
        || st.k_atime_sec != 1700001111LL || st.k_mtime_sec != 1700002222LL) {
        printf("[v77_probe] FAIL stat2 rc=%ld uid=%u gid=%u mtime=%lld\n",
               rc, st.st_uid, st.st_gid, (long long)st.k_mtime_sec);
        return 1;
    }

    rc = raw_sc6(SYS_MKDIR, (long)"/mnt/ext2/v771_dir", 0755, 0, 0, 0, 0);
    if (rc != 0 && rc != -EEXIST) return 1;
    if (raw_sc6(SYS_SYNC, 0, 0, 0, 0, 0, 0) != 0) return 1;
    printf("[v77_probe] EXT2_META_OK uid=%u gid=%u atime=%lld mtime=%lld\n",
           st.st_uid, st.st_gid, (long long)st.k_atime_sec, (long long)st.k_mtime_sec);
    return 0;
}

static int run_child_ro(void) {
    char caps_buf[1024];
    long cfd = raw_sc6(SYS_OPENAT, AT_FDCWD_VAL, (long)"/sys/fipsos/caps", O_RDONLY, 0, 0, 0);
    if (cfd < 0) {
        printf("[v77_probe] FAIL child_ro open /sys/fipsos/caps rc=%ld\n", cfd);
        return 1;
    }
    ssize_t cn = read((int)cfd, caps_buf, sizeof(caps_buf) - 1);
    close((int)cfd);
    if (cn <= 0) {
        printf("[v77_probe] FAIL child_ro read /sys/fipsos/caps cn=%ld\n", (long)cn);
        return 1;
    }
    caps_buf[cn] = '\0';
    if (!strstr(caps_buf, "PID | NAME | CAPS") || !strstr(caps_buf, "fs_ro")) {
        printf("[v77_probe] FAIL child_ro caps content:\n%s\n", caps_buf);
        return 1;
    }

    long s_rc = raw_sc6(SYS_SOCKET, 2L, 1L, 0L, 0, 0, 0);
    long w_rc = raw_sc6(SYS_OPENAT, AT_FDCWD_VAL, (long)"/mnt/ext2/v77_denied.txt", O_CREAT | O_WRONLY, 0644, 0, 0);
    long u_rc = raw_sc6(SYS_UNLINK, (long)"/mnt/ext2/v77_meta.txt", 0, 0, 0, 0, 0);
    long m_rc = raw_sc6(SYS_MKDIR, (long)"/mnt/ext2/v77_denied_dir", 0755L, 0, 0, 0, 0);
    long r_rc = raw_sc6(SYS_RENAME, (long)"/mnt/ext2/v77_meta.txt", (long)"/mnt/ext2/v77_ren.txt", 0, 0, 0, 0);
    long g_rc = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_SVC_CONNECT, (long)"fipsos.wm.v1", 12L, 0, 0, 0);

    if (s_rc != EACCES_NEG || w_rc != EACCES_NEG || u_rc != EACCES_NEG ||
        m_rc != EACCES_NEG || r_rc != EACCES_NEG || g_rc != EACCES_NEG) {
        printf("[v77_probe] FAIL child_ro denials s=%ld w=%ld u=%ld m=%ld r=%ld g=%ld\n",
               s_rc, w_rc, u_rc, m_rc, r_rc, g_rc);
        return 1;
    }
    const long path = (long)"/mnt/ext2/v77_meta.txt";
    const long dir = (long)"/mnt/ext2/v77_denied_dir";
    const long fd = raw_sc6(SYS_OPENAT, AT_FDCWD_VAL, path, O_RDONLY, 0, 0, 0);
    if (fd < 0) return 1;
    const long handles = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_COUNT, 0, 0, 0, 0, 0);
    const struct { const char *name; long rc; } denied[] = {
        {"open O_WRONLY", raw_sc6(SYS_open, path, O_WRONLY, 0, 0, 0, 0)},
        {"open O_RDWR", raw_sc6(SYS_open, path, O_RDWR, 0, 0, 0, 0)},
        {"open O_TRUNC", raw_sc6(SYS_open, path, O_RDONLY | O_TRUNC, 0, 0, 0, 0)},
        {"openat O_CREAT", raw_sc6(SYS_OPENAT, AT_FDCWD_VAL, path, O_RDONLY | O_CREAT, 0644, 0, 0)},
        {"unlinkat", raw_sc6(SYS_unlinkat, AT_FDCWD_VAL, path, 0, 0, 0, 0)},
        {"renameat2", raw_sc6(SYS_renameat2, AT_FDCWD_VAL, path, AT_FDCWD_VAL, dir, 0, 0)},
        {"mkdirat", raw_sc6(SYS_mkdirat, AT_FDCWD_VAL, dir, 0755, 0, 0, 0)},
        {"rmdir", raw_sc6(SYS_rmdir, dir, 0, 0, 0, 0, 0)},
        {"truncate", raw_sc6(SYS_truncate, path, 0, 0, 0, 0, 0)},
        {"ftruncate", raw_sc6(SYS_ftruncate, fd, 0, 0, 0, 0, 0)},
        {"chown", raw_sc6(SYS_CHOWN, path, -1, 111, 0, 0, 0)},
        {"chown in initramfs", raw_sc6(SYS_CHOWN, (long)"/etc/motd.txt", -1, 111, 0, 0, 0)},
        {"fchown", raw_sc6(SYS_FCHOWN, fd, 111, -1, 0, 0, 0)},
        {"utimensat", raw_sc6(SYS_UTIMENSAT, AT_FDCWD_VAL, path, 0, 0, 0, 0)},
        {"utimensat via fd", raw_sc6(SYS_UTIMENSAT, fd, 0, 0, 0, 0, 0)},
        {"chmod", raw_sc6(SYS_chmod, path, 0600, 0, 0, 0, 0)},
        {"pwrite", raw_sc6(SYS_pwrite64, fd, (long)"x", 1, 0, 0, 0)},
        {"GUI register", raw_sc6(SYS_FIPS_CAP, FIPS_CAP_SVC_REGISTER, (long)"fipsos.wm.audit", 15, 0, 0, 0)},
        {"GUI connect", raw_sc6(SYS_FIPS_CAP, FIPS_CAP_SVC_CONNECT, (long)"fipsos.wm.v1", 12, 0, 0, 0)},
        {"spawn", raw_sc6(SYS_FIPS_SPAWN, (long)"/bin/v77_caps_probe.elf", 0, 0, 0, 0, 0)},
        {"fork", raw_sc6(SYS_FORK, 0, 0, 0, 0, 0, 0)},
        {"vfork", raw_sc6(SYS_VFORK, 0, 0, 0, 0, 0, 0)},
        {"execve", raw_sc6(SYS_EXECVE, (long)"/bin/v77_caps_probe.elf", 0, 0, 0, 0, 0)},
    };
    close((int)fd);
    for (size_t i = 0; i < sizeof(denied) / sizeof(denied[0]); ++i) {
        if (denied[i].rc != EACCES_NEG) {
            printf("[v77_probe] FAIL %s rc=%ld, expected -EACCES\n", denied[i].name, denied[i].rc);
            return 1;
        }
    }
    if (raw_sc6(SYS_FIPS_CAP, FIPS_CAP_COUNT, 0, 0, 0, 0, 0) != handles) return 1;
    printf("[v77_probe] CHILD_RO_DENIALS_OK sock=-13 write=-13 unlink=-13 mkdir=-13 rename=-13 gui=-13\n");
    return 0;
}

static int run_child_rw(void) {
    const char *path = "/mnt/ext2/v77_rw_ok.txt";
    const char *msg = "RW_CAP_GRANTED\n";
    long fd = raw_sc6(SYS_OPENAT, AT_FDCWD_VAL, (long)path, O_CREAT | O_WRONLY | O_TRUNC, 0644, 0, 0);
    if (fd < 0) {
        printf("[v77_probe] FAIL child_rw open rc=%ld\n", fd);
        return 1;
    }
    ssize_t wn = write((int)fd, msg, strlen(msg));
    const long extended = raw_sc6(SYS_ftruncate, fd, (long)strlen(msg) + 1, 0, 0, 0, 0);
    close((int)fd);
    const long shrunk = raw_sc6(SYS_truncate, (long)path, (long)strlen(msg), 0, 0, 0, 0);
    if (wn != (ssize_t)strlen(msg) || extended != 0 || shrunk != 0) {
        printf("[v77_probe] FAIL child_rw write=%ld ftruncate=%ld truncate=%ld\n", (long)wn, extended, shrunk);
        return 1;
    }
    char rbuf[64];
    memset(rbuf, 0, sizeof(rbuf));
    long rfd = raw_sc6(SYS_OPENAT, AT_FDCWD_VAL, (long)path, O_RDONLY, 0, 0, 0);
    if (rfd < 0) {
        printf("[v77_probe] FAIL child_rw read open rc=%ld\n", rfd);
        return 1;
    }
    ssize_t rn = read((int)rfd, rbuf, sizeof(rbuf) - 1);
    close((int)rfd);
    if (rn != (ssize_t)strlen(msg) || strcmp(rbuf, msg) != 0) {
        printf("[v77_probe] FAIL child_rw verify rn=%ld\n", (long)rn);
        return 1;
    }
    printf("[v77_probe] CHILD_RW_OK\n");
    return 0;
}

static int spawn_and_wait(const char *arg, uint64_t cap_mask) {
    const char *argv[] = {"/bin/v77_caps_probe.elf", arg, NULL};
    uint64_t flags = SPAWN_CAP_MASK_PRESENT | ((cap_mask & CAP_ALL) << SPAWN_CAP_SHIFT);
    long pid = raw_sc6(SYS_FIPS_SPAWN, (long)"/bin/v77_caps_probe.elf", (long)argv, 0, (long)flags, 0, 0);
    if (pid <= 0) {
        printf("[v77_probe] FAIL spawn(%s) rc=%ld\n", arg, pid);
        return 1;
    }
    int status = 0;
    long w = raw_sc6(SYS_WAIT4, pid, (long)&status, 0, 0, 0, 0);
    if (w != pid || status != 0) {
        printf("[v77_probe] FAIL wait4(%s) w=%ld status=%d\n", arg, w, status);
        return 1;
    }
    return 0;
}

static int has_inherited_caps(void) {
    const long path = (long)"/mnt/ext2/v77_meta.txt";
    const long fd = raw_sc6(SYS_open, path, O_RDONLY, 0, 0, 0, 0);
    if (fd < 0) return 1;
    close((int)fd);
    return raw_sc6(SYS_open, path, O_WRONLY, 0, 0, 0, 0) != EACCES_NEG;
}

static int run_narrow_fd(void) {
    const long path = (long)"/mnt/ext2/v77_meta.txt";
    const long fd = raw_sc6(SYS_open, path, O_RDWR, 0, 0, 0, 0);
    if (fd < 0 || raw_sc6(SYS_FIPS_SANDBOX, 0, 0, 0, 0, 0, 0) != 0) return 1;
    char byte = 'x';
    const long open_rc = raw_sc6(SYS_open, path, O_RDONLY, 0, 0, 0, 0);
    const long lib_rc = raw_sc6(SYS_open, (long)"/lib/ld-fipsos.so", O_RDONLY, 0, 0, 0, 0);
    const long read_rc = raw_sc6(SYS_pread64, fd, (long)&byte, 1, 0, 0, 0);
    const long write_rc = raw_sc6(SYS_pwrite64, fd, (long)&byte, 1, 0, 0, 0);
    close((int)fd);
    if (open_rc != EACCES_NEG || lib_rc != EACCES_NEG || read_rc != EACCES_NEG || write_rc != EACCES_NEG) {
        printf("[v77_probe] FAIL narrowed fd open=%ld lib=%ld pread=%ld pwrite=%ld\n",
               open_rc, lib_rc, read_rc, write_rc);
        return 1;
    }
    return 0;
}

static int run_inheritance(void) {
    const char *path = "/bin/v77_caps_probe.elf";
    const char *argv[] = {path, "--check-inherited", NULL};
    if (spawn_and_wait("--check-inherited", CAP_ALL) != 0) return 1;
    const long variants[] = {SYS_FORK, SYS_VFORK};
    for (size_t i = 0; i < sizeof(variants) / sizeof(variants[0]); ++i) {
        const long pid = raw_sc6(variants[i], 0, 0, 0, 0, 0, 0);
        if (pid == 0) {
            if (has_inherited_caps() != 0) _exit(1);
            raw_sc6(SYS_EXECVE, (long)path, (long)argv, 0, 0, 0, 0);
            _exit(2);
        }
        int status = 0;
        const long waited = pid > 0 ? raw_sc6(SYS_WAIT4, pid, (long)&status, 0, 0, 0, 0) : -1;
        if (waited != pid || status != 0) {
            printf("[v77_probe] FAIL inheritance syscall=%ld pid=%ld waited=%ld status=%d\n",
                   variants[i], pid, waited, status);
            return 1;
        }
    }
    printf("[v77_probe] CAPS_INHERITANCE_OK\n");
    return 0;
}

static int run_power_caps(void) {
    const long magic1 = 0xFEE1DEADL, magic2 = 672274793L;
    const long restart = 0x01234567L, poweroff = 0x4321FEDCL;
    const long bad1 = raw_sc6(SYS_reboot, 0, magic2, poweroff, 0, 0, 0);
    const long bad2 = raw_sc6(SYS_reboot, magic1, 0, restart, 0, 0, 0);
    const long bad_cmd = raw_sc6(SYS_reboot, magic1, magic2, 0, 0, 0, 0);
    if (bad1 != -EINVAL || bad2 != -EINVAL || bad_cmd != -EINVAL) {
        printf("[v81_probe] FAIL reboot magic1=%ld magic2=%ld cmd=%ld\n", bad1, bad2, bad_cmd);
        return 1;
    }
    const long gui = 1L << 5;
    if (raw_sc6(SYS_FIPS_SANDBOX, gui, 0, 0, 0, 0, 0) != gui) return 1;
    const long off = raw_sc6(SYS_reboot, magic1, magic2, poweroff, 0, 0, 0);
    const long reset = raw_sc6(SYS_reboot, magic1, magic2, restart, 0, 0, 0);
    if ((off != -EPERM && off != -EACCES) || (reset != -EPERM && reset != -EACCES)) {
        printf("[v81_probe] FAIL GUI-only poweroff=%ld reboot=%ld\n", off, reset);
        return 1;
    }
    printf("[v81_probe] REBOOT_CAPS_OK poweroff=%ld reboot=%ld\n", off, reset);
    return 0;
}

#define FIPSOS_IOCTL_NETCFG_CTL 0xC0105309UL

static int check_net_file(int fd, const char *expected) {
    struct linux_stat st = {0};
    size_t len = strlen(expected);
    char buf[48] = {0};
    return raw_sc6(SYS_fstat, fd, (long)&st, 0, 0, 0, 0) == 0
        && st.st_size == (int64_t)len
        && lseek(fd, 0, SEEK_END) == (off_t)len
        && lseek(fd, 0, SEEK_SET) == 0
        && read(fd, buf, sizeof(buf)) == (ssize_t)len
        && memcmp(buf, expected, len) == 0;
}

static int run_netcfg_files(void) {
    int ctl_fd = open("/dev/fipsos_ctl", O_RDONLY);
    int resolv = open("/etc/resolv.conf", O_RDONLY);
    int hosts = open("/etc/hosts", O_RDONLY);
    if (ctl_fd < 0 || resolv < 0 || hosts < 0) return 1;
    const char *dhcp_dns = "nameserver 192.168.76.3\n";
    const char *dhcp_hosts = "127.0.0.1 localhost\n192.168.76.2 host\n";
    if (!check_net_file(resolv, dhcp_dns) || !check_net_file(hosts, dhcp_hosts)) { close(ctl_fd); return 1; }

    uint8_t packet[76] = {3};
    const uint8_t cfg[] = {192, 168, 76, 77, 255, 255, 255, 0, 192, 168, 76, 254, 192, 168, 76, 123};
    memcpy(packet + 16, cfg, sizeof(cfg));
    if (raw_sc6(SYS_ioctl, ctl_fd, FIPSOS_IOCTL_NETCFG_CTL, (long)packet, 0, 0, 0) != 0) { close(ctl_fd); return 1; }
    int static_ok = check_net_file(resolv, "nameserver 192.168.76.123\n")
        && check_net_file(hosts, "127.0.0.1 localhost\n192.168.76.254 host\n");
    packet[0] = 2;
    if (raw_sc6(SYS_ioctl, ctl_fd, FIPSOS_IOCTL_NETCFG_CTL, (long)packet, 0, 0, 0) != 0) { close(ctl_fd); return 1; }
    close(ctl_fd);
    if (!static_ok || !check_net_file(resolv, dhcp_dns) || !check_net_file(hosts, dhcp_hosts)) {
        printf("[v821_probe] FAIL open resolver/hosts across static and DHCP transitions\n");
        return 1;
    }
    close(resolv);
    close(hosts);
    printf("[v821_probe] NETCFG_FILES_OK\n");
    return 0;
}

static int run_netcfg_caps(void) {
    int ctl_fd = open("/dev/fipsos_ctl", O_RDONLY);
    if (ctl_fd < 0) return 1;
    uint32_t packet[19] = {1};
    if (raw_sc6(SYS_ioctl, ctl_fd, FIPSOS_IOCTL_NETCFG_CTL, (long)packet, 0, 0, 0) != 0) {
        printf("[v821_probe] FAIL netcfg status with CAP_NET\n");
        close(ctl_fd);
        return 1;
    }
    if (raw_sc6(SYS_FIPS_SANDBOX, CAP_FS_RO, 0, 0, 0, 0, 0) != CAP_FS_RO) { close(ctl_fd); return 1; }
    for (uint32_t op = 1; op <= 3; ++op) {
        packet[0] = op;
        const long rc = raw_sc6(SYS_ioctl, ctl_fd, FIPSOS_IOCTL_NETCFG_CTL, (long)packet, 0, 0, 0);
        if (rc != EACCES_NEG) {
            printf("[v821_probe] FAIL netcfg op=%u rc=%ld\n", op, rc);
            close(ctl_fd);
            return 1;
        }
    }
    close(ctl_fd);
    printf("[v821_probe] NETCFG_CAPS_OK rc=-13\n");
    return 0;
}

static int run_fw_caps(void) {
    int ctl_fd = open("/dev/fipsos_ctl", O_RDONLY);
    if (ctl_fd < 0) return 1;
    const long fw_ioctl = 0xC010530CUL;
    uint8_t status_buf[800];
    uint64_t req[5] = {0};
    req[0] = 1ULL; /* FW_OP_STATUS */
    req[3] = (uint64_t)(uintptr_t)status_buf;
    req[4] = sizeof(status_buf);
    if (raw_sc6(SYS_ioctl, ctl_fd, fw_ioctl, (long)req, 0, 0, 0) < 0) {
        printf("[v87_probe] FAIL fw status with CAP_NET\n");
        close(ctl_fd);
        return 1;
    }
    if (raw_sc6(SYS_FIPS_SANDBOX, CAP_FS_RO, 0, 0, 0, 0, 0) != CAP_FS_RO) { close(ctl_fd); return 1; }
    for (uint32_t op = 1; op <= 4; ++op) {
        req[0] = (uint64_t)op;
        const long rc = raw_sc6(SYS_ioctl, ctl_fd, fw_ioctl, (long)req, 0, 0, 0);
        if (rc != EACCES_NEG) {
            printf("[v87_probe] FAIL fw op=%u rc=%ld\n", op, rc);
            close(ctl_fd);
            return 1;
        }
    }
    close(ctl_fd);
    printf("[v87_probe] FW_CAPS_OK rc=-13\n");
    return 0;
}

static int run_v831_caps(int keep_net) {
    int ctl_fd = open("/dev/fipsos_ctl", O_RDONLY);
    if (ctl_fd < 0) return 1;
    const long bootcfg = 0xC010530AUL;
    const long ping_ioctl = 0xC010530BUL;
    uint32_t boot[24] = {1};
    uint8_t ping[20] = {127, 0, 0, 1, 1};
    if (raw_sc6(SYS_ioctl, ctl_fd, bootcfg, (long)boot, 0, 0, 0) != 0 ||
        raw_sc6(SYS_ioctl, ctl_fd, ping_ioctl, (long)ping, 0, 0, 0) != 1) {
        printf("[v831_probe] FAIL privileged ioctl control\n");
        close(ctl_fd);
        return 1;
    }
    const long mask = CAP_FS_RO | (keep_net ? (1L << 2) : CAP_FS_RW);
    if (raw_sc6(SYS_FIPS_SANDBOX, mask, 0, 0, 0, 0, 0) != mask) { close(ctl_fd); return 1; }
    if (keep_net) {
        for (uint32_t op = 2; op <= 6; ++op) {
            boot[0] = op;
            const long rc = raw_sc6(SYS_ioctl, ctl_fd, bootcfg, (long)boot, 0, 0, 0);
            if (rc != EACCES_NEG) {
                printf("[v831_probe] FAIL bootcfg op=%u rc=%ld\n", op, rc);
                close(ctl_fd);
                return 1;
            }
        }
        printf("[v831_probe] BOOTCFG_CAPS_OK rc=-13\n");
    } else {
        const long ping_rc = raw_sc6(SYS_ioctl, ctl_fd, ping_ioctl, (long)ping, 0, 0, 0);
        boot[0] = 5;
        const long load_rc = raw_sc6(SYS_ioctl, ctl_fd, bootcfg, (long)boot, 0, 0, 0);
        boot[0] = 6;
        const long auto_rc = raw_sc6(SYS_ioctl, ctl_fd, bootcfg, (long)boot, 0, 0, 0);
        if (ping_rc != EACCES_NEG || load_rc != EACCES_NEG || auto_rc != EACCES_NEG) {
            printf("[v831_probe] FAIL no CAP_NET: ping=%ld load=%ld autostart=%ld\n", ping_rc, load_rc, auto_rc);
            close(ctl_fd);
            return 1;
        }
        printf("[v831_probe] PING_CAPS_OK rc=-13\n");
    }
    close(ctl_fd);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--fw-caps") == 0) return run_fw_caps();
    if (argc >= 2 && strcmp(argv[1], "--v831-net-only") == 0) return run_v831_caps(1);
    if (argc >= 2 && strcmp(argv[1], "--v831-fs-only") == 0) return run_v831_caps(0);
    if (argc >= 2 && strcmp(argv[1], "--netcfg-files") == 0) return run_netcfg_files();
    if (argc >= 2 && strcmp(argv[1], "--netcfg-caps") == 0) {
        return run_netcfg_caps();
    }
    if (argc >= 2 && strcmp(argv[1], "--power-caps") == 0) {
        return run_power_caps();
    }
    if (argc >= 2 && strcmp(argv[1], "--ext2-meta") == 0) {
        return run_ext2_meta();
    }
    if (argc >= 2 && strcmp(argv[1], "--child-ro") == 0) {
        return run_child_ro();
    }
    if (argc >= 2 && strcmp(argv[1], "--child-rw") == 0) {
        return run_child_rw();
    }
    if (argc >= 2 && strcmp(argv[1], "--check-inherited") == 0) return has_inherited_caps();
    if (argc >= 2 && strcmp(argv[1], "--inheritance") == 0) return run_inheritance();
    if (argc >= 2 && strcmp(argv[1], "--narrow-fd") == 0) return run_narrow_fd();
    if (argc >= 2 && strcmp(argv[1], "--caps-driver") == 0) {
        if (spawn_and_wait("--child-ro", CAP_FS_RO) != 0) return 1;
        if (spawn_and_wait("--child-rw", CAP_FS_RO | CAP_FS_RW) != 0) return 1;
        if (spawn_and_wait("--inheritance", CAP_FS_RO | CAP_SPAWN) != 0) return 1;
        if (spawn_and_wait("--narrow-fd", CAP_FS_RO | CAP_FS_RW) != 0) return 1;
        printf("[v77_probe] CAPS_DRIVER_OK\n");
        return 0;
    }
    printf("Usage: v77_caps_probe.elf [--ext2-meta|--caps-driver|--child-ro|--child-rw]\n");
    return 1;
}
