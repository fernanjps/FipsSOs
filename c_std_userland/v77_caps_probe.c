/*
 * FipSOs v7.7 Probe: ext2 256B inode metadata persistence + per-app capability enforcement.
 * Compiled with: gcc $(CFLAGS) -Werror c_std_userland/v77_caps_probe.c -o build/v77_caps_probe.elf
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>

#define SYS_OPENAT     257L
#define SYS_SOCKET     41L
#define SYS_WAIT4      61L
#define SYS_RENAME     82L
#define SYS_MKDIR      83L
#define SYS_UNLINK     87L
#define SYS_CHOWN      92L
#define SYS_FCHOWN     93L
#define SYS_SYNC       162L
#define SYS_NEWFSTATAT 262L
#define SYS_UTIMENSAT  280L
#define SYS_FIPS_CAP   501L
#define SYS_FIPS_SPAWN 502L

#define AT_FDCWD_VAL   (-100L)
#define EACCES_NEG     (-13L)
#define FIPS_CAP_SVC_CONNECT 17L

#define CAP_FS_RO  (1UL << 0)
#define CAP_FS_RW  (1UL << 1)
#define SPAWN_CAP_MASK_PRESENT (1UL << 1)
#define SPAWN_CAP_SHIFT        8U

static inline long raw_sc6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
    long ret;
    register long r10 __asm__("r10") = a3;
    register long r8  __asm__("r8")  = a4;
    register long r9  __asm__("r9")  = a5;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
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
    const char *payload = "FIPSOS_V77_EXT2_256_OK\n";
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

    long rc = raw_sc6(SYS_CHOWN, (long)path, 1001L, 2002L, 0, 0, 0);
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
    if (rc != 0 || st.st_uid != 1001U || st.st_gid != 2002U ||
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
    rc = raw_sc6(SYS_FCHOWN, rfd, 1002L, 2003L, 0, 0, 0);
    close((int)rfd);
    if (rc != 0) {
        printf("[v77_probe] FAIL fchown rc=%ld\n", rc);
        return 1;
    }

    memset(&st, 0, sizeof(st));
    rc = raw_sc6(SYS_NEWFSTATAT, AT_FDCWD_VAL, (long)path, (long)&st, 0, 0, 0);
    if (rc != 0 || st.st_uid != 1002U || st.st_gid != 2003U || st.k_mtime_sec != 1700002222LL) {
        printf("[v77_probe] FAIL stat2 rc=%ld uid=%u gid=%u mtime=%lld\n",
               rc, st.st_uid, st.st_gid, (long long)st.k_mtime_sec);
        return 1;
    }

    (void)raw_sc6(SYS_SYNC, 0, 0, 0, 0, 0, 0);
    printf("[v77_probe] EXT2_256_META_OK uid=%u gid=%u atime=%lld mtime=%lld\n",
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
    close((int)fd);
    if (wn != (ssize_t)strlen(msg)) {
        printf("[v77_probe] FAIL child_rw write wn=%ld\n", (long)wn);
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
    uint64_t flags = SPAWN_CAP_MASK_PRESENT | ((cap_mask & 0x3FUL) << SPAWN_CAP_SHIFT);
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

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--ext2-meta") == 0) {
        return run_ext2_meta();
    }
    if (argc >= 2 && strcmp(argv[1], "--child-ro") == 0) {
        return run_child_ro();
    }
    if (argc >= 2 && strcmp(argv[1], "--child-rw") == 0) {
        return run_child_rw();
    }
    if (argc >= 2 && strcmp(argv[1], "--caps-driver") == 0) {
        if (spawn_and_wait("--child-ro", CAP_FS_RO) != 0) return 1;
        if (spawn_and_wait("--child-rw", CAP_FS_RO | CAP_FS_RW) != 0) return 1;
        printf("[v77_probe] CAPS_DRIVER_OK\n");
        return 0;
    }
    printf("Usage: v77_caps_probe.elf [--ext2-meta|--caps-driver|--child-ro|--child-rw]\n");
    return 1;
}
