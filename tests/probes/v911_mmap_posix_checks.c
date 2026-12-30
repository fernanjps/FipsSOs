/*
 * FipSOs v9.11 Probe Part 2: POSIX execve (>20 KiB argv/envp), Lazy PROT_NONE,
 * MAP_SHARED|MAP_ANONYMOUS, mremap, MADV_DONTNEED, access(X_OK) & fcntl(F_SETLK).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#ifndef MREMAP_MAYMOVE
#define MREMAP_MAYMOVE 1
#endif
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE 1
#endif

#define EXEC_ARGC_TARGET 100
#define EXEC_ENV_COUNT 48

static int fail(const char *msg) {
    printf("[v911_probe] FAIL: %s (errno=%d)\n", msg, errno);
    fflush(stdout);
    return 1;
}

static long parse_memfree_kb_proc(void) {
    int fd = open("/proc/meminfo", O_RDONLY);
    if (fd < 0) return -1;
    char buf[1024];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    const char *p = strstr(buf, "MemFree:");
    if (!p) return -1;
    p += 8;
    while (*p == ' ' || *p == '\t') p++;
    return strtol(p, NULL, 10);
}

int v911_run_exec_child_mode(int argc, char **argv) {
    if (argc != EXEC_ARGC_TARGET) {
        fprintf(stderr, "[v911_exec_child] argc=%d expected=%d\n", argc, EXEC_ARGC_TARGET);
        return 10;
    }
    size_t total_bytes = strlen(argv[0]) + strlen(argv[1]);
    for (int i = 2; i < argc; i++) {
        char prefix[24];
        snprintf(prefix, sizeof(prefix), "arg_%03d_", i);
        size_t len = strlen(argv[i]);
        if (strncmp(argv[i], prefix, strlen(prefix)) != 0 || len < 110) {
            fprintf(stderr, "[v911_exec_child] bad argv[%d] len=%zu\n", i, len);
            return 11;
        }
        total_bytes += len;
    }
    int found_envs = 0;
    for (int i = 0; i < EXEC_ENV_COUNT; i++) {
        char key[32];
        snprintf(key, sizeof(key), "V911_ENV_%02d", i);
        const char *val = getenv(key);
        if (!val || strlen(val) < 200) {
            fprintf(stderr, "[v911_exec_child] missing/short env %s\n", key);
            return 12;
        }
        total_bytes += strlen(key) + 1 + strlen(val);
        found_envs++;
    }
    if (total_bytes <= 20 * 1024) {
        fprintf(stderr, "[v911_exec_child] total_bytes=%zu <= 20 KiB\n", total_bytes);
        return 13;
    }
    void *h = malloc(64 * 1024);
    if (!h) return 14;
    memset(h, 0x5A, 64 * 1024);
    free(h);
    printf("[v911_exec_child] PASS argc=%d envs=%d total_bytes=%zu\n", argc, found_envs, total_bytes);
    fflush(stdout);
    return 0;
}

int v911_test_3_exec_mmap_and_posix(void) {
    /* 3a. execve with 100 args and 48 env vars (>20 KiB combined) */
    char *big_argv[EXEC_ARGC_TARGET + 1];
    char *big_envp[EXEC_ENV_COUNT + 1];
    char arg_bufs[EXEC_ARGC_TARGET][128];
    char env_bufs[EXEC_ENV_COUNT][240];

    big_argv[0] = "/bin/v911_linux_concurrency_probe.elf";
    big_argv[1] = "--exec-child";
    for (int i = 2; i < EXEC_ARGC_TARGET; i++) {
        int n = snprintf(arg_bufs[i], sizeof(arg_bufs[i]), "arg_%03d_", i);
        memset(arg_bufs[i] + n, 'a' + (i % 26), 112);
        arg_bufs[i][n + 112] = '\0';
        big_argv[i] = arg_bufs[i];
    }
    big_argv[EXEC_ARGC_TARGET] = NULL;
    for (int i = 0; i < EXEC_ENV_COUNT; i++) {
        int n = snprintf(env_bufs[i], sizeof(env_bufs[i]), "V911_ENV_%02d=", i);
        memset(env_bufs[i] + n, 'A' + (i % 26), 210);
        env_bufs[i][n + 210] = '\0';
        big_envp[i] = env_bufs[i];
    }
    big_envp[EXEC_ENV_COUNT] = NULL;

    pid_t ex_pid = fork();
    if (ex_pid < 0) return fail("fork for big execve failed");
    if (ex_pid == 0) {
        execve(big_argv[0], big_argv, big_envp);
        _exit(126);
    }
    int st = 0;
    if (waitpid(ex_pid, &st, 0) != ex_pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
        return fail("big execve (100 args + 48 envs >20 KiB) failed");

    /* 3b. Lazy PROT_NONE consumes 0 physical frames + EBADF without MAP_ANONYMOUS + MAP_FIXED_NOREPLACE */
    (void)parse_memfree_kb_proc();
    long kb_before = parse_memfree_kb_proc();
    void *guard = mmap(NULL, 8 * 1024 * 1024, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (guard == MAP_FAILED) return fail("mmap(8MiB, PROT_NONE) failed");
    long kb_after = parse_memfree_kb_proc();
    munmap(guard, 8 * 1024 * 1024);
    long consumed_kb = kb_before - kb_after;
    if (kb_before < 0 || kb_after < 0 || consumed_kb > 32) {
        printf("[v911_probe] PROT_NONE consumed=%ld KiB (before=%ld after=%ld)\n",
               consumed_kb, kb_before, kb_after);
        return fail("mmap(PROT_NONE) allocated physical frames eagerly");
    }

    errno = 0;
    void *bad_fd_map = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, -1, 0);
    if (bad_fd_map != MAP_FAILED || errno != EBADF)
        return fail("mmap(fd=-1 without MAP_ANONYMOUS) did not return EBADF");

    /* 3c. MAP_SHARED | MAP_ANONYMOUS visibility across fork() */
    uint32_t *sh_page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (sh_page == MAP_FAILED) return fail("mmap(MAP_SHARED|MAP_ANONYMOUS) failed");
    *sh_page = 0x11223344U;
    errno = 0;
    void *norep = mmap(sh_page, 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (norep != MAP_FAILED || errno != EEXIST) {
        munmap(sh_page, 4096);
        return fail("MAP_FIXED_NOREPLACE over existing page did not return EEXIST");
    }
    pid_t sh_pid = fork();
    if (sh_pid < 0) {
        munmap(sh_page, 4096);
        return fail("fork for MAP_SHARED|MAP_ANONYMOUS failed");
    }
    if (sh_pid == 0) {
        if (*sh_page != 0x11223344U) _exit(2);
        *sh_page = 0xCAFEBABEU;
        _exit(0);
    }
    if (waitpid(sh_pid, &st, 0) != sh_pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0
        || *sh_page != 0xCAFEBABEU) {
        munmap(sh_page, 4096);
        return fail("MAP_SHARED|MAP_ANONYMOUS write not visible in parent after fork");
    }
    munmap(sh_page, 4096);

    /* 3d. mremap(MREMAP_MAYMOVE) relocating while preserving data */
    unsigned char *m1 = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m1 == MAP_FAILED) return fail("mmap for mremap failed");
    void *blocker = mmap(m1 + 8192, 4096, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    for (int i = 0; i < 8192; i++) m1[i] = (unsigned char)((i * 17 + 3) & 0xFF);
    unsigned char *m2 = mremap(m1, 8192, 16384, MREMAP_MAYMOVE);
    if (m2 == MAP_FAILED) {
        if (blocker != MAP_FAILED) munmap(blocker, 4096);
        munmap(m1, 8192);
        return fail("mremap(MREMAP_MAYMOVE) failed");
    }
    for (int i = 0; i < 8192; i++) {
        if (m2[i] != (unsigned char)((i * 17 + 3) & 0xFF)) {
            if (blocker != MAP_FAILED) munmap(blocker, 4096);
            munmap(m2, 16384);
            return fail("mremap corrupted preserved bytes");
        }
    }
    for (int i = 8192; i < 16384; i++) {
        if (m2[i] != 0) {
            if (blocker != MAP_FAILED) munmap(blocker, 4096);
            munmap(m2, 16384);
            return fail("mremap grown tail not zero-filled");
        }
    }
    m2[16383] = 0x77;
    if (blocker != MAP_FAILED) munmap(blocker, 4096);
    munmap(m2, 16384);

    /* 3e. madvise(MADV_DONTNEED) zeroes private anonymous pages */
    unsigned char *adv = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (adv == MAP_FAILED) return fail("mmap for madvise failed");
    memset(adv, 0xA5, 8192);
    if (madvise(adv, 8192, MADV_DONTNEED) != 0) {
        munmap(adv, 8192);
        return fail("madvise(MADV_DONTNEED) failed");
    }
    for (int i = 0; i < 8192; i++) {
        if (adv[i] != 0) {
            munmap(adv, 8192);
            return fail("madvise(MADV_DONTNEED) did not zero private pages");
        }
    }
    munmap(adv, 8192);

    /* 3f. access(X_OK), fcntl(F_SETLK/F_GETLK), mknodat, renameat2, prctl, clock_getres, getrusage, xattr */
    const char *dir = (access("/mnt/ext2", W_OK) == 0) ? "/mnt/ext2" : "/tmp";
    char f_perm[96], f_lock[96], f_fifo[96];
    snprintf(f_perm, sizeof(f_perm), "%s/v911_perm.dat", dir);
    snprintf(f_lock, sizeof(f_lock), "%s/v911_lock.dat", dir);
    snprintf(f_fifo, sizeof(f_fifo), "%s/v911_fifo.node", dir);
    unlink(f_perm);
    unlink(f_lock);
    unlink(f_fifo);

    int fd = open(f_perm, O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (fd < 0) return fail("open perm test file failed");
    close(fd);
    if (access(f_perm, R_OK | W_OK) != 0) return fail("access(R_OK|W_OK) on 0644 failed");
    errno = 0;
    if (access(f_perm, X_OK) != -1 || errno != EACCES)
        return fail("access(X_OK) on 0644 did not return EACCES");
    if (chmod(f_perm, 0755) != 0 || access(f_perm, X_OK) != 0)
        return fail("chmod(0755) + access(X_OK) failed");

    if (mknodat(AT_FDCWD, f_fifo, S_IFIFO | 0644, 0) != 0)
        return fail("mknodat(S_IFIFO) failed");
    struct stat fst;
    if (stat(f_fifo, &fst) != 0 || !S_ISFIFO(fst.st_mode))
        return fail("stat on mknodat FIFO did not report S_ISFIFO");

    errno = 0;
    if (syscall(SYS_renameat2, AT_FDCWD, f_perm, AT_FDCWD, f_fifo, RENAME_NOREPLACE) != -1
        || errno != EEXIST)
        return fail("renameat2(RENAME_NOREPLACE) did not return EEXIST");

    char nm[16] = {0};
    if (prctl(PR_SET_NAME, "v911_probe", 0, 0, 0) != 0
        || prctl(PR_GET_NAME, nm, 0, 0, 0) != 0
        || strcmp(nm, "v911_probe") != 0)
        return fail("prctl PR_SET_NAME/PR_GET_NAME mismatch");
    struct timespec cres = {0, 0};
    if (clock_getres(CLOCK_MONOTONIC, &cres) != 0 || cres.tv_nsec <= 0)
        return fail("clock_getres(CLOCK_MONOTONIC) failed");
    struct rusage self_ru;
    if (getrusage(RUSAGE_SELF, &self_ru) != 0)
        return fail("getrusage(RUSAGE_SELF) failed");
    errno = 0;
    if (syscall(SYS_getxattr, f_perm, "user.v911", nm, sizeof(nm)) != -1 || errno != EOPNOTSUPP)
        return fail("getxattr did not return EOPNOTSUPP");

    int lfd = open(f_lock, O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (lfd < 0) return fail("open lock test file failed");
    if (write(lfd, "LOCKDATA_0123456789", 19) != 19) return fail("write lock file failed");
    struct flock fl;
    memset(&fl, 0, sizeof(fl));
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    fl.l_start = 0;
    fl.l_len = 64;
    if (fcntl(lfd, F_SETLK, &fl) != 0) return fail("parent fcntl(F_SETLK) failed");
    pid_t parent_pid = getpid();

    pid_t lk_pid = fork();
    if (lk_pid < 0) return fail("fork for fcntl lock failed");
    if (lk_pid == 0) {
        struct flock cfl = fl;
        errno = 0;
        if (fcntl(lfd, F_SETLK, &cfl) != -1 || (errno != EAGAIN && errno != EACCES)) _exit(20);
        cfl = fl;
        if (fcntl(lfd, F_GETLK, &cfl) != 0) _exit(21);
        if (cfl.l_type != F_WRLCK || cfl.l_pid != parent_pid) _exit(22);
        struct flock okfl = fl;
        okfl.l_start = 64;
        okfl.l_len = 64;
        if (fcntl(lfd, F_SETLK, &okfl) != 0) _exit(23);
        _exit(0);
    }
    if (waitpid(lk_pid, &st, 0) != lk_pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        close(lfd);
        unlink(f_perm);
        unlink(f_lock);
        unlink(f_fifo);
        return fail("child fcntl(F_SETLK/F_GETLK) conflict check failed");
    }
    fl.l_type = F_UNLCK;
    (void)fcntl(lfd, F_SETLK, &fl);
    close(lfd);
    unlink(f_perm);
    unlink(f_lock);
    unlink(f_fifo);

    printf("[v911_probe] PASS 3/3: execve(100a/48e) + lazy PROT_NONE + MAP_SHARED + mremap + MADV_DONTNEED + access + fcntl\n");
    fflush(stdout);
    return 0;
}
