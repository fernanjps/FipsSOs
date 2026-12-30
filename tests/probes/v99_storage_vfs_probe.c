/*
 * FipSOs v9.9 Bare-Metal Storage, Multi-Group ext2 & POSIX VFS Probe
 * (/bin/v99_storage_vfs_probe.elf)
 *
 * Modes:
 *   (default)   Phase A: 300-file single-pass rm -rf + unique (st_dev, st_ino),
 *               dynamic 200-file tmpfs memory footprint, POSIX open/lseek/PATH_MAX/rename,
 *               multi-group ext2 (>2500 inodes + ftruncate >16 MiB sparse/double-indirect).
 *   --nvme4kn   Phase B: real NVMe 4Kn aligned 8 KiB (PRP2) + unaligned 512 B RMW
 *               + cross-4KiB boundary write + fsync/sync (NVM FLUSH) integrity check.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <unistd.h>

struct linux_dirent64 {
    uint64_t d_ino;
    int64_t  d_off;
    uint16_t d_reclen;
    uint8_t  d_type;
    char     d_name[];
};

static int fail(const char *msg) {
    printf("[v99_probe] FAIL: %s (errno=%d)\n", msg, errno);
    fflush(stdout);
    return 1;
}

static long read_used_frames(void) {
    int fd = open("/proc/meminfo", O_RDONLY);
    if (fd < 0) return -1;
    char buf[2048];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    const char *pt = strstr(buf, "MemTotal:");
    const char *pf = strstr(buf, "MemFree:");
    if (!pt || !pf) return -1;
    long total_kb = strtol(pt + 9, NULL, 10);
    long free_kb = strtol(pf + 8, NULL, 10);
    if (total_kb <= 0 || free_kb < 0 || free_kb > total_kb) return -1;
    return (total_kb - free_kb) / 4;
}

static int u64_cmp(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static int test_rm_rf_300_on_dir(const char *dir_path, uint64_t *out_dev) {
    enum { NFILES = 300 };
    if (mkdir(dir_path, 0755) != 0 && errno != EEXIST) {
        return fail("mkdir for 300-file test failed");
    }

    uint64_t inos[NFILES];
    uint64_t dev0 = 0;
    char path[256];

    for (int i = 0; i < NFILES; i++) {
        snprintf(path, sizeof(path), "%s/f_%03d.dat", dir_path, i);
        int fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0644);
        if (fd < 0) return fail("create file in 300-file dir failed");
        char tag[16];
        int len = snprintf(tag, sizeof(tag), "item-%03d\n", i);
        if (write(fd, tag, (size_t)len) != len) {
            close(fd);
            return fail("write file in 300-file dir failed");
        }
        close(fd);

        struct stat st;
        if (stat(path, &st) != 0) return fail("stat in 300-file dir failed");
        if (i == 0) dev0 = (uint64_t)st.st_dev;
        if ((uint64_t)st.st_dev != dev0) return fail("st_dev mismatch inside same dir");
        inos[i] = (uint64_t)st.st_ino;
    }

    qsort(inos, NFILES, sizeof(uint64_t), u64_cmp);
    for (int i = 1; i < NFILES; i++) {
        if (inos[i] == inos[i - 1] || inos[i] == 0) {
            return fail("duplicate or zero st_ino detected");
        }
    }

    /* Single-pass getdents64 (small 1024-byte buffer -> many chunks) with concurrent unlink */
    int dfd = open(dir_path, O_RDONLY | O_DIRECTORY);
    if (dfd < 0) return fail("open(O_DIRECTORY) failed");

    uint8_t dbuf[1024];
    int unlinked = 0;
    for (;;) {
        long nread = syscall(SYS_getdents64, dfd, dbuf, sizeof(dbuf));
        if (nread < 0) {
            close(dfd);
            return fail("getdents64 failed");
        }
        if (nread == 0) break;
        long pos = 0;
        while (pos < nread) {
            struct linux_dirent64 *d = (struct linux_dirent64 *)(dbuf + pos);
            if (d->d_reclen == 0) {
                close(dfd);
                return fail("invalid d_reclen=0");
            }
            if (strcmp(d->d_name, ".") != 0 && strcmp(d->d_name, "..") != 0) {
                snprintf(path, sizeof(path), "%s/%s", dir_path, d->d_name);
                struct stat st;
                if (stat(path, &st) != 0) {
                    close(dfd);
                    return fail("stat entry during getdents64 failed");
                }
                if ((uint64_t)st.st_ino != d->d_ino) {
                    close(dfd);
                    return fail("getdents64 d_ino != stat st_ino");
                }
                if (unlink(path) != 0) {
                    close(dfd);
                    return fail("unlink during getdents64 failed");
                }
                unlinked++;
            }
            pos += d->d_reclen;
        }
    }
    close(dfd);

    if (unlinked != NFILES) {
        printf("[v99_probe] unlinked=%d expected=%d in %s\n", unlinked, NFILES, dir_path);
        return fail("single-pass rm -rf did not remove 300/300 entries");
    }
    if (rmdir(dir_path) != 0) {
        return fail("rmdir after single-pass 300/300 unlink failed");
    }
    *out_dev = dev0;
    return 0;
}

static int test_1_rm_rf_and_inodes(void) {
    uint64_t dev_ram = 0, dev_ext2 = 0;
    if (test_rm_rf_300_on_dir("/tmp/v99_rm300_ram", &dev_ram) != 0) return 1;
    if (test_rm_rf_300_on_dir("/mnt/ext2/v99_rm300_ext2", &dev_ext2) != 0) return 1;
    if (dev_ram == dev_ext2) return fail("st_dev for RAM and ext2 must differ");
    printf("[v99_probe] PASS 1/4 rm_rf_300_and_unique_ino (dev_ram=%llu dev_ext2=%llu)\n",
           (unsigned long long)dev_ram, (unsigned long long)dev_ext2);
    fflush(stdout);
    return 0;
}

static int test_2_dynamic_tmpfs_200(void) {
    enum { NTMP = 200 };
    if (mkdir("/tmp/v99_dyn", 0755) != 0 && errno != EEXIST) return fail("mkdir /tmp/v99_dyn");

    long fr_before = read_used_frames();
    if (fr_before < 0) return fail("read_used_frames before tmpfs test");

    char path[128];
    char payload[64];
    memset(payload, 'Z', sizeof(payload));
    for (int i = 0; i < NTMP; i++) {
        snprintf(path, sizeof(path), "/tmp/v99_dyn/t_%03d.tmp", i);
        int fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0644);
        if (fd < 0) return fail("create tmpfs file failed");
        if (write(fd, payload, sizeof(payload)) != (ssize_t)sizeof(payload)) {
            close(fd);
            return fail("write tmpfs file failed");
        }
        close(fd);
    }

    /* Verify dynamic growth beyond initial 4 KiB page (24 KiB write + readback) */
    int gfd = open("/tmp/v99_dyn/grow24k.bin", O_CREAT | O_EXCL | O_RDWR, 0644);
    if (gfd < 0) return fail("create grow24k.bin failed");
    uint8_t blk[4096];
    for (int p = 0; p < 6; p++) {
        memset(blk, (int)(0x30 + p), sizeof(blk));
        if (write(gfd, blk, sizeof(blk)) != (ssize_t)sizeof(blk)) {
            close(gfd);
            return fail("grow24k write failed");
        }
    }
    if (lseek(gfd, 5 * 4096, SEEK_SET) != 5 * 4096) {
        close(gfd);
        return fail("grow24k lseek failed");
    }
    uint8_t check[64];
    if (read(gfd, check, sizeof(check)) != (ssize_t)sizeof(check) || check[0] != 0x35 || check[63] != 0x35) {
        close(gfd);
        return fail("grow24k verify failed");
    }
    close(gfd);

    long fr_peak = read_used_frames();
    if (fr_peak < 0) return fail("read_used_frames peak");
    /* Old eager 512 KiB/file would allocate 200 * 128 = 25600 frames (~100 MiB). */
    long peak_delta = fr_peak - fr_before;
    if (peak_delta > 2048) {
        printf("[v99_probe] tmpfs peak_delta=%ld frames (too large!)\n", peak_delta);
        return fail("tmpfs allocated excessive physical frames for 200 small files");
    }

    unlink("/tmp/v99_dyn/grow24k.bin");
    for (int i = 0; i < NTMP; i++) {
        snprintf(path, sizeof(path), "/tmp/v99_dyn/t_%03d.tmp", i);
        if (unlink(path) != 0) return fail("unlink tmpfs file failed");
    }
    if (rmdir("/tmp/v99_dyn") != 0) return fail("rmdir /tmp/v99_dyn failed");

    /* Verify concurrent /proc snapshots work independently without clobbering each other */
    int p1 = open("/proc/meminfo", O_RDONLY);
    int p2 = open("/proc/cpuinfo", O_RDONLY);
    if (p1 < 0 || p2 < 0) return fail("open concurrent /proc snapshots");
    char b1[128], b2[128];
    ssize_t r1 = read(p1, b1, sizeof(b1) - 1);
    ssize_t r2 = read(p2, b2, sizeof(b2) - 1);
    close(p1);
    close(p2);
    if (r1 <= 0 || r2 <= 0) return fail("read concurrent /proc snapshots");
    b1[r1] = '\0';
    b2[r2] = '\0';
    if (!strstr(b1, "MemTotal") || !strstr(b2, "processor")) {
        return fail("concurrent /proc snapshots collided");
    }

    printf("[v99_probe] PASS 2/4 dynamic_tmpfs_200 (peak_delta=%ld frames)\n", peak_delta);
    fflush(stdout);
    return 0;
}

static int test_3_posix_open_lseek_pathmax_rename(void) {
    /* 1. O_CREAT|O_EXCL, O_DIRECTORY, O_WRONLY on dir, O_ACCMODE checks on RAM & ext2 */
    const char *bases[2] = { "/tmp/v99_flags.txt", "/mnt/ext2/v99_flags.txt" };
    for (int k = 0; k < 2; k++) {
        unlink(bases[k]);
        int fd = open(bases[k], O_CREAT | O_EXCL | O_RDWR, 0644);
        if (fd < 0) return fail("initial O_CREAT|O_EXCL failed");
        if (write(fd, "0123456789ABCDEFGHIJ", 20) != 20) { close(fd); return fail("write flags file"); }
        close(fd);

        errno = 0;
        if (open(bases[k], O_CREAT | O_EXCL | O_RDWR, 0644) >= 0 || errno != EEXIST) {
            return fail("O_CREAT|O_EXCL did not return EEXIST");
        }
        errno = 0;
        if (open(bases[k], O_RDONLY | O_DIRECTORY) >= 0 || errno != ENOTDIR) {
            return fail("O_DIRECTORY on regular file did not return ENOTDIR");
        }
        int ro = open(bases[k], O_RDONLY);
        if (ro < 0) return fail("open O_RDONLY failed");
        errno = 0;
        if (write(ro, "X", 1) >= 0 || errno != EBADF) {
            close(ro);
            return fail("write on O_RDONLY fd did not return EBADF");
        }
        close(ro);

        int wo = open(bases[k], O_WRONLY);
        if (wo < 0) return fail("open O_WRONLY failed");
        char ch;
        errno = 0;
        if (read(wo, &ch, 1) >= 0 || errno != EBADF) {
            close(wo);
            return fail("read on O_WRONLY fd did not return EBADF");
        }
        close(wo);
    }

    /* Directory write-open must fail with EISDIR */
    errno = 0;
    if (open("/tmp", O_WRONLY) >= 0 || errno != EISDIR) {
        return fail("open(/tmp, O_WRONLY) did not return EISDIR");
    }
    /* Missing parent directory on O_CREAT must fail with ENOENT */
    errno = 0;
    if (open("/tmp/v99_missing_parent_xyz/file.txt", O_CREAT | O_RDWR, 0644) >= 0 || errno != ENOENT) {
        return fail("O_CREAT under missing parent did not return ENOENT");
    }

    /* 2. lseek on fd=0 redirected via dup2 to regular file */
    int saved_stdin = dup(0);
    if (saved_stdin < 0) return fail("dup(0) failed");
    int f0 = open("/tmp/v99_flags.txt", O_RDONLY);
    if (f0 < 0) { close(saved_stdin); return fail("open for dup2(0)"); }
    if (dup2(f0, 0) != 0) { close(f0); close(saved_stdin); return fail("dup2(f0, 0)"); }
    close(f0);
    off_t pos = lseek(0, 10, SEEK_SET);
    char lbuf[6] = {0};
    ssize_t lr = read(0, lbuf, 5);
    dup2(saved_stdin, 0);
    close(saved_stdin);
    if (pos != 10 || lr != 5 || memcmp(lbuf, "ABCDE", 5) != 0) {
        return fail("lseek/read on fd=0 redirected to regular file failed");
    }

    /* 3. Long path > 300 bytes (PATH_MAX = 4096) */
    char lp[512];
    strcpy(lp, "/tmp");
    const char *segs[6] = {
        "v99_long_path_component_alpha_01234567890123456789",
        "v99_long_path_component_beta__01234567890123456789",
        "v99_long_path_component_gamma_01234567890123456789",
        "v99_long_path_component_delta_01234567890123456789",
        "v99_long_path_component_epsil_01234567890123456789",
        "v99_long_path_component_zeta__01234567890123456789"
    };
    char dirs[6][512];
    for (int i = 0; i < 6; i++) {
        strcat(lp, "/");
        strcat(lp, segs[i]);
        strcpy(dirs[i], lp);
        if (mkdir(lp, 0755) != 0) return fail("mkdir long path failed");
    }
    char lp_file[560];
    snprintf(lp_file, sizeof(lp_file), "%s/deep_leaf.txt", lp);
    if (strlen(lp_file) <= 300) return fail("long path not > 300 bytes");
    int lfd = open(lp_file, O_CREAT | O_EXCL | O_RDWR, 0644);
    if (lfd < 0) return fail("open long path >300B failed");
    if (write(lfd, "LONGPATH_OK", 11) != 11) { close(lfd); return fail("write long path"); }
    close(lfd);
    struct stat lp_st;
    if (stat(lp_file, &lp_st) != 0 || lp_st.st_size != 11) return fail("stat long path failed");
    if (unlink(lp_file) != 0) return fail("unlink long path failed");
    for (int i = 5; i >= 0; i--) {
        if (rmdir(dirs[i]) != 0) return fail("rmdir long path failed");
    }

    /* 4. Safe rename (ENOENT leaves target intact, RAM subtree rename, EXDEV, ext2 atomic rename) */
    errno = 0;
    if (rename("/tmp/v99_nonexistent_src", "/tmp/v99_flags.txt") == 0 || errno != ENOENT) {
        return fail("rename nonexistent src did not return ENOENT");
    }
    struct stat st_keep;
    if (stat("/tmp/v99_flags.txt", &st_keep) != 0) {
        return fail("rename nonexistent src destroyed existing target");
    }
    errno = 0;
    if (rename("/tmp/v99_flags.txt", "/mnt/ext2/v99_xdev.txt") == 0 || errno != EXDEV) {
        return fail("cross-FS rename did not return EXDEV");
    }

    /* RAM directory rename must preserve child subtree */
    if (mkdir("/tmp/v99_rdir_old", 0755) != 0) return fail("mkdir rdir_old");
    int cfd = open("/tmp/v99_rdir_old/child.txt", O_CREAT | O_RDWR, 0644);
    if (cfd < 0 || write(cfd, "SUBTREE", 7) != 7) return fail("create child in rdir_old");
    close(cfd);
    if (rename("/tmp/v99_rdir_old", "/tmp/v99_rdir_new") != 0) return fail("rename RAM dir");
    char sub[8] = {0};
    cfd = open("/tmp/v99_rdir_new/child.txt", O_RDONLY);
    if (cfd < 0 || read(cfd, sub, 7) != 7 || memcmp(sub, "SUBTREE", 7) != 0) {
        if (cfd >= 0) close(cfd);
        return fail("RAM dir rename lost child subtree");
    }
    close(cfd);
    unlink("/tmp/v99_rdir_new/child.txt");
    rmdir("/tmp/v99_rdir_new");

    /* ext2 atomic rename + fchmod on unlinked open FD */
    if (rename("/mnt/ext2/v99_flags.txt", "/mnt/ext2/v99_flags_renamed.txt") != 0) {
        return fail("ext2 rename failed");
    }
    int ufd = open("/mnt/ext2/v99_flags_renamed.txt", O_RDWR);
    if (ufd < 0) return fail("reopen ext2 renamed file");
    if (unlink("/mnt/ext2/v99_flags_renamed.txt") != 0) { close(ufd); return fail("unlink open ext2"); }
    if (fchmod(ufd, 0600) != 0) { close(ufd); return fail("fchmod on unlinked ext2 fd failed"); }
    struct stat ust;
    if (fstat(ufd, &ust) != 0 || (ust.st_mode & 0777) != 0600) {
        close(ufd);
        return fail("fchmod mode not persisted on unlinked OpenInode");
    }
    close(ufd);
    unlink("/tmp/v99_flags.txt");

    printf("[v99_probe] PASS 3/4 posix_open_lseek_pathmax_rename\n");
    fflush(stdout);
    return 0;
}

static int test_4_ext2_multigroup_and_large_ftruncate(void) {
    struct statfs sfs;
    if (statfs("/mnt/ext2", &sfs) != 0) return fail("statfs /mnt/ext2 failed");
    if (sfs.f_files < 4096 || (uint64_t)sfs.f_blocks * (uint64_t)sfs.f_bsize <= 128ULL * 1024 * 1024) {
        printf("[v99_probe] ext2 statfs blocks=%llu bsize=%llu files=%llu\n",
               (unsigned long long)sfs.f_blocks, (unsigned long long)sfs.f_bsize,
               (unsigned long long)sfs.f_files);
        return fail("ext2 volume did not scale past 128 MiB / 2038 inodes");
    }

    /* Create 2,520 files across 12 subdirectories (210/dir) proving >2038 inode ceiling is gone */
    enum { NDIRS = 12, PER_DIR = 210 };
    char dpath[128], fpath[160];
    for (int d = 0; d < NDIRS; d++) {
        snprintf(dpath, sizeof(dpath), "/mnt/ext2/v99_mg_%02d", d);
        if (mkdir(dpath, 0755) != 0) return fail("mkdir multigroup dir failed");
        for (int i = 0; i < PER_DIR; i++) {
            snprintf(fpath, sizeof(fpath), "%s/n_%03d", dpath, i);
            int fd = open(fpath, O_CREAT | O_EXCL | O_RDWR, 0644);
            if (fd < 0) return fail("create file in >2500 multigroup test failed");
            if ((i & 31) == 0) {
                char msg[24];
                int len = snprintf(msg, sizeof(msg), "MG-%02d-%03d\n", d, i);
                if (write(fd, msg, (size_t)len) != len) {
                    close(fd);
                    return fail("write sampled multigroup file failed");
                }
            }
            close(fd);
        }
    }

    /* Spot-check last group's file, then remove all 2,520 files + 12 dirs cleanly */
    int sfd = open("/mnt/ext2/v99_mg_11/n_192", O_RDONLY);
    char sbuf[32] = {0};
    if (sfd < 0 || read(sfd, sbuf, 10) != 10 || memcmp(sbuf, "MG-11-192\n", 10) != 0) {
        if (sfd >= 0) close(sfd);
        return fail("verify sampled multigroup file failed");
    }
    close(sfd);

    for (int d = 0; d < NDIRS; d++) {
        snprintf(dpath, sizeof(dpath), "/mnt/ext2/v99_mg_%02d", d);
        for (int i = 0; i < PER_DIR; i++) {
            snprintf(fpath, sizeof(fpath), "%s/n_%03d", dpath, i);
            if (unlink(fpath) != 0) return fail("unlink multigroup file failed");
        }
        if (rmdir(dpath) != 0) return fail("rmdir multigroup dir failed");
    }

    /* Sparse + double-indirect ftruncate > 16 MiB (20 MiB) + chunked pwrite64/pread64 */
    const off_t kLargeSize = 20L * 1024L * 1024L;
    const off_t kWriteOff  = 18L * 1024L * 1024L + 123L;
    int lfd = open("/mnt/ext2/v99_large_20m.bin", O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (lfd < 0) return fail("open v99_large_20m.bin failed");
    if (ftruncate(lfd, kLargeSize) != 0) { close(lfd); return fail("ftruncate 20 MiB failed"); }

    struct stat lst;
    if (fstat(lfd, &lst) != 0 || lst.st_size != kLargeSize) {
        close(lfd);
        return fail("fstat size != 20 MiB after ftruncate");
    }

    /* 80 KiB pwrite64/pread64 (> 32 KiB chunk) at 18 MiB offset */
    enum { BIG_IO = 80 * 1024 };
    uint8_t *wbuf = malloc(BIG_IO);
    uint8_t *rbuf = malloc(BIG_IO);
    if (!wbuf || !rbuf) { free(wbuf); free(rbuf); close(lfd); return fail("malloc 80K"); }
    for (size_t i = 0; i < BIG_IO; i++) wbuf[i] = (uint8_t)((i * 37 + 11) & 0xFF);

    if (pwrite(lfd, wbuf, BIG_IO, kWriteOff) != BIG_IO) {
        free(wbuf); free(rbuf); close(lfd);
        return fail("pwrite 80 KiB at 18 MiB failed");
    }
    memset(rbuf, 0, BIG_IO);
    if (pread(lfd, rbuf, BIG_IO, kWriteOff) != BIG_IO || memcmp(wbuf, rbuf, BIG_IO) != 0) {
        free(wbuf); free(rbuf); close(lfd);
        return fail("pread 80 KiB at 18 MiB mismatch");
    }
    /* Verify sparse hole at 10 MiB reads as zeroes */
    uint8_t hole[4096];
    memset(hole, 0xAA, sizeof(hole));
    if (pread(lfd, hole, sizeof(hole), 10L * 1024L * 1024L) != (ssize_t)sizeof(hole)) {
        free(wbuf); free(rbuf); close(lfd);
        return fail("pread sparse hole failed");
    }
    for (size_t i = 0; i < sizeof(hole); i++) {
        if (hole[i] != 0) {
            free(wbuf); free(rbuf); close(lfd);
            return fail("sparse hole contained non-zero byte");
        }
    }
    free(wbuf);
    free(rbuf);
    if (fsync(lfd) != 0) { close(lfd); return fail("fsync 20 MiB file failed"); }
    close(lfd);
    sync();

    printf("[v99_probe] PASS 4/4 ext2_multigroup_2500_and_ftruncate_gt16m (files=%llu, 20MiB OK)\n",
           (unsigned long long)sfs.f_files);
    fflush(stdout);
    return 0;
}

static int run_nvme_4kn_test(void) {
    int fd = open("/dev/nvme0n1", O_RDWR);
    if (fd < 0) return fail("open /dev/nvme0n1 failed");

    const off_t kBase = 1024L * 1024L; /* 1 MiB (4 KiB aligned) */
    uint8_t guard_pre[4096], guard_post[4096], blk8k[8192], expect[8192], verify[8192];
    memset(guard_pre, 0x5A, sizeof(guard_pre));
    memset(guard_post, 0xA5, sizeof(guard_post));
    for (size_t i = 0; i < sizeof(blk8k); i++) blk8k[i] = (uint8_t)((i * 13 + 7) & 0xFF);
    memcpy(expect, blk8k, sizeof(expect));

    /* 1. Write surrounding 4 KiB guard blocks and aligned 8 KiB payload (exercises PRP1 + PRP2) */
    if (lseek(fd, kBase - 4096, SEEK_SET) != kBase - 4096 || write(fd, guard_pre, 4096) != 4096) {
        close(fd); return fail("write pre-guard 4K failed");
    }
    if (lseek(fd, kBase + 8192, SEEK_SET) != kBase + 8192 || write(fd, guard_post, 4096) != 4096) {
        close(fd); return fail("write post-guard 4K failed");
    }
    if (lseek(fd, kBase, SEEK_SET) != kBase || write(fd, blk8k, 8192) != 8192) {
        close(fd); return fail("aligned 8 KiB write failed");
    }
    /* Flush aligned 8 KiB + guards to media (exercises 16-sector batched PRP1+PRP2 + NVM FLUSH) */
    if (fsync(fd) != 0) { close(fd); return fail("fsync after aligned 8 KiB write failed"); }

    /* 2. Unaligned 512 B write inside first 4 KiB native block (isolated single-sector RMW) */
    uint8_t rmw1[512];
    for (size_t i = 0; i < sizeof(rmw1); i++) rmw1[i] = (uint8_t)(0xE0 ^ (i & 0x3F));
    if (lseek(fd, kBase + 512, SEEK_SET) != kBase + 512 || write(fd, rmw1, 512) != 512) {
        close(fd); return fail("unaligned 512B RMW write failed");
    }
    if (fsync(fd) != 0) { close(fd); return fail("fsync after 512B RMW write failed"); }
    memcpy(expect + 512, rmw1, 512);

    /* 3. Unaligned 1536 B write crossing 4 KiB native block boundary (3584..5120) */
    uint8_t rmw2[1536];
    for (size_t i = 0; i < sizeof(rmw2); i++) rmw2[i] = (uint8_t)(0x90 + (i % 53));
    if (lseek(fd, kBase + 3584, SEEK_SET) != kBase + 3584 || write(fd, rmw2, 1536) != 1536) {
        close(fd); return fail("cross-4KiB RMW write failed");
    }
    memcpy(expect + 3584, rmw2, 1536);

    /* 4. Flush hardware cache (NVM FLUSH 0x00) and verify exact byte-for-byte integrity */
    if (fsync(fd) != 0) { close(fd); return fail("fsync /dev/nvme0n1 failed"); }
    sync();

    uint8_t pre_rd[4096], post_rd[4096];
    if (lseek(fd, kBase - 4096, SEEK_SET) != kBase - 4096 || read(fd, pre_rd, 4096) != 4096) {
        close(fd); return fail("read pre-guard failed");
    }
    if (lseek(fd, kBase, SEEK_SET) != kBase || read(fd, verify, 8192) != 8192) {
        close(fd); return fail("read 8 KiB verify failed");
    }
    if (lseek(fd, kBase + 8192, SEEK_SET) != kBase + 8192 || read(fd, post_rd, 4096) != 4096) {
        close(fd); return fail("read post-guard failed");
    }
    close(fd);

    if (memcmp(pre_rd, guard_pre, 4096) != 0) return fail("pre-guard 4K corrupted");
    if (memcmp(post_rd, guard_post, 4096) != 0) return fail("post-guard 4K corrupted");
    if (memcmp(verify, expect, 8192) != 0) return fail("8 KiB 4Kn aligned+RMW payload mismatch");

    printf("[v99_probe] NVME4KN_PASS\n");
    fflush(stdout);
    return 0;
}

int v991_storage_edges(void);

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--nvme4kn") == 0) {
        return run_nvme_4kn_test();
    }
    if (v991_storage_edges() != 0) return 1;
    if (test_1_rm_rf_and_inodes() != 0) return 1;
    if (test_2_dynamic_tmpfs_200() != 0) return 1;
    if (test_3_posix_open_lseek_pathmax_rename() != 0) return 1;
    if (test_4_ext2_multigroup_and_large_ftruncate() != 0) return 1;
    printf("[v99_probe] ALL_PASS\n");
    fflush(stdout);
    return 0;
}
