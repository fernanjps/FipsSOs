#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    printf("[v991] FAIL line %d: %s errno=%d\n", __LINE__, #expr, errno); \
    return 1; \
} } while (0)

static int dir_edges(const char *dir) {
    char path[320], buf[512];
    CHECK(mkdir(dir, 0755) == 0);
    size_t prefix = (size_t)snprintf(path, sizeof path, "%s/", dir);
    memset(path + prefix, 'n', 256);
    path[prefix + 256] = 0;
    CHECK(open(path, O_CREAT | O_RDWR, 0600) < 0 && errno == ENAMETOOLONG);
    path[prefix + 255] = 0;
    int fd = open(path, O_CREAT | O_RDWR, 0600);
    struct stat st;
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && close(fd) == 0);
    fd = open(dir, O_RDONLY | O_DIRECTORY);
    CHECK(fd >= 0);
    for (int pass = 0; pass < 2; ++pass) {
        CHECK(lseek(fd, 0, SEEK_SET) == 0);
        CHECK(syscall(SYS_getdents64, fd, buf, 1) == -1 && errno == EINVAL);
        CHECK(syscall(SYS_getdents64, fd, buf, 48) == 48);
        CHECK(syscall(SYS_getdents64, fd, buf, 279) == -1 && errno == EINVAL);
        CHECK(syscall(SYS_getdents64, fd, buf, 280) == 280);
        uint64_t ino;
        memcpy(&ino, buf, sizeof ino);
        CHECK(ino == st.st_ino && !memcmp(buf + 19, path + prefix, 256));
        CHECK(syscall(SYS_getdents64, fd, buf, sizeof buf) == 0);
    }
    CHECK(close(fd) == 0 && unlink(path) == 0 && rmdir(dir) == 0);
    return 0;
}

static int ram_edges(void) {
    const char *name = "/tmp/v991-open";
    int fd = open(name, O_CREAT | O_RDWR, 0600);
    int other = open(name, O_RDWR);
    CHECK(fd > 2 && other > 2);
    struct stat before, after;
    CHECK(fstat(fd, &before) == 0);
    for (int target = 0; target <= 2; ++target) {
        int saved = dup(target);
        CHECK(saved > 2 && dup2(fd, target) == target);
        struct iovec io[2] = {{"A", 1}, {"B", 1}};
        char bytes[2];
        int ok = lseek(target, 0, SEEK_SET) == 0 && writev(target, io, 2) == 2
            && pwrite(target, "C", 1, 1) == 1 && pread(target, bytes, 2, 0) == 2
            && !memcmp(bytes, "AC", 2) && lseek(target, 0, SEEK_CUR) == 2;
        CHECK(dup2(saved, target) == target && close(saved) == 0);
        CHECK(ok);
    }
    CHECK(pwrite(fd, "Z", 1, 65535) == 1);
    char *map = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, other, 0);
    CHECK(map != MAP_FAILED && map[0] == 'A');
    CHECK(ftruncate(fd, 1) == 0 && fstat(other, &after) == 0 && after.st_size == 1);
    CHECK(unlink(name) == 0);
    int fresh = open(name, O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(fresh >= 0 && pwrite(other, "T", 1, 65535) == 1);
    char gap;
    CHECK(pread(fd, &gap, 1, 1) == 1 && !gap);
    CHECK(fstat(fd, &after) == 0 && after.st_ino == before.st_ino && !after.st_nlink);
    CHECK(fstat(fresh, &after) == 0 && after.st_ino != before.st_ino && !after.st_size);
    CHECK(close(fd) == 0 && close(other) == 0 && close(fresh) == 0 && unlink(name) == 0);
    CHECK(map[0] == 'A' && munmap(map, 4096) == 0);
    return 0;
}

int v991_storage_edges(void) {
    // PATH_MAX includes the NUL byte. Repeated slashes keep the component short.
    char path[4097];
    memset(path, '/', sizeof path);
    path[4095] = 0;
    struct stat root;
    CHECK(stat(path, &root) == 0 && S_ISDIR(root.st_mode));
    path[4095] = '/';
    path[4096] = 0;
    CHECK(stat(path, &root) == -1 && errno == ENAMETOOLONG);
    CHECK(dir_edges("/tmp/v991-dir") == 0);
    CHECK(dir_edges("/mnt/ext2/v991-dir") == 0);
    CHECK(ram_edges() == 0);
    const char *name = "/mnt/ext2/v991-triple";
    int fd = open(name, O_CREAT | O_RDWR | O_TRUNC, 0600);
    const off_t at = (12LL + 1024 + 1024 * 1024) * 4096;
    struct stat st;
    char buf[4];
    CHECK(fd >= 0 && pwrite(fd, "edge", 4, at - 2) == 4);
    CHECK(fstat(fd, &st) == 0 && st.st_size == at + 2);
    CHECK(pread(fd, buf, 4, at - 2) == 4 && !memcmp(buf, "edge", 4));
    CHECK(ftruncate(fd, at) == 0 && pread(fd, buf, 4, at - 2) == 2);
    CHECK(pwrite(fd, "x", 1, at) == 1 && ftruncate(fd, 0) == 0);
    CHECK(close(fd) == 0 && unlink(name) == 0);
    puts("[v991] PASS dirent255, stdio, mmap, unlink, triple");
    return 0;
}
