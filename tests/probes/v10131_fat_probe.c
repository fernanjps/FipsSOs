/* QA only. Run on the disposable Live USB used by test_v1013_daily_firefox.py. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <unistd.h>

#define ROOT "/mnt/usb0/"
#define DEST ROOT "Fips inode.db"
#define ALIAS ROOT "//fIPS INODE.DB"
#define TEMP ROOT "Fips inode.tmp"
#define CHECK(expr) do { if (!(expr)) { printf("[FAIL] FAT32 line %d errno=%d\n", __LINE__, errno); return 1; } } while (0)

int main(void) {
    struct stat prev, st, src;
    struct statvfs fs;
    CHECK(!statvfs(ROOT, &fs) && fs.f_blocks && fs.f_bfree <= fs.f_blocks && !(fs.f_flag & ST_RDONLY));
    int victim = open(DEST, O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(victim >= 0 && !fstat(victim, &prev) && prev.st_ino && prev.st_ino <= INT64_MAX);
    int reader = open(ALIAS, O_RDONLY);
    CHECK(reader >= 0 && !fstat(reader, &st) && st.st_ino == prev.st_ino);
    CHECK(syscall(SYS_fallocate, reader, 0, 0, 1) == -1 && errno == EBADF);
    CHECK(syscall(SYS_fallocate, victim, 1, 0, 1) == -1 && errno == EOPNOTSUPP);
    CHECK(syscall(SYS_fallocate, victim, 0, INT64_MAX, 1) == -1 && errno == EFBIG);
    CHECK(!syscall(SYS_fallocate, victim, 0, 8, 8));
    CHECK(!syscall(SYS_fallocate, victim, 0, 0, 1));
    CHECK(!stat(ALIAS, &st) && st.st_dev == prev.st_dev && st.st_ino == prev.st_ino && st.st_size == 16);
    CHECK(!fstat(reader, &st) && st.st_size == 16 && st.st_ino == prev.st_ino);
    CHECK(write(victim, "a", 1) == 1);
    DIR *d = opendir(ROOT);
    CHECK(d);
    struct dirent *ent;
    while ((ent = readdir(d)) && strcasecmp(ent->d_name, "Fips inode.db")) {}
    CHECK(ent && ent->d_ino == prev.st_ino);
    CHECK(!closedir(d));

    int writer = open(TEMP, O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(writer >= 0 && write(writer, "b", 1) == 1 && !fstat(writer, &src));
    CHECK(src.st_ino != prev.st_ino && !rename(TEMP, ALIAS));
    CHECK(!stat(DEST, &st) && st.st_ino == src.st_ino && st.st_size == 1);
    CHECK(!fstat(reader, &st) && !st.st_nlink && st.st_size == 16 && st.st_ino == prev.st_ino);
    char c;
    CHECK(read(reader, &c, 1) == 1 && c == 'a');
    CHECK(!unlink(DEST) && !fstat(writer, &st) && !st.st_nlink);
    int fresh = open(DEST, O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(fresh >= 0 && !fstat(fresh, &st) && st.st_ino != src.st_ino && st.st_ino != prev.st_ino);
    CHECK(pwrite(writer, "c", 1, 0) == 1 && pread(writer, &c, 1, 0) == 1 && c == 'c');
    CHECK(!fstat(fresh, &st) && st.st_size == 0);
    CHECK(!close(fresh) && !close(reader) && !close(writer) && !close(victim) && !unlink(DEST));
    puts("[PASS] FAT32 ABI");
    return 0;
}
