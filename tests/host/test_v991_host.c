// Exercise the production formatter against sparse, seekable images.
#include "installer.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum { BS = 4096, BPG = 32768 };
static uint8_t example[INSTALL_EXAMPLE_MAX_BYTES];
static int fail_after = -1;

ssize_t __real_write(int, const void *, size_t);
ssize_t __wrap_write(int fd, const void *buf, size_t n) {
    if (fail_after == 0) {
        errno = EIO;
        return -1;
    }
    if (fail_after > 0) --fail_after;
    return __real_write(fd, buf, n);
}

static void read_at(int fd, void *dst, size_t n, uint64_t offset) {
    assert(inst_pread_all(fd, dst, n, offset) == 0);
}

int main(int argc, char **argv) {
    assert(argc == 3);
    uint64_t blocks = strtoull(argv[2], NULL, 10);
    assert(blocks == 32769 || blocks == 49152 || blocks == 4195328);
    int fd = open(argv[1], O_RDWR | O_TRUNC);
    assert(fd >= 0);
    install_layout_t lay = {.ext2_sectors = blocks * 8};
    for (size_t i = 0; i < sizeof example; ++i) example[i] = (uint8_t)(i * 13 + i / BS);

    lay.ext2_start_lba = UINT64_MAX - 7;
    assert(inst_format_and_populate_ext2(fd, &lay, example, 1) < 0);
    lay.ext2_start_lba = 1;
    assert(inst_format_and_populate_ext2(fd, &lay, example, 1) < 0);
    lay.ext2_start_lba = 0;
    lay.total_sectors = lay.ext2_sectors - 1;
    assert(inst_format_and_populate_ext2(fd, &lay, example, 1) < 0);
    lay.total_sectors++;
    assert(inst_format_and_populate_ext2(fd, &lay, example, sizeof example + 1) < 0);
    assert(lseek(fd, 0, SEEK_END) == 0);
    assert(ftruncate(fd, (off_t)(blocks * BS)) == 0);
    fail_after = 7;
    assert(inst_format_and_populate_ext2(fd, &lay, example, 1) < 0);
    fail_after = -1;
    assert(inst_format_and_populate_ext2(fd, &lay, example, sizeof example) == 0);

    const unsigned groups = blocks == 32769 ? 1 : (blocks == 49152 ? 2 : 129);
    uint8_t sb[1024], gdt[2 * BS], copy[2 * BS], inode[256], buf[BS];
    read_at(fd, sb, sizeof sb, 1024);
    assert(inst_get_le32(sb + 4) == (groups == 1 ? BPG : blocks));
    assert(inst_get_le32(sb) == groups * 8192);
    assert(inst_get_le16(sb + 88) == sizeof inode);
    assert(inst_get_le32(sb + 96) == 2 && inst_get_le32(sb + 100) == 1);
    size_t bytes = groups > 128 ? 2 * BS : BS;
    read_at(fd, gdt, bytes, BS);
    if (groups > 1) {
        read_at(fd, copy, sizeof sb, (uint64_t)BPG * BS);
        assert(inst_get_le16(copy + 90) == 1);
        read_at(fd, copy, bytes, (uint64_t)(BPG + 1) * BS);
        assert(!memcmp(copy, gdt, bytes));
    }
    if (groups == 129) assert(inst_get_le32(gdt + BS) == 128 * BPG);
    uint64_t table = (uint64_t)inst_get_le32(gdt + 8) * BS;
    read_at(fd, inode, sizeof inode, table + 17 * sizeof inode);
    assert(inst_get_le32(inode + 4) == sizeof example);
    for (unsigned i = 0; i < 12; ++i) {
        read_at(fd, buf, BS, (uint64_t)inst_get_le32(inode + 40 + i * 4) * BS);
        assert(!memcmp(buf, example + i * BS, BS));
    }
    assert(close(fd) == 0);
    printf("[PASS] v991 installer: %u groups, %zu GDT blocks\n", groups, bytes / BS);
    return 0;
}
