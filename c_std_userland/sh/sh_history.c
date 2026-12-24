/* The mount table is authoritative. A plain directory in the initramfs
 * must never be mistaken for a mounted, writable device. */
#include "sh_readline.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef HISTORY_ROOT
#define HISTORY_ROOT ""
#endif

enum { EXT2, USB, RAM };
static const char *const paths[] = {
    HISTORY_ROOT "/mnt/ext2/root/.fips_history",
    HISTORY_ROOT "/mnt/usb0/.fips_history",
    HISTORY_ROOT "/tmp/.fips_history"
};
static char entries[CMD_HISTORY_MAX][CMD_HISTORY_LINE_LEN];
static size_t first, count;

size_t history_count(void) { return count; }
const char *history_at(size_t index) {
    return index < count ? entries[(first + index) % CMD_HISTORY_MAX] : NULL;
}

static int remember(const char *line) {
    if (!line[strspn(line, " \t")] || (count && !strcmp(history_at(count - 1), line))) return 0;
    strcpy(entries[(first + count) % CMD_HISTORY_MAX], line);
    if (count == CMD_HISTORY_MAX) first = (first + 1) % CMD_HISTORY_MAX;
    else ++count;
    return 1;
}

static unsigned writable_mounts(void) {
    FILE *file = fopen(HISTORY_ROOT "/proc/mounts", "r");
    unsigned mask = 1u << RAM;
    if (!file) return mask;
    char line[512], mount[64], type[32], mode[64];
    while (fgets(line, sizeof line, file)) {
        if (sscanf(line, "%*s %63s %31s %63s", mount, type, mode) != 3) continue;
        if (strcmp(mode, "rw") && strncmp(mode, "rw,", 3)) continue;
        if (!strcmp(mount, "/mnt/ext2") && !strcmp(type, "ext2")) mask |= 1u << EXT2;
        if (!strcmp(mount, "/mnt/usb0") && !strcmp(type, "vfat")) mask |= 1u << USB;
    }
    fclose(file);
    return mask;
}

static int open_history(int volume, int saving) {
    struct stat st;
    if (volume == EXT2) {
        const char *root = HISTORY_ROOT "/mnt/ext2/root";
        if (saving && mkdir(root, 0700) && errno != EEXIST) return -1;
        if (lstat(root, &st) || !S_ISDIR(st.st_mode)) return -1;
    }
    int flags = saving ? O_RDWR | O_CREAT : O_RDONLY;
    int fd = open(paths[volume], flags | O_NOFOLLOW | O_NONBLOCK, 0600);
    if (fd >= 0 && (fstat(fd, &st) || !S_ISREG(st.st_mode))) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Only accept complete printable lines. Bound work even on removable media
 * containing oversized files, or files interrupted during a write. */
static int load_fd(int fd, int *rewrite) {
    struct stat st;
    if (fstat(fd, &st)) return -1;
    const off_t limit = CMD_HISTORY_MAX * CMD_HISTORY_LINE_LEN;
    int discard = st.st_size > limit;
    if (discard && lseek(fd, -limit, SEEK_END) < 0) return -1;
    *rewrite = discard;
    first = count = 0;
    char block[4096], line[CMD_HISTORY_LINE_LEN];
    size_t used = 0;
    for (;;) {
        ssize_t n = read(fd, block, sizeof block);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return -1;
        if (!n) break;
        for (ssize_t i = 0; i < n; ++i) {
            unsigned char c = block[i];
            if (c == '\n') {
                line[used] = 0;
                if (discard || count == CMD_HISTORY_MAX) *rewrite = 1;
                if (!discard && !remember(line)) *rewrite = 1;
                used = discard = 0;
            } else if (c < 32 || c > 126 || used == sizeof line - 1) {
                discard = 1;
            } else if (!discard) line[used++] = (char)c;
        }
    }
    if (discard || used) *rewrite = 1;
    return 0;
}

static int write_entries(int fd, int rewrite) {
    if (rewrite && lseek(fd, 0, SEEK_SET) < 0) return -1;
    char block[4096];
    size_t pos = 0;
    off_t size = 0;
    for (size_t i = rewrite ? 0 : count - 1; i < count; ++i) {
        const char *cmd = history_at(i);
        size_t n = strlen(cmd);
        memcpy(block + pos, cmd, n);
        pos += n;
        block[pos++] = '\n';
        if (i + 1 < count && sizeof block - pos >= CMD_HISTORY_LINE_LEN) continue;
        for (size_t sent = 0; sent < pos;) {
            ssize_t w = write(fd, block + sent, pos - sent);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) return -1;
            sent += (size_t)w;
        }
        size += (off_t)pos;
        pos = 0;
    }
    return rewrite ? ftruncate(fd, size) : 0;
}

/* Re-read at the first Up and before appending, including after a GUI
 * session, so a long-lived parent shell sees commands from the PTY. */
static void sync_history(const char *cmd) {
    unsigned mask = writable_mounts();
    for (int volume = EXT2; volume <= RAM; ++volume) {
        if (!(mask & (1u << volume))) continue;
        int fd = open_history(volume, cmd != NULL);
        if (fd < 0) continue;
        int rewrite;
        int rc = load_fd(fd, &rewrite);
        if (!rc && cmd) {
            int full = count == CMD_HISTORY_MAX;
            int added = remember(cmd);
            if (added || rewrite) {
                rc = write_entries(fd, rewrite || full);
                if (!rc && volume != RAM) rc = fsync(fd);
            }
        }
        if (close(fd)) rc = -1;
        if (!rc) return;
    }
    if (cmd) remember(cmd);
}

void history_load(void) { sync_history(NULL); }

void history_save(const char *cmd) {
    if (cmd && cmd[strspn(cmd, " \t")] && strlen(cmd) < CMD_HISTORY_LINE_LEN)
        sync_history(cmd);
}
