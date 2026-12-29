#ifndef FIPSOS_PROC_SNAPSHOT_H
#define FIPSOS_PROC_SNAPSHOT_H

#include <errno.h>
#include <string.h>
#include <unistd.h>

/* Each open of /proc/fipsos/security pins one complete kernel JSON snapshot.
 * Never mix generations by reopening after a short read or returning a prefix. */
static inline ssize_t read_snapshot(int fd, char *body, size_t capacity, int security) {
    static const char end[] = "\n  ]\n}\n";
    size_t len = 0;
    if (!body || !capacity) return -1;
    body[0] = '\0';
    for (;;) {
        char extra;
        size_t room = capacity - 1 - len;
        ssize_t got = read(fd, room ? body + len : &extra, room ? room : 1);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0 || (size_t)got > room) return -1;
        if (!got) break;
        if (memchr(body + len, '\0', (size_t)got)) return -1;
        len += (size_t)got;
        body[len] = '\0';
    }
    if (!security) return len && body[len-1] == '\n' ? (ssize_t)len : -1;
    /* An event or a nested object may also end in a closing brace. */
    if (len < sizeof end || body[0] != '{' ||
        memcmp(body + len - (sizeof end - 1), end, sizeof end - 1)) return -1;
    return (ssize_t)len;
}

static inline ssize_t read_security(int fd, char *body, size_t capacity) {
    return read_snapshot(fd, body, capacity, 1);
}
#endif
