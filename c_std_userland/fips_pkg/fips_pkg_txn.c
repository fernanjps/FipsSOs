/* Same-volume rename journal. No destination is truncated during staging. */
#include "fips_pkg.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int pkg_write_new(const char *path, const void *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0644);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, (const char *)data + off, len - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        off += (size_t)n;
    }
    if (!close(fd) && off == len) return 0;
    unlink(path);
    return -1;
}

int pkg_txn_begin(pkg_txn_t *tx, const char *root) {
    memset(tx, 0, sizeof(*tx));
    tx->root = root;
    if ((size_t)snprintf(tx->stage, sizeof(tx->stage), "%s/db/.txn", root) >= sizeof(tx->stage) ||
        fips_pkg_check_parents(tx->stage) || mkdir(tx->stage, 0700)) return -1;
    char path[192];
    snprintf(path, sizeof(path), "%s/db/files", tx->stage);
    if (fips_pkg_mkdir_p(path, 0700)) { pkg_txn_end(tx, 0); return -1; }
    return 0;
}

/* '+' publishes a new file, '-' retires an old one. Backups have unique
   names independent of the original basename (including on FAT32). */
static int move_one(pkg_txn_t *tx, const char *rel, const char *src, const char *dst, char op) {
    if (tx->count == tx->capacity) {
        size_t cap = tx->capacity ? tx->capacity * 2 : 16;
        char **p = realloc(tx->moved, cap * sizeof(*p));
        if (!p) return -1;
        tx->moved = p;
        tx->capacity = cap;
    }
    char *entry = malloc(strlen(rel) + 2);
    if (!entry) return -1;
    entry[0] = op;
    strcpy(entry+1, rel);
    if (rename(src, dst)) { free(entry); return -1; }
    tx->moved[tx->count++] = entry;
    return 0;
}

int pkg_txn_move(pkg_txn_t *tx, const char *rel, int publish) {
    char dest[416], other[416];
    if ((size_t)snprintf(dest, sizeof(dest), "%s/%s", tx->root, rel) >= sizeof(dest) ||
        fips_pkg_check_parents(dest)) return -1;
    struct stat st;
    if (!lstat(dest, &st)) {
        if (!S_ISREG(st.st_mode) && (publish || !S_ISLNK(st.st_mode))) return -1;
        snprintf(other, sizeof(other), "%s/old%zu", tx->stage, tx->count);
        if (move_one(tx, rel, dest, other, '-')) return -1;
    } else if (errno != ENOENT || !publish) return -1;
    if (!publish) return 0;
    if ((size_t)snprintf(other, sizeof(other), "%s/%s", tx->stage, rel) >= sizeof(other)) return -1;
    return move_one(tx, rel, other, dest, '+');
}

int pkg_txn_store(pkg_txn_t *tx, const fips_pkg_inst_t *items, size_t n) {
    return fips_pkg_db_save(tx->stage, items, n) ||
           fips_pkg_write_desktop_manifest(tx->stage, items, n) ||
           pkg_txn_move(tx, "apps.conf", 1) || pkg_txn_move(tx, "db/installed.idx", 1);
}

int pkg_txn_end(pkg_txn_t *tx, int commit) {
    int rc = 0;
    char path[416], backup[192];
    while (tx->count) {
        char *entry = tx->moved[--tx->count];
        snprintf(path, sizeof(path), "%s/%s", tx->root, entry+1);
        snprintf(backup, sizeof(backup), "%s/old%zu", tx->stage, tx->count);
        if (*entry == '-') {
            if (commit ? unlink(backup) : rename(backup, path)) rc = -1;
        } else if (!commit && unlink(path)) rc = -1;
        free(entry);
    }
    free(tx->moved);
    static const char *const files[] = {"apps.conf", "db/installed.idx", "db/APKINDEX", "db/repo.url"};
    for (size_t i = 0; i < sizeof(files)/sizeof(*files); ++i) {
        snprintf(path, sizeof(path), "%s/%s", tx->stage, files[i]);
        unlink(path);
    }
    snprintf(path, sizeof(path), "%s/db/files", tx->stage);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/db", tx->stage);
    rmdir(path);
    if (rmdir(tx->stage)) rc = -1;
    if (rc) fprintf(stderr, "[fips_pkg] Error recuperando transaccion %s\n", tx->stage);
    return rc;
}
