/*
 * FipSOs v10.19.0 - fips_pkg_tar.c
 * Two-pass ustar/PAX tar reader/extractor for multi-member .apk and .tar.gz archives.
 * Strictly rejects path traversal (..), absolute paths, device nodes, and symlink escapes.
 */

#include "fips_pkg.h"
#include "fips_str.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

int fips_pkg_validate_relpath(const char *raw, char *clean, size_t cap) {
    if (!raw || !*raw || !clean || cap < 4) return FIPS_PKG_ERR_TRAVERSAL;
    if (raw[0] == '/') return FIPS_PKG_ERR_TRAVERSAL;
    const char *p = raw;
    while (p[0] == '.' && p[1] == '/') p += 2;
    size_t out = 0;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *seg = p;
        while (*p && *p != '/') {
            unsigned char c = (unsigned char)*p;
            if (c < 0x20U || c == 0x7FU || c == '\\') return FIPS_PKG_ERR_TRAVERSAL;
            p++;
        }
        size_t slen = (size_t)(p - seg);
        if (slen == 1 && seg[0] == '.') continue;
        if (slen == 2 && seg[0] == '.' && seg[1] == '.') return FIPS_PKG_ERR_TRAVERSAL;
        if (out > 0) {
            if (out + 1 >= cap) return FIPS_PKG_ERR_TRAVERSAL;
            clean[out++] = '/';
        }
        if (out + slen >= cap) return FIPS_PKG_ERR_TRAVERSAL;
        memcpy(clean + out, seg, slen);
        out += slen;
    }
    clean[out] = '\0';
    return out > 0 ? FIPS_PKG_OK : FIPS_PKG_ERR_TRAVERSAL;
}

/* Resolve only leading ".." segments. A later ".." could cross a symlink. */
static int resolve_link(const char *rel, const char *target, char out[240]) {
    if (!rel || !target || !*target || *target == '/') return FIPS_PKG_ERR_TRAVERSAL;
    const char *slash = strrchr(rel, '/');
    size_t parent = slash ? (size_t)(slash - rel) : 0;
    while (*target) {
        size_t n = strcspn(target, "/");
        if (n == 2 && !memcmp(target, "..", 2)) {
            if (!parent) return FIPS_PKG_ERR_TRAVERSAL;
            while (parent && rel[parent-1] != '/') --parent;
            if (parent) --parent;
        } else if (n != 1 || target[0] != '.') break;
        target += n;
        while (*target == '/') ++target;
    }
    char combined[512];
    if (parent >= 240 || (size_t)snprintf(combined, sizeof(combined), "%.*s%s%s",
        (int)parent, rel, parent ? "/" : "", target) >= sizeof(combined) ||
        fips_pkg_validate_relpath(combined, out, 240) || !fips_pkg_payload_path(out))
        return FIPS_PKG_ERR_TRAVERSAL;
    return 0;
}

int fips_pkg_validate_link_target(const char *entry_rel, const char *target) {
    char out[240];
    return resolve_link(entry_rel, target, out);
}

static int is_apk_meta_entry(const char *rel) {
    return strcmp(rel, ".PKGINFO") == 0
        || strncmp(rel, ".SIGN.", 6) == 0
        || strncmp(rel, ".pre-", 5) == 0
        || strncmp(rel, ".post-", 6) == 0
        || strcmp(rel, ".trigger") == 0;
}

void fips_pkg_extract_res_free(fips_pkg_extract_res_t *res) {
    if (!res) return;
    for (size_t i = 0; i < res->file_count; i++) free(res->files[i]);
    free(res->files);
    for (size_t i = 0; i < res->dir_count; ++i) free(res->created_dirs[i]);
    free(res->created_dirs);
    memset(res, 0, sizeof(*res));
}

static int res_push_file(fips_pkg_extract_res_t *res, const char *rel) {
    if (res->file_count >= FIPS_PKG_MAX_FILES) return -1;
    if (res->file_count == res->file_cap) {
        size_t ncap = res->file_cap ? res->file_cap * 2U : 32U;
        if (ncap > FIPS_PKG_MAX_FILES) ncap = FIPS_PKG_MAX_FILES;
        char **nf = realloc(res->files, ncap * sizeof(char *));
        if (!nf) return -1;
        res->files = nf;
        res->file_cap = ncap;
    }
    char *copy = malloc(strlen(rel) + 1);
    if (!copy) return -1;
    strcpy(copy, rel);
    res->files[res->file_count++] = copy;
    return 0;
}

static void parse_desktop_meta(const uint8_t *data, size_t len, const char *root_dir,
                               fips_pkg_extract_res_t *res) {
    if (len > 65536 || memchr(data, 0, len) || memchr(data, '|', len)) return;
    char *txt = malloc(len + 1);
    if (!txt) return;
    memcpy(txt, data, len);
    txt[len] = '\0';
    char *cur = txt;
    while (*cur) {
        char *eol = strchr(cur, '\n');
        if (eol) *eol = '\0';
        size_t l = strlen(cur);
        if (l > 0 && cur[l - 1] == '\r') cur[--l] = '\0';
        if (strncmp(cur, "Name=", 5) == 0 && cur[5]) {
            fips_strlcpy(res->gui_title, cur + 5, sizeof(res->gui_title));
            res->is_gui = 1;
        } else if (strncmp(cur, "Exec=", 5) == 0 && cur[5]) {
            char bin[64];
            const char *e = cur + 5;
            while (*e == ' ') e++;
            size_t bl = strcspn(e, " \t");
            if (bl > 0 && bl < sizeof(bin)) {
                memcpy(bin, e, bl);
                bin[bl] = '\0';
                char clean_bin[80];
                const char *rel_in = (bin[0] == '/') ? (bin + 1) : bin;
                if (fips_pkg_validate_relpath(rel_in, clean_bin, sizeof(clean_bin)) == FIPS_PKG_OK) {
                    int written;
                    if (bin[0] == '/') {
                        written = snprintf(res->gui_exec, sizeof(res->gui_exec), "%s/%s", root_dir, clean_bin);
                    } else {
                        written = snprintf(res->gui_exec, sizeof(res->gui_exec), "%s/usr/bin/%s", root_dir, clean_bin);
                    }
                    if (written < 0 || written >= 64) res->gui_exec[0] = 0;
                    else res->is_gui = 1;
                }
            }
        } else if (strncmp(cur, "Keywords=", 9) == 0 && cur[9]) {
            fips_strlcpy(res->gui_kw, cur + 9, sizeof(res->gui_kw));
            for (char *p = res->gui_kw; *p; p++) if (*p == ';') *p = ' ';
        }
        if (!eol) break;
        cur = eol + 1;
    }
    free(txt);
}

static int write_extracted_file(const char *root_dir, const char *rel,
                                const uint8_t *data, size_t len, unsigned mode,
                                fips_pkg_extract_res_t *res) {
    char full[384];
    int n = snprintf(full, sizeof(full), "%s/%s", root_dir, rel);
    if (n <= 0 || (size_t)n >= sizeof(full)) return FIPS_PKG_ERR_IO;
    char *slash = strrchr(full, '/');
    if (slash && slash > full) {
        *slash = '\0';
        if (pkg_make_payload_dirs(full, res) != 0) return FIPS_PKG_ERR_IO;
        *slash = '/';
    }
    mode_t eff_mode = (mode_t)(mode ? (mode & 0777) : 0644);
    int fd = open(full, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, eff_mode);
    if (fd < 0) return FIPS_PKG_ERR_IO;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) { close(fd); unlink(full); return FIPS_PKG_ERR_IO; }
        off += (size_t)w;
    }
    if (close(fd) != 0) { unlink(full); return FIPS_PKG_ERR_IO; }
    (void)chmod(full, eff_mode);
    return FIPS_PKG_OK;
}

/* Keep package data separate from installer state, including on case-insensitive FAT. */
int fips_pkg_payload_path(const char *rel) {
    size_t n = strcspn(rel, "/");
    if ((n == 2 && !strncasecmp(rel, "db", 2)) ||
        (n == 9 && !strncasecmp(rel, "apps.conf", 9))) return 0;
    for (const char *p = rel; *p; ++p)
        if (*p == ':' || *p == '|' || ((*p == '.' || *p == ' ') && (!p[1] || p[1] == '/'))) return 0;
    return 1;
}

static int ancestor(const char *a, const char *b) {
    size_t n = strlen(a);
    return !strncmp(a, b, n) && b[n] == '/';
}

typedef struct {
    char rel[240];
    char type;
    char *target;
} planned_t;

/* Test targets against the entire plan, including subsequent gzip members.
   Links may point to ordinary files, never through another link. */
static int check_targets(const char *root, const planned_t *plan, size_t count) {
    for (size_t i = 0; i < count; ++i) {
        const char *target = plan[i].target;
        if (!target) continue;
        char path[384];
        if ((size_t)snprintf(path, sizeof(path), "%s/%s", root, target) >= sizeof(path) ||
            fips_pkg_check_parents(path)) return FIPS_PKG_ERR_TRAVERSAL;
        struct stat st;
        if (!lstat(path, &st)) {
            if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) return FIPS_PKG_ERR_TRAVERSAL;
        } else if (errno != ENOENT) return FIPS_PKG_ERR_IO;
        for (size_t j = 0; j < count; ++j) {
            if (plan[j].type == '2' &&
                (!strcmp(plan[j].rel, target) || ancestor(plan[j].rel, target)))
                return FIPS_PKG_ERR_TRAVERSAL;
        }
    }
    return 0;
}

static int process_tar(const uint8_t *tar, size_t len, const char *root, planned_t *plan,
                       size_t *count, fips_pkg_extract_res_t *res) {
    fips_tar_entry_t e;
    size_t pos = 0;
    int rc;
    while ((rc = fips_tar_next(tar, len, &pos, &e)) > 0) {
        /* Hardlinks are archive-root relative, never symlink-relative. Fail closed on
           filesystems without hardlink support instead of dropping the entry. */
        if (e.type != '0' && e.type != '5' && e.type != '2') return FIPS_PKG_ERR_TRAVERSAL;
        if (e.type == '5' && (!strcmp(e.path, ".") || !strcmp(e.path, "./"))) continue;
        char rel[240], full[384], target[240];
        if (fips_pkg_validate_relpath(e.path, rel, sizeof(rel)) || !fips_pkg_payload_path(rel) ||
            (e.type == '2' && resolve_link(rel, e.link, target)))
            return FIPS_PKG_ERR_TRAVERSAL;
        if (*count >= FIPS_PKG_MAX_FILES) return FIPS_PKG_ERR_FORMAT;
        size_t idx = (*count)++;
        if (is_apk_meta_entry(rel)) continue;
        if ((size_t)snprintf(full, sizeof(full), "%s/%s", root, rel) >= sizeof(full))
            return FIPS_PKG_ERR_TRAVERSAL;
        if (!res) {
            if (fips_pkg_check_parents(full)) return FIPS_PKG_ERR_TRAVERSAL;
            struct stat st;
            if (lstat(full, &st) == 0) {
                if (e.type != '5' || !S_ISDIR(st.st_mode)) return FIPS_PKG_ERR_TRAVERSAL;
            } else if (errno != ENOENT) return FIPS_PKG_ERR_IO;
            for (size_t i = 0; i < idx; ++i) {
                if (!plan[i].type) continue;
                if ((!strcmp(plan[i].rel, rel) && (e.type != '5' || plan[i].type != '5')) ||
                    (plan[i].type != '5' && ancestor(plan[i].rel, rel)) ||
                    (e.type != '5' && ancestor(rel, plan[i].rel))) return FIPS_PKG_ERR_TRAVERSAL;
            }
            strcpy(plan[idx].rel, rel);
            plan[idx].type = e.type;
            if (e.type == '2' && !(plan[idx].target = strdup(target))) return FIPS_PKG_ERR_IO;
            continue;
        }
        if (e.type == '5') {
            if (pkg_make_payload_dirs(full, res)) return FIPS_PKG_ERR_IO;
            continue;
        }
        if (e.type == '2') {
            char *sl = strrchr(full, '/');
            *sl = 0;
            if (pkg_make_payload_dirs(full, res)) return FIPS_PKG_ERR_IO;
            *sl = '/';
            if (symlink(e.link, full)) return FIPS_PKG_ERR_IO;
        } else {
            if (write_extracted_file(root, rel, e.data, e.size, e.mode, res)) return FIPS_PKG_ERR_IO;
            size_t n = strlen(rel);
            if (!strncmp(rel, "usr/share/applications/", 23) && !strcmp(rel+n-8, ".desktop"))
                parse_desktop_meta(e.data, e.size, root, res);
        }
        if (res_push_file(res, rel)) { unlink(full); return FIPS_PKG_ERR_IO; }
    }
    return rc ? FIPS_PKG_ERR_FORMAT : 0;
}

static int next_member(const uint8_t *apk, size_t len, size_t *off, size_t *budget,
                       uint8_t **tar, size_t *size) {
    size_t used = 0;
    if (!*budget) return FIPS_PKG_ERR_FORMAT;
    int rc = fips_pkg_inflate_gzip_member(apk + *off, len - *off, tar, size, &used, *budget);
    if (rc) return rc;
    *budget -= *size;
    *off += used;
    return 0;
}

int fips_pkg_extract_apk(const uint8_t *apk, size_t len, const char *root,
                         fips_pkg_extract_res_t *res) {
    if (!res) return FIPS_PKG_ERR_ARG;
    memset(res, 0, sizeof(*res));
    if (!apk || len < 18 || len > FIPS_PKG_MAX_APK_BYTES || !root || !*root)
        return FIPS_PKG_ERR_ARG;
    planned_t *plan = calloc(FIPS_PKG_MAX_FILES, sizeof(*plan));
    if (!plan) return FIPS_PKG_ERR_IO;
    int rc = 0;
    for (int pass = 0; pass < 2 && !rc; ++pass) {
        size_t off = 0, count = 0, members = 0, budget = FIPS_PKG_MAX_MEMBER_BYTES;
        while (off < len && !rc) {
            uint8_t *tar = NULL;
            size_t size = 0;
            if (++members > 8) { rc = FIPS_PKG_ERR_FORMAT; break; }
            rc = next_member(apk, len, &off, &budget, &tar, &size);
            if (!rc) rc = process_tar(tar, size, root, plan, &count, pass ? res : NULL);
            free(tar);
        }
        if (!count && !rc) rc = FIPS_PKG_ERR_FORMAT;
        if (!pass) {
            if (!rc) rc = check_targets(root, plan, count);
            for (size_t i = 0; i < count; ++i) free(plan[i].target);
        }
    }
    free(plan);
    if (rc) {
        fips_pkg_rollback(root, res);
        fips_pkg_extract_res_free(res);
    }
    return rc;
}

int fips_pkg_extract_targz_member(const uint8_t *tgz, size_t len, const char *target,
                                  uint8_t **data, size_t *size, size_t budget) {
    if (!tgz || !target || !data || !size) return FIPS_PKG_ERR_ARG;
    *data = NULL;
    *size = 0;
    size_t off = 0, members = 0;
    int rc = 0;
    while (off < len && !rc) {
        if (++members > 8) { rc = FIPS_PKG_ERR_FORMAT; break; }
        uint8_t *tar = NULL;
        size_t bytes = 0, pos = 0;
        rc = next_member(tgz, len, &off, &budget, &tar, &bytes);
        if (rc) break;
        fips_tar_entry_t e;
        int more;
        while ((more = fips_tar_next(tar, bytes, &pos, &e)) > 0) {
            char rel[260];
            if (fips_pkg_validate_relpath(e.path, rel, sizeof(rel))) { rc = FIPS_PKG_ERR_FORMAT; break; }
            if (strcmp(rel, target)) continue;
            if (*data || e.type != '0' || memchr(e.data, 0, e.size)) { rc = FIPS_PKG_ERR_FORMAT; break; }
            *data = malloc(e.size + 1);
            if (!*data) { rc = FIPS_PKG_ERR_IO; break; }
            memcpy(*data, e.data, e.size);
            (*data)[e.size] = 0;
            *size = e.size;
        }
        if (more < 0) rc = FIPS_PKG_ERR_FORMAT;
        free(tar);
    }
    if (rc) { free(*data); *data = NULL; *size = 0; return rc; }
    return *data ? 0 : FIPS_PKG_ERR_NOTFOUND;
}
