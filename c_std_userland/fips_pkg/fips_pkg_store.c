/*
 * FipSOs v10.18.1 - fips_pkg_store.c
 * Live-RO safe root selection (/mnt/usb0/fips_apps RW vs /tmp/fips_apps RAM),
 * installed DB (<root>/db/installed.idx), per-package file manifests, desktop
 * apps.conf generation, list and clean remove.
 */

#include "fips_pkg.h"
#include "fips_str.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <unistd.h>

static int has_path_prefix(const char *path, const char *prefix) {
    size_t plen = strlen(prefix);
    return strncmp(path, prefix, plen) == 0 && (path[plen] == '\0' || path[plen] == '/');
}

int fips_pkg_valid_name(const char *name) {
    if (!name || !*name) return 0;
    size_t len = strlen(name);
    if (len >= 64) return 0;
    if (strcmp(name, ".") == 0 || strstr(name, "..") || name[0] == '-' || name[len - 1] == '.') return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        if (!(isalnum(c) || c == '-' || c == '_' || c == '.' || c == '+')) return 0;
    }
    return 1;
}

int fips_pkg_is_protected_internal(const char *path) {
    if (!path || path[0] != '/') return 0;
    return has_path_prefix(path, "/mnt/ext2")
        || has_path_prefix(path, "/mnt/fat0")
        || has_path_prefix(path, "/mnt/nvme0")
        || has_path_prefix(path, "/disk");
}

int fips_pkg_usb_mount_line(const char *line) {
    if (!line || strlen(line) >= 512) return 0;
    char copy[512], *fields[6], *save = NULL;
    strcpy(copy, line);
    for (int i = 0; i < 6; i++) {
        fields[i] = strtok_r(i ? NULL : copy, " \t\n", &save);
        if (!fields[i]) return 0;
    }
    if (strtok_r(NULL, " \t\n", &save)) return 0;
    if (strcmp(fields[1], FIPS_PKG_USB_MOUNT) != 0) return 0;
    if (strcmp(fields[2], "vfat") != 0 && strcmp(fields[2], "ext2") != 0) return 0;
    if (strncmp(fields[0], "/dev/usb0", 9) != 0) return 0;
    const char *part = fields[0] + 9;
    if (*part) {
        if (*part++ != 'p' || !*part || strspn(part, "0123456789") != strlen(part)) return 0;
    }
    int rw = 0;
    for (char *opt = strtok_r(fields[3], ",", &save); opt; opt = strtok_r(NULL, ",", &save)) {
        if (strcmp(opt, "ro") == 0) return 0;
        if (strcmp(opt, "rw") == 0) rw++;
    }
    return rw == 1;
}

static int verify_usb_rw_mounted(void) {
    struct stat st;
    if (lstat(FIPS_PKG_USB_MOUNT, &st) != 0 || !S_ISDIR(st.st_mode)) return 0;
    struct statvfs sv;
    if (statvfs(FIPS_PKG_USB_MOUNT, &sv) != 0 || (sv.f_flag & ST_RDONLY)) return 0;
    if (access(FIPS_PKG_USB_MOUNT, W_OK | X_OK) != 0) return 0;
    FILE *fp = fopen("/proc/mounts", "r");
    if (!fp) return 0;
    char line[512];
    int matches = 0;
    while (fgets(line, sizeof(line), fp)) {
        if (fips_pkg_usb_mount_line(line)) matches++;
    }
    fclose(fp);
    return matches == 1;
}

static int record_directory(fips_pkg_extract_res_t *res, const char *path) {
    if (res->dir_count == FIPS_PKG_MAX_FILES) return -1;
    if (res->dir_count == res->dir_cap) {
        size_t cap = res->dir_cap ? res->dir_cap * 2 : 16;
        char **dirs = realloc(res->created_dirs, cap * sizeof(*dirs));
        if (!dirs) return -1;
        res->created_dirs = dirs;
        res->dir_cap = cap;
    }
    char *copy = strdup(path);
    if (!copy) return -1;
    res->created_dirs[res->dir_count++] = copy;
    return 0;
}

/* Inspect every component with lstat. EEXIST can also mean a symlink. */
static int walk_dirs(const char *path, unsigned mode, int create, fips_pkg_extract_res_t *res) {
    if (!path || path[0] != '/' || strlen(path) >= 416) return -1;
    char buf[416];
    strcpy(buf, path);
    for (char *p = buf + 1; ; ++p) {
        if (*p && *p != '/') continue;
        int last = !*p;
        if (!create && last) return 0;
        *p = 0;
        struct stat st;
        if (lstat(buf, &st)) {
            if (errno != ENOENT) return -1;
            if (!create) return 0;
            if (mkdir(buf, (mode_t)mode)) return -1;
            if (res && record_directory(res, buf)) { rmdir(buf); return -1; }
            if (lstat(buf, &st)) return -1;
        }
        if (!S_ISDIR(st.st_mode)) return -1;
        if (last) return 0;
        *p = '/';
    }
}

int fips_pkg_check_parents(const char *path) { return walk_dirs(path, 0, 0, NULL); }
int fips_pkg_mkdir_p(const char *path, unsigned mode) { return walk_dirs(path, mode, 1, NULL); }
int pkg_make_payload_dirs(const char *path, fips_pkg_extract_res_t *res) {
    return walk_dirs(path, 0755, 1, res);
}

int fips_pkg_select_root(int ephemeral, const char *override_root, fips_pkg_root_t *out) {
    if (!out) return FIPS_PKG_ERR_ARG;
    memset(out, 0, sizeof(*out));

    if (override_root && override_root[0]) {
        if (override_root[0] != '/' || strstr(override_root, "..") != NULL) {
            return FIPS_PKG_ERR_ARG;
        }
        char clean[128];
        if (fips_pkg_validate_relpath(override_root+1, clean, sizeof(clean)) ||
            strcmp(clean, override_root+1) || strpbrk(clean, ":|")) return FIPS_PKG_ERR_ARG;
        if (strncmp(override_root, "/tmp/", 5) &&
            (strcmp(override_root, FIPS_PKG_USB_ROOT) || ephemeral || !verify_usb_rw_mounted())) {
            return FIPS_PKG_ERR_RO;
        }
        if (fips_strlcpy(out->path, override_root, sizeof(out->path)) >= sizeof(out->path)) {
            return FIPS_PKG_ERR_ARG;
        }
        char probe[160];
        snprintf(probe, sizeof(probe), "%s/db", out->path);
        if (fips_pkg_check_parents(probe)) return FIPS_PKG_ERR_RO;
        out->is_usb = has_path_prefix(override_root, FIPS_PKG_USB_MOUNT);
        fips_strlcpy(out->origin, out->is_usb ? "USB RW" : "RAM", sizeof(out->origin));
        return FIPS_PKG_OK;
    }

    if (!ephemeral && verify_usb_rw_mounted()) {
        fips_strlcpy(out->path, FIPS_PKG_USB_ROOT, sizeof(out->path));
        fips_strlcpy(out->origin, "USB RW", sizeof(out->origin));
        out->is_usb = 1;
        return FIPS_PKG_OK;
    }

    fips_strlcpy(out->path, FIPS_PKG_RAM_ROOT, sizeof(out->path));
    fips_strlcpy(out->origin, "RAM", sizeof(out->origin));
    out->is_usb = 0;
    return FIPS_PKG_OK;
}

int fips_pkg_ensure_layout(const fips_pkg_root_t *root) {
    if (!root || !root->path[0]) return FIPS_PKG_ERR_ARG;
    static const char *const subs[] = { "", "/db", "/db/files", "/usr", "/usr/bin", "/usr/lib" };
    for (size_t i = 0; i < sizeof(subs) / sizeof(subs[0]); i++) {
        char p[256];
        int n = snprintf(p, sizeof(p), "%s%s", root->path, subs[i]);
        if (n <= 0 || (size_t)n >= sizeof(p)) return FIPS_PKG_ERR_IO;
        if (fips_pkg_mkdir_p(p, 0755) != 0) return FIPS_PKG_ERR_IO;
    }
    return FIPS_PKG_OK;
}

void fips_pkg_sync_if_usb(const fips_pkg_root_t *root) {
    if (root && root->is_usb) {
        (void)syscall(SYS_sync);
    }
}

static void sanitize_field(char *s) {
    for (; *s; s++) {
        if (*s == '|' || *s == '\r' || *s == '\n' || (unsigned char)*s < 32U) *s = ' ';
    }
}

int pkg_decimal(const char *s, uint64_t *value) {
    if (!*s || strspn(s, "0123456789") != strlen(s)) return -1;
    errno = 0;
    *value = strtoull(s, NULL, 10);
    return errno ? -1 : 0;
}

static int read_record(FILE *fp, char *buf, size_t cap) {
    size_t n = 0;
    for (;;) {
        int c = fgetc(fp);
        if (c == EOF) return ferror(fp) || n ? -1 : 0;
        if (c == '\n') {
            if (n && buf[n-1] == '\r') --n;
            buf[n] = 0;
            return 1;
        }
        if (!c || n+1 >= cap) return -1;
        buf[n++] = (char)c;
    }
}

FILE *pkg_open_record(const char *path) {
    if (fips_pkg_check_parents(path)) { errno = EINVAL; return NULL; }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode)) {
        close(fd);
        errno = EINVAL;
        return NULL;
    }
    FILE *fp = fdopen(fd, "r");
    if (!fp) close(fd);
    return fp;
}

int fips_pkg_db_load(const char *root_path, fips_pkg_inst_t *items, size_t cap, size_t *out_count) {
    *out_count = 0;
    char path[256], line[512];
    if ((size_t)snprintf(path, sizeof(path), "%s/db/installed.idx", root_path) >= sizeof(path)) return -1;
    FILE *fp = pkg_open_record(path);
    if (!fp) return errno == ENOENT ? 0 : -1;
    size_t n = 0;
    int rc;
    while ((rc = read_record(fp, line, sizeof(line))) > 0) {
        if (!*line || line[0] == '#') continue;
        if (n == cap) break;
        char *fields[7], *p = line;
        for (int i = 0; i < 7; ++i) {
            fields[i] = p;
            char *sep = strchr(p, '|');
            if (!!sep != (i < 6)) goto invalid;
            if (sep) { *sep = 0; p = sep + 1; }
        }
        fips_pkg_inst_t *it = &items[n];
        if (!fips_pkg_valid_name(fields[0]) || !fips_pkg_valid_name(fields[1]) ||
            strlen(fields[2]) != 64 || strspn(fields[2], "0123456789abcdefABCDEF") != 64 ||
            pkg_decimal(fields[3], &it->size) ||
            fips_strlcpy(it->gui_title, fields[4], sizeof(it->gui_title)) >= sizeof(it->gui_title) ||
            fips_strlcpy(it->gui_exec, fields[5], sizeof(it->gui_exec)) >= sizeof(it->gui_exec) ||
            fips_strlcpy(it->gui_kw, fields[6], sizeof(it->gui_kw)) >= sizeof(it->gui_kw)) break;
        for (size_t j = 0; j < n; ++j) if (!strcmp(items[j].name, fields[0])) goto invalid;
        strcpy(it->name, fields[0]);
        strcpy(it->version, fields[1]);
        strcpy(it->sha256, fields[2]);
        ++n;
    }
    if (rc == 0) { *out_count = n; return fclose(fp); }
invalid:
    fclose(fp);
    return -1;
}

int fips_pkg_db_save(const char *root_path, const fips_pkg_inst_t *items, size_t count) {
    char path[256];
    snprintf(path, sizeof(path), "%s/db/installed.idx", root_path);
    if (count > FIPS_PKG_MAX_INSTALLED) return -1;
    size_t cap = count * 512U + 128U;
    char *buf = malloc(cap);
    if (!buf) return -1;
    size_t pos = 0;
    for (size_t i = 0; i < count; i++) {
        fips_pkg_inst_t tmp = items[i];
        sanitize_field(tmp.gui_title);
        sanitize_field(tmp.gui_exec);
        sanitize_field(tmp.gui_kw);
        int n = snprintf(buf + pos, cap - pos, "%s|%s|%s|%llu|%s|%s|%s\n",
                         tmp.name, tmp.version, tmp.sha256,
                         (unsigned long long)tmp.size,
                         tmp.gui_title, tmp.gui_exec, tmp.gui_kw);
        if (n <= 0 || (size_t)n >= cap - pos) { free(buf); return -1; }
        pos += (size_t)n;
    }
    int rc = pkg_write_new(path, buf, pos);
    free(buf);
    return rc;
}

int fips_pkg_manifest_save(const char *root_path, const char *pkg_name,
                           char *const *files, size_t file_count) {
    char path[256];
    snprintf(path, sizeof(path), "%s/db/files/%s.list", root_path, pkg_name);
    if (!fips_pkg_valid_name(pkg_name) || file_count > FIPS_PKG_MAX_FILES) return -1;
    FILE *fp = fopen(path, "wx");
    if (!fp) return -1;
    for (size_t i = 0; i < file_count; i++) {
        if (fprintf(fp, "%s\n", files[i]) < 0) {
            fclose(fp);
            unlink(path);
            return -1;
        }
    }
    if (!fclose(fp)) return 0;
    unlink(path);
    return -1;
}

int fips_pkg_write_desktop_manifest(const char *root_path, const fips_pkg_inst_t *items, size_t count) {
    char path[256];
    snprintf(path, sizeof(path), "%s/apps.conf", root_path);
    if (count > FIPS_PKG_MAX_INSTALLED) return -1;
    size_t cap = count * 256U + 128U;
    char *buf = malloc(cap);
    if (!buf) return -1;
    size_t pos = (size_t)snprintf(buf, cap, "# FipSOs fips_pkg installed GUI apps\n");
    for (size_t i = 0; i < count; i++) {
        if (!items[i].gui_exec[0] || items[i].gui_exec[0] != '/') continue;
        if (strlen(items[i].gui_exec) >= 64 || strchr(items[i].gui_exec, '|') ||
            strpbrk(items[i].gui_title, "|\r\n") || strpbrk(items[i].gui_kw, "|\r\n")) {
            free(buf);
            return -1;
        }
        const char *title = items[i].gui_title[0] ? items[i].gui_title : items[i].name;
        const char *kw = items[i].gui_kw[0] ? items[i].gui_kw : items[i].name;
        int n = snprintf(buf + pos, cap - pos,
                         "%.23s|%.63s|orb3d|%.63s|gui,fs_ro,fs_rw,spawn\n",
                         title, items[i].gui_exec, kw);
        if (n <= 0 || (size_t)n >= cap - pos) { free(buf); return -1; }
        pos += (size_t)n;
    }
    int rc = pkg_write_new(path, buf, pos);
    free(buf);
    return rc;
}

static size_t list_root(const char *root_path, const char *origin) {
    fips_pkg_inst_t *items = calloc(FIPS_PKG_MAX_INSTALLED, sizeof(*items));
    if (!items) return SIZE_MAX;
    size_t cnt = 0;
    if (fips_pkg_db_load(root_path, items, FIPS_PKG_MAX_INSTALLED, &cnt)) { free(items); return SIZE_MAX; }
    for (size_t i = 0; i < cnt; i++) {
        printf("  %-20s %-14s %-7s %8llu B %s\n",
               items[i].name, items[i].version, origin,
               (unsigned long long)items[i].size,
               items[i].gui_exec[0] ? "[GUI Wayland]" : "[CLI]");
    }
    free(items);
    return cnt;
}

int fips_pkg_cmd_list(int ephemeral, const char *override_root) {
    printf("Paquetes instalados (fips_pkg):\n");
    printf("  %-20s %-14s %-7s %10s %s\n", "PAQUETE", "VERSION", "ORIGEN", "TAMANO", "TIPO");
    size_t total = 0;
    if (override_root && override_root[0]) {
        fips_pkg_root_t r;
        if (fips_pkg_select_root(ephemeral, override_root, &r) != 0) return 1;
        total += list_root(r.path, r.origin);
    } else if (ephemeral) {
        total += list_root(FIPS_PKG_RAM_ROOT, "RAM");
    } else {
        if (verify_usb_rw_mounted()) total = list_root(FIPS_PKG_USB_ROOT, "USB RW");
        size_t ram = list_root(FIPS_PKG_RAM_ROOT, "RAM");
        if (total == SIZE_MAX || ram == SIZE_MAX) return 1;
        total += ram;
    }
    if (total == SIZE_MAX) return 1;
    if (total == 0) printf("  (ningun paquete instalado)\n");
    return 0;
}

static void prune_empty_parents(const char *root_path, const char *rel_file) {
    char rel[256];
    snprintf(rel, sizeof(rel), "%s", rel_file);
    for (;;) {
        char *slash = strrchr(rel, '/');
        if (!slash) break;
        *slash = '\0';
        if (rel[0] == '\0') break;
        if (strcmp(rel, "db") == 0 || strcmp(rel, "db/files") == 0) break;
        char full[384];
        snprintf(full, sizeof(full), "%s/%s", root_path, rel);
        if (rmdir(full) != 0) break;
    }
}

void fips_pkg_rollback(const char *root, const fips_pkg_extract_res_t *res) {
    for (size_t i = res->file_count; i > 0; --i) {
        char full[384];
        const char *rel = res->files[i-1];
        if ((size_t)snprintf(full, sizeof(full), "%s/%s", root, rel) >= sizeof(full)) continue;
        if (!fips_pkg_check_parents(full)) unlink(full);
    }
    for (size_t i = res->dir_count; i > 0; --i)
        if (!fips_pkg_check_parents(res->created_dirs[i-1])) rmdir(res->created_dirs[i-1]);
}

static int remove_from_root(const fips_pkg_root_t *root, const char *name) {
    char path[256], manifest[96];
    snprintf(manifest, sizeof(manifest), "db/files/%s.list", name);
    snprintf(path, sizeof(path), "%s/%s", root->path, manifest);
    pkg_txn_t tx;
    if (pkg_txn_begin(&tx, root->path))
        return errno == ENOENT ? FIPS_PKG_ERR_NOTFOUND : FIPS_PKG_ERR_IO;
    fips_pkg_inst_t *items = calloc(FIPS_PKG_MAX_INSTALLED, sizeof(*items));
    int rc = FIPS_PKG_ERR_IO;
    size_t cnt = 0, idx = 0, removed = 0;
    if (!items || fips_pkg_db_load(root->path, items, FIPS_PKG_MAX_INSTALLED, &cnt)) goto done;
    while (idx < cnt && strcmp(items[idx].name, name)) ++idx;
    if (idx == cnt) { rc = FIPS_PKG_ERR_NOTFOUND; goto done; }
    FILE *fp = pkg_open_record(path);
    if (!fp) goto done;
    char line[256], clean[240];
    int more;
    while ((more = read_record(fp, line, sizeof(line))) > 0) {
        if (removed >= FIPS_PKG_MAX_FILES || fips_pkg_validate_relpath(line, clean, sizeof(clean)) ||
            strcmp(clean, line) || !fips_pkg_payload_path(clean) || pkg_txn_move(&tx, clean, 0)) break;
        ++removed;
    }
    if (fclose(fp) || more || pkg_txn_move(&tx, manifest, 0)) goto done;
    memmove(&items[idx], &items[idx+1], (cnt-idx-1) * sizeof(*items));
    if (pkg_txn_store(&tx, items, cnt-1)) goto done;
    rc = 0;
    for (size_t i = 0; i < removed; ++i) prune_empty_parents(root->path, tx.moved[i]+1);
done:
    if (pkg_txn_end(&tx, rc == 0)) rc = FIPS_PKG_ERR_IO;
    free(items);
    if (rc) return rc;
    fips_pkg_sync_if_usb(root);
    printf("[fips_pkg] Eliminado '%s' (%zu archivos) de %s [%s]\n",
           name, removed, root->path, root->origin);
    return 0;
}

int fips_pkg_cmd_remove(int ephemeral, const char *override_root, const char *pkg_name) {
    if (!fips_pkg_valid_name(pkg_name)) {
        fprintf(stderr, "[fips_pkg] Nombre de paquete invalido\n");
        return 1;
    }
    fips_pkg_root_t root;
    if (fips_pkg_select_root(ephemeral, override_root, &root) != 0) {
        fprintf(stderr, "[fips_pkg] Error seleccionando destino de paquetes\n");
        return 1;
    }
    int rc = remove_from_root(&root, pkg_name);
    if (rc == FIPS_PKG_ERR_NOTFOUND && !ephemeral && !override_root && root.is_usb) {
        fips_pkg_root_t ram_root;
        if (fips_pkg_select_root(1, NULL, &ram_root) == 0) {
            rc = remove_from_root(&ram_root, pkg_name);
        }
    }
    if (rc != FIPS_PKG_OK) {
        fprintf(stderr, "[fips_pkg] Paquete '%s' no encontrado o error al desinstalar\n", pkg_name);
        return 1;
    }
    return 0;
}
