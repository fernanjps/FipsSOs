/*
 * FipSOs v10.18.0 - fips_pkg_store.c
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
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return 0;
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
    int rw = 0;
    for (char *opt = strtok_r(fields[3], ",", &save); opt; opt = strtok_r(NULL, ",", &save)) {
        if (strcmp(opt, "ro") == 0) return 0;
        if (strcmp(opt, "rw") == 0) rw++;
    }
    return rw == 1;
}

static int verify_usb_rw_mounted(void) {
    struct stat st;
    if (stat(FIPS_PKG_USB_MOUNT, &st) != 0 || !S_ISDIR(st.st_mode)) return 0;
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

int fips_pkg_mkdir_p(const char *path, unsigned mode) {
    if (!path || !*path || strlen(path) >= 256) return -1;
    char buf[256];
    snprintf(buf, sizeof(buf), "%s", path);
    for (char *p = buf + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(buf, (mode_t)mode) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(buf, (mode_t)mode) != 0 && errno != EEXIST) return -1;
    struct stat st;
    if (stat(buf, &st) != 0 || !S_ISDIR(st.st_mode)) return -1;
    return 0;
}

int fips_pkg_select_root(int ephemeral, const char *override_root, fips_pkg_root_t *out) {
    if (!out) return FIPS_PKG_ERR_ARG;
    memset(out, 0, sizeof(*out));

    if (override_root && override_root[0]) {
        if (override_root[0] != '/' || strstr(override_root, "..") != NULL) {
            return FIPS_PKG_ERR_ARG;
        }
        if (fips_pkg_is_protected_internal(override_root)) {
            return FIPS_PKG_ERR_RO;
        }
        if (fips_strlcpy(out->path, override_root, sizeof(out->path)) >= sizeof(out->path)) {
            return FIPS_PKG_ERR_ARG;
        }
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

static int write_file_all(const char *path, const void *data, size_t len, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0) return -1;
    const uint8_t *p = (const uint8_t *)data;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) { close(fd); return -1; }
        off += (size_t)w;
    }
    return close(fd) == 0 ? 0 : -1;
}

int fips_pkg_db_load(const char *root_path, fips_pkg_inst_t *items, size_t cap, size_t *out_count) {
    *out_count = 0;
    char path[256];
    snprintf(path, sizeof(path), "%s/db/installed.idx", root_path);
    FILE *fp = fopen(path, "r");
    if (!fp) return 0;

    char line[512];
    while (fgets(line, sizeof(line), fp) && *out_count < cap) {
        size_t l = strlen(line);
        while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
        if (l == 0 || line[0] == '#') continue;

        char *fields[7] = {0};
        int nf = 0;
        char *p = line;
        while (nf < 7) {
            fields[nf++] = p;
            char *bar = strchr(p, '|');
            if (!bar) break;
            *bar = '\0';
            p = bar + 1;
        }
        if (nf < 4 || !fips_pkg_valid_name(fields[0])) continue;
        fips_pkg_inst_t *it = &items[*out_count];
        memset(it, 0, sizeof(*it));
        fips_strlcpy(it->name, fields[0], sizeof(it->name));
        fips_strlcpy(it->version, fields[1], sizeof(it->version));
        fips_strlcpy(it->sha256, fields[2], sizeof(it->sha256));
        it->size = strtoull(fields[3], NULL, 10);
        if (nf >= 5) fips_strlcpy(it->gui_title, fields[4], sizeof(it->gui_title));
        if (nf >= 6) fips_strlcpy(it->gui_exec, fields[5], sizeof(it->gui_exec));
        if (nf >= 7) fips_strlcpy(it->gui_kw, fields[6], sizeof(it->gui_kw));
        (*out_count)++;
    }
    fclose(fp);
    return 0;
}

int fips_pkg_db_save(const char *root_path, const fips_pkg_inst_t *items, size_t count) {
    char path[256];
    snprintf(path, sizeof(path), "%s/db/installed.idx", root_path);
    size_t cap = count * 384U + 128U;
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
    int rc = write_file_all(path, buf, pos, 0644);
    free(buf);
    return rc;
}

int fips_pkg_manifest_save(const char *root_path, const char *pkg_name,
                           char *const *files, size_t file_count) {
    char path[256];
    snprintf(path, sizeof(path), "%s/db/files/%s.list", root_path, pkg_name);
    FILE *fp = fopen(path, "w");
    if (!fp) return -1;
    for (size_t i = 0; i < file_count; i++) {
        if (fprintf(fp, "%s\n", files[i]) < 0) {
            fclose(fp);
            return -1;
        }
    }
    return fclose(fp) == 0 ? 0 : -1;
}

int fips_pkg_write_desktop_manifest(const char *root_path, const fips_pkg_inst_t *items, size_t count) {
    char path[256];
    snprintf(path, sizeof(path), "%s/apps.conf", root_path);
    size_t cap = count * 256U + 128U;
    char *buf = malloc(cap);
    if (!buf) return -1;
    size_t pos = (size_t)snprintf(buf, cap, "# FipSOs fips_pkg installed GUI apps\n");
    for (size_t i = 0; i < count; i++) {
        if (!items[i].gui_exec[0] || items[i].gui_exec[0] != '/') continue;
        const char *title = items[i].gui_title[0] ? items[i].gui_title : items[i].name;
        const char *kw = items[i].gui_kw[0] ? items[i].gui_kw : items[i].name;
        int n = snprintf(buf + pos, cap - pos,
                         "%.23s|%.63s|orb3d|%.63s|gui,fs_ro,fs_rw,spawn\n",
                         title, items[i].gui_exec, kw);
        if (n <= 0 || (size_t)n >= cap - pos) { free(buf); return -1; }
        pos += (size_t)n;
    }
    int rc = write_file_all(path, buf, pos, 0644);
    free(buf);
    return rc;
}

static size_t list_root(const char *root_path, const char *origin) {
    fips_pkg_inst_t *items = calloc(FIPS_PKG_MAX_INSTALLED, sizeof(*items));
    if (!items) return 0;
    size_t cnt = 0;
    (void)fips_pkg_db_load(root_path, items, FIPS_PKG_MAX_INSTALLED, &cnt);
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
        if (verify_usb_rw_mounted()) total += list_root(FIPS_PKG_USB_ROOT, "USB RW");
        total += list_root(FIPS_PKG_RAM_ROOT, "RAM");
    }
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

static int remove_from_root(const fips_pkg_root_t *root, const char *pkg_name) {
    fips_pkg_inst_t *items = calloc(FIPS_PKG_MAX_INSTALLED, sizeof(*items));
    if (!items) return FIPS_PKG_ERR_IO;
    size_t cnt = 0;
    (void)fips_pkg_db_load(root->path, items, FIPS_PKG_MAX_INSTALLED, &cnt);
    size_t idx = cnt;
    for (size_t i = 0; i < cnt; i++) {
        if (strcmp(items[i].name, pkg_name) == 0) { idx = i; break; }
    }
    if (idx == cnt) {
        free(items);
        return FIPS_PKG_ERR_NOTFOUND;
    }

    char mpath[256];
    snprintf(mpath, sizeof(mpath), "%s/db/files/%s.list", root->path, pkg_name);
    FILE *fp = fopen(mpath, "r");
    size_t removed_files = 0;
    if (fp) {
        char line[256];
        while (fgets(line, sizeof(line), fp)) {
            size_t l = strlen(line);
            while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
            char clean[240];
            if (fips_pkg_validate_relpath(line, clean, sizeof(clean)) != 0) continue;
            char full[384];
            snprintf(full, sizeof(full), "%s/%s", root->path, clean);
            if (unlink(full) == 0) {
                removed_files++;
            } else if (errno == EISDIR) {
                (void)rmdir(full);
            }
            prune_empty_parents(root->path, clean);
        }
        fclose(fp);
        (void)unlink(mpath);
    }

    memmove(&items[idx], &items[idx + 1], (cnt - idx - 1) * sizeof(items[0]));
    cnt--;
    int rc = fips_pkg_db_save(root->path, items, cnt);
    if (rc == 0) rc = fips_pkg_write_desktop_manifest(root->path, items, cnt);
    free(items);
    if (rc != 0) return FIPS_PKG_ERR_IO;
    fips_pkg_sync_if_usb(root);
    printf("[fips_pkg] Eliminado '%s' (%zu archivos) de %s [%s]\n",
           pkg_name, removed_files, root->path, root->origin);
    return FIPS_PKG_OK;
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
