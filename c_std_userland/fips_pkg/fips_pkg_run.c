/*
 * FipSOs v10.18.1 - fips_pkg_run.c
 * Executes installed CLI tools and Wayland GUI apps (static or dynamic musl x86_64)
 * from /mnt/usb0/fips_apps or /tmp/fips_apps, injecting PATH, LD_LIBRARY_PATH,
 * WAYLAND_DISPLAY, XDG_RUNTIME_DIR and RO Alpine musl loader bridge without writing /mnt/ext2.
 */

#include "fips_pkg.h"
#include "fips_str.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static uint16_t rd16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64(const uint8_t *p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

/* Reads ELF64 PT_INTERP string if the binary is dynamically linked. Returns 1 if dynamic, 0 if static/script. */
static int elf_get_interp(const char *path, char *interp, size_t cap) {
    interp[0] = '\0';
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    uint8_t hdr[4096];
    ssize_t n = read(fd, hdr, sizeof(hdr));
    close(fd);
    if (n < 64) return n < 0 ? -1 : 0;
    if (hdr[0] != 0x7FU || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F' || hdr[4] != 2) {
        return 0;
    }
    uint64_t phoff = rd64(hdr + 32);
    uint16_t phent = rd16(hdr + 54);
    uint16_t phnum = rd16(hdr + 56);
    if (phent < 56 || phnum == 0 || phoff > (uint64_t)n) return -1;
    for (uint16_t i = 0; i < phnum; i++) {
        uint64_t off = phoff + (uint64_t)i * phent;
        if (off + 56 > (uint64_t)n) return -1;
        if (rd32(hdr + off) == 3U /* PT_INTERP */) {
            uint64_t ioff = rd64(hdr + off + 8);
            uint64_t isz = rd64(hdr + off + 32);
            if (isz > 1 && isz < cap && ioff <= (uint64_t)n && isz <= (uint64_t)n - ioff &&
                hdr[ioff] == '/' && !hdr[ioff+isz-1] && !memchr(hdr+ioff, 0, (size_t)isz-1)) {
                memcpy(interp, hdr + ioff, (size_t)isz);
                interp[isz] = '\0';
                return 1;
            }
            return -1;
        }
    }
    return 0;
}

static int find_musl_loader(const char *root_path, char *out, size_t cap) {
    char cand[256];
    snprintf(cand, sizeof(cand), "%s/lib/ld-musl-x86_64.so.1", root_path);
    if (access(cand, X_OK) == 0) { fips_strlcpy(out, cand, cap); return 0; }

    static const char *const loaders[] = {
        "/lib/ld-musl-x86_64.so.1",
        "/mnt/ext2/containers/alpine_firefox-rootfs/lib/ld-musl-x86_64.so.1",
        "/mnt/ext2/containers/alpine-rootfs/lib/ld-musl-x86_64.so.1",
        "/mnt/ext2/containers/alpine_v102-rootfs/lib/ld-musl-x86_64.so.1",
        NULL
    };
    for (int i = 0; loaders[i]; i++) {
        if (access(loaders[i], X_OK) == 0) {
            fips_strlcpy(out, loaders[i], cap);
            return 0;
        }
    }
    return -1;
}

static int append_dir_if_exists(char *buf, size_t cap, const char *dir) {
    struct stat st;
    if (stat(dir, &st) || !S_ISDIR(st.st_mode)) return 0;
    size_t cur = strlen(buf);
    if (cur + !!cur + strlen(dir) >= cap) return -1;
    if (cur) buf[cur++] = ':';
    strcpy(buf + cur, dir);
    return 0;
}

static int locate_binary(int ephemeral, const char *override_root, const char *cmd,
                         char *bin_out, size_t bcap, char *root_out, size_t rcap) {
    if (!cmd || !*cmd || (*cmd != '/' && !fips_pkg_valid_name(cmd))) return -1;
    fips_pkg_root_t root;
    if (fips_pkg_select_root(ephemeral, override_root, &root)) return -1;
    const char *roots[] = {root.path, FIPS_PKG_RAM_ROOT};
    int count = root.is_usb && !override_root ? 2 : 1;
    static const char *const subdirs[] = {"usr/bin", "bin", "usr/local/bin", NULL};
    for (int i = 0; i < count; ++i) {
        size_t n = strlen(roots[i]);
        for (int j = 0; subdirs[j]; ++j) {
            if (*cmd == '/') {
                char rel[240];
                if (j || strncmp(cmd, roots[i], n) || cmd[n] != '/' ||
                    fips_pkg_validate_relpath(cmd+n+1, rel, sizeof(rel)) ||
                    strcmp(rel, cmd+n+1) || !fips_pkg_payload_path(rel) ||
                    fips_strlcpy(bin_out, cmd, bcap) >= bcap) continue;
            } else if ((size_t)snprintf(bin_out, bcap, "%s/%s/%s", roots[i], subdirs[j], cmd) >= bcap)
                continue;
            struct stat st;
            if (fips_pkg_check_parents(bin_out) || lstat(bin_out, &st)) continue;
            if (S_ISLNK(st.st_mode)) {
                char resolved[4096];
                if (!realpath(bin_out, resolved) || strncmp(resolved, roots[i], n) ||
                    resolved[n] != '/' || fips_strlcpy(bin_out, resolved, bcap) >= bcap ||
                    stat(bin_out, &st)) continue;
            }
            if (S_ISREG(st.st_mode) && fips_strlcpy(root_out, roots[i], rcap) < rcap) return 0;
        }
    }
    return -1;
}

int fips_pkg_cmd_run(int ephemeral, const char *override_root, int argc, char **argv) {
    if (argc < 1 || !argv || !argv[0]) {
        fprintf(stderr, "Uso: fips_pkg run <comando> [args...]\n");
        return 1;
    }
    if (argc > 63) return 126;
    for (int i = 0; i < argc; ++i) if (!argv[i]) return 126;
    char bin_path[256], root_path[128];
    if (locate_binary(ephemeral, override_root, argv[0],
                      bin_path, sizeof(bin_path), root_path, sizeof(root_path)) != 0) {
        fprintf(stderr, "[fips_pkg] Comando '%s' no encontrado en paquetes instalados\n", argv[0]);
        return 127;
    }

    char path_env[512], ld_dirs[768], ld_env[800];
    char wl_env[96], xdg_env[128], home_env[128], root_env[160], term_env[64];

#define ENV(buf, ...) do { if ((size_t)snprintf(buf, sizeof(buf), __VA_ARGS__) >= sizeof(buf)) \
                               return 126; } while (0)
    ENV(path_env, "PATH=%s/usr/bin:%s/bin:%s/usr/local/bin:/bin:/usr/bin", root_path, root_path, root_path);
    ld_dirs[0] = 0;
    char userlib[160], lib[160];
    ENV(userlib, "%s/usr/lib", root_path);
    ENV(lib, "%s/lib", root_path);
    const char *dirs[] = {userlib, lib,
        "/mnt/ext2/containers/alpine_firefox-rootfs/usr/lib",
        "/mnt/ext2/containers/alpine_firefox-rootfs/lib",
        "/mnt/ext2/containers/alpine-rootfs/usr/lib",
        "/mnt/ext2/containers/alpine-rootfs/lib", "/lib", "/usr/lib", NULL};
    for (int i = 0; dirs[i]; ++i) if (append_dir_if_exists(ld_dirs, sizeof(ld_dirs), dirs[i])) return 126;
    ENV(ld_env, "LD_LIBRARY_PATH=%s", ld_dirs);

    const char *cur_wl = getenv("WAYLAND_DISPLAY");
    const char *cur_xdg = getenv("XDG_RUNTIME_DIR");
    const char *cur_home = getenv("HOME");
    const char *cur_term = getenv("TERM");
    ENV(wl_env, "WAYLAND_DISPLAY=%s", (cur_wl && *cur_wl) ? cur_wl : "wayland-0");
    ENV(xdg_env, "XDG_RUNTIME_DIR=%s", (cur_xdg && *cur_xdg) ? cur_xdg : "/run/user/0");
    ENV(home_env, "HOME=%s", (cur_home && *cur_home) ? cur_home : "/tmp");
    ENV(term_env, "TERM=%s", (cur_term && *cur_term) ? cur_term : "xterm-256color");
    ENV(root_env, "FIPS_PKG_ROOT=%s", root_path);

#undef ENV
    char *envp[] = {
        path_env, ld_env, wl_env, xdg_env, home_env, term_env, root_env, NULL
    };

    char interp[128];
    int is_dyn = elf_get_interp(bin_path, interp, sizeof(interp));
    if (is_dyn < 0) return 126;
    if (!is_dyn || (interp[0] && access(interp, X_OK) == 0)) {
        char *run_argv[64];
        int k = 0;
        run_argv[k++] = bin_path;
        for (int i = 1; i < argc; i++) run_argv[k++] = argv[i];
        run_argv[k] = NULL;
        execve(bin_path, run_argv, envp);
        if (!is_dyn || errno != ENOENT) {
            fprintf(stderr, "[fips_pkg] Error ejecutando '%s': %s\n", bin_path, strerror(errno));
            return 126;
        }
    }

    char ld_path[256];
    if (find_musl_loader(root_path, ld_path, sizeof(ld_path)) != 0) {
        fprintf(stderr, "[fips_pkg] Loader dinamico musl no encontrado para '%s'\n", bin_path);
        return 127;
    }

    char *ld_argv[68];
    int k = 0;
    ld_argv[k++] = ld_path;
    if (ld_dirs[0]) {
        ld_argv[k++] = "--library-path";
        ld_argv[k++] = ld_dirs;
    }
    ld_argv[k++] = bin_path;
    for (int i = 1; i < argc; i++) ld_argv[k++] = argv[i];
    ld_argv[k] = NULL;

    execve(ld_path, ld_argv, envp);
    fprintf(stderr, "[fips_pkg] Error ejecutando loader '%s' para '%s': %s\n",
            ld_path, bin_path, strerror(errno));
    return 126;
}
