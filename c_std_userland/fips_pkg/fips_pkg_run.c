/*
 * FipSOs v10.18.0 - fips_pkg_run.c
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
    if (fd < 0) return 0;
    uint8_t hdr[4096];
    ssize_t n = read(fd, hdr, sizeof(hdr));
    close(fd);
    if (n < 64) return 0;
    if (hdr[0] != 0x7FU || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F' || hdr[4] != 2) {
        return 0;
    }
    uint64_t phoff = rd64(hdr + 32);
    uint16_t phent = rd16(hdr + 54);
    uint16_t phnum = rd16(hdr + 56);
    if (phent < 56 || phnum == 0 || phoff > (uint64_t)n) return 0;
    for (uint16_t i = 0; i < phnum; i++) {
        uint64_t off = phoff + (uint64_t)i * phent;
        if (off + 56 > (uint64_t)n) break;
        if (rd32(hdr + off) == 3U /* PT_INTERP */) {
            uint64_t ioff = rd64(hdr + off + 8);
            uint64_t isz = rd64(hdr + off + 32);
            if (isz > 0 && isz < cap && ioff + isz <= (uint64_t)n) {
                memcpy(interp, hdr + ioff, (size_t)isz);
                interp[isz] = '\0';
                return 1;
            }
            return 1;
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
        "/mnt/usb0/fips_apps/lib/ld-musl-x86_64.so.1",
        "/tmp/fips_apps/lib/ld-musl-x86_64.so.1",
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

static void append_dir_if_exists(char *buf, size_t cap, const char *dir) {
    struct stat st;
    if (stat(dir, &st) != 0 || !S_ISDIR(st.st_mode)) return;
    size_t cur = strlen(buf);
    if (cur > 0) {
        if (cur + 1 >= cap) return;
        buf[cur++] = ':';
        buf[cur] = '\0';
    }
    fips_strlcpy(buf + cur, dir, cap - cur);
}

static int locate_binary(int ephemeral, const char *override_root, const char *cmd,
                         char *bin_out, size_t bcap, char *root_out, size_t rcap) {
    if (!cmd || !*cmd) return -1;
    if (cmd[0] == '/') {
        if (strstr(cmd, "..") != NULL) return -1;
        struct stat st;
        if (stat(cmd, &st) != 0 || !S_ISREG(st.st_mode)) return -1;
        fips_strlcpy(bin_out, cmd, bcap);
        if (strncmp(cmd, FIPS_PKG_USB_ROOT "/", strlen(FIPS_PKG_USB_ROOT) + 1) == 0) {
            fips_strlcpy(root_out, FIPS_PKG_USB_ROOT, rcap);
        } else if (strncmp(cmd, FIPS_PKG_RAM_ROOT "/", strlen(FIPS_PKG_RAM_ROOT) + 1) == 0) {
            fips_strlcpy(root_out, FIPS_PKG_RAM_ROOT, rcap);
        } else if (override_root && override_root[0]) {
            fips_strlcpy(root_out, override_root, rcap);
        } else {
            fips_strlcpy(root_out, FIPS_PKG_RAM_ROOT, rcap);
        }
        return 0;
    }

    const char *roots[3] = { NULL, NULL, NULL };
    int nroots = 0;
    if (override_root && override_root[0]) {
        roots[nroots++] = override_root;
    } else if (ephemeral) {
        roots[nroots++] = FIPS_PKG_RAM_ROOT;
    } else {
        roots[nroots++] = FIPS_PKG_USB_ROOT;
        roots[nroots++] = FIPS_PKG_RAM_ROOT;
    }

    static const char *const subdirs[] = { "usr/bin", "bin", "usr/local/bin", NULL };
    for (int r = 0; r < nroots; r++) {
        for (int s = 0; subdirs[s]; s++) {
            char cand[256];
            snprintf(cand, sizeof(cand), "%s/%s/%s", roots[r], subdirs[s], cmd);
            struct stat st;
            if (stat(cand, &st) == 0 && S_ISREG(st.st_mode)) {
                fips_strlcpy(bin_out, cand, bcap);
                fips_strlcpy(root_out, roots[r], rcap);
                return 0;
            }
        }
    }
    return -1;
}

int fips_pkg_cmd_run(int ephemeral, const char *override_root, int argc, char **argv) {
    if (argc < 1 || !argv[0]) {
        fprintf(stderr, "Uso: fips_pkg run <comando> [args...]\n");
        return 1;
    }
    char bin_path[256], root_path[128];
    if (locate_binary(ephemeral, override_root, argv[0],
                      bin_path, sizeof(bin_path), root_path, sizeof(root_path)) != 0) {
        fprintf(stderr, "[fips_pkg] Comando '%s' no encontrado en paquetes instalados\n", argv[0]);
        return 127;
    }

    char path_env[512], ld_dirs[768], ld_env[800];
    char wl_env[96], xdg_env[128], home_env[128], root_env[160], term_env[64];

    snprintf(path_env, sizeof(path_env),
             "PATH=%s/usr/bin:%s/bin:/mnt/usb0/fips_apps/usr/bin:/tmp/fips_apps/usr/bin:/bin:/usr/bin",
             root_path, root_path);

    ld_dirs[0] = '\0';
    char sub[200];
    snprintf(sub, sizeof(sub), "%s/usr/lib", root_path); append_dir_if_exists(ld_dirs, sizeof(ld_dirs), sub);
    snprintf(sub, sizeof(sub), "%s/lib", root_path);     append_dir_if_exists(ld_dirs, sizeof(ld_dirs), sub);
    append_dir_if_exists(ld_dirs, sizeof(ld_dirs), "/mnt/ext2/containers/alpine_firefox-rootfs/usr/lib");
    append_dir_if_exists(ld_dirs, sizeof(ld_dirs), "/mnt/ext2/containers/alpine_firefox-rootfs/lib");
    append_dir_if_exists(ld_dirs, sizeof(ld_dirs), "/mnt/ext2/containers/alpine-rootfs/usr/lib");
    append_dir_if_exists(ld_dirs, sizeof(ld_dirs), "/mnt/ext2/containers/alpine-rootfs/lib");
    append_dir_if_exists(ld_dirs, sizeof(ld_dirs), "/lib");
    append_dir_if_exists(ld_dirs, sizeof(ld_dirs), "/usr/lib");
    snprintf(ld_env, sizeof(ld_env), "LD_LIBRARY_PATH=%s", ld_dirs);

    const char *cur_wl = getenv("WAYLAND_DISPLAY");
    const char *cur_xdg = getenv("XDG_RUNTIME_DIR");
    const char *cur_home = getenv("HOME");
    const char *cur_term = getenv("TERM");
    snprintf(wl_env, sizeof(wl_env), "WAYLAND_DISPLAY=%s", (cur_wl && *cur_wl) ? cur_wl : "wayland-0");
    snprintf(xdg_env, sizeof(xdg_env), "XDG_RUNTIME_DIR=%s", (cur_xdg && *cur_xdg) ? cur_xdg : "/run/user/0");
    snprintf(home_env, sizeof(home_env), "HOME=%s", (cur_home && *cur_home) ? cur_home : "/tmp");
    snprintf(term_env, sizeof(term_env), "TERM=%s", (cur_term && *cur_term) ? cur_term : "xterm-256color");
    snprintf(root_env, sizeof(root_env), "FIPS_PKG_ROOT=%s", root_path);

    char *envp[] = {
        path_env, ld_env, wl_env, xdg_env, home_env, term_env, root_env, NULL
    };

    char interp[128];
    int is_dyn = elf_get_interp(bin_path, interp, sizeof(interp));
    if (!is_dyn || (interp[0] && access(interp, X_OK) == 0)) {
        char *run_argv[64];
        int k = 0;
        run_argv[k++] = bin_path;
        for (int i = 1; i < argc && k < 63; i++) run_argv[k++] = argv[i];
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
    for (int i = 1; i < argc && k < 67; i++) ld_argv[k++] = argv[i];
    ld_argv[k] = NULL;

    execve(ld_path, ld_argv, envp);
    fprintf(stderr, "[fips_pkg] Error ejecutando loader '%s' para '%s': %s\n",
            ld_path, bin_path, strerror(errno));
    return 126;
}
