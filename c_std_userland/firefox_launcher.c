/*
 * FipSOs v10.10.0 - Official Alpine Firefox Setup & Wayland Launcher (/bin/fips_firefox)
 * Installs Alpine Firefox + font-dejavu into /mnt/ext2 (never initramfs.tar),
 * writes a software-WebRender user.js profile, and launches via `docker run --wayland`.
 */
#include "firefox_config.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <unistd.h>

static int write_file_mode(const char *path, const char *buf, size_t len, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, mode);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) { close(fd); return -1; }
        off += (size_t)w;
    }
    if (fchmod(fd, mode) < 0 || fsync(fd) < 0) {
        close(fd);
        return -1;
    }
    return close(fd);
}

static void mkdir_p_one(const char *path, mode_t mode) {
    if (mkdir(path, mode) < 0 && errno != EEXIST) {
        /* best effort; subsequent open will report exact error */
    }
}

static int ensure_profile(const char *rootfs) {
    char p1[200], p2[220], p3[240], p4[256];
    snprintf(p1, sizeof(p1), "%s/root", rootfs);
    mkdir_p_one(p1, 0755);
    snprintf(p2, sizeof(p2), "%s/root/.mozilla", rootfs);
    mkdir_p_one(p2, 0755);
    snprintf(p3, sizeof(p3), "%s/root/.mozilla/firefox", rootfs);
    mkdir_p_one(p3, 0755);
    snprintf(p4, sizeof(p4), "%s/root/.mozilla/firefox/fipsos.default", rootfs);
    mkdir_p_one(p4, 0755);

    mkdir_p_one("/mnt/ext2/Downloads", 0755);
    snprintf(p1, sizeof(p1), "%s/root/Downloads", rootfs);
    mkdir_p_one(p1, 0755);
    char user_js[4096];
    int ulen = firefox_build_user_js(user_js, sizeof(user_js));
    if (ulen < 0) return -1;
    snprintf(p4, sizeof(p4), "%s/root/.mozilla/firefox/fipsos.default/user.js", rootfs);
    if (write_file_mode(p4, user_js, (size_t)ulen, 0644) < 0) return -1;

    char prof_ini[512];
    int plen = firefox_build_profiles_ini(prof_ini, sizeof(prof_ini));
    if (plen < 0) return -1;
    snprintf(p4, sizeof(p4), "%s/root/.mozilla/firefox/profiles.ini", rootfs);
    if (access(p4, F_OK) != 0 && write_file_mode(p4, prof_ini, (size_t)plen, 0644) < 0) return -1;

    snprintf(p1, sizeof(p1), "%s/tmp", rootfs);
    mkdir_p_one(p1, 01777);
    return 0;
}

// Install only the native ALSA module and its private configuration in the guest.
static int prepare_audio(const char *tmp) {
    static char module[65536];
    static const char config[] =
        "pcm_type.fips { lib \"/tmp/fips_pcm.so\" }\n"
        "pcm.default { type fips }\n";
    int fd = open("/lib/fips_pcm.so", O_RDONLY);
    if (fd < 0) return -1;
    size_t used = 0;
    while (used < sizeof(module)) {
        ssize_t n = read(fd, module + used, sizeof(module) - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            if (n < 0) used = 0;
            break;
        }
        used += (size_t)n;
    }
    close(fd);
    if (!used || used == sizeof(module)) return -1;
    char path[256];
    snprintf(path, sizeof(path), "%s/fips_pcm.so", tmp);
    if (write_file_mode(path, module, used, 0755)) return -1;
    snprintf(path, sizeof(path), "%s/fips_alsa.conf", tmp);
    return write_file_mode(path, config, sizeof(config) - 1, 0644);
}

static const char *find_firefox_rootfs(const struct firefox_config *cfg, int require_bin) {
    static const char *const candidates[] = {
        FIPS_FF_DEFAULT_ROOTFS,
        FIPS_FF_FALLBACK_ROOTFS,
        "/mnt/ext2/containers/alpine_v102-rootfs",
        "/mnt/usb0/containers/alpine_firefox-rootfs",
    };
    char probe[200];
    if (cfg->rootfs[0]) {
        if (!require_bin) return cfg->rootfs;
        snprintf(probe, sizeof(probe), "%s/usr/bin/firefox", cfg->rootfs);
        return (access(probe, X_OK) == 0) ? cfg->rootfs : NULL;
    }
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        snprintf(probe, sizeof(probe), "%s/%s", candidates[i],
                 require_bin ? "usr/bin/firefox" : "sbin/apk");
        if (access(probe, X_OK) == 0) return candidates[i];
    }
    return NULL;
}

static int run_docker(char *const argv_cmd[]) {
    pid_t pid = fork();
    if (pid < 0) {
        perror("[fips_firefox] fork");
        return 125;
    }
    if (pid == 0) {
        execv("/bin/docker", argv_cmd);
        perror("[fips_firefox] execv /bin/docker");
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return 125;
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
}

static void cleanup_container(const char *cname) {
    char *rm_argv[] = { "/bin/docker", "rm", "-f", (char *)cname, NULL };
    (void)run_docker(rm_argv);
}

static int prepare_live_profile(const char *tmp) {
    char path[200], js[4096];
    snprintf(path, sizeof(path), "%s/Downloads", tmp);
    if (mkdir(path, 0700)) return -1;
    snprintf(path, sizeof(path), "%s/fips_live_profile", tmp);
    if (mkdir(path, 0700)) return -1;
    int len = firefox_build_user_js(js, sizeof(js));
    snprintf(path, sizeof(path), "%s/fips_live_profile/user.js", tmp);
    return len < 0 ? -1 : write_file_mode(path, js, (size_t)len, 0600);
}

// The container is stopped. Walk only our private tmpfs tree by directory
// descriptor. A guest-created symlink must never redirect cleanup elsewhere.
static int remove_live_tree(int parent, const char *name, unsigned depth) {
    if (depth > 48) { errno = ELOOP; return -1; }
    int fd = openat(parent, name, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    if (fd < 0) return -1;
    DIR *dir = fdopendir(fd);
    if (!dir) { close(fd); return -1; }
    int err = 0;
    for (;;) {
        errno = 0;
        struct dirent *item = readdir(dir);
        if (!item && errno == EINTR) continue;
        if (!item) { err = errno; break; }
        const char *leaf = item->d_name;
        if (!strcmp(leaf, ".") || !strcmp(leaf, "..")) continue;
        if (unlinkat(fd, leaf, 0) == 0) continue;
        if (errno != EISDIR || remove_live_tree(fd, leaf, depth + 1) < 0) {
            err = errno;
            break;
        }
    }
    closedir(dir);
    if (err) { errno = err; return -1; }
    return unlinkat(parent, name, AT_REMOVEDIR);
}

static int cleanup_live(const char *tmp) {
    if (remove_live_tree(AT_FDCWD, tmp, 0) == 0) return 0;
    perror("[fips_firefox] No se pudo liberar el perfil RAM");
    return -1;
}

int main(int argc, char **argv) {
    struct firefox_config cfg;
    if (!firefox_parse_args(&cfg, argc, argv)) {
        fprintf(stderr,
                "Uso: /bin/fips_firefox [--setup] [--headless] [--screenshot RUTA] "
                "[--window-size W,H] [--rootfs DIR] [URL]\n");
        return 1;
    }

    const char *rootfs = find_firefox_rootfs(&cfg, !cfg.setup_mode);
    struct statvfs fs;
    if (rootfs && statvfs(rootfs, &fs) < 0) {
        perror("[fips_firefox] statvfs");
        return 1;
    }
    cfg.ephemeral = rootfs && (fs.f_flag & ST_RDONLY);
    // Downloads is a distinct host bind even with a custom writable rootfs.
    if (rootfs && !cfg.ephemeral && statvfs("/mnt/ext2", &fs) == 0 && (fs.f_flag & ST_RDONLY)) {
        cfg.ephemeral = 1;
    }
    if (cfg.setup_mode && cfg.ephemeral) {
        fprintf(stderr, "[fips_firefox] /mnt/ext2 de solo lectura. --setup requiere escritura.\n");
        return 1;
    }

    if (cfg.setup_mode) {
        if (!rootfs) {
            fprintf(stderr,
                    "[fips_firefox] No se encontro un rootfs de Alpine con /sbin/apk en /mnt/ext2.\n"
                    "Prepara el contenedor en %s (o usa --rootfs DIR) y reintenta.\n",
                    FIPS_FF_DEFAULT_ROOTFS);
            return 1;
        }
        char script[512];
        int slen = firefox_build_setup_script(script, sizeof(script));
        if (slen < 0) return 1;
        char script_host[200];
        snprintf(script_host, sizeof(script_host), "%s/tmp/fips_ff_setup.sh", rootfs);
        if (write_file_mode(script_host, script, (size_t)slen, 0755) < 0) {
            perror("[fips_firefox] write setup script");
            return 1;
        }
        char cname[32];
        snprintf(cname, sizeof(cname), "ff_setup_%d", (int)getpid());
        char *run_argv[] = {
            "/bin/docker", "run", "--name", cname, (char *)rootfs, "/tmp/fips_ff_setup.sh", NULL
        };
        int rc = run_docker(run_argv);
        cleanup_container(cname);
        if (rc == 0) {
            (void)ensure_profile(rootfs);
        }
        return rc;
    }

    if (!rootfs) {
        fprintf(stderr,
                "[fips_firefox] Firefox oficial de Alpine no esta instalado en /mnt/ext2.\n"
                "Ejecuta en la Terminal: fips_firefox --setup\n"
                "(Instala 'apk add firefox font-dejavu' en %s sin inflar initramfs.tar.)\n",
                FIPS_FF_DEFAULT_ROOTFS);
        return 1;
    }

    char tmp[144], volume[160];
    if (cfg.ephemeral) {
        // Never reuse a directory supplied by another process.
        snprintf(tmp, sizeof(tmp), "/tmp/ff_live_%d", (int)getpid());
        if (mkdir(tmp, 0700) < 0) { perror("[fips_firefox] tmpfs"); return 1; }
        snprintf(volume, sizeof(volume), "%s:/tmp", tmp);
        if (prepare_live_profile(tmp)) { perror("[fips_firefox] perfil RAM"); goto failed; }
        printf("[fips_firefox] Live RO perfil RAM " FIPS_FF_LIVE_PROFILE " (%s)\n", tmp);
        fflush(stdout);
    } else {
        snprintf(tmp, sizeof(tmp), "%s/tmp", rootfs);
        strcpy(volume, "/mnt/ext2/Downloads:/root/Downloads");
    }
    if (!cfg.ephemeral && ensure_profile(rootfs) < 0) {
        fprintf(stderr, "[fips_firefox] Error al escribir perfil user.js en %s\n", rootfs);
        return 1;
    }

    if (!cfg.headless_mode && prepare_audio(tmp)) {
        perror("[fips_firefox] ALSA");
        goto failed;
    }

    char script[2048];
    int slen = firefox_build_launch_script(&cfg, script, sizeof(script));
    if (slen < 0) {
        fprintf(stderr, "[fips_firefox] Configuracion de lanzamiento invalida\n");
        goto failed;
    }
    char script_host[200];
    snprintf(script_host, sizeof(script_host), "%s/fips_ff_launch.sh", tmp);
    if (write_file_mode(script_host, script, (size_t)slen, 0755) < 0) {
        perror("[fips_firefox] write launch script");
        goto failed;
    }

    char cname[32];
    snprintf(cname, sizeof(cname), "ff_%d", (int)getpid());
    char *args[16] = { "/bin/docker", "run" };
    int n = 2;
    if (!cfg.headless_mode) args[n++] = "--wayland";
    args[n++] = "--name";
    args[n++] = cname;
    args[n++] = "-v";
    args[n++] = volume;
    char downloads[184];
    if (cfg.ephemeral) {
        snprintf(downloads, sizeof(downloads), "%s/Downloads:/root/Downloads", tmp);
        args[n++] = "-v";
        args[n++] = downloads;
    }
    args[n++] = (char *)rootfs;
    if (cfg.ephemeral) args[n++] = "/bin/sh";
    args[n++] = "/tmp/fips_ff_launch.sh";
    int rc = run_docker(args);
    if (cfg.headless_mode && !cfg.ephemeral) sync();
    cleanup_container(cname);
    if (cfg.ephemeral && cleanup_live(tmp) && rc == 0) rc = 1;
    printf("[fips_firefox] Firefox exit=%d\n", rc);
    return rc;
failed:
    if (cfg.ephemeral) cleanup_live(tmp);
    return 1;
}
