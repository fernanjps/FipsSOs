/*
 * FipSOs v10.16.1 - Official Alpine Firefox Setup & Wayland Launcher (/bin/fips_firefox)
 * Installs Alpine Firefox + font-dejavu into /mnt/ext2 (never initramfs.tar),
 * writes daily anti-friction policies.json + software-WebRender user.js,
 * persists profile on writable removable USB in Live RO (0 bytes on SATA/NVMe),
 * and launches via `docker run --wayland`.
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
#include <sys/syscall.h>
#include <unistd.h>

static int write_at(int parent, const char *path, const char *buf, size_t len, mode_t mode) {
    int fd = openat(parent, path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode);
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

static int write_file_mode(const char *path, const char *buf, size_t len, mode_t mode) {
    return write_at(AT_FDCWD, path, buf, len, mode);
}

/* Bind sources must be real directories all the way down. Never create
 * a component by following a symlink, even after a racing EEXIST. */
static int open_dir_chain(const char *path, mode_t mode) {
    char buf[256], *save = NULL;
    if (!path || path[0] != '/' || strlen(path) >= sizeof(buf)) { errno = EINVAL; return -1; }
    strcpy(buf, path);
    const int flags = O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW;
    int fd = open("/", flags);
    if (fd < 0) return -1;
    for (char *part = strtok_r(buf, "/", &save); part; part = strtok_r(NULL, "/", &save)) {
        if (!strcmp(part, ".") || !strcmp(part, "..")) { close(fd); errno = EINVAL; return -1; }
        int next = openat(fd, part, flags);
        if (next < 0 && errno == ENOENT && mode) {
            if (mkdirat(fd, part, mode) == 0 || errno == EEXIST) next = openat(fd, part, flags);
        }
        int err = errno;
        close(fd);
        if (next < 0) { errno = err; return -1; }
        fd = next;
    }
    return fd;
}

static int ensure_dir_chain(const char *path, mode_t mode) {
    int fd = open_dir_chain(path, mode);
    return fd < 0 ? -1 : close(fd);
}

static int write_policies_into(const char *dist_dir) {
    char json[1536], ini[512];
    int jlen = firefox_build_policies_json(json, sizeof(json));
    int ilen = firefox_build_distribution_ini(ini, sizeof(ini));
    if (jlen < 0 || ilen < 0) return -1;
    int dir = open_dir_chain(dist_dir, 0755);
    if (dir < 0) return -1;
    int rc = write_at(dir, "policies.json", json, (size_t)jlen, 0644);
    if (!rc) rc = write_at(dir, "distribution.ini", ini, (size_t)ilen, 0644);
    return close(dir) < 0 ? -1 : rc;
}

static int write_preferences(const char *profile, mode_t mode) {
    char js[FIPS_FF_JS_CAP];
    int len = firefox_build_user_js(js, sizeof(js));
    if (len < 0) return -1;
    int dir = open_dir_chain(profile, 0700);
    if (dir < 0) return -1;
    int rc = write_at(dir, "user.js", js, (size_t)len, mode);
    return close(dir) < 0 ? -1 : rc;
}

static int ensure_profile(const char *rootfs) {
    char path[256], prof_ini[512];
    if (strlen(rootfs) >= sizeof(((struct firefox_config *)0)->rootfs)) return -1;
    snprintf(path, sizeof(path), "%s" FIPS_FF_PROFILE_DIR, rootfs);
    if (write_preferences(path, 0644) || ensure_dir_chain("/mnt/ext2/Downloads", 0755)) return -1;
    snprintf(path, sizeof(path), "%s/root/Downloads", rootfs);
    if (ensure_dir_chain(path, 0755)) return -1;
    int plen = firefox_build_profiles_ini(prof_ini, sizeof(prof_ini));
    if (plen < 0) return -1;
    snprintf(path, sizeof(path), "%s/root/.mozilla/firefox/profiles.ini", rootfs);
    if (access(path, F_OK) != 0 && write_file_mode(path, prof_ini, (size_t)plen, 0644) < 0) return -1;
    snprintf(path, sizeof(path), "%s/usr/lib/firefox/distribution", rootfs);
    if (write_policies_into(path)) return -1;
    snprintf(path, sizeof(path), "%s/tmp", rootfs);
    return ensure_dir_chain(path, 01777);
}

// Keep the directory pinned through cleanup, including failed launches.
static int cleanup_audio(int dir) {
    if (dir < 0) return 0;
    int rc = 0;
    if (unlinkat(dir, "fips_alsa.conf", 0) < 0 && errno != ENOENT) rc = -1;
    if (unlinkat(dir, "fips_pcm.so", 0) < 0 && errno != ENOENT) rc = -1;
    return close(dir) < 0 ? -1 : rc;
}

// Install only the native ALSA module and its private configuration in the guest.
static int prepare_audio(const char *tmp) {
    static char module[65536];
    static const char config[] =
        "pcm_type.fips { lib \"/tmp/fips_pcm.so\" }\n"
        "ctl_type.fips { lib \"/tmp/fips_pcm.so\" }\n"
        "pcm.default { type fips }\n"
        "pcm.sysdefault { type fips }\n"
        "ctl.default { type fips }\n"
        "ctl.sysdefault { type fips }\n";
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
    int dir = open_dir_chain(tmp, 01777);
    if (dir < 0) return -1;
    if (write_at(dir, "fips_pcm.so", module, used, 0755) ||
        write_at(dir, "fips_alsa.conf", config, sizeof(config) - 1, 0644)) {
        int saved = errno;
        cleanup_audio(dir);
        errno = saved;
        return -1;
    }
    return dir;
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

static int mounted_usb(int fd) {
    char chunk[512], line[512];
    size_t used = 0;
    int matches = 0;
    for (;;) {
        ssize_t n = read(fd, chunk, sizeof(chunk));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return 0;
        if (!n) return !used && matches == 1;
        for (ssize_t i = 0; i < n; ++i) {
            if (!chunk[i]) return 0;
            if (chunk[i] != '\n') {
                if (used < sizeof(line)) line[used++] = chunk[i];
                continue;
            }
            if (used < sizeof(line)) {
                line[used] = '\0';
                if (firefox_usb_mount_line(line)) ++matches;
            }
            used = 0;
        }
    }
}

static int verify_usb_rw_mount(void) {
    if (ensure_dir_chain(FIPS_FF_USB_MOUNT, 0)) return 0;
    struct statvfs fs;
    if (statvfs(FIPS_FF_USB_MOUNT, &fs) < 0 || (fs.f_flag & ST_RDONLY)) return 0;
    if (access(FIPS_FF_USB_MOUNT, W_OK | X_OK) != 0) return 0;
    int fd = open("/proc/mounts", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    int ok = mounted_usb(fd);
    return close(fd) == 0 && ok;
}

static int check_custom_target_ro(const char *path) {
    char probe[64];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(probe)) return 1;
    memcpy(probe, path, len + 1);
    for (;;) {
        struct statvfs fs;
        if (statvfs(probe, &fs) == 0) {
            return (fs.f_flag & ST_RDONLY) != 0;
        }
        if (errno != ENOENT) return 1;
        char *slash = strrchr(probe, '/');
        if (!slash || slash == probe) return 1;
        *slash = '\0';
    }
}

static int prepare_live_profile(const char *tmp) {
    char path[200];
    snprintf(path, sizeof(path), "%s/Downloads", tmp);
    if (mkdir(path, 0700)) return -1;
    snprintf(path, sizeof(path), "%s/fips_live_profile", tmp);
    if (mkdir(path, 0700)) return -1;
    if (write_preferences(path, 0600)) return -1;
    snprintf(path, sizeof(path), "%s/dist", tmp);
    return write_policies_into(path);
}

static int prepare_persistent_bound_profile(const char *host_profile, const char *host_downloads, const char *tmp) {
    char path[200];
    if (host_downloads[0]) {
        if (ensure_dir_chain(host_downloads, 0755) < 0) return -1;
    } else {
        snprintf(path, sizeof(path), "%s/Downloads", tmp);
        if (mkdir(path, 0700) < 0 && errno != EEXIST) return -1;
    }
    if (write_preferences(host_profile, 0600)) return -1;
    snprintf(path, sizeof(path), "%s/fips_usb_profile", tmp);
    if (mkdir(path, 0700) < 0 && errno != EEXIST) return -1;
    snprintf(path, sizeof(path), "%s/dist", tmp);
    return write_policies_into(path);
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

// libc sync() discards FipSOs SYS_SYNC errors. Preserve child failures.
static int sync_profile(int child_rc) {
    if (syscall(SYS_sync) == 0) return child_rc;
    perror("[fips_firefox] sync");
    return child_rc ? child_rc : 1;
}

int main(int argc, char **argv) {
    struct firefox_config cfg;
    if (!firefox_parse_args(&cfg, argc, argv)) {
        fprintf(stderr,
                "Uso: /bin/fips_firefox [--setup] [--headless] [--screenshot RUTA] "
                "[--window-size W,H] [--rootfs DIR] [--profile DIR | --ephemeral | --rw-profile] [URL]\n");
        return 1;
    }

    const char *rootfs = find_firefox_rootfs(&cfg, !cfg.setup_mode);
    struct statvfs fs;
    if (rootfs && statvfs(rootfs, &fs) < 0) {
        perror("[fips_firefox] statvfs");
        return 1;
    }
    int live_ro = rootfs && (fs.f_flag & ST_RDONLY);
    // Downloads is a distinct host bind even with a custom writable rootfs.
    if (rootfs && !live_ro && statvfs("/mnt/ext2", &fs) == 0 && (fs.f_flag & ST_RDONLY)) {
        live_ro = 1;
    }
    if (cfg.setup_mode && live_ro) {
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
            if (ensure_profile(rootfs)) return 1;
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

    int usb_rw_ok = ((live_ro || cfg.profile_dir[0]) && !cfg.force_ephemeral && !cfg.rw_profile)
        ? verify_usb_rw_mount()
        : 0;
    int custom_ro = cfg.profile_dir[0] ? check_custom_target_ro(cfg.profile_dir) : 0;
    char host_profile[64], host_downloads[64];
    enum firefox_profile_mode pmode = firefox_select_profile(
        &cfg, live_ro, usb_rw_ok, custom_ro,
        host_profile, sizeof(host_profile),
        host_downloads, sizeof(host_downloads)
    );
    if (pmode == FIPS_FF_PROF_REJECTED) {
        fprintf(stderr,
                "[fips_firefox] Perfil rechazado: ruta invalida o volumen de solo lectura protegido en Live RO.\n");
        return 1;
    }

    cfg.ephemeral = (pmode == FIPS_FF_PROF_EPHEMERAL);
    cfg.usb_profile = (pmode == FIPS_FF_PROF_USB_RW || pmode == FIPS_FF_PROF_CUSTOM);
    int audio_dir = -1;
    int use_session_tmp = cfg.ephemeral || cfg.usb_profile;

    char tmp[144], volume[160], downloads[184], profile_bind[160], dist_bind[184];
    profile_bind[0] = '\0';
    dist_bind[0] = '\0';
    if (use_session_tmp) {
        // Never reuse a directory supplied by another process.
        snprintf(tmp, sizeof(tmp), "/tmp/ff_live_%d", (int)getpid());
        if (mkdir(tmp, 0700) < 0) { perror("[fips_firefox] tmpfs"); return 1; }
        snprintf(volume, sizeof(volume), "%s:/tmp", tmp);
        snprintf(dist_bind, sizeof(dist_bind), "%s/dist:/usr/lib/firefox/distribution", tmp);
        if (cfg.ephemeral) {
            if (prepare_live_profile(tmp)) { perror("[fips_firefox] perfil RAM"); goto failed; }
            snprintf(downloads, sizeof(downloads), "%s/Downloads:/root/Downloads", tmp);
            printf("[fips_firefox] Live RO perfil RAM " FIPS_FF_LIVE_PROFILE " (%s)\n", tmp);
        } else {
            if (prepare_persistent_bound_profile(host_profile, host_downloads, tmp)) {
                perror("[fips_firefox] perfil persistente");
                goto failed;
            }
            snprintf(profile_bind, sizeof(profile_bind), "%s:" FIPS_FF_USB_GUEST_PROFILE, host_profile);
            if (host_downloads[0]) {
                snprintf(downloads, sizeof(downloads), "%s:/root/Downloads", host_downloads);
            } else {
                snprintf(downloads, sizeof(downloads), "%s/Downloads:/root/Downloads", tmp);
            }
            printf("[fips_firefox] Live RO perfil %s persistente %s (tmp=%s)\n",
                   pmode == FIPS_FF_PROF_USB_RW ? "USB" : "custom", host_profile, tmp);
        }
        fflush(stdout);
    } else {
        snprintf(tmp, sizeof(tmp), "%s/tmp", rootfs);
        strcpy(volume, "/mnt/ext2/Downloads:/root/Downloads");
        if (ensure_profile(rootfs) < 0) {
            fprintf(stderr, "[fips_firefox] Error al escribir perfil user.js en %s\n", rootfs);
            return 1;
        }
    }

    if (!cfg.headless_mode && (audio_dir = prepare_audio(tmp)) < 0) {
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
    char *args[22] = { "/bin/docker", "run" };
    int n = 2;
    if (!cfg.headless_mode) args[n++] = "--wayland";
    args[n++] = "--name";
    args[n++] = cname;
    args[n++] = "-v";
    args[n++] = volume;
    if (use_session_tmp) {
        args[n++] = "-v";
        args[n++] = downloads;
        if (profile_bind[0]) {
            args[n++] = "-v";
            args[n++] = profile_bind;
        }
        if (dist_bind[0]) {
            args[n++] = "-v";
            args[n++] = dist_bind;
        }
    }
    args[n++] = (char *)rootfs;
    if (use_session_tmp) args[n++] = "/bin/sh";
    args[n++] = "/tmp/fips_ff_launch.sh";
    args[n] = NULL;
    int rc = run_docker(args);
    if (cfg.usb_profile || (cfg.headless_mode && !cfg.ephemeral)) rc = sync_profile(rc);
    cleanup_container(cname);
    if (cleanup_audio(audio_dir) && rc == 0) rc = 1;
    if (use_session_tmp && cleanup_live(tmp) && rc == 0) rc = 1;
    printf("[fips_firefox] Firefox exit=%d\n", rc);
    return rc;
failed:
    cleanup_audio(audio_dir);
    if (use_session_tmp) cleanup_live(tmp);
    return 1;
}
