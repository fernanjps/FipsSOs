/*
 * FipSOs v9.6 - Unmodified Alpine netsurf-framebuffer Launcher (/bin/fips_netsurf.elf)
 * Locates out-of-Git Alpine NetSurf ext2 rootfs, syncs DNS/CA/fb0 geometry, and
 * spawns /usr/bin/netsurf-fb inside an isolated --fb container slot.
 */
#include "docker_build.h"
#include "netsurf_config.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define FBIOGET_VSCREENINFO 0x4600UL
#define DEFAULT_CA  "/etc/ssl/certs/ca-certificates.crt"
#define STAGE_CA    "/tmp/fips_test_ca.pem"

struct fb_vscreen_hdr {
    uint32_t xres, yres;
    uint32_t pad[38];
};

static const char *find_rootfs(void) {
    static const char *const candidates[] = {
        "/mnt/ext2/containers/alpine_netsurf-rootfs",
        "/mnt/usb0/containers/alpine_netsurf-rootfs",
    };
    char bin_path[128];
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        snprintf(bin_path, sizeof(bin_path), "%s/usr/bin/netsurf-fb", candidates[i]);
        if (access(bin_path, X_OK) == 0) return candidates[i];
    }
    return NULL;
}

static void query_fb_dims(uint32_t *w, uint32_t *h) {
    *w = 1280;
    *h = 800;
    int fd = open("/dev/fb0", O_RDONLY);
    if (fd < 0) return;
    struct fb_vscreen_hdr var;
    memset(&var, 0, sizeof(var));
    if (ioctl(fd, FBIOGET_VSCREENINFO, &var) == 0 && var.xres >= 320 && var.yres >= 200) {
        *w = var.xres;
        *h = var.yres;
    }
    close(fd);
}

static int read_conf_file(struct netsurf_config *config) {
    int fd = open("/tmp/fips_netsurf.conf", O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return errno == ENOENT;
    FILE *f = fdopen(fd, "r");
    if (!f) {
        close(fd);
        return 0;
    }
    int ok = netsurf_config_read(config, f);
    return fclose(f) == 0 && ok;
}

static ssize_t read_file_cap(const char *path, char *buf, size_t cap) {
    if (!path || !*path) return -1;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    size_t total = 0;
    ssize_t n = 0;
    while (total < cap) {
        n = read(fd, buf + total, cap - total);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        total += (size_t)n;
    }
    if (total == cap) {
        char extra;
        do { n = read(fd, &extra, 1); } while (n < 0 && errno == EINTR);
    }
    close(fd);
    return n == 0 && total > 0 ? (ssize_t)total : -1;
}

static int write_exact_nofollow(const char *path, const char *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0644);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) { close(fd); return -1; }
        off += (size_t)w;
    }
    return close(fd);
}

static int release_slot(uint32_t cid, int exit_code) {
    struct container_ctl_req req = { .exit_code = exit_code };
    (void)ctl_call(&req, CTR_OP_FINISH, cid);
    long rc = ctl_call(&req, CTR_OP_REMOVE, cid);
    if (rc == -EBUSY) {
        req.mem_mb = 1; /* Kill any members that survived the initial child. */
        rc = ctl_call(&req, CTR_OP_REMOVE, cid);
        req.mem_mb = 0;
        for (unsigned attempt = 0; rc == -EBUSY && attempt < 20; attempt++) {
            usleep(50000);
            rc = ctl_call(&req, CTR_OP_REMOVE, cid);
        }
    }
    if (rc >= 0 || rc == -ENOENT) return exit_code;
    fprintf(stderr, "[fips_netsurf.elf] CTR_OP_REMOVE fallo (%ld)\n", -rc);
    return exit_code ? exit_code : 125;
}

static volatile sig_atomic_t launch_signal;

static void handle_launch_signal(int signum) {
    launch_signal = signum;
}

int main(int argc, char **argv) {
    struct netsurf_config config = {0};
    if (!netsurf_config_args(&config, argc, argv)) {
        fprintf(stderr, "Uso: /bin/fips_netsurf.elf [--ca RUTA] [URL]\n");
        return 1;
    }
    if (!read_conf_file(&config) ||
        !netsurf_config_env(&config, getenv("FIPS_NETSURF_URL"), getenv("SSL_CERT_FILE"))) {
        fprintf(stderr, "[fips_netsurf.elf] No se pudo cargar la configuracion de NetSurf\n");
        return 1;
    }

    const char *rootfs = find_rootfs();
    if (!rootfs) {
        fprintf(stderr,
                "[fips_netsurf.elf] RootFS Alpine NetSurf no encontrado "
                "(/mnt/ext2/containers/alpine_netsurf-rootfs).\n"
                "Adjunta 'build/v96_netsurf_disk.img' (make netsurf_disk) o copialo en "
                "/mnt/ext2/containers/alpine_netsurf-rootfs.\n");
        return 1;
    }

    uint32_t fb_w = 1280, fb_h = 800;
    query_fb_dims(&fb_w, &fb_h);

    char resolv[256];
    ssize_t resolv_len = read_host_resolv_conf(resolv, sizeof(resolv));
    static char custom_ca[32768];
    ssize_t ca_len = config.ca_host[0] ? read_file_cap(config.ca_host, custom_ca, sizeof(custom_ca)) : -1;
    if (config.ca_host[0] && ca_len < 0) {
        fprintf(stderr, "[fips_netsurf.elf] CA no legible o demasiado grande '%s'\n", config.ca_host);
        return 1;
    }

    struct sigaction sa = { .sa_handler = handle_launch_signal };
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGINT, &sa, NULL) < 0 || sigaction(SIGTERM, &sa, NULL) < 0) return 125;

    struct container_ctl_req req;
    memset(&req, 0, sizeof(req));
    copy_field(req.image, sizeof(req.image), "alpine:netsurf");
    copy_field(req.root_path, sizeof(req.root_path), rootfs);
    copy_field(req.hostname, sizeof(req.hostname), "netsurf");
    long cid = ctl_call(&req, CTR_OP_CREATE, 0);
    if (cid <= 0) {
        fprintf(stderr, "[fips_netsurf.elf] CTR_OP_CREATE error (%ld)\n", -cid);
        return 1;
    }

    struct container_meta_req meta;
    memset(&meta, 0, sizeof(meta));
    copy_field(meta.cmd, sizeof(meta.cmd), "/usr/bin/netsurf-fb -f sdl");
    copy_field(meta.env_blob, sizeof(meta.env_blob), "HOME=/root;TERM=linux");
    struct container_ctl_req mreq;
    memset(&mreq, 0, sizeof(mreq));
    mreq.mem_mb = 2U; /* --fb: allow /dev/fb0 and /dev/input devices */
    mreq.data_ptr = (uint64_t)(uintptr_t)&meta;
    long mrc = ctl_call(&mreq, CTR_OP_SET_META, (uint32_t)cid);
    if (mrc < 0) {
        fprintf(stderr, "[fips_netsurf.elf] CTR_OP_SET_META --fb rechazado (%ld)\n", -mrc);
        return release_slot((uint32_t)cid, 1);
    }
    if (launch_signal) return release_slot((uint32_t)cid, 128 + launch_signal);

    pid_t pid = fork();
    if (pid < 0) {
        return release_slot((uint32_t)cid, 125);
    }
    if (pid == 0) {
        sa.sa_handler = SIG_DFL;
        if (sigaction(SIGINT, &sa, NULL) < 0 || sigaction(SIGTERM, &sa, NULL) < 0) _exit(125);
        if (launch_signal) _exit(128 + launch_signal);
        struct container_ctl_req sub;
        memset(&sub, 0, sizeof(sub));
        /* CTR_OP_ATTACH_SELF atomically confines root/cwd/hostname, closes FDs > 2, and clears CapTable. */
        if (ctl_call(&sub, CTR_OP_ATTACH_SELF, (uint32_t)cid) < 0) _exit(125);
        if (chdir("/") < 0) _exit(125);
        if (resolv_len > 0) sync_container_resolv_conf(resolv, (size_t)resolv_len);

        const char *ca_in = DEFAULT_CA;
        if (ca_len > 0) {
            mkdir("/tmp", 01777);
            if (write_exact_nofollow(STAGE_CA, custom_ca, (size_t)ca_len) < 0) _exit(124);
            ca_in = STAGE_CA;
        }
        mkdir("/root", 0755);
        mkdir("/root/.netsurf", 0755);
        char choices[512];
        int clen = snprintf(choices, sizeof(choices), "ca_bundle:%s\nhomepage_url:%s\n", ca_in, config.url);
        if (clen < 0 || (size_t)clen >= sizeof(choices) ||
            write_exact_nofollow("/root/.netsurf/Choices", choices, (size_t)clen) < 0) _exit(124);

        char w_str[16], h_str[16], ssl_env[224], curl_env[224];
        snprintf(w_str, sizeof(w_str), "%u", fb_w);
        snprintf(h_str, sizeof(h_str), "%u", fb_h);
        snprintf(ssl_env, sizeof(ssl_env), "SSL_CERT_FILE=%s", ca_in);
        snprintf(curl_env, sizeof(curl_env), "CURL_CA_BUNDLE=%s", ca_in);

        char *const argv_ns[] = {
            "/usr/bin/netsurf-fb", "-f", "sdl", "-w", w_str, "-h", h_str, "-b", "32", config.url, NULL
        };
        char *const envp_ns[] = {
            "PATH=/usr/local/bin:/usr/bin:/bin",
            "LD_LIBRARY_PATH=/opt/fipsos/lib:/usr/lib:/lib",
            "HOME=/root",
            "NETSURFRES=/usr/share/netsurf",
            "TERM=linux",
            ssl_env,
            curl_env,
            NULL
        };
        execve("/usr/bin/netsurf-fb", argv_ns, envp_ns);
        fprintf(stderr, "[fips_netsurf.elf] execve netsurf-fb failed errno=%d\n", errno);
        _exit(127);
    }

    int wstatus = 0;
    pid_t waited;
    do {
        if (launch_signal) (void)kill(pid, SIGKILL);
        waited = waitpid(pid, &wstatus, WNOHANG);
        if (waited == 0) usleep(25000);
    } while (waited == 0 || (waited < 0 && errno == EINTR));
    int exit_code = 125;
    if (launch_signal) exit_code = 128 + launch_signal;
    else if (waited >= 0 && WIFEXITED(wstatus)) exit_code = WEXITSTATUS(wstatus);
    else if (waited >= 0 && WIFSIGNALED(wstatus)) exit_code = 128 + WTERMSIG(wstatus);
    return release_slot((uint32_t)cid, exit_code);
}
