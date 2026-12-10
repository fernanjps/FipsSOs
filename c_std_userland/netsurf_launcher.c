/*
 * FipSOs v9.6 - Unmodified Alpine netsurf-framebuffer Launcher (/bin/fips_netsurf.elf)
 * Locates out-of-Git Alpine NetSurf ext2 rootfs, syncs DNS/CA/fb0 geometry, and
 * spawns /usr/bin/netsurf-fb inside an isolated --fb container slot.
 */
#include "docker_build.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define FBIOGET_VSCREENINFO 0x4600UL
#define DEFAULT_URL "https://www.netsurf-browser.org/"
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

static void read_conf_file(char *url_buf, size_t url_cap, char *ca_buf, size_t ca_cap) {
    FILE *f = fopen("/tmp/fips_netsurf.conf", "r");
    if (!f) return;
    char line[320];
    while (fgets(line, sizeof(line), f)) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = '\0';
        if (!strncmp(line, "url=", 4) && line[4] && !url_buf[0]) copy_field(url_buf, url_cap, line + 4);
        else if (!strncmp(line, "ca=", 3) && line[3] && !ca_buf[0]) copy_field(ca_buf, ca_cap, line + 3);
    }
    fclose(f);
}

static ssize_t read_file_cap(const char *path, char *buf, size_t cap) {
    if (!path || !*path) return -1;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    size_t total = 0;
    while (total < cap) {
        ssize_t n = read(fd, buf + total, cap - total);
        if (n <= 0) break;
        total += (size_t)n;
    }
    close(fd);
    return total > 0 ? (ssize_t)total : -1;
}

static int write_exact_nofollow(const char *path, const char *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0644);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w <= 0) { close(fd); return -1; }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

int main(int argc, char **argv) {
    char url[256] = "";
    char ca_host[192] = "";
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--ca") && i + 1 < argc) {
            copy_field(ca_host, sizeof(ca_host), argv[++i]);
        } else if (!strncmp(argv[i], "--ca=", 5)) {
            copy_field(ca_host, sizeof(ca_host), argv[i] + 5);
        } else if (!url[0]) {
            copy_field(url, sizeof(url), argv[i]);
        }
    }

    read_conf_file(url, sizeof(url), ca_host, sizeof(ca_host));
    if (!url[0]) {
        const char *env_u = getenv("FIPS_NETSURF_URL");
        snprintf(url, sizeof(url), "%s", (env_u && *env_u) ? env_u : DEFAULT_URL);
    }
    if (!ca_host[0]) {
        const char *env_c = getenv("SSL_CERT_FILE");
        if (env_c && *env_c) snprintf(ca_host, sizeof(ca_host), "%s", env_c);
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
    ssize_t ca_len = ca_host[0] ? read_file_cap(ca_host, custom_ca, sizeof(custom_ca)) : -1;
    if (ca_host[0] && ca_len < 0) {
        fprintf(stderr, "[fips_netsurf.elf] No se pudo leer CA '%s'\n", ca_host);
        return 1;
    }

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
        ctl_call(&req, CTR_OP_REMOVE, (uint32_t)cid);
        return 1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        ctl_call(&req, CTR_OP_REMOVE, (uint32_t)cid);
        return 1;
    }
    if (pid == 0) {
        struct container_ctl_req sub;
        memset(&sub, 0, sizeof(sub));
        if (ctl_call(&sub, CTR_OP_ATTACH_SELF, (uint32_t)cid) < 0) _exit(125);
        (void)syscall(SYS_SETHOSTNAME_NR, "netsurf", 7);
        if (syscall(SYS_CHROOT_NR, rootfs) < 0 || chdir("/") < 0) _exit(125);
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
        int clen = snprintf(choices, sizeof(choices), "ca_bundle:%s\nhomepage_url:%s\n", ca_in, url);
        if (clen > 0) (void)write_exact_nofollow("/root/.netsurf/Choices", choices, (size_t)clen);

        char w_str[16], h_str[16], ssl_env[224], curl_env[224];
        snprintf(w_str, sizeof(w_str), "%u", fb_w);
        snprintf(h_str, sizeof(h_str), "%u", fb_h);
        snprintf(ssl_env, sizeof(ssl_env), "SSL_CERT_FILE=%s", ca_in);
        snprintf(curl_env, sizeof(curl_env), "CURL_CA_BUNDLE=%s", ca_in);

        char *const argv_ns[] = {
            "/usr/bin/netsurf-fb", "-f", "sdl", "-w", w_str, "-h", h_str, "-b", "32", url, NULL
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
    do { waited = waitpid(pid, &wstatus, 0); } while (waited < 0 && errno == EINTR);
    int exit_code = waited < 0 ? 125 : WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : (WIFSIGNALED(wstatus) ? (128 + WTERMSIG(wstatus)) : 1);
    req.exit_code = exit_code;
    ctl_call(&req, CTR_OP_FINISH, (uint32_t)cid);
    ctl_call(&req, CTR_OP_REMOVE, (uint32_t)cid);
    return exit_code;
}
