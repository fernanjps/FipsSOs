/*
 * FipSOs v6.4 - Docker Image Builder & Tar RootFS Importer
 * Supports `docker images`, `docker import <tar> <repo:tag>`,
 * and `docker build -t <repo:tag> [-f <Dockerfile>] <path>`.
 */
#include "docker_build.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

long ctl_call(struct container_ctl_req *req, uint32_t op, uint32_t id) {
    req->op = op;
    req->id = id;
    int ctl_fd = open("/dev/fipsos_ctl", O_RDONLY);
    if (ctl_fd < 0) {
        return -errno;
    }
    long result = syscall(SYS_IOCTL_NR, (long)ctl_fd, (long)FIPSOS_IOCTL_CONTAINER_CTL, (long)(uintptr_t)req);
    int saved_err = errno;
    close(ctl_fd);
    errno = saved_err;
    return result == -1 ? -errno : result;
}

void copy_field(char *dst, size_t cap, const char *src) {
    memset(dst, 0, cap);
    if (!src) return;
    size_t n = strlen(src);
    memcpy(dst, src, n >= cap ? cap - 1 : n);
}

static int use_ext2_store(void) {
    struct stat st;
    return (stat("/mnt/ext2", &st) == 0 && S_ISDIR(st.st_mode));
}

static void make_root_from_tag(const char *tag, char *out, size_t cap) {
    char clean[31];
    size_t j = 0;
    for (size_t i = 0; tag[i] && j + 1 < sizeof(clean); i++) {
        char c = tag[i];
        clean[j++] = (c == '/' || c == ':') ? '_' : c;
    }
    clean[j] = '\0';
    if (use_ext2_store()) {
        mkdir("/mnt/ext2/containers", 0755);
        snprintf(out, cap, "/mnt/ext2/containers/%s-rootfs", clean);
    } else {
        snprintf(out, cap, "/containers/%s-rootfs", clean);
    }
}

static void mkdir_p(const char *path) {
    char buf[320];
    copy_field(buf, sizeof(buf), path);
    size_t len = strlen(buf);
    for (size_t i = 1; i <= len; i++) {
        if (buf[i] == '/' || buf[i] == '\0') {
            char saved = buf[i];
            buf[i] = '\0';
            mkdir(buf, 0755);
            buf[i] = saved;
        }
    }
}

static char g_last_parent[320] = {0};

static void ensure_parent_dirs(const char *file_path) {
    char buf[320];
    copy_field(buf, sizeof(buf), file_path);
    char *slash = strrchr(buf, '/');
    if (slash && slash != buf) {
        *slash = '\0';
        if (strcmp(buf, g_last_parent) == 0) return;
        struct stat pst;
        if (stat(buf, &pst) != 0) {
            mkdir_p(buf);
        }
        copy_field(g_last_parent, sizeof(g_last_parent), buf);
    }
}

static int copy_file_bytes(const char *src, const char *dst) {
    int rfd = open(src, O_RDONLY);
    if (rfd < 0) return -1;
    ensure_parent_dirs(dst);
    int wfd = open(dst, O_CREAT | O_TRUNC | O_RDWR, 0755);
    if (wfd < 0) { close(rfd); return -1; }
    char buf[4096];
    ssize_t n;
    while ((n = read(rfd, buf, sizeof(buf))) > 0) {
        if (write(wfd, buf, (size_t)n) != n) { close(rfd); close(wfd); return -1; }
    }
    close(rfd);
    close(wfd);
    return 0;
}

int find_registered_image(const char *name, struct container_image_info *out) {
    struct container_image_info list[16];
    struct container_ctl_req req;
    memset(&req, 0, sizeof(req));
    req.data_ptr = (uint64_t)(uintptr_t)list;
    long cnt = ctl_call(&req, CTR_OP_IMAGE_LIST, 0);
    if (cnt <= 0) return -1;

    const char *lookup = name;
    if (!strcmp(name, "base") || !strcmp(name, "fipsos/base") || !strcmp(name, "fipsos/base:6.3")) {
        lookup = "fipsos/base:6.4";
    } else if (!strcmp(name, "ai-runtime") || !strcmp(name, "fipsos/ai-runtime") || !strcmp(name, "fipsos/ai-runtime:6.3")) {
        lookup = "fipsos/ai-runtime:6.4";
    }
    for (long i = 0; i < cnt; i++) {
        if (!strcmp(list[i].repo_tag, lookup) || !strcmp(list[i].repo_tag, name)) {
            if (out) *out = list[i];
            return 0;
        }
    }
    return -1;
}

int cmd_images(void) {
    struct container_image_info list[16];
    struct container_ctl_req req;
    memset(&req, 0, sizeof(req));
    req.data_ptr = (uint64_t)(uintptr_t)list;
    long cnt = ctl_call(&req, CTR_OP_IMAGE_LIST, 0);
    if (cnt < 0) return 1;
    printf("%-24s %-8s %-14s %-28s %s\n", "REPOSITORY", "TAG", "IMAGE ID", "ROOTFS", "MODE");
    for (long i = 0; i < cnt; i++) {
        char repo[48];
        copy_field(repo, sizeof(repo), list[i].repo_tag);
        char *colon = strrchr(repo, ':');
        const char *tag = "latest";
        if (colon) { *colon = '\0'; tag = colon + 1; }
        printf("%-24s %-8s img:%-10u %-28s %s\n",
               repo, tag, list[i].id, list[i].root_path, list[i].mode);
    }
    return 0;
}

static uint64_t parse_octal(const uint8_t *p, size_t n) {
    uint64_t v = 0;
    for (size_t i = 0; i < n && p[i] != '\0' && p[i] != ' '; i++) {
        if (p[i] >= '0' && p[i] <= '7') v = (v << 3) | (uint64_t)(p[i] - '0');
    }
    return v;
}

static const char *sanitize_tar_rel(const char *p) {
    while (*p == '.' && *(p + 1) == '/') p += 2;
    if (*p == '.' && *(p + 1) == '\0') return "";
    while (*p == '/') p++;
    if (strstr(p, "..")) return "";
    return p;
}

static int read_exact(int fd, uint8_t *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int write_exact(int fd, const uint8_t *buf, size_t n) {
    size_t done = 0;
    while (done < n) {
        ssize_t w = write(fd, buf + done, n - done);
        if (w <= 0) return -1;
        done += (size_t)w;
    }
    return 0;
}

static int skip_tar_blocks(int tfd, uint64_t fsz) {
    uint8_t trash[512];
    uint64_t skip_blocks = fsz / 512ULL + ((fsz % 512ULL) != 0);
    for (uint64_t b = 0; b < skip_blocks; b++) {
        if (read_exact(tfd, trash, 512) != 0) return -1;
    }
    return 0;
}

static int read_tar_text_payload(int tfd, uint64_t fsz, char *out, size_t cap) {
    size_t keep = (fsz < cap - 1) ? (size_t)fsz : (cap - 1);
    size_t got = 0;
    uint64_t padded = (fsz / 512ULL + ((fsz % 512ULL) != 0)) * 512ULL;
    uint8_t sec[512];
    uint64_t rem = padded;
    while (rem > 0) {
        size_t step = rem > 512ULL ? 512U : (size_t)rem;
        if (read_exact(tfd, sec, step) != 0) return -1;
        if (got < keep) {
            size_t cp = keep - got;
            if (cp > step) cp = step;
            memcpy(out + got, sec, cp);
            got += cp;
        }
        rem -= step;
    }
    while (got > 0 && (out[got - 1] == '\0' || out[got - 1] == '\n')) got--;
    out[got] = '\0';
    return 0;
}

static void parse_pax_payload(const char *buf, char *pax_path, size_t pcap,
                              char *pax_link, size_t lcap, uint64_t *pax_size, int *has_size) {
    const char *p = buf;
    while (*p) {
        char *sp = strchr((char *)p, ' ');
        if (!sp) break;
        unsigned long rlen = strtoul(p, NULL, 10);
        if (rlen == 0) break;
        const char *kv = sp + 1;
        size_t kv_max = strlen(kv);
        size_t rec_kv = (rlen > (unsigned long)(kv - p) && rlen - (unsigned long)(kv - p) <= kv_max)
                            ? (size_t)(rlen - (unsigned long)(kv - p))
                            : kv_max;
        if (!strncmp(kv, "path=", 5)) {
            size_t vl = rec_kv > 5 ? rec_kv - 5 : 0;
            while (vl > 0 && kv[5 + vl - 1] == '\n') vl--;
            size_t cp = vl < pcap - 1 ? vl : pcap - 1;
            memcpy(pax_path, kv + 5, cp);
            pax_path[cp] = '\0';
        } else if (!strncmp(kv, "linkpath=", 9)) {
            size_t vl = rec_kv > 9 ? rec_kv - 9 : 0;
            while (vl > 0 && kv[9 + vl - 1] == '\n') vl--;
            size_t cp = vl < lcap - 1 ? vl : lcap - 1;
            memcpy(pax_link, kv + 9, cp);
            pax_link[cp] = '\0';
        } else if (!strncmp(kv, "size=", 5)) {
            *pax_size = (uint64_t)strtoull(kv + 5, NULL, 10);
            *has_size = 1;
        }
        if (strlen(p) < rlen) break;
        p += rlen;
    }
}

static int unpack_tar(int tfd, int counts[2]) {
    const char *dirs[] = {"/bin", "/lib", "/etc", "/dev", "/tmp", "/proc"};
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); ++i) mkdir_p(dirs[i]);
    uint8_t blk[512];
    int extracted = 0, links_cnt = 0;
    char ov_path[256] = {0}, ov_link[256] = {0};
    uint64_t ov_size = 0;
    int has_ov_size = 0;

    for (;;) {
        if (read_exact(tfd, blk, 512) != 0) return 1;
        int all_zero = 1;
        for (int i = 0; i < 512; i++) if (blk[i] != 0) { all_zero = 0; break; }
        if (all_zero) break;

        uint64_t fsz = has_ov_size ? ov_size : parse_octal(blk + 124, 12);
        uint32_t fmode = (uint32_t)(parse_octal(blk + 100, 8) & 0777ULL);
        char typeflag = (char)blk[156];

        if (typeflag == 'L') {
            if (read_tar_text_payload(tfd, fsz, ov_path, sizeof(ov_path)) != 0) return 1;
            continue;
        }
        if (typeflag == 'K') {
            if (read_tar_text_payload(tfd, fsz, ov_link, sizeof(ov_link)) != 0) return 1;
            continue;
        }
        if (typeflag == 'x' || typeflag == 'g') {
            char pax_buf[1024];
            if (read_tar_text_payload(tfd, fsz, pax_buf, sizeof(pax_buf)) != 0) return 1;
            if (typeflag == 'x') {
                parse_pax_payload(pax_buf, ov_path, sizeof(ov_path), ov_link, sizeof(ov_link),
                                  &ov_size, &has_ov_size);
            }
            continue;
        }

        char rel[256], linkname[256];
        if (ov_path[0]) {
            copy_field(rel, sizeof(rel), ov_path);
        } else {
            char name100[101], pfx155[100];
            memcpy(name100, blk, 100); name100[100] = '\0';
            memcpy(pfx155, blk + 345, 99); pfx155[99] = '\0';
            if (pfx155[0]) snprintf(rel, sizeof(rel), "%.99s/%.100s", pfx155, name100);
            else copy_field(rel, sizeof(rel), name100);
        }
        if (ov_link[0]) {
            copy_field(linkname, sizeof(linkname), ov_link);
        } else {
            memcpy(linkname, blk + 157, 100);
            linkname[100] = '\0';
        }
        ov_path[0] = '\0';
        ov_link[0] = '\0';
        ov_size = 0;
        has_ov_size = 0;

        const char *clean = sanitize_tar_rel(rel);
        if (*clean) {
            char dst[320];
            snprintf(dst, sizeof(dst), "/%s", clean);
            if (typeflag == '5') {
                mkdir_p(dst);
                chmod(dst, fmode ? fmode : 0755);
            } else if (typeflag == '2') {
                ensure_parent_dirs(dst);
                if (symlink(linkname, dst) == 0) {
                    links_cnt++;
                } else if (unlink(dst) == 0 && symlink(linkname, dst) == 0) {
                    links_cnt++;
                }
            } else if (typeflag == '1') {
                const char *lclean = sanitize_tar_rel(linkname);
                if (*lclean) {
                    char target_full[320];
                    snprintf(target_full, sizeof(target_full), "/%s", lclean);
                    ensure_parent_dirs(dst);
                    if (link(target_full, dst) == 0) {
                        links_cnt++;
                    } else if (unlink(dst) == 0 && link(target_full, dst) == 0) {
                        links_cnt++;
                    }
                }
            } else if (typeflag == '0' || typeflag == '\0') {
                ensure_parent_dirs(dst);
                mode_t cmode = fmode ? (mode_t)fmode : 0644;
                int wfd = open(dst, O_CREAT | O_TRUNC | O_RDWR, cmode);
                if (wfd < 0) return 1;
                uint64_t rem = fsz;
                uint64_t pad = (512ULL - (fsz & 511ULL)) & 511ULL;
                uint8_t buf[4096];
                while (rem > 0) {
                    size_t chunk = rem > sizeof(buf) ? sizeof(buf) : (size_t)rem;
                    if (read_exact(tfd, buf, chunk) != 0) { if (wfd >= 0) close(wfd); close(tfd); return 1; }
                    if (wfd >= 0 && write_exact(wfd, buf, chunk) != 0) { close(wfd); close(tfd); return 1; }
                    rem -= chunk;
                }
                if (pad > 0 && read_exact(tfd, buf, (size_t)pad) != 0) {
                    if (wfd >= 0) close(wfd);
                    close(tfd);
                    return 1;
                }
                if (wfd >= 0) { close(wfd); chmod(dst, cmode); extracted++; }
                continue;
            }
        }
        if (skip_tar_blocks(tfd, fsz) != 0) return 1;
    }
    close(tfd);
    sync();
    counts[0] = extracted;
    counts[1] = links_cnt;
    return 0;
}


int cmd_import(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "Uso: docker import <archivo.tar> <repo:tag>\n");
        return 1;
    }
    const char *tar_path = argv[2];
    const char *repo_tag = argv[3];
    int tfd = open(tar_path, O_RDONLY);
    if (tfd < 0) { fprintf(stderr, "docker import: no se puede abrir '%s'\n", tar_path); return 1; }

    int on_ext2 = use_ext2_store();
    char root_path[64];
    make_root_from_tag(repo_tag, root_path, sizeof(root_path));
    mkdir_p(root_path);
    int counts[2], report[2];
    if (pipe(report) < 0) { close(tfd); return 1; }
    pid_t worker = fork();
    if (worker == 0) {
        close(report[0]);
        if (syscall(SYS_CHROOT_NR, root_path) < 0 || chdir("/") < 0) _exit(1);
        if (unpack_tar(tfd, counts) != 0 ||
            write_exact(report[1], (const uint8_t *)counts, sizeof(counts)) != 0) _exit(1);
        _exit(0);
    }
    close(report[1]);
    close(tfd);
    int status = 0;
    int ok = worker > 0 && waitpid(worker, &status, 0) == worker && WIFEXITED(status)
        && WEXITSTATUS(status) == 0 && read_exact(report[0], (uint8_t *)counts, sizeof(counts)) == 0;
    close(report[0]);
    if (!ok) { fprintf(stderr, "docker import: extraccion incompleta\n"); return 1; }

    struct container_image_info img;
    memset(&img, 0, sizeof(img));
    copy_field(img.repo_tag, sizeof(img.repo_tag), repo_tag);
    copy_field(img.root_path, sizeof(img.root_path), root_path);
    copy_field(img.mode, sizeof(img.mode), on_ext2 ? "Ext2RootFS" : "TarRootFS");
    struct container_ctl_req req;
    memset(&req, 0, sizeof(req));
    req.data_ptr = (uint64_t)(uintptr_t)&img;
    if (ctl_call(&req, CTR_OP_IMAGE_REGISTER, 0) <= 0) {
        fprintf(stderr, "docker import: fallo al registrar imagen '%s'\n", repo_tag);
        return 1;
    }
    printf("Importado '%s' desde '%s' -> %s (%d archivos, %d links)\n",
           repo_tag, tar_path, root_path, counts[0], counts[1]);
    return 0;
}

static char *trim_ws(char *s) {
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' || s[n - 1] == '\n')) s[--n] = '\0';
    return s;
}

int cmd_build(int argc, char **argv) {
    const char *tag = NULL, *df_arg = NULL, *src_arg = NULL;
    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "-t") && i + 1 < argc) tag = argv[++i];
        else if (!strcmp(argv[i], "-f") && i + 1 < argc) df_arg = argv[++i];
        else if (!src_arg) src_arg = argv[i];
    }
    if (!tag || (!src_arg && !df_arg)) {
        fprintf(stderr, "Uso: docker build -t <repo:tag> [-f <Dockerfile>] <dir_o_dockerfile>\n");
        return 1;
    }
    const char *spec = df_arg ? df_arg : src_arg;
    char df_path[128], ctx_dir[128];
    struct stat st;
    if (stat(spec, &st) == 0 && S_ISDIR(st.st_mode)) {
        snprintf(df_path, sizeof(df_path), "%s/Dockerfile", spec);
        copy_field(ctx_dir, sizeof(ctx_dir), spec);
    } else {
        copy_field(df_path, sizeof(df_path), spec);
        copy_field(ctx_dir, sizeof(ctx_dir), spec);
        char *sl = strrchr(ctx_dir, '/');
        if (sl && sl != ctx_dir) *sl = '\0'; else copy_field(ctx_dir, sizeof(ctx_dir), "/");
    }

    int fd = open(df_path, O_RDONLY);
    if (fd < 0) { fprintf(stderr, "docker build: no se encontro '%s'\n", df_path); return 1; }
    char raw[4096];
    ssize_t nr = read(fd, raw, sizeof(raw) - 1);
    close(fd);
    if (nr <= 0) { fprintf(stderr, "docker build: Dockerfile vacio\n"); return 1; }
    raw[nr] = '\0';

    char target_root[64];
    make_root_from_tag(tag, target_root, sizeof(target_root));

    struct container_image_info img;
    memset(&img, 0, sizeof(img));
    copy_field(img.repo_tag, sizeof(img.repo_tag), tag);
    copy_field(img.root_path, sizeof(img.root_path), target_root);
    copy_field(img.mode, sizeof(img.mode), "Dockerfile");

    int root_ready = 0;
    char *cur = raw;
    while (*cur) {
        char *nl = strchr(cur, '\n');
        if (nl) *nl = '\0';
        char *line = trim_ws(cur);
        cur = nl ? (nl + 1) : (cur + strlen(cur));
        if (!*line || *line == '#') continue;

        if (!strncmp(line, "FROM ", 5)) {
            char *base_img = trim_ws(line + 5);
            if (!strcmp(base_img, "scratch")) {
                mkdir_p(target_root);
                root_ready = 1;
            } else {
                struct container_image_info base_info;
                if (find_registered_image(base_img, &base_info) != 0) {
                    fprintf(stderr, "docker build: imagen base FROM desconocida '%s'\n", base_img);
                    return 1;
                }
                struct container_ctl_req creq;
                memset(&creq, 0, sizeof(creq));
                copy_field(creq.image, sizeof(creq.image), base_info.root_path);
                copy_field(creq.root_path, sizeof(creq.root_path), target_root);
                if (ctl_call(&creq, CTR_OP_CLONE_ROOTFS, 0) < 0) {
                    fprintf(stderr, "docker build: fallo clonando rootfs '%s'\n", base_img);
                    return 1;
                }
                root_ready = 1;
            }
        } else if (!strncmp(line, "COPY ", 5) || !strncmp(line, "ADD ", 4)) {
            if (!root_ready) { mkdir_p(target_root); root_ready = 1; }
            char *rest = trim_ws(line + (line[0] == 'C' ? 5 : 4));
            char *sp = strpbrk(rest, " \t");
            if (!sp) continue;
            *sp = '\0';
            char *s_arg = rest, *d_arg = trim_ws(sp + 1);
            char src_full[160], dst_full[160];
            if (s_arg[0] == '/') copy_field(src_full, sizeof(src_full), s_arg);
            else snprintf(src_full, sizeof(src_full), "%s/%s", ctx_dir, s_arg);
            while (*d_arg == '/') d_arg++;
            snprintf(dst_full, sizeof(dst_full), "%s/%s", target_root, d_arg);
            if (copy_file_bytes(src_full, dst_full) != 0) {
                fprintf(stderr, "docker build: COPY fallo '%s' -> '%s'\n", src_full, dst_full);
                return 1;
            }
        } else if (!strncmp(line, "HOSTNAME ", 9)) {
            copy_field(img.default_hostname, sizeof(img.default_hostname), trim_ws(line + 9));
        } else if (!strncmp(line, "MEMLIMIT ", 9)) {
            img.default_mem_mb = (uint32_t)atoi(trim_ws(line + 9));
        } else if (!strncmp(line, "ENV ", 4)) {
            char *kv = trim_ws(line + 4);
            char *eq = strchr(kv, '=');
            if (!eq) {
                char *sp = strpbrk(kv, " \t");
                if (sp) { *sp = '='; }
            }
            if (img.default_env[0]) strncat(img.default_env, ";", sizeof(img.default_env) - strlen(img.default_env) - 1);
            strncat(img.default_env, kv, sizeof(img.default_env) - strlen(img.default_env) - 1);
        } else if (!strncmp(line, "CMD ", 4)) {
            char *c = trim_ws(line + 4);
            if (c[0] == '[') {
                char parsed[64]; size_t pj = 0;
                for (size_t i = 0; c[i] && pj + 1 < sizeof(parsed); i++) {
                    if (c[i] == '[' || c[i] == ']' || c[i] == '"') continue;
                    parsed[pj++] = (c[i] == ',') ? ' ' : c[i];
                }
                parsed[pj] = '\0';
                copy_field(img.default_cmd, sizeof(img.default_cmd), trim_ws(parsed));
            } else {
                copy_field(img.default_cmd, sizeof(img.default_cmd), c);
            }
        }
    }

    if (!root_ready) { mkdir_p(target_root); }
    struct container_ctl_req rreq;
    memset(&rreq, 0, sizeof(rreq));
    rreq.data_ptr = (uint64_t)(uintptr_t)&img;
    if (ctl_call(&rreq, CTR_OP_IMAGE_REGISTER, 0) <= 0) {
        fprintf(stderr, "docker build: fallo registrando '%s'\n", tag);
        return 1;
    }
    printf("[docker build] Imagen '%s' creada -> %s (MEM=%uM HOST=%s CMD=%s)\n",
           tag, target_root, img.default_mem_mb,
           img.default_hostname[0] ? img.default_hostname : "auto",
           img.default_cmd[0] ? img.default_cmd : "(none)");
    return 0;
}
