/*
 * FipSOs v6.4 - /bin/docker CLI
 * Container runtime frontend: UTS/Mount/PID namespaces, Memory Cgroups,
 * `docker images`, `docker import`, `docker build`, `docker run`, `ps`, `inspect`, `rm`.
 */
#include "docker_build.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *status_label(uint32_t st) {
    return (st == CTR_STATUS_RUNNING) ? "Running" : (st == CTR_STATUS_EXITED ? "Exited" : "Created");
}

static void parse_target(struct container_ctl_req *req, const char *arg) {
    char *endp = NULL;
    unsigned long v = strtoul(arg, &endp, 10);
    if (endp && *endp == '\0' && v > 0) req->id = (uint32_t)v;
    else copy_field(req->name, sizeof(req->name), arg);
}

static int cmd_ps(void) {
    struct container_info list[8];
    struct container_ctl_req req;
    memset(&req, 0, sizeof(req));
    req.data_ptr = (uint64_t)(uintptr_t)list;
    long count = ctl_call(&req, CTR_OP_LIST, 0);
    if (count < 0) {
        fprintf(stderr, "docker ps: error leyendo contenedores (errno=%ld)\n", -count);
        return 1;
    }
    printf("%-4s %-14s %-22s %-12s %-10s %-18s %s\n",
           "ID", "NAME", "IMAGE", "HOSTNAME", "STATUS", "MEM (PEAK/LIM)", "PIDS");
    for (long i = 0; i < count; i++) {
        const struct container_info *c = &list[i];
        printf("%-4u %-14s %-22s %-12s %-8s(%d) %llu KiB / %llu MB   %u\n",
               c->id, c->name, c->image, c->hostname, status_label(c->status), c->last_exit_code,
               (unsigned long long)(c->peak_pages * 4ULL),
               (unsigned long long)(c->mem_limit_pages / 256ULL), c->pid_count);
    }
    return 0;
}

static int cmd_inspect(const char *target) {
    if (!target || !*target) { fprintf(stderr, "Uso: docker inspect <id|nombre>\n"); return 1; }
    struct container_info info;
    struct container_ctl_req req;
    memset(&req, 0, sizeof(req));
    req.data_ptr = (uint64_t)(uintptr_t)&info;
    parse_target(&req, target);
    if (ctl_call(&req, CTR_OP_INSPECT, req.id) < 0) {
        fprintf(stderr, "docker inspect: contenedor '%s' no encontrado\n", target);
        return 1;
    }
    printf("{\n  \"Id\": %u,\n  \"Name\": \"%s\",\n  \"Image\": \"%s\",\n  \"RootPath\": \"%s\",\n"
           "  \"Hostname\": \"%s\",\n  \"Status\": \"%s\",\n  \"InitPID\": %llu,\n  \"Pids\": %u,\n"
           "  \"MemLimitPages\": %llu,\n  \"MemLimitMB\": %llu,\n  \"UsedPages\": %llu,\n"
           "  \"PeakPages\": %llu,\n  \"LastExitCode\": %d\n}\n",
           info.id, info.name, info.image, info.root_path, info.hostname, status_label(info.status),
           (unsigned long long)info.init_pid, info.pid_count, (unsigned long long)info.mem_limit_pages,
           (unsigned long long)(info.mem_limit_pages / 256ULL), (unsigned long long)info.used_pages,
           (unsigned long long)info.peak_pages, info.last_exit_code);
    return 0;
}

static int cmd_rm(const char *target) {
    if (!target || !*target) { fprintf(stderr, "Uso: docker rm <id|nombre>\n"); return 1; }
    struct container_ctl_req req;
    memset(&req, 0, sizeof(req));
    parse_target(&req, target);
    long rc = ctl_call(&req, CTR_OP_REMOVE, req.id);
    if (rc < 0) { fprintf(stderr, "docker rm: no se pudo eliminar '%s' (err=%ld)\n", target, -rc); return 1; }
    printf("Contenedor '%s' eliminado.\n", target);
    return 0;
}

static void sync_container_resolv_conf(const char *root_path) {
    char dst_path[192];
    snprintf(dst_path, sizeof(dst_path), "%s/etc/resolv.conf", root_path);
    struct stat st;
    if (stat(dst_path, &st) == 0 && st.st_size > 0) return;
    int sfd = open("/etc/resolv.conf", O_RDONLY);
    if (sfd < 0) return;
    char buf[256];
    ssize_t n = read(sfd, buf, sizeof(buf));
    close(sfd);
    if (n <= 0) return;
    int dfd = open(dst_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (dfd >= 0) {
        ssize_t w = write(dfd, buf, (size_t)n);
        (void)w;
        close(dfd);
    }
}

static int cmd_run(int argc, char **argv) {
    const char *name = NULL, *hostname = NULL;
    uint32_t mem_mb = 0;
    int tty_mode = 0;
    int idx = 2;
    while (idx < argc && argv[idx][0] == '-') {
        if (!strcmp(argv[idx], "--name") && idx + 1 < argc) name = argv[++idx];
        else if (!strcmp(argv[idx], "--mem") && idx + 1 < argc) mem_mb = (uint32_t)atoi(argv[++idx]);
        else if (!strcmp(argv[idx], "--hostname") && idx + 1 < argc) hostname = argv[++idx];
        else if (!strcmp(argv[idx], "-t") || !strcmp(argv[idx], "-it") || !strcmp(argv[idx], "-ti") || !strcmp(argv[idx], "--tty")) tty_mode = 1;
        else if (!strcmp(argv[idx], "-i") || !strcmp(argv[idx], "--interactive")) { /* interactive stdin */ }
        else { fprintf(stderr, "docker run: opcion desconocida '%s'\n", argv[idx]); return 1; }
        idx++;
    }
    if (idx >= argc) {
        fprintf(stderr, "Uso: docker run [--name N] [--mem MB] [--hostname H] <imagen> [cmd args...]\n");
        return 1;
    }
    const char *image = argv[idx++];
    struct container_image_info img_info;
    memset(&img_info, 0, sizeof(img_info));
    if (find_registered_image(image, &img_info) != 0) {
        if (image[0] == '/') copy_field(img_info.root_path, sizeof(img_info.root_path), image);
        else {
            fprintf(stderr, "docker run: imagen desconocida '%s' (use 'docker images')\n", image);
            return 1;
        }
    }

    char cmd_buf[64];
    char *def_argv[16];
    char **run_argv = NULL;
    if (idx < argc) {
        run_argv = &argv[idx];
    } else if (img_info.default_cmd[0]) {
        copy_field(cmd_buf, sizeof(cmd_buf), img_info.default_cmd);
        int ac = 0;
        char *p = cmd_buf;
        while (*p && ac < 15) {
            while (*p == ' ' || *p == '\t') p++;
            if (!*p) break;
            def_argv[ac++] = p;
            while (*p && *p != ' ' && *p != '\t') p++;
            if (*p) *p++ = '\0';
        }
        def_argv[ac] = NULL;
        run_argv = def_argv;
    } else {
        fprintf(stderr, "docker run: falta <cmd> y la imagen no define CMD\n");
        return 1;
    }

    uint32_t eff_mem = mem_mb ? mem_mb : img_info.default_mem_mb;
    const char *eff_host = hostname ? hostname : (name ? name : (img_info.default_hostname[0] ? img_info.default_hostname : NULL));

    struct container_ctl_req req;
    memset(&req, 0, sizeof(req));
    req.mem_mb = eff_mem;
    copy_field(req.name, sizeof(req.name), name ? name : "");
    copy_field(req.image, sizeof(req.image), image);
    copy_field(req.root_path, sizeof(req.root_path), img_info.root_path);
    copy_field(req.hostname, sizeof(req.hostname), eff_host ? eff_host : "");
    long cid = ctl_call(&req, CTR_OP_CREATE, 0);
    if (cid <= 0) { fprintf(stderr, "docker run: fallo al crear contenedor (err=%ld)\n", -cid); return 1; }

    char host_buf[32];
    if (eff_host && *eff_host) copy_field(host_buf, sizeof(host_buf), eff_host);
    else snprintf(host_buf, sizeof(host_buf), "ctr-%ld", cid);

    int use_tty = tty_mode || isatty(0);
    pid_t previous_fg = use_tty ? tcgetpgrp(0) : -1;
    void (*old_sigint)(int) = SIG_DFL;
    if (use_tty) old_sigint = signal(SIGINT, SIG_IGN);

    pid_t pid = fork();
    if (pid < 0) {
        if (use_tty) signal(SIGINT, old_sigint);
        req.exit_code = 1;
        ctl_call(&req, CTR_OP_FINISH, (uint32_t)cid);
        perror("docker run fork");
        return 1;
    }
    if (pid == 0) {
        if (use_tty) {
            signal(SIGINT, SIG_DFL);
            signal(SIGQUIT, SIG_DFL);
            pid_t my_pgid = getpid();
            if (setpgid(0, my_pgid) < 0 || (previous_fg >= 0 && tcsetpgrp(0, my_pgid) < 0)) _exit(125);
        }
        struct container_ctl_req sub;
        memset(&sub, 0, sizeof(sub));
        if (ctl_call(&sub, CTR_OP_ATTACH_SELF, (uint32_t)cid) < 0) _exit(125);
        sync_container_resolv_conf(img_info.root_path);
        if (syscall(SYS_SETHOSTNAME_NR, host_buf, strlen(host_buf)) < 0) _exit(125);
        if (syscall(SYS_CHROOT_NR, img_info.root_path) < 0) _exit(125);
        if (chdir("/") < 0) _exit(125);

        char env_buf[80];
        copy_field(env_buf, sizeof(env_buf), img_info.default_env);
        char *envp[20];
        int ec = 0;
        envp[ec++] = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
        envp[ec++] = "HOME=/root";
        envp[ec++] = "TERM=xterm";
        char *ep = env_buf;
        while (*ep && ec < 19) {
            char *semi = strchr(ep, ';');
            if (semi) *semi = '\0';
            if (*ep) envp[ec++] = ep;
            ep = semi ? (semi + 1) : (ep + strlen(ep));
        }
        envp[ec] = NULL;

        if (execve(run_argv[0], run_argv, envp) >= 0) _exit(0);
        if (run_argv[0][0] != '/') {
            char cand[128];
            snprintf(cand, sizeof(cand), "/bin/%s", run_argv[0]);
            if (execve(cand, run_argv, envp) >= 0) _exit(0);
            snprintf(cand, sizeof(cand), "/bin/%s.elf", run_argv[0]);
            if (execve(cand, run_argv, envp) >= 0) _exit(0);
        }
        fprintf(stderr, "docker: comando no ejecutable '%s' (errno=%d)\n", run_argv[0], errno);
        _exit(errno == ENOMEM ? 137 : 127);
    }

    int wstatus = 0;
    pid_t waited;
    do { waited = waitpid(pid, &wstatus, 0); } while (waited < 0 && errno == EINTR);
    if (previous_fg > 0) (void)tcsetpgrp(0, previous_fg);
    if (use_tty) signal(SIGINT, old_sigint);
    int exit_code = waited < 0 ? 125 : WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : (WIFSIGNALED(wstatus) ? (128 + WTERMSIG(wstatus)) : 1);
    req.exit_code = exit_code;
    ctl_call(&req, CTR_OP_FINISH, (uint32_t)cid);
    return exit_code;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        printf("FipSOs v7.5 Container Engine (/bin/docker)\n"
               "Uso: docker <images | import TAR IMG | build -t IMG PATH | run [OPTS] IMG [CMD] | ps | inspect ID | rm ID>\n");
        return 1;
    }
    if (!strcmp(argv[1], "images")) return cmd_images();
    if (!strcmp(argv[1], "import")) return cmd_import(argc, argv);
    if (!strcmp(argv[1], "build")) return cmd_build(argc, argv);
    if (!strcmp(argv[1], "run")) return cmd_run(argc, argv);
    if (!strcmp(argv[1], "ps")) return cmd_ps();
    if (!strcmp(argv[1], "inspect")) return cmd_inspect(argc > 2 ? argv[2] : "");
    if (!strcmp(argv[1], "rm")) return cmd_rm(argc > 2 ? argv[2] : "");
    fprintf(stderr, "docker: subcomando desconocido '%s'\n", argv[1]);
    return 1;
}
