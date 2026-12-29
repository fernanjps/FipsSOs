/*
 * FipSOs v8.7.1 - /bin/docker CLI
 * Full container lifecycle: images, import, build, run [-d|-t|-v|-e|--name|--mem], ps [-a], logs, exec, stop, rm [-f], inspect.
 */
#include "docker_build.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int append_env_item(char *blob, size_t cap, const char *kv) {
    const char *eq = strchr(kv, '=');
    if (!eq || eq == kv || strpbrk(kv, ";\r\n\t")) return -1;
    size_t cur = strlen(blob);
    size_t add = strlen(kv);
    if (add >= cap - cur - (cur != 0)) return -1;
    if (cur > 0) blob[cur++] = ';';
    memcpy(blob + cur, kv, add + 1);
    return 0;
}

static int prepare_detached_log_path(const char *short_id, char *out, size_t cap) {
    struct stat st;
    if (!short_id[0]) return -1;
    if (stat("/mnt/ext2", &st) == 0 && S_ISDIR(st.st_mode)) {
        (void)mkdir("/mnt/ext2/containers", 0755);
        char dir[80];
        snprintf(dir, sizeof(dir), "/mnt/ext2/containers/%s", short_id);
        (void)mkdir(dir, 0755);
        snprintf(out, cap, "%s/stdout.log", dir);
    } else {
        snprintf(out, cap, "/tmp/ctr_%s.log", short_id);
    }
    int fd = open(out, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0644);
    return fd < 0 ? -1 : close(fd);
}

static int parse_bind_spec(const char *spec, struct container_bind_req *out) {
    const char *colon = strchr(spec, ':');
    if (!colon || spec[0] != '/' || colon[1] != '/' || strchr(colon + 1, ':')) return -1;
    size_t hlen = (size_t)(colon - spec);
    if (hlen >= sizeof(out->host_path) || strlen(colon + 1) >= sizeof(out->container_path)) return -1;
    memset(out, 0, sizeof(*out));
    memcpy(out->host_path, spec, hlen);
    copy_field(out->container_path, sizeof(out->container_path), colon + 1);
    return 0;
}

static int valid_field(const char *value, size_t capacity) {
    return !value || (*value && strlen(value) < capacity);
}

static int cmd_run(int argc, char **argv) {
    const char *name = NULL, *hostname = NULL;
    uint32_t mem_mb = 0;
    int tty_mode = 0, detached = 0, fb_mode = 0, wayland_mode = 0;
    struct container_bind_req binds[DOCKER_MAX_BINDS];
    int bind_cnt = 0;
    const char *cli_envs[12];
    int cli_env_cnt = 0;

    int idx = 2;
    while (idx < argc && argv[idx][0] == '-') {
        if (!strcmp(argv[idx], "--name") && idx + 1 < argc) name = argv[++idx];
        else if ((!strcmp(argv[idx], "--mem") || !strcmp(argv[idx], "--memory") || !strcmp(argv[idx], "-m")) && idx + 1 < argc) mem_mb = (uint32_t)atoi(argv[++idx]);
        else if (!strcmp(argv[idx], "--hostname") && idx + 1 < argc) hostname = argv[++idx];
        else if (!strcmp(argv[idx], "-d") || !strcmp(argv[idx], "--detach")) detached = 1;
        else if ((!strcmp(argv[idx], "-v") || !strcmp(argv[idx], "--volume")) && idx + 1 < argc) {
            if (bind_cnt >= DOCKER_MAX_BINDS || parse_bind_spec(argv[++idx], &binds[bind_cnt]) != 0) {
                fprintf(stderr, "docker run: volumen -v invalido\n");
                return 1;
            }
            bind_cnt++;
        } else if ((!strcmp(argv[idx], "-e") || !strcmp(argv[idx], "--env")) && idx + 1 < argc) {
            const char *kv = argv[++idx];
            if (!strchr(kv, '=')) {
                fprintf(stderr, "docker run: -e requiere KEY=VAL\n");
                return 1;
            }
            if (cli_env_cnt == 12) {
                fprintf(stderr, "docker run: demasiadas variables -e\n");
                return 1;
            }
            cli_envs[cli_env_cnt++] = kv;
        } else if (!strcmp(argv[idx], "-t") || !strcmp(argv[idx], "-it") ||
                   !strcmp(argv[idx], "-ti") || !strcmp(argv[idx], "--tty")) {
            tty_mode = 1;
        } else if (!strcmp(argv[idx], "-i") || !strcmp(argv[idx], "--interactive")) {
            /* interactive stdin */
        } else if (!strcmp(argv[idx], "--fb")) {
            fb_mode = 1;
        } else if (!strcmp(argv[idx], "--wayland")) {
            wayland_mode = 1;
        } else {
            fprintf(stderr, "docker run: opcion desconocida '%s'\n", argv[idx]);
            return 1;
        }
        idx++;
    }
    if (idx >= argc) {
        fprintf(stderr, "Uso: docker run [-d] [-t] [--fb] [--wayland] [--name N] [--mem MB] [-v H:C] [-e K=V] <imagen> [cmd...]\n");
        return 1;
    }

    const char *image = argv[idx++];
    struct container_ctl_req req;
    if (!valid_field(name, sizeof(req.name)) || !valid_field(hostname, sizeof(req.hostname))
        || !valid_field(image, image[0] == '/' ? sizeof(req.root_path) : sizeof(req.image))) {
        fprintf(stderr, "docker run: nombre, hostname o imagen invalido\n");
        return 1;
    }
    struct container_image_info img_info;
    memset(&img_info, 0, sizeof(img_info));
    if (image[0] == '/') {
        copy_field(img_info.root_path, sizeof(img_info.root_path), image);
        img_info.default_mem_mb = 0; /* Directory rootfs: only -m imposes a quota. */
    } else if (find_registered_image(image, &img_info) != 0) {
        fprintf(stderr, "docker run: imagen desconocida '%s' (use 'docker images')\n", image);
        return 1;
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

    memset(&req, 0, sizeof(req));
    req.mem_mb = eff_mem;
    copy_field(req.name, sizeof(req.name), name ? name : "");
    copy_field(req.image, sizeof(req.image), strlen(image) < sizeof(req.image) ? image : "local-rootfs");
    copy_field(req.root_path, sizeof(req.root_path), img_info.root_path);
    copy_field(req.hostname, sizeof(req.hostname), eff_host ? eff_host : "");
    long cid = ctl_call(&req, CTR_OP_CREATE, 0);
    if (cid <= 0) {
        fprintf(stderr, "docker run: fallo al crear contenedor (err=%ld)\n", -cid);
        return 1;
    }

    for (int b = 0; b < bind_cnt; b++) {
        struct container_ctl_req breq;
        memset(&breq, 0, sizeof(breq));
        breq.data_ptr = (uint64_t)(uintptr_t)&binds[b];
        long brc = ctl_call(&breq, CTR_OP_ADD_BIND, (uint32_t)cid);
        if (brc < 0) {
            fprintf(stderr, "docker run: bind '%s:%s' rechazado (err=%ld)\n",
                    binds[b].host_path, binds[b].container_path, -brc);
            ctl_call(&breq, CTR_OP_REMOVE, (uint32_t)cid);
            return 1;
        }
    }

    struct container_ext_info ext;
    memset(&ext, 0, sizeof(ext));
    struct container_ctl_req ireq;
    memset(&ireq, 0, sizeof(ireq));
    ireq.data_ptr = (uint64_t)(uintptr_t)&ext;
    if (ctl_call(&ireq, CTR_OP_INSPECT_EXT, (uint32_t)cid) < 0) {
        ctl_call(&req, CTR_OP_REMOVE, (uint32_t)cid);
        return 1;
    }

    struct container_meta_req meta;
    memset(&meta, 0, sizeof(meta));
    for (int a = 0; run_argv[a]; a++) {
        size_t cur = strlen(meta.cmd);
        if (cur > 0 && cur + 1 < sizeof(meta.cmd)) meta.cmd[cur++] = ' ';
        size_t rem = sizeof(meta.cmd) - cur - 1;
        if (rem == 0) break;
        size_t alen = strlen(run_argv[a]);
        if (alen > rem) alen = rem;
        memcpy(meta.cmd + cur, run_argv[a], alen);
        meta.cmd[cur + alen] = '\0';
    }
    if (img_info.default_env[0]) copy_field(meta.env_blob, sizeof(meta.env_blob), img_info.default_env);
    if (wayland_mode) {
        if (append_env_item(meta.env_blob, sizeof(meta.env_blob), "XDG_RUNTIME_DIR=/run/user/0") < 0
            || append_env_item(meta.env_blob, sizeof(meta.env_blob), "WAYLAND_DISPLAY=wayland-0") < 0) {
            fprintf(stderr, "docker run: sin espacio para entorno Wayland\n");
            ctl_call(&req, CTR_OP_REMOVE, (uint32_t)cid);
            return 1;
        }
    }
    for (int e = 0; e < cli_env_cnt; e++) {
        if (append_env_item(meta.env_blob, sizeof(meta.env_blob), cli_envs[e]) < 0) {
            fprintf(stderr, "docker run: variables de entorno invalidas o demasiado largas\n");
            ctl_call(&req, CTR_OP_REMOVE, (uint32_t)cid);
            return 1;
        }
    }
    if (detached && prepare_detached_log_path(ext.short_id, meta.log_path, sizeof(meta.log_path)) < 0) {
        perror("docker run stdout.log");
        ctl_call(&req, CTR_OP_REMOVE, (uint32_t)cid);
        return 1;
    }

    struct container_ctl_req mreq;
    memset(&mreq, 0, sizeof(mreq));
    mreq.mem_mb = (detached ? 1U : 0U) | (fb_mode ? 2U : 0U) | (wayland_mode ? 4U : 0U);
    mreq.data_ptr = (uint64_t)(uintptr_t)&meta;
    long meta_rc = ctl_call(&mreq, CTR_OP_SET_META, (uint32_t)cid);
    if (meta_rc < 0) {
        fprintf(stderr, "docker run: metadatos rechazados (err=%ld)\n", -meta_rc);
        if (meta.log_path[0]) unlink(meta.log_path);
        ctl_call(&req, CTR_OP_REMOVE, (uint32_t)cid);
        return 1;
    }

    char host_buf[32];
    if (eff_host && *eff_host) copy_field(host_buf, sizeof(host_buf), eff_host);
    else snprintf(host_buf, sizeof(host_buf), "ctr-%ld", cid);

    int use_tty = !detached && (tty_mode || isatty(0));
    pid_t previous_fg = use_tty ? tcgetpgrp(0) : -1;
    void (*old_sigint)(int) = SIG_DFL;
    if (use_tty) old_sigint = signal(SIGINT, SIG_IGN);

    pid_t pid = fork();
    if (pid < 0) {
        if (use_tty) signal(SIGINT, old_sigint);
        if (meta.log_path[0]) unlink(meta.log_path);
        ctl_call(&req, CTR_OP_REMOVE, (uint32_t)cid);
        perror("docker run fork");
        return 1;
    }
    if (pid == 0) {
        if (detached) {
            (void)setpgid(0, getpid());
        } else if (use_tty) {
            signal(SIGINT, SIG_DFL);
            signal(SIGQUIT, SIG_DFL);
            pid_t my_pgid = getpid();
            if (setpgid(0, my_pgid) < 0 || (previous_fg >= 0 && tcsetpgrp(0, my_pgid) < 0)) _exit(125);
        }
        if (detached && meta.log_path[0]) {
            int lfd = open(meta.log_path, O_WRONLY | O_APPEND | O_NOFOLLOW);
            if (lfd < 0 || dup2(lfd, 1) < 0 || dup2(lfd, 2) < 0) _exit(125);
            if (lfd > 2) close(lfd);
            int nfd = open("/dev/null", O_RDONLY);
            if (nfd >= 0) {
                (void)dup2(nfd, 0);
                if (nfd > 2) close(nfd);
            }
        }
        char resolv[256];
        ssize_t resolv_len = read_host_resolv_conf(resolv, sizeof(resolv));
        struct container_ctl_req sub;
        memset(&sub, 0, sizeof(sub));
        /* CTR_OP_ATTACH_SELF atomically confines root/cwd/hostname, closes FDs > 2, and clears CapTable. */
        if (ctl_call(&sub, CTR_OP_ATTACH_SELF, (uint32_t)cid) < 0) _exit(125);
        if (syscall(SYS_SETHOSTNAME_NR, host_buf, strlen(host_buf)) < 0) _exit(125);
        if (chdir("/") < 0) _exit(125);
        if (resolv_len > 0) sync_container_resolv_conf(resolv, (size_t)resolv_len);

        char env_buf[256];
        copy_field(env_buf, sizeof(env_buf), meta.env_blob);
        char *envp[24];
        docker_build_envp(env_buf, envp);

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

    if (detached) {
        struct timespec ts = { 0, 10000000L }; /* 10 ms */
        for (int i = 0; i < 50; i++) {
            if (ctl_call(&ireq, CTR_OP_INSPECT_EXT, (uint32_t)cid) == 0 && ext.init_pid != 0) {
                printf("%s\n", ext.short_id);
                return 0;
            }
            nanosleep(&ts, NULL);
        }
        fprintf(stderr, "docker run: el contenedor no pudo arrancar\n");
        if (ctl_call(&req, CTR_OP_REMOVE, (uint32_t)cid) == 0 && meta.log_path[0]) unlink(meta.log_path);
        return 1;
    }

    int wstatus = 0;
    pid_t waited;
    do { waited = waitpid(pid, &wstatus, 0); } while (waited < 0 && errno == EINTR);
    if (previous_fg > 0) (void)tcsetpgrp(0, previous_fg);
    if (use_tty) signal(SIGINT, old_sigint);
    int exit_code = waited < 0 ? 125 : WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : (WIFSIGNALED(wstatus) ? (128 + WTERMSIG(wstatus)) : 1);
    req.exit_code = exit_code;
    long finish = ctl_call(&req, CTR_OP_FINISH, (uint32_t)cid);
    if (wayland_mode && finish == -EIO) {
        fprintf(stderr, "docker run: error de sincronizacion del disco\n");
        return 125;
    }
    return exit_code;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        printf("FipSOs v10.14.0 Container Engine (/bin/docker)\n"
               "Uso: docker <images | import TAR IMG | build -t IMG PATH | run [OPTS] IMG [CMD]\n"
               "             | ps [-a] | logs ID | exec ID CMD... | stop ID | rm [-f] ID | inspect ID>\n");
        return 1;
    }
    if (!strcmp(argv[1], "images")) return cmd_images();
    if (!strcmp(argv[1], "import")) return cmd_import(argc, argv);
    if (!strcmp(argv[1], "build")) return cmd_build(argc, argv);
    if (!strcmp(argv[1], "run")) return cmd_run(argc, argv);
    if (!strcmp(argv[1], "ps")) return cmd_ps(argc, argv);
    if (!strcmp(argv[1], "logs")) return cmd_logs(argc > 2 ? argv[2] : "");
    if (!strcmp(argv[1], "exec")) return cmd_exec(argc, argv);
    if (!strcmp(argv[1], "stop")) return cmd_stop(argc > 2 ? argv[2] : "");
    if (!strcmp(argv[1], "rm")) return cmd_rm(argc, argv);
    if (!strcmp(argv[1], "inspect")) return cmd_inspect(argc > 2 ? argv[2] : "");
    fprintf(stderr, "docker: subcomando desconocido '%s'\n", argv[1]);
    return 1;
}
