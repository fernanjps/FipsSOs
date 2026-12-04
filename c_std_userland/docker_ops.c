/*
 * FipSOs v8.7 - docker_ops.c
 * Container lifecycle operations: ps [-a], inspect, logs, exec, stop, rm [-f].
 */
#include "docker_build.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *status_label_ext(uint32_t st) {
    switch (st) {
        case CTR_STATUS_RUNNING: return "RUNNING";
        case CTR_STATUS_EXITED:  return "EXITED";
        case CTR_STATUS_STOPPED: return "STOPPED";
        default:                 return "CREATED";
    }
}

void docker_parse_target(struct container_ctl_req *req, const char *arg) {
    if (!arg || !*arg) return;
    char *endp = NULL;
    unsigned long v = strtoul(arg, &endp, 10);
    if (endp && *endp == '\0' && v > 0) req->id = (uint32_t)v;
    else copy_field(req->name, sizeof(req->name), arg);
}

void sync_container_resolv_conf(const char *root_path) {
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

void docker_build_envp(char *env_buf, char *envp[24]) {
    int ec = 0;
    envp[ec++] = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    envp[ec++] = "HOME=/root";
    envp[ec++] = "TERM=xterm";
    char *ep = env_buf;
    while (ep && *ep && ec < 23) {
        char *semi = strchr(ep, ';');
        if (semi) *semi = '\0';
        if (*ep) envp[ec++] = ep;
        ep = semi ? (semi + 1) : (ep + strlen(ep));
    }
    envp[ec] = NULL;
}

static void sleep_ms(long ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static int inspect_ext(const char *target, struct container_ext_info *out) {
    struct container_ctl_req req;
    memset(&req, 0, sizeof(req));
    memset(out, 0, sizeof(*out));
    req.data_ptr = (uint64_t)(uintptr_t)out;
    docker_parse_target(&req, target);
    return (ctl_call(&req, CTR_OP_INSPECT_EXT, req.id) == 0) ? 0 : -1;
}

int cmd_ps(int argc, char **argv) {
    int show_all = 0;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "-a") == 0 || strcmp(argv[i], "--all") == 0) show_all = 1;
    }
    struct container_ext_info list[DOCKER_MAX_CONTAINERS];
    struct container_ctl_req req;
    memset(&req, 0, sizeof(req));
    req.data_ptr = (uint64_t)(uintptr_t)list;
    long count = ctl_call(&req, CTR_OP_LIST_EXT, 0);
    if (count < 0) {
        fprintf(stderr, "docker ps: error leyendo contenedores (errno=%ld)\n", -count);
        return 1;
    }
    printf("%-10s %-14s %-18s %-10s %-6s %s\n",
           "ID", "NAME", "IMAGE", "STATUS", "PID", "COMMAND");
    for (long i = 0; i < count; i++) {
        const struct container_ext_info *c = &list[i];
        if (!show_all && c->status != CTR_STATUS_RUNNING) continue;
        printf("%-10s %-14s %-18s %-10s %-6llu %s\n",
               c->short_id[0] ? c->short_id : "?",
               c->name, c->image, status_label_ext(c->status),
               (unsigned long long)c->init_pid,
               c->cmd[0] ? c->cmd : "-");
    }
    return 0;
}

int cmd_inspect(const char *target) {
    if (!target || !*target) {
        fprintf(stderr, "Uso: docker inspect <id|nombre>\n");
        return 1;
    }
    struct container_ext_info info;
    if (inspect_ext(target, &info) != 0) {
        fprintf(stderr, "docker inspect: contenedor '%s' no encontrado\n", target);
        return 1;
    }
    printf("{\n  \"Id\": %u,\n  \"ShortId\": \"%s\",\n  \"Name\": \"%s\",\n  \"Image\": \"%s\",\n"
           "  \"RootPath\": \"%s\",\n  \"Hostname\": \"%s\",\n  \"Status\": \"%s\",\n"
           "  \"InitPID\": %llu,\n  \"Pids\": %u,\n  \"Cmd\": \"%s\",\n  \"LogPath\": \"%s\",\n"
           "  \"MemLimitPages\": %llu,\n  \"UsedPages\": %llu,\n  \"PeakPages\": %llu,\n"
           "  \"LastExitCode\": %d\n}\n",
           info.id, info.short_id, info.name, info.image, info.root_path, info.hostname,
           status_label_ext(info.status), (unsigned long long)info.init_pid, info.pid_count,
           info.cmd, info.log_path, (unsigned long long)info.mem_limit_pages,
           (unsigned long long)info.used_pages, (unsigned long long)info.peak_pages,
           info.last_exit_code);
    return 0;
}

int cmd_logs(const char *target) {
    if (!target || !*target) {
        fprintf(stderr, "Uso: docker logs <id|nombre>\n");
        return 1;
    }
    struct container_ext_info info;
    if (inspect_ext(target, &info) != 0) {
        fprintf(stderr, "docker logs: contenedor '%s' no encontrado\n", target);
        return 1;
    }
    if (!info.log_path[0]) {
        return 0;
    }
    int fd = open(info.log_path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "docker logs: no se pudo abrir '%s' (errno=%d)\n", info.log_path, errno);
        return 1;
    }
    char buf[512];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        ssize_t w = write(1, buf, (size_t)n);
        (void)w;
    }
    close(fd);
    return 0;
}

int cmd_exec(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "Uso: docker exec <id|nombre> <cmd...>\n");
        return 1;
    }
    const char *target = argv[2];
    struct container_ext_info info;
    if (inspect_ext(target, &info) != 0) {
        fprintf(stderr, "docker exec: contenedor '%s' no encontrado\n", target);
        return 1;
    }
    if (info.status != CTR_STATUS_RUNNING) {
        fprintf(stderr, "docker exec: contenedor '%s' no esta en ejecucion (%s)\n",
                target, status_label_ext(info.status));
        return 1;
    }
    char env_blob[256];
    memset(env_blob, 0, sizeof(env_blob));
    struct container_ctl_req req;
    memset(&req, 0, sizeof(req));
    req.data_ptr = (uint64_t)(uintptr_t)env_blob;
    (void)ctl_call(&req, CTR_OP_GET_ENV, info.id);

    pid_t pid = fork();
    if (pid < 0) {
        perror("docker exec fork");
        return 1;
    }
    if (pid == 0) {
        struct container_ctl_req sub;
        memset(&sub, 0, sizeof(sub));
        if (ctl_call(&sub, CTR_OP_ATTACH_EXEC, info.id) < 0) _exit(125);
        if (info.hostname[0]) (void)syscall(SYS_SETHOSTNAME_NR, info.hostname, strlen(info.hostname));
        if (syscall(SYS_CHROOT_NR, info.root_path) < 0) _exit(125);
        if (chdir("/") < 0) _exit(125);
        char *envp[24];
        docker_build_envp(env_blob, envp);
        char **run_argv = &argv[3];
        if (execve(run_argv[0], run_argv, envp) >= 0) _exit(0);
        if (run_argv[0][0] != '/') {
            char cand[128];
            snprintf(cand, sizeof(cand), "/bin/%s", run_argv[0]);
            if (execve(cand, run_argv, envp) >= 0) _exit(0);
            snprintf(cand, sizeof(cand), "/bin/%s.elf", run_argv[0]);
            if (execve(cand, run_argv, envp) >= 0) _exit(0);
        }
        fprintf(stderr, "docker exec: comando no ejecutable '%s' (errno=%d)\n", run_argv[0], errno);
        _exit(127);
    }
    int wstatus = 0;
    pid_t waited;
    do { waited = waitpid(pid, &wstatus, 0); } while (waited < 0 && errno == EINTR);
    return waited < 0 ? 125 : WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : 1;
}

static int stop_container_internal(const char *target) {
    struct container_ctl_req req;
    memset(&req, 0, sizeof(req));
    docker_parse_target(&req, target);
    req.mem_mb = 15; /* SIGTERM */
    long rc = ctl_call(&req, CTR_OP_STOP, req.id);
    if (rc < 0) return (int)rc;

    struct container_ext_info info;
    if (rc > 0) {
        for (int i = 0; i < 30; i++) {
            sleep_ms(50);
            if (inspect_ext(target, &info) != 0 || info.status != CTR_STATUS_RUNNING) {
                return 0;
            }
        }
        req.mem_mb = 9; /* SIGKILL */
        (void)ctl_call(&req, CTR_OP_STOP, req.id);
        for (int i = 0; i < 20; i++) {
            sleep_ms(50);
            if (inspect_ext(target, &info) != 0 || info.status != CTR_STATUS_RUNNING) {
                return 0;
            }
        }
    }
    return 0;
}

int cmd_stop(const char *target) {
    if (!target || !*target) {
        fprintf(stderr, "Uso: docker stop <id|nombre>\n");
        return 1;
    }
    int rc = stop_container_internal(target);
    if (rc < 0) {
        fprintf(stderr, "docker stop: contenedor '%s' no encontrado (err=%d)\n", target, -rc);
        return 1;
    }
    printf("Contenedor '%s' detenido.\n", target);
    return 0;
}

int cmd_rm(int argc, char **argv) {
    int force = 0;
    const char *target = NULL;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "-f") == 0 || strcmp(argv[i], "--force") == 0) force = 1;
        else target = argv[i];
    }
    if (!target || !*target) {
        fprintf(stderr, "Uso: docker rm [-f] <id|nombre>\n");
        return 1;
    }
    struct container_ext_info info;
    int has_info = (inspect_ext(target, &info) == 0);
    if (force && has_info && info.status == CTR_STATUS_RUNNING) {
        (void)stop_container_internal(target);
    }
    struct container_ctl_req req;
    memset(&req, 0, sizeof(req));
    docker_parse_target(&req, target);
    req.mem_mb = (uint32_t)force;
    long rc = ctl_call(&req, CTR_OP_REMOVE, req.id);
    if (rc < 0) {
        fprintf(stderr, "docker rm: no se pudo eliminar '%s' (err=%ld)\n", target, -rc);
        return 1;
    }
    if (has_info && info.log_path[0]) {
        (void)unlink(info.log_path);
        if (strncmp(info.log_path, "/mnt/ext2/containers/", 21) == 0 && info.short_id[0]) {
            char dir_buf[96];
            snprintf(dir_buf, sizeof(dir_buf), "/mnt/ext2/containers/%s", info.short_id);
            (void)rmdir(dir_buf);
        }
    }
    printf("Contenedor '%s' eliminado.\n", target);
    return 0;
}
