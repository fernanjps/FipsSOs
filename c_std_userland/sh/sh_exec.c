/*
 * FipSOs v10.19.0 - sh_exec.c
 * POSIX command-list (;, &&, ||), multi-stage pipeline (|), redirection (<, >, >>, 2>, 2>>, 2>&1),
 * quoting, $VAR / $? expansion, background (&) and process execution engine.
 */

#include "sh_exec.h"
#include "sh_posix_cmds.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
extern long syscall(long number, ...);

#define SYS_FIPS_SANDBOX 450

static sh_builtin_fn g_builtin_fn = NULL;
static int g_interactive = 0;
static int g_last_status = 0;

void sh_set_builtin_handler(sh_builtin_fn fn) { g_builtin_fn = fn; }
void sh_set_interactive(int on) { g_interactive = on ? 1 : 0; }
int  sh_last_status(void) { return g_last_status; }
void sh_set_last_status(int status) { g_last_status = status & 0xFF; }

enum list_op { OP_START = 0, OP_SEQ, OP_AND, OP_OR };

typedef struct {
    char *argv[SH_MAX_ARGS];
    int   argc;
    struct { int kind; char *path; } redirs[SH_MAX_ARGS];
    int nredirs;
    char *out_file;
    int   is_bg;
    char  arena[2048];
} sh_stage_t;

static int arena_push(char *arena, size_t *pos, size_t cap, char c) {
    if (*pos + 1 >= cap) return -1;
    arena[(*pos)++] = c;
    return 0;
}

static int arena_push_str(char *arena, size_t *pos, size_t cap, const char *s) {
    while (*s) {
        if (arena_push(arena, pos, cap, *s++) != 0) return -1;
    }
    return 0;
}

static const char *expand_var(const char *p, char *arena, size_t *pos, size_t cap) {
    if (*p == '?') {
        char num[16];
        snprintf(num, sizeof(num), "%d", g_last_status);
        if (arena_push_str(arena, pos, cap, num)) return NULL;
        return p + 1;
    }
    int braced = (*p == '{');
    if (braced) p++;
    const char *start = p;
    while (*p && (isalnum((unsigned char)*p) || *p == '_')) p++;
    size_t nlen = (size_t)(p - start);
    if (braced && (*p != '}' || !nlen)) return NULL;
    if (braced) p++;
    if (nlen == 0) {
        if (arena_push(arena, pos, cap, '$')) return NULL;
        return start;
    }
    char name[128];
    if (nlen >= sizeof(name)) return NULL;
    memcpy(name, start, nlen);
    name[nlen] = '\0';
    const char *val = getenv(name);
    if (val && arena_push_str(arena, pos, cap, val)) return NULL;
    return p;
}

static int read_word(const char **pp, char *arena, size_t *pos, size_t cap, char **out_word) {
    const char *p = *pp;
    while (*p == ' ' || *p == '\t') p++;
    if (!*p || *p == '#') { *pp = p; *out_word = NULL; return 0; }
    char *start = arena + *pos;
    int sq = 0, dq = 0, saw_any = 0;
    while (*p) {
        if (!sq && !dq) {
            if (*p == '&' || *p == ' ' || *p == '\t' || *p == '<' || *p == '>') break;
            if (*p == '2' && p[1] == '>' && !saw_any) break;
        }
        saw_any = 1;
        if (*p == '\'' && !dq) { sq = !sq; p++; continue; }
        if (*p == '"' && !sq) { dq = !dq; p++; continue; }
        if (*p == '\\' && !sq && p[1]) {
            p++;
            if (arena_push(arena, pos, cap, *p++) != 0) return -1;
            continue;
        }
        if (*p == '$' && !sq) {
            p = expand_var(p + 1, arena, pos, cap);
            if (!p) return -1;
            continue;
        }
        if (arena_push(arena, pos, cap, *p++) != 0) return -1;
    }
    if (sq || dq) return -2;
    if (arena_push(arena, pos, cap, '\0') != 0) return -1;
    *pp = p;
    *out_word = start;
    return saw_any ? 1 : 0;
}

static int parse_stage(const char *seg, sh_stage_t *st) {
    memset(st, 0, sizeof(*st));
    size_t pos = 0;
    const char *p = seg;

    while (*p) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '#') break;

        if (*p == '<' || *p == '>' || (*p == '2' && p[1] == '>')) {
            int kind = 0; /* 1:< 2:> 3:>> 4:2> 5:2>> 6:2>&1 */
            if (*p == '<') { kind = 1; p++; }
            else if (*p == '>') {
                if (p[1] == '>') { kind = 3; p += 2; }
                else { kind = 2; p++; }
            } else {
                p += 2;
                if (p[0] == '&' && p[1] == '1') { kind = 6; p += 2; }
                else if (*p == '>') { kind = 5; p++; }
                else kind = 4;
            }
            if (st->nredirs == SH_MAX_ARGS) return -1;
            int idx = st->nredirs++;
            st->redirs[idx].kind = kind;
            if (kind == 6) continue;
            char *target = NULL;
            int wr = read_word(&p, st->arena, &pos, sizeof(st->arena), &target);
            if (wr <= 0 || !target || !*target) {
                fprintf(stderr, "fipsos: error de sintaxis en redireccion\n");
                return -1;
            }
            st->redirs[idx].path = target;
            if (kind == 2 || kind == 3) st->out_file = target;
            continue;
        }
        /* The desktop also emits "command & > /dev/tty0". After '&'
           accept only redirections, never another argument or marker. */
        if (st->is_bg) return -1;
        if (*p == '&') {
            if (!st->argc) return -1;
            ++p;
            st->is_bg = 1;
            continue;
        }
        char *word = NULL;
        int wr = read_word(&p, st->arena, &pos, sizeof(st->arena), &word);
        if (wr < 0) {
            fprintf(stderr, "fipsos: comillas sin cerrar o comando demasiado largo\n");
            return -1;
        }
        if (wr == 0) break;
        if (st->argc >= SH_MAX_ARGS - 1) return -1;
        st->argv[st->argc++] = word;
    }
    st->argv[st->argc] = NULL;
    return 0;
}

/* Keep saved descriptors above stdio, even when the caller closed 0, 1 or 2. */
static int above_stdio(int fd) {
    if (fd < 0 || fd > 2) return fd;
    int copy = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    close(fd);
    return copy;
}

static int apply_redirs(const sh_stage_t *st, int saved[3]) {
    for (int i = 0; i < st->nredirs; ++i) {
        int kind = st->redirs[i].kind;
        int dst = kind == 1 ? 0 : kind <= 3 ? 1 : 2;
        if (saved && saved[dst] == -1) {
            int copy = fcntl(dst, F_DUPFD_CLOEXEC, 3);
            if (copy < 0 && errno != EBADF) return -1;
            saved[dst] = copy < 0 ? -2 : copy;
        }
        if (kind == 6) {
            if (dup2(1, 2) < 0) return -1;
            continue;
        }
        int flags = kind == 1 ? O_RDONLY : O_WRONLY | O_CREAT |
                    ((kind == 3 || kind == 5) ? O_APPEND : O_TRUNC);
        int fd = open(st->redirs[i].path, flags, 0644);
        if (fd < 0) {
            fprintf(stderr, "fipsos: error al abrir '%s': %s\n", st->redirs[i].path, strerror(errno));
            return -1;
        }
        if (fd != dst) {
            int rc = dup2(fd, dst);
            close(fd);
            if (rc < 0) return -1;
        }
    }
    return 0;
}

static void restore_redirs(int saved[3]) {
    fflush(stdout);
    fflush(stderr);
    for (int fd = 0; fd < 3; fd++) {
        if (saved[fd] == -2) close(fd);
        if (saved[fd] >= 0) {
            (void)dup2(saved[fd], fd);
            close(saved[fd]);
            saved[fd] = -1;
        }
    }
    clearerr(stdin);
    clearerr(stdout);
    clearerr(stderr);
}

static void exec_external_child(int argc, char **argv, int is_bg) {
    int is_sandbox = 0;
    if (strcmp(argv[0], "sandbox") == 0) {
        if (argc < 2) {
            printf("Uso: sandbox <comando> [args...]\n");
            _exit(1);
        }
        is_sandbox = 1;
        argv++;
        argc--;
    }

    char *bg_argv[SH_MAX_ARGS + 1];
    if (is_bg && strstr(argv[0], "httpd") != NULL) {
        int k = 0, has_bg = 0;
        while (k < argc && k < SH_MAX_ARGS - 1) {
            bg_argv[k] = argv[k];
            if (strcmp(argv[k], "--bg") == 0) has_bg = 1;
            k++;
        }
        if (!has_bg) bg_argv[k++] = "--bg";
        bg_argv[k] = NULL;
        argv = bg_argv;
        argc = k;
    }

#ifdef FIPSOS_KERNEL_USERLAND
    if (is_bg) syscall(SYS_FIPS_SANDBOX, 0x3FUL, 2UL); /* SANDBOX_AUTO_REAP */
    if (is_sandbox) syscall(SYS_FIPS_SANDBOX, 0x0BUL, 1UL);
#else
    (void)is_sandbox;
#endif

    const char *cmd = argv[0];
    if (!*cmd || strlen(cmd) >= 256) _exit(127);
    if (strcmp(cmd, "sleep") == 0 && argc == 2 && argv[1][0] >= '0' && argv[1][0] <= '9') {
        char *end = NULL;
        errno = 0;
        unsigned long secs = strtoul(argv[1], &end, 10);
        if (!errno && end && !*end && secs <= UINT_MAX) {
            while (secs) secs = sleep((unsigned int)secs);
            _exit(0);
        }
    }

    char binary_path[256];
    char *audio_argv[5];
    int resolved = 0;
    if (strcmp(cmd, "audio") == 0) {
        snprintf(binary_path, sizeof(binary_path), "/bin/beep");
        audio_argv[0] = "/bin/beep";
        if (argc >= 2 && strcmp(argv[1], "test") == 0) {
            audio_argv[1] = "--hda";
            audio_argv[2] = (argc >= 3) ? argv[2] : NULL;
            audio_argv[3] = (argc >= 4) ? argv[3] : NULL;
            audio_argv[4] = NULL;
        } else {
            audio_argv[1] = "--status";
            audio_argv[2] = NULL;
        }
        argv = audio_argv;
        resolved = 1;
    } else if (strcmp(cmd, "gui") == 0 || strcmp(cmd, "desktop") == 0) {
        snprintf(binary_path, sizeof(binary_path), "/bin/desktop_ui.elf"); resolved = 1;
    } else if (strcmp(cmd, "capp") == 0) {
        snprintf(binary_path, sizeof(binary_path), "/bin/c_std_app.elf"); resolved = 1;
    } else if (strcmp(cmd, "npu") == 0 || strcmp(cmd, "infer") == 0 || strcmp(cmd, "simd") == 0) {
        snprintf(binary_path, sizeof(binary_path), "/bin/npu_infer.elf"); resolved = 1;
    } else if (strcmp(cmd, "busybox") == 0 || strcmp(cmd, "nproc") == 0 || strcmp(cmd, "sleep") == 0) {
        snprintf(binary_path, sizeof(binary_path), "/bin/busybox"); resolved = 1;
    } else if (strcmp(cmd, "fault") == 0) {
        snprintf(binary_path, sizeof(binary_path), "/bin/fault_test.elf"); resolved = 1;
    } else if (strcmp(cmd, "edit") == 0 || strcmp(cmd, "kilo") == 0) {
        snprintf(binary_path, sizeof(binary_path), "/bin/kilo.elf"); resolved = 1;
    } else if (strcmp(cmd, "ai") == 0) {
        snprintf(binary_path, sizeof(binary_path), "/bin/fips_ai"); resolved = 1;
    } else if (strcmp(cmd, "docker") == 0) {
        snprintf(binary_path, sizeof(binary_path), "/bin/docker"); resolved = 1;
    } else if (strchr(cmd, '/') || cmd[0] == '.') {
        snprintf(binary_path, sizeof(binary_path), "%s", cmd); resolved = 1;
    } else if (sh_find_in_path(cmd, binary_path, sizeof(binary_path)) == 0) {
        resolved = 1;
    } else {
        if ((size_t)snprintf(binary_path, sizeof(binary_path), "/bin/%s", cmd) >= sizeof(binary_path)) _exit(127);
    }

    char *fallback_env[] = { NULL };
    char **envp = environ ? environ : fallback_env;
    execve(binary_path, argv, envp);
    /* If a binary inside fips_apps failed with ENOENT (dynamic musl PT_INTERP), bridge via /bin/fips_pkg run. */
    if (errno == ENOENT &&
        (strncmp(binary_path, "/mnt/usb0/fips_apps/", 20) == 0 ||
         strncmp(binary_path, "/tmp/fips_apps/", 15) == 0)) {
        char *pkg_argv[SH_MAX_ARGS + 3];
        int k = 0;
        pkg_argv[k++] = "/bin/fips_pkg";
        pkg_argv[k++] = "run";
        pkg_argv[k++] = binary_path;
        for (int a = 1; a < argc && k < SH_MAX_ARGS + 2; a++) pkg_argv[k++] = argv[a];
        pkg_argv[k] = NULL;
        execve("/bin/fips_pkg", pkg_argv, envp);
    }
    int denied = errno != ENOENT && errno != ENOTDIR;
    if (!resolved && !strchr(cmd, '/') && cmd[0] != '.') {
        static const char *const fmts[] = {
            "/usr/bin/%s", "/disk/bin/%s", "/bin/%s.elf", "/disk/bin/%s.elf", "/disk/%s", NULL
        };
        for (int i = 0; fmts[i]; i++) {
            char alt[256];
            if ((size_t)snprintf(alt, sizeof(alt), fmts[i], cmd) >= sizeof(alt)) continue;
            execve(alt, argv, envp);
            if (errno != ENOENT && errno != ENOTDIR) denied = 1;
        }
    }
    fprintf(stderr, "fipsos: comando no encontrado: '%s' (intente 'help')\n", cmd);
    _exit(denied ? 126 : 127);
}

static int wait_stage(pid_t pid) {
    int wstatus;
    while (waitpid(pid, &wstatus, 0) < 0) if (errno != EINTR) return 1;
    if (WIFEXITED(wstatus)) return WEXITSTATUS(wstatus);
    if (WIFSIGNALED(wstatus)) return 128 + WTERMSIG(wstatus);
    return 1;
}

static int run_single_stage(const sh_stage_t *st) {
    if (st->argc && !*st->argv[0]) return 127;

    int saved[3] = { -1, -1, -1 };
    int has_redir = st->nredirs;
    if (has_redir) { fflush(stdout); fflush(stderr); }
    if (has_redir && apply_redirs(st, saved) != 0) {
        restore_redirs(saved);
        return 1;
    }

    int rc = 0;
    pid_t bg_pid = 0;
    int handled = !st->argc;
    if (!handled && !st->is_bg && g_builtin_fn) {
        handled = g_builtin_fn(st->argc, (char **)st->argv, &rc);
    }

    if (!handled) {
        fflush(stdout);
        fflush(stderr);
#ifdef FIPSOS_KERNEL_USERLAND
        pid_t pid = st->is_bg
            ? (pid_t)syscall(56 /* SYS_clone */, 0x00400011UL, 0UL, 0UL, 0UL, 0UL)
            : fork();
#else
        pid_t pid = fork();
#endif
        if (pid < 0) {
            perror("fork");
            rc = 1;
        } else if (pid == 0) {
            for (int j = 0; j < 3; j++) if (saved[j] >= 0) close(saved[j]);
            signal(SIGINT, SIG_DFL);
            signal(SIGPIPE, SIG_DFL);
            if (g_builtin_fn) {
                int brc = 0;
                if (g_builtin_fn(st->argc, (char **)st->argv, &brc)) {
                    if (fflush(stdout) || ferror(stdout)) brc = 1;
                    fflush(stderr);
                    _exit(brc);
                }
            }
            exec_external_child(st->argc, (char **)st->argv, st->is_bg);
        } else if (st->is_bg) {
            bg_pid = pid;
        } else {
            rc = wait_stage(pid);
            if (strcmp(st->argv[0], "gui") == 0 || strcmp(st->argv[0], "desktop") == 0) {
                printf("\n\033[1;32m[fipsos_sh]\033[0m Sesion de escritorio cerrada. Consola TTY 1280x800 restaurada OK.\n");
            }
        }
    }

    if (has_redir) {
        if (fflush(stdout) || ferror(stdout)) rc = 1;
        restore_redirs(saved);
        if (st->out_file && g_interactive && !st->is_bg) {
            printf("fipsos: salida redirigida a '%s'\n", st->out_file);
        }
    }
    if (bg_pid) printf("[bg] PID=%d\n", (int)bg_pid);
    return rc;
}

static int run_pipeline_str(char *pipe_str) {
    char *segs[SH_MAX_STAGES];
    int nsegs = 0;
    int sq = 0, dq = 0;
    char *cur = pipe_str;

    for (char *p = pipe_str; *p; p++) {
        if (*p == '\\' && !sq && p[1]) { p++; continue; }
        if (*p == '\'' && !dq) { sq = !sq; continue; }
        if (*p == '"' && !sq) { dq = !dq; continue; }
        if (*p == '|' && !sq && !dq) {
            if (nsegs >= SH_MAX_STAGES - 1) {
                fprintf(stderr, "fipsos: tuberia demasiado larga\n");
                return 2;
            }
            *p = '\0';
            segs[nsegs++] = cur;
            cur = p + 1;
        }
    }
    segs[nsegs++] = cur;

    if (nsegs == 1) {
        sh_stage_t st;
        if (parse_stage(segs[0], &st) != 0) return 2;
        return run_single_stage(&st);
    }

    sh_stage_t *stages = calloc((size_t)nsegs, sizeof(sh_stage_t));
    if (!stages) return 1;
    for (int i = 0; i < nsegs; i++) {
        if (parse_stage(segs[i], &stages[i]) != 0 || stages[i].argc == 0) {
            fprintf(stderr, "fipsos: error de sintaxis cerca de '|'\n");
            free(stages);
            return 2;
        }
    }

    int pipes[SH_MAX_STAGES - 1][2];
    for (int i = 0; i < nsegs - 1; i++) {
        pipes[i][0] = pipes[i][1] = -1;
        if (pipe(pipes[i]) < 0 ||
            (pipes[i][0] = above_stdio(pipes[i][0])) < 0 ||
            (pipes[i][1] = above_stdio(pipes[i][1])) < 0) {
            perror("pipe");
            for (int j = 0; j <= i; j++) {
                if (pipes[j][0] >= 0) close(pipes[j][0]);
                if (pipes[j][1] >= 0) close(pipes[j][1]);
            }
            free(stages);
            return 1;
        }
    }

    pid_t pids[SH_MAX_STAGES];
    memset(pids, 0, sizeof(pids));
    fflush(stdout);
    fflush(stderr);
    int fork_err = 0;
    for (int i = 0; i < nsegs; i++) {
        pid_t pid = fork();
        if (pid < 0) {
            perror("fork");
            pids[i] = -1;
            fork_err = 1;
            break;
        }
        if (pid == 0) {
            signal(SIGINT, SIG_DFL);
            signal(SIGPIPE, SIG_DFL);
            if (i > 0 && dup2(pipes[i - 1][0], 0) < 0) _exit(1);
            if (i < nsegs - 1 && dup2(pipes[i][1], 1) < 0) _exit(1);
            for (int j = 0; j < nsegs - 1; j++) {
                close(pipes[j][0]);
                close(pipes[j][1]);
            }
            if (apply_redirs(&stages[i], NULL) != 0) _exit(1);
            if (g_builtin_fn) {
                int brc = 0;
                if (g_builtin_fn(stages[i].argc, stages[i].argv, &brc)) {
                    if (fflush(stdout) || ferror(stdout)) brc = 1;
                    fflush(stderr);
                    _exit(brc);
                }
            }
            exec_external_child(stages[i].argc, stages[i].argv, 0);
        }
        pids[i] = pid;
    }

    for (int j = 0; j < nsegs - 1; j++) {
        close(pipes[j][0]);
        close(pipes[j][1]);
    }

    if (fork_err) {
        for (int i = 0; i < nsegs; i++) if (pids[i] > 0) kill(pids[i], SIGKILL);
    }
    int last_rc = 1;
    for (int i = 0; i < nsegs; i++) {
        if (pids[i] <= 0) continue;
        int rc = wait_stage(pids[i]);
        if (i == nsegs - 1) last_rc = rc;
    }

    if (!fork_err && stages[nsegs - 1].out_file && g_interactive) {
        printf("fipsos: salida redirigida a '%s'\n", stages[nsegs - 1].out_file);
    }
    free(stages);
    return last_rc;
}

int sh_exec_line(const char *line) {
    if (!line) return 0;
    size_t len = strlen(line);
    char *buf = malloc(len + 1);
    if (!buf) return g_last_status = 1;
    memcpy(buf, line, len + 1);

    char *items[SH_MAX_LIST];
    enum list_op ops[SH_MAX_LIST];
    int nitems = 0;
    enum list_op next_op = OP_START;
    int sq = 0, dq = 0;
    char *cur = buf;

    for (char *p = buf; *p; p++) {
        if (*p == '\\' && !sq && p[1]) { p++; continue; }
        if (*p == '\'' && !dq) { sq = !sq; continue; }
        if (*p == '"' && !sq) { dq = !dq; continue; }
        if (sq || dq) continue;

        if (*p == '#' && (p == cur || p[-1] == ' ' || p[-1] == '\t')) {
            *p = '\0';
            break;
        }
        enum list_op found = OP_START;
        int advance = 0;
        if (*p == ';') { found = OP_SEQ; advance = 1; }
        else if (*p == '&' && p[1] == '&') { found = OP_AND; advance = 2; }
        else if (*p == '|' && p[1] == '|') { found = OP_OR; advance = 2; }

        if (found != OP_START) {
            if (nitems >= SH_MAX_LIST - 1) { free(buf); return g_last_status = 2; }
            *p = '\0';
            items[nitems] = cur;
            ops[nitems++] = next_op;
            p += (advance - 1);
            cur = p + 1;
            next_op = found;
        }
    }
    items[nitems] = cur;
    ops[nitems++] = next_op;

    for (int i = 0; i < nitems; i++) {
        char *s = items[i];
        while (*s == ' ' || *s == '\t') s++;
        if (!*s) {
            if (i + 1 < nitems || ops[i] == OP_AND || ops[i] == OP_OR) g_last_status = 2;
            break;
        }
        if (ops[i] == OP_AND && g_last_status != 0) continue;
        if (ops[i] == OP_OR && g_last_status == 0) continue;
        g_last_status = run_pipeline_str(s);
    }

    free(buf);
    return g_last_status;
}
