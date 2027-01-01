/*
 * FipSOs - fipsos_sh.c
 * Pure Standard Linux C Interactive Userland Shell (/bin/sh /bin/fipsos_sh.elf)
 * Modularized Architecture:
 * - sh/sh_readline.h / sh_readline.c: ANSI terminal input & circular history
 * - sh/sh_complete.c: Cyclic Tab completion across builtins, PATH & fips_pkg apps
 * - sh/sh_exec.h / sh_exec.c: Lists (;, &&, ||), multi-stage pipes (|), redirects & $VAR/$?
 * - sh/sh_text_cmds.c & sh/sh_sys_cmds.c: POSIX text/system utilities
 * - sh/sh_builtins.h / sh_builtins.c: Shell built-ins & diagnostic tools
 */

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include "sh/sh_readline.h"
#include "sh/sh_builtins.h"
#include "sh/sh_exec.h"

static volatile sig_atomic_t g_sh_sigint = 0;
static volatile sig_atomic_t g_sh_winch = 0;

static void sh_on_sigint(int sig) {
    (void)sig;
    g_sh_sigint = 1;
}

static void sh_on_sigwinch(int sig) {
    (void)sig;
    g_sh_winch = 1;
}

#define MAX_LINE CMD_HISTORY_LINE_LEN

static void init_default_env(void) {
    if (!getenv("PATH")) {
        (void)setenv("PATH",
                     "/mnt/usb0/fips_apps/usr/bin:/tmp/fips_apps/usr/bin:/bin:/usr/bin:/disk/bin",
                     1);
    }
    if (!getenv("HOME")) {
        (void)setenv("HOME", "/home/user", 1);
    }
    if (!getenv("TERM")) {
        (void)setenv("TERM", "xterm-256color", 1);
    }
    if (!getenv("XDG_RUNTIME_DIR")) {
        (void)setenv("XDG_RUNTIME_DIR", "/run/user/0", 1);
    }
    if (!getenv("WAYLAND_DISPLAY")) {
        (void)setenv("WAYLAND_DISPLAY", "wayland-0", 1);
    }
}

int main(int argc, char** argv) {
    setvbuf(stdin, NULL, _IONBF, 0); /* Redirected head must not retain bytes from the old fd. */
    init_default_env();
    sh_set_builtin_handler(handle_builtin);

    if (argc >= 3 && strcmp(argv[1], "-c") == 0) {
        sh_set_interactive(0);
        return sh_exec_line(argv[2]);
    }

    int pty_mode = 0;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--pty") == 0) {
            pty_mode = 1;
        }
    }

    sh_set_interactive(1);
    if (pty_mode) {
        signal(SIGINT, sh_on_sigint);
        signal(SIGWINCH, sh_on_sigwinch);
        printf("FipSOs v10.19.1 PTY Terminal Ready\n");
        fflush(stdout);
    } else {
        if (argc == 2 && strcmp(argv[1], "--boot-desktop") == 0) {
            (void)sh_exec_line("desktop");
        }
        print_banner();
    }

    char line[MAX_LINE];
    history_load();

    while (1) {
        while (waitpid(-1, NULL, WNOHANG) > 0) {}
        char cwd[128];
        if (!getcwd(cwd, sizeof(cwd))) {
            strcpy(cwd, "/");
        }

        char prompt[256];
        snprintf(prompt, sizeof(prompt), "\033[1;32mfipsos\033[0m:\033[1;34m%s\033[0m# ", cwd);
        clearerr(stdin);
        if (read_shell_line(line, sizeof(line), prompt) < 0) {
            break;
        }

        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        if (len == 0) {
            continue;
        }

        (void)sh_exec_line(line);
    }

    printf("\n[fipsos_sh] Sesion de shell finalizada.\n");
    return sh_last_status();
}
