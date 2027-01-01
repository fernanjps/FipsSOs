/*
 * FipSOs v10.19.0 - ASan / UBSan Host Unit Tests (tests/host/test_v1019_host.c)
 * Verifies that `ps` (`sh_cmd_ps`) emits a structured process table on `stdout` (`fd 1`)
 * and works cleanly in POSIX pipelines (`ps | grep ... | wc -l`, `ps | head -n 1`).
 */

#define _GNU_SOURCE
#include "c_std_userland/sh/sh_exec.h"
#include "c_std_userland/sh/sh_posix_cmds.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int v1019_builtins(int argc, char **argv, int *exit_code) {
    if (strcmp(argv[0], "ps") == 0)   { *exit_code = sh_cmd_ps(argc, argv); return 1; }
    if (strcmp(argv[0], "grep") == 0) { *exit_code = sh_cmd_grep(argc, argv); return 1; }
    if (strcmp(argv[0], "head") == 0) { *exit_code = sh_cmd_head(argc, argv); return 1; }
    if (strcmp(argv[0], "wc") == 0)   { *exit_code = sh_cmd_wc(argc, argv); return 1; }
    return 0;
}

static void read_file(const char *path, char *buf, size_t cap) {
    FILE *fp = fopen(path, "r");
    assert(fp != NULL);
    size_t n = fread(buf, 1, cap - 1, fp);
    buf[n] = '\0';
    fclose(fp);
}

int main(void) {
    sh_set_builtin_handler(v1019_builtins);
    sh_set_interactive(0);

    int fd_base = dup(0);
    assert(fd_base >= 0 && close(fd_base) == 0);

    char tmp[] = "/tmp/fips_v1019_ps.XXXXXX";
    assert(mkdtemp(tmp) != NULL);

    char f_out[256], cmd[512], out[8192];
    snprintf(f_out, sizeof(f_out), "%s/ps_out.txt", tmp);

    /* 1. Direct `ps > out` writes header + current process PID/name to stdout (fd 1). */
    snprintf(cmd, sizeof(cmd), "ps > %s", f_out);
    assert(sh_exec_line(cmd) == 0);
    read_file(f_out, out, sizeof(out));
    assert(strncmp(out, "   PID   PPID STAT  COMMAND\n", 28) == 0);

    char pid_tok[32];
    snprintf(pid_tok, sizeof(pid_tok), "%6lu ", (unsigned long)getpid());
    assert(strstr(out, pid_tok) != NULL);
    assert(strstr(out, "test_v1019_c") != NULL);

    /* 2. `ps | head -n 1` captures header via POSIX pipe. */
    snprintf(cmd, sizeof(cmd), "ps | head -n 1 > %s", f_out);
    assert(sh_exec_line(cmd) == 0);
    read_file(f_out, out, sizeof(out));
    assert(strcmp(out, "   PID   PPID STAT  COMMAND\n") == 0);

    /* 3. `ps | grep test_v1019_c | wc -l` returns >= 1 (regression for `ps | grep fips | wc -l == 0`). */
    snprintf(cmd, sizeof(cmd), "ps | grep test_v1019_c | wc -l > %s", f_out);
    assert(sh_exec_line(cmd) == 0);
    read_file(f_out, out, sizeof(out));
    assert(atoi(out) >= 1);

    /* 4. Unmatched filter returns 0 cleanly. */
    snprintf(cmd, sizeof(cmd), "ps | grep __no_such_proc_v1019__ | wc -l > %s", f_out);
    assert(sh_exec_line(cmd) == 0);
    read_file(f_out, out, sizeof(out));
    assert(strcmp(out, "0\n") == 0);

    int fd_after = dup(0);
    assert(fd_after == fd_base && close(fd_after) == 0);

    unlink(f_out);
    rmdir(tmp);
    puts("[PASS] v10.19.0 host C ASan/UBSan: ps stdout output & POSIX pipelines (ps | grep | wc -l)");
    return 0;
}
