/*
 * FipSOs v10.19.1 - ASan / UBSan Host Unit Tests (tests/host/test_v1019_host.c)
 * Verifies that `ps` (`sh_cmd_ps`) emits a structured process table on `stdout` (`fd 1`)
 * and works cleanly in POSIX pipelines (`ps | grep ... | wc -l`, `ps | head -n 1`).
 */

#define _GNU_SOURCE
#include "c_std_userland/sh/sh_exec.h"
#include "c_std_userland/sh/sh_posix_cmds.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char *fixture;
extern DIR *__real_opendir(const char *);
extern FILE *__real_fopen(const char *, const char *);

DIR *__wrap_opendir(const char *path) {
    return __real_opendir(fixture && !strcmp(path, "/proc") ? fixture : path);
}

FILE *__wrap_fopen(const char *path, const char *mode) {
    if (!fixture || strncmp(path, "/proc/", 6)) return __real_fopen(path, mode);
    unsigned long pid;
    assert(sscanf(path, "/proc/%lu/", &pid) == 1);
    if (pid == 127) { errno = ENOENT; return NULL; }
    static char data[512];
    int len = snprintf(data, sizeof(data), "State:\tS (sleeping)\nPPid:\t42\nName:\tworker%lu\n", pid);
    if (pid == 300) {
        /* A continuation at byte 159 must not masquerade as a State field. */
        len = snprintf(data, sizeof(data), "PPid:\t42\nState:\tS\nName:\t");
        memset(data + len, 'a', 159 - 6);
        len += 159 - 6;
        len += snprintf(data + len, sizeof(data) - (size_t)len, "State:\tZ\n");
    }
    return fmemopen(data, (size_t)len, "r");
}

static void dense_proc(const char *tmp, const char *output) {
    char path[320], cmd[512];
    for (int i = 300; i >= 1; --i) {
        snprintf(path, sizeof(path), "%s/%d", tmp, i);
        assert(!mkdir(path, 0700));
    }
    const char *extra[] = {"042", "18446744073709551616", "42x", "0"};
    for (size_t i = 0; i < sizeof(extra)/sizeof(*extra); ++i) {
        snprintf(path, sizeof(path), "%s/%s", tmp, extra[i]);
        assert(!mkdir(path, 0700));
    }
    fixture = tmp;
    snprintf(cmd, sizeof(cmd), "ps > %s", output);
    assert(!sh_exec_line(cmd));
    fixture = NULL;
    FILE *fp = fopen(output, "r");
    assert(fp && fgets(path, sizeof(path), fp));
    for (int i = 1; i <= 300; ++i) {
        if (i != 127) {
            char expected[128];
            if (i == 300) {
                snprintf(expected, sizeof(expected), "%6d %6d %-5c %.*s\n", i, 42, 'S', 63,
                         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
            } else {
                snprintf(expected, sizeof(expected), "%6d %6d %-5c worker%d\n", i, 42, 'S', i);
            }
            assert(fgets(path, sizeof(path), fp) && !strcmp(path, expected));
        }
        snprintf(path, sizeof(path), "%s/%d", tmp, i);
        assert(!rmdir(path));
    }
    assert(!fgets(path, sizeof(path), fp) && feof(fp) && !fclose(fp));
    for (size_t i = 0; i < sizeof(extra)/sizeof(*extra); ++i) {
        snprintf(path, sizeof(path), "%s/%s", tmp, extra[i]);
        assert(!rmdir(path));
    }
}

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

    dense_proc(tmp, f_out);
    int fd_after = dup(0);
    assert(fd_after == fd_base && close(fd_after) == 0);

    unlink(f_out);
    rmdir(tmp);
    puts("[PASS] v10.19.1 host C ASan/UBSan: ps 300 PIDs, ENOENT, long name, stdout & POSIX pipelines (ps | grep | wc -l)");
    return 0;
}
