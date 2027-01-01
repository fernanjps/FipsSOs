/* POSIX ps. Keep stdout usable in pipelines even when /proc is changing. */
#include "sh_posix_cmds.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int ps_cmp_pid(const void *a, const void *b) {
    unsigned long pa = *(const unsigned long *)a, pb = *(const unsigned long *)b;
    return (pa > pb) - (pa < pb);
}

/* A short line buffer bounds the command column. Never parse its tail as a new field. */
static int ps_print_proc(unsigned long pid) {
    char path[64], line[160], cmd[64] = "?";
    char state = '?';
    unsigned long ppid = 0;
    snprintf(path, sizeof(path), "/proc/%lu/status", pid);
    FILE *fp = fopen(path, "r");
    if (!fp) return errno == ENOENT || errno == ESRCH ? 0 : 1;
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "Name:", 5) == 0) {
            const char *p = line + 5;
            p += strspn(p, " \t");
            size_t n = strcspn(p, "\r\n");
            if (n >= sizeof(cmd)) n = sizeof(cmd) - 1;
            if (n) {
                memcpy(cmd, p, n);
                cmd[n] = '\0';
            }
        } else if (strncmp(line, "PPid:", 5) == 0) {
            char *end;
            errno = 0;
            unsigned long parent = strtoul(line + 5, &end, 10);
            if (!errno && end != line + 5) ppid = parent;
        } else if (strncmp(line, "State:", 6) == 0) {
            const char *p = line + 6;
            p += strspn(p, " \t");
            if (isalpha((unsigned char)*p)) state = *p;
        }
        if (!strchr(line, '\n')) {
            int c;
            do { c = fgetc(fp); } while (c != '\n' && c != EOF);
        }
    }
    int failed = ferror(fp);
    int saved = errno;
    if (fclose(fp)) return 1;
    if (failed) return saved == ENOENT || saved == ESRCH ? 0 : 1;
    return printf("%6lu %6lu %-5c %s\n", pid, ppid, state, cmd) < 0;
}

int sh_cmd_ps(int argc, char **argv) {
    (void)argc; (void)argv;
    DIR *proc = opendir("/proc");
    if (!proc) { perror("ps: /proc"); return 1; }
    unsigned long *pids = NULL;
    size_t count = 0, capacity = 0;
    int failed = 0;
    for (;;) {
        errno = 0;
        struct dirent *ent = readdir(proc);
        if (!ent) { failed = errno != 0; break; }
        if (!isdigit((unsigned char)ent->d_name[0])) continue;
        char *end;
        unsigned long pid = strtoul(ent->d_name, &end, 10);
        if (errno || *end || !pid) continue;
        if (count == capacity) {
            if (capacity > SIZE_MAX / sizeof(*pids) / 2) { failed = 1; break; }
            size_t next = capacity ? capacity * 2 : 64;
            unsigned long *larger = realloc(pids, next * sizeof(*pids));
            if (!larger) { failed = 1; break; }
            pids = larger;
            capacity = next;
        }
        pids[count++] = pid;
    }
    if (closedir(proc)) failed = 1;
    if (count > 1) qsort(pids, count, sizeof(*pids), ps_cmp_pid);
    if (puts("   PID   PPID STAT  COMMAND") < 0) failed = 1;
    for (size_t i = 0; i < count && !ferror(stdout); ++i) {
        if (!i || pids[i] != pids[i - 1]) failed |= ps_print_proc(pids[i]);
    }
    free(pids);
    return failed || ferror(stdout);
}
