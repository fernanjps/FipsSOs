/*
 * FipSOs v10.19.0 - sh_sys_cmds.c
 * POSIX filesystem, process & environment utilities:
 * find (-name, -type), env, export, unset, which, df, free, chmod.
 */

#include "sh_posix_cmds.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

extern char **environ;

#define FIND_MAX_DEPTH 48

static int glob_match(const char *pat, const char *str) {
    const char *star_p = NULL, *star_s = NULL;
    while (*str) {
        if (*pat == '*') {
            star_p = pat++;
            star_s = str;
        } else if (*pat == '?') {
            pat++;
            str++;
        } else if (*pat == '[') {
            const char *p = pat + 1;
            int neg = 0, ok = 0;
            if (*p == '!' || *p == '^') { neg = 1; p++; }
            while (*p && *p != ']') {
                if (p[1] == '-' && p[2] && p[2] != ']') {
                    if ((unsigned char)*str >= (unsigned char)p[0] &&
                        (unsigned char)*str <= (unsigned char)p[2]) ok = 1;
                    p += 3;
                } else {
                    if (*p == *str) ok = 1;
                    p++;
                }
            }
            if (*p == ']' && (neg ? !ok : ok)) {
                pat = p + 1;
                str++;
            } else if (star_p) {
                pat = star_p + 1;
                str = ++star_s;
            } else {
                return 0;
            }
        } else if (*pat == *str) {
            pat++;
            str++;
        } else if (star_p) {
            pat = star_p + 1;
            str = ++star_s;
        } else {
            return 0;
        }
    }
    while (*pat == '*') pat++;
    return *pat == '\0';
}

static const char *path_basename(const char *path) {
    const char *slash = strrchr(path, '/');
    if (!slash) return path;
    if (slash[1] == '\0') return path;
    return slash + 1;
}

static int find_walk(const char *path, const char *name_pat, char type_filter, int depth) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        fprintf(stderr, "find: '%s': %s\n", path, strerror(errno));
        return 1;
    }
    int type_ok = 1;
    if (type_filter == 'f') type_ok = S_ISREG(st.st_mode);
    else if (type_filter == 'd') type_ok = S_ISDIR(st.st_mode);
    else if (type_filter == 'l') type_ok = S_ISLNK(st.st_mode);

    int name_ok = (!name_pat || glob_match(name_pat, path_basename(path)));
    if (type_ok && name_ok) {
        printf("%s\n", path);
    }

    if (!S_ISDIR(st.st_mode)) return 0;
    if (depth >= FIND_MAX_DEPTH) {
        fprintf(stderr, "find: limite de profundidad en '%s'\n", path);
        return 1;
    }

    DIR *d = opendir(path);
    if (!d) { perror(path); return 1; }
    int rc = 0;
    struct dirent *ent;
    size_t plen = strlen(path);
    int trailing_slash = (plen > 0 && path[plen - 1] == '/');
    for (;;) {
        errno = 0;
        ent = readdir(d);
        if (!ent) { if (errno) rc = 1; break; }
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        char child[512];
        int n = snprintf(child, sizeof(child), "%s%s%s",
                         path, trailing_slash ? "" : "/", ent->d_name);
        if (n <= 0 || (size_t)n >= sizeof(child)) { rc = 1; continue; }
        rc |= find_walk(child, name_pat, type_filter, depth + 1);
    }
    if (closedir(d)) rc = 1;
    return rc;
}

int sh_cmd_find(int argc, char **argv) {
    const char *roots[16];
    int nroots = 0;
    const char *name_pat = NULL;
    char type_filter = 0;

    int i = 1;
    while (i < argc && argv[i][0] != '-') {
        if (nroots == 16) return 1;
        roots[nroots++] = argv[i];
        i++;
    }
    if (nroots == 0) roots[nroots++] = ".";

    while (i < argc) {
        if (strcmp(argv[i], "-name") == 0 && i + 1 < argc) {
            name_pat = argv[i + 1];
            i += 2;
        } else if (strcmp(argv[i], "-type") == 0 && i + 1 < argc) {
            const char *t = argv[i + 1];
            if (strlen(t) != 1 || (t[0] != 'f' && t[0] != 'd' && t[0] != 'l')) {
                fprintf(stderr, "find: tipo invalido '%s' (use f, d o l)\n", t);
                return 1;
            }
            type_filter = t[0];
            i += 2;
        } else {
            fprintf(stderr, "Uso: find [ruta...] [-name patron] [-type f|d|l]\n");
            return 1;
        }
    }

    int rc = 0;
    for (int r = 0; r < nroots; r++) rc |= find_walk(roots[r], name_pat, type_filter, 0);
    return rc;
}

static int valid_env_name(const char *s, size_t len) {
    if (len == 0) return 0;
    if (!(isalpha((unsigned char)s[0]) || s[0] == '_')) return 0;
    for (size_t i = 1; i < len; i++) {
        if (!(isalnum((unsigned char)s[i]) || s[i] == '_')) return 0;
    }
    return 1;
}

int sh_cmd_env(int argc, char **argv) {
    (void)argc;
    (void)argv;
    if (!environ) return 0;
    for (char **e = environ; *e; e++) {
        printf("%s\n", *e);
    }
    return 0;
}

int sh_cmd_export(int argc, char **argv) {
    if (argc == 1) {
        if (!environ) return 0;
        for (char **e = environ; *e; e++) {
            const char *eq = strchr(*e, '=');
            if (eq) {
                printf("export %.*s=\"%s\"\n", (int)(eq - *e), *e, eq + 1);
            } else {
                printf("export %s\n", *e);
            }
        }
        return 0;
    }
    int rc = 0;
    for (int i = 1; i < argc; i++) {
        const char *eq = strchr(argv[i], '=');
        if (eq) {
            size_t nlen = (size_t)(eq - argv[i]);
            if (!valid_env_name(argv[i], nlen) || nlen >= 128) {
                fprintf(stderr, "export: identificador invalido '%s'\n", argv[i]);
                rc = 1;
                continue;
            }
            char name[128];
            memcpy(name, argv[i], nlen);
            name[nlen] = '\0';
            if (setenv(name, eq + 1, 1) != 0) {
                perror("export");
                rc = 1;
            }
        } else {
            if (!valid_env_name(argv[i], strlen(argv[i]))) {
                fprintf(stderr, "export: identificador invalido '%s'\n", argv[i]);
                rc = 1;
                continue;
            }
            if (!getenv(argv[i])) {
                if (setenv(argv[i], "", 1) != 0) rc = 1;
            }
        }
    }
    return rc;
}

int sh_cmd_unset(int argc, char **argv) {
    int rc = 0;
    for (int i = 1; i < argc; i++) {
        if (!valid_env_name(argv[i], strlen(argv[i]))) {
            fprintf(stderr, "unset: identificador invalido '%s'\n", argv[i]);
            rc = 1;
            continue;
        }
        if (unsetenv(argv[i]) != 0) {
            perror("unset");
            rc = 1;
        }
    }
    return rc;
}

static int is_exec_file(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    if (!S_ISREG(st.st_mode)) return 0;
    return access(path, X_OK) == 0;
}

int sh_find_in_path(const char *cmd, char *out, size_t cap) {
    if (!cmd || !*cmd || !out || cap < 4) return -1;
    if (strchr(cmd, '/')) {
        if (is_exec_file(cmd)) {
            int n = snprintf(out, cap, "%s", cmd);
            return (n > 0 && (size_t)n < cap) ? 0 : -1;
        }
        return -1;
    }

    /* 1. Search $PATH entries first */
    const char *path_env = getenv("PATH");
    if (path_env && *path_env) {
        const char *p = path_env;
        while (*p) {
            const char *colon = strchr(p, ':');
            size_t dlen = colon ? (size_t)(colon - p) : strlen(p);
            if (dlen > 0 && dlen < 200) {
                int n = snprintf(out, cap, "%.*s/%s", (int)dlen, p, cmd);
                if (n > 0 && (size_t)n < cap && is_exec_file(out)) return 0;
                n = snprintf(out, cap, "%.*s/%s.elf", (int)dlen, p, cmd);
                if (n > 0 && (size_t)n < cap && is_exec_file(out)) return 0;
            }
            if (!colon) break;
            p = colon + 1;
        }
    }

    /* 2. Standard FipSOs search dirs (including fips_pkg USB/RAM roots) */
    static const char *const dirs[] = {
        "/mnt/usb0/fips_apps/usr/bin",
        "/tmp/fips_apps/usr/bin",
        "/bin",
        "/usr/bin",
        "/disk/bin",
        "/disk",
        NULL
    };
    for (int i = 0; dirs[i]; i++) {
        int n = snprintf(out, cap, "%s/%s", dirs[i], cmd);
        if (n > 0 && (size_t)n < cap && is_exec_file(out)) return 0;
        n = snprintf(out, cap, "%s/%s.elf", dirs[i], cmd);
        if (n > 0 && (size_t)n < cap && is_exec_file(out)) return 0;
    }
    return -1;
}

static int is_shell_builtin_name(const char *cmd) {
    static const char *const builtins[] = {
        "help", "pwd", "cd", "ls", "cat", "touch", "mkdir", "rm", "rmdir", "echo",
        "uname", "ps", "kill", "free", "mem", "sensors", "hwmon", "msrtest",
        "webpanel", "netcfg", "bootcfg", "fw", "dmesg", "arp", "ping", "net",
        "wget", "curl", "sync", "disk", "pkg", "lsblk", "ringtest", "clear",
        "poweroff", "shutdown", "reboot", "exit", "grep", "head", "tail", "wc",
        "find", "sort", "cut", "env", "export", "unset", "which", "df", "chmod",
        "true", "false", NULL
    };
    for (int i = 0; builtins[i]; i++) {
        if (strcmp(cmd, builtins[i]) == 0) return 1;
    }
    return 0;
}

int sh_cmd_which(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Uso: which <comando...>\n");
        return 1;
    }
    int rc = 0;
    for (int i = 1; i < argc; i++) {
        char path[256];
        if (sh_find_in_path(argv[i], path, sizeof(path)) == 0) {
            printf("%s\n", path);
        } else if (is_shell_builtin_name(argv[i])) {
            printf("%s: shell built-in\n", argv[i]);
        } else {
            fprintf(stderr, "which: no '%s' en PATH\n", argv[i]);
            rc = 1;
        }
    }
    return rc;
}

static void fmt_kib_human(unsigned long long kib, char *buf, size_t cap) {
    if (kib >= 1024ULL * 1024ULL) {
        snprintf(buf, cap, "%.1fG", (double)kib / (1024.0 * 1024.0));
    } else if (kib >= 1024ULL) {
        snprintf(buf, cap, "%.1fM", (double)kib / 1024.0);
    } else {
        snprintf(buf, cap, "%lluK", kib);
    }
}

static void df_print_one(const char *dev, const char *mnt, int human) {
    struct statvfs sv;
    if (statvfs(mnt, &sv) != 0 || sv.f_blocks == 0) return;
    unsigned long long fsz = sv.f_frsize ? sv.f_frsize : sv.f_bsize;
    if (fsz == 0) fsz = 4096;
    unsigned long long tot_k = ((unsigned long long)sv.f_blocks * fsz) / 1024ULL;
    unsigned long long free_k = ((unsigned long long)sv.f_bfree * fsz) / 1024ULL;
    unsigned long long avail_k = ((unsigned long long)sv.f_bavail * fsz) / 1024ULL;
    unsigned long long used_k = (tot_k >= free_k) ? (tot_k - free_k) : 0ULL;
    unsigned pct = tot_k ? (unsigned)((used_k * 100ULL) / tot_k) : 0U;
    if (human) {
        char st[16], su[16], sa[16];
        fmt_kib_human(tot_k, st, sizeof(st));
        fmt_kib_human(used_k, su, sizeof(su));
        fmt_kib_human(avail_k, sa, sizeof(sa));
        printf("%-18s %8s %8s %8s %4u%% %s\n", dev, st, su, sa, pct, mnt);
    } else {
        printf("%-18s %10llu %10llu %10llu %4u%% %s\n", dev, tot_k, used_k, avail_k, pct, mnt);
    }
}

int sh_cmd_df(int argc, char **argv) {
    int human = 0;
    int arg_start = 1;
    while (arg_start < argc && argv[arg_start][0] == '-') {
        if (strcmp(argv[arg_start], "-h") == 0) human = 1;
        else if (strcmp(argv[arg_start], "-k") == 0) human = 0;
        else {
            fprintf(stderr, "Uso: df [-h] [ruta...]\n");
            return 1;
        }
        arg_start++;
    }
    if (human) printf("%-18s %8s %8s %8s %5s %s\n", "Filesystem", "Size", "Used", "Avail", "Use%", "Mounted on");
    else printf("%-18s %10s %10s %10s %5s %s\n", "Filesystem", "1K-blocks", "Used", "Avail", "Use%", "Mounted on");

    if (arg_start < argc) {
        for (int i = arg_start; i < argc; i++) {
            df_print_one(argv[i], argv[i], human);
        }
        return 0;
    }

    FILE *fp = fopen("/proc/mounts", "r");
    if (!fp) {
        df_print_one("rootfs", "/", human);
        df_print_one("tmpfs", "/tmp", human);
        return 0;
    }
    char line[512], dev[64], mnt[128], fstype[32];
    int printed = 0;
    while (fgets(line, sizeof(line), fp)) {
        if (sscanf(line, "%63s %127s %31s", dev, mnt, fstype) != 3) continue;
        if (strcmp(fstype, "proc") == 0 || strcmp(fstype, "sysfs") == 0 || strcmp(fstype, "devtmpfs") == 0) {
            continue;
        }
        df_print_one(dev, mnt, human);
        printed++;
    }
    fclose(fp);
    if (!printed) df_print_one("rootfs", "/", human);
    return 0;
}

int sh_cmd_free(int argc, char **argv) {
    int div_mb = 0, human = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-m") == 0) div_mb = 1;
        else if (strcmp(argv[i], "-h") == 0) human = 1;
        else if (strcmp(argv[i], "-k") == 0) { div_mb = 0; human = 0; }
    }
    FILE *fp = fopen("/proc/meminfo", "r");
    if (!fp) {
        fprintf(stderr, "free: no se puede abrir /proc/meminfo\n");
        return 1;
    }
    unsigned long long mem_total = 0, mem_free = 0, mem_avail = 0, buffers = 0, cached = 0;
    unsigned long long swap_total = 0, swap_free = 0;
    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        unsigned long long val = 0;
        if (sscanf(line, "MemTotal: %llu", &val) == 1) mem_total = val;
        else if (sscanf(line, "MemFree: %llu", &val) == 1) mem_free = val;
        else if (sscanf(line, "MemAvailable: %llu", &val) == 1) mem_avail = val;
        else if (sscanf(line, "Buffers: %llu", &val) == 1) buffers = val;
        else if (sscanf(line, "Cached: %llu", &val) == 1) cached = val;
        else if (sscanf(line, "SwapTotal: %llu", &val) == 1) swap_total = val;
        else if (sscanf(line, "SwapFree: %llu", &val) == 1) swap_free = val;
    }
    fclose(fp);
    unsigned long long bc = buffers + cached;
    unsigned long long used = (mem_total >= mem_free) ? (mem_total - mem_free) : 0ULL;
    if (used >= bc) used -= bc;
    if (mem_avail == 0) mem_avail = mem_free;

    printf("              %10s %10s %10s %10s %10s\n", "total", "used", "free", "buff/cache", "available");
    if (human) {
        char st[16], su[16], sf[16], sb[16], sa[16];
        fmt_kib_human(mem_total, st, sizeof(st));
        fmt_kib_human(used, su, sizeof(su));
        fmt_kib_human(mem_free, sf, sizeof(sf));
        fmt_kib_human(bc, sb, sizeof(sb));
        fmt_kib_human(mem_avail, sa, sizeof(sa));
        printf("Mem:          %10s %10s %10s %10s %10s\n", st, su, sf, sb, sa);
        fmt_kib_human(swap_total, st, sizeof(st));
        fmt_kib_human(swap_total >= swap_free ? swap_total - swap_free : 0, su, sizeof(su));
        fmt_kib_human(swap_free, sf, sizeof(sf));
        printf("Swap:         %10s %10s %10s\n", st, su, sf);
    } else {
        unsigned long long d = div_mb ? 1024ULL : 1ULL;
        printf("Mem:          %10llu %10llu %10llu %10llu %10llu\n",
               mem_total / d, used / d, mem_free / d, bc / d, mem_avail / d);
        printf("Swap:         %10llu %10llu %10llu\n",
               swap_total / d, (swap_total >= swap_free ? swap_total - swap_free : 0) / d, swap_free / d);
    }
    return 0;
}

static int apply_symbolic_mode(const char *spec, mode_t cur, mode_t *out) {
    mode_t m = cur & 07777;
    const char *p = spec;
    while (*p) {
        mode_t who = 0;
        while (*p == 'u' || *p == 'g' || *p == 'o' || *p == 'a') {
            if (*p == 'u') who |= 0700;
            else if (*p == 'g') who |= 0070;
            else if (*p == 'o') who |= 0007;
            else if (*p == 'a') who |= 0777;
            p++;
        }
        if (who == 0) who = 0777;
        if (*p != '+' && *p != '-' && *p != '=') return -1;
        while (*p == '+' || *p == '-' || *p == '=') {
            char op = *p++;
            mode_t perm = 0;
            while (*p == 'r' || *p == 'w' || *p == 'x') {
                if (*p == 'r') perm |= 0444;
                else if (*p == 'w') perm |= 0222;
                else if (*p == 'x') perm |= 0111;
                p++;
            }
            mode_t bits = perm & who;
            if (op == '+') m |= bits;
            else if (op == '-') m &= ~bits;
            else m = (m & ~who) | bits;
        }
        if (*p == ',') p++;
        else if (*p != '\0') return -1;
    }
    *out = m;
    return 0;
}

int sh_cmd_chmod(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "Uso: chmod <modo> <archivo...>\n");
        return 1;
    }
    const char *spec = argv[1];
    int is_octal = 1;
    for (const char *p = spec; *p; p++) {
        if (*p < '0' || *p > '7') { is_octal = 0; break; }
    }
    mode_t octal_mode = 0;
    if (is_octal) {
        char *end = NULL;
        unsigned long v = strtoul(spec, &end, 8);
        if (!end || *end != '\0' || v > 07777UL) {
            fprintf(stderr, "chmod: modo invalido '%s'\n", spec);
            return 1;
        }
        octal_mode = (mode_t)v;
    }

    int rc = 0;
    for (int i = 2; i < argc; i++) {
        mode_t target_mode = octal_mode;
        if (!is_octal) {
            struct stat st;
            if (stat(argv[i], &st) != 0) {
                fprintf(stderr, "chmod: '%s': %s\n", argv[i], strerror(errno));
                rc = 1;
                continue;
            }
            if (apply_symbolic_mode(spec, st.st_mode, &target_mode) != 0) {
                fprintf(stderr, "chmod: modo simbolico invalido '%s'\n", spec);
                return 1;
            }
        }
        if (chmod(argv[i], target_mode) != 0) {
            fprintf(stderr, "chmod: '%s': %s\n", argv[i], strerror(errno));
            rc = 1;
        }
    }
    return rc;
}

static int ps_cmp_pid(const void *a, const void *b) {
    unsigned long pa = *(const unsigned long *)a, pb = *(const unsigned long *)b;
    return (pa > pb) - (pa < pb);
}

static void ps_read_proc(unsigned long pid, unsigned long *ppid, char *st, char *cmd, size_t cap) {
    *ppid = 0; *st = 'R'; cmd[0] = '\0';
    char path[64], line[160];
    snprintf(path, sizeof(path), "/proc/%lu/status", pid);
    FILE *fp = fopen(path, "r");
    if (fp) {
        while (fgets(line, sizeof(line), fp)) {
            if (strncmp(line, "Name:", 5) == 0) {
                char *p = line + 5;
                while (*p == ' ' || *p == '\t') p++;
                size_t l = strcspn(p, "\r\n");
                if (l >= cap) l = cap - 1;
                memcpy(cmd, p, l); cmd[l] = '\0';
            } else if (strncmp(line, "PPid:", 5) == 0) {
                (void)sscanf(line + 5, "%lu", ppid);
            } else if (strncmp(line, "State:", 6) == 0) {
                char *p = line + 6;
                while (*p == ' ' || *p == '\t') p++;
                if (*p && *p != '\n' && *p != '\r') *st = *p;
            }
        }
        fclose(fp);
    }
    if (!cmd[0]) {
        snprintf(path, sizeof(path), "/proc/%lu/comm", pid);
        if ((fp = fopen(path, "r")) != NULL) {
            if (fgets(cmd, (int)cap, fp)) cmd[strcspn(cmd, "\r\n")] = '\0';
            fclose(fp);
        }
    }
    if (!cmd[0]) snprintf(cmd, cap, "?");
}

int sh_cmd_ps(int argc, char **argv) {
    (void)argc; (void)argv;
    DIR *proc = opendir("/proc");
    if (!proc) { fprintf(stderr, "ps: no se puede abrir /proc\n"); return 1; }
    unsigned long pids[256];
    size_t npids = 0;
    struct dirent *ent;
    while ((ent = readdir(proc)) != NULL && npids < 256) {
        if (!isdigit((unsigned char)ent->d_name[0])) continue;
        char *end = NULL;
        unsigned long pid = strtoul(ent->d_name, &end, 10);
        if (!end || *end != '\0' || pid == 0) continue;
        int dup = 0;
        for (size_t i = 0; i < npids; i++) if (pids[i] == pid) { dup = 1; break; }
        if (!dup) pids[npids++] = pid;
    }
    closedir(proc);
    qsort(pids, npids, sizeof(pids[0]), ps_cmp_pid);
    printf("%6s %6s %-5s %s\n", "PID", "PPID", "STAT", "COMMAND");
    for (size_t i = 0; i < npids; i++) {
        unsigned long ppid = 0; char st = 'R', cmd[64];
        ps_read_proc(pids[i], &ppid, &st, cmd, sizeof(cmd));
        printf("%6lu %6lu %-5c %s\n", pids[i], ppid, st, cmd);
    }
    return ferror(stdout) ? 1 : 0;
}
