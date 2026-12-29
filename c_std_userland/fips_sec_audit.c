/*
 * FipSOs - fips_sec_audit.c
 * Lightweight Blue Team security posture, audit telemetry & crash diagnostics (/bin/fips_sec_audit).
 * Included in distribution usb-slim (pure read-only /proc inspection, zero offensive code).
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static ssize_t read_file_all(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    size_t len = 0;
    while (len + 1 < cap) {
        ssize_t n = read(fd, buf + len, cap - 1 - len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        len += (size_t)n;
    }
    close(fd);
    buf[len] = '\0';
    return (ssize_t)len;
}

static long long json_u64(const char *json, const char *key, long long def_val) {
    const char *p = strstr(json, key);
    if (!p) return def_val;
    p += strlen(key);
    while (*p == ' ' || *p == ':' || *p == '\t') p++;
    char *end = NULL;
    long long v = strtoll(p, &end, 10);
    return (end && end != p) ? v : def_val;
}

static int json_bool(const char *json, const char *key, int def_val) {
    const char *p = strstr(json, key);
    if (!p) return def_val;
    p += strlen(key);
    while (*p == ' ' || *p == ':' || *p == '\t') p++;
    if (strncmp(p, "true", 4) == 0) return 1;
    if (strncmp(p, "false", 5) == 0) return 0;
    return def_val;
}

static void json_str(const char *json, const char *key, char *out, size_t cap, const char *def_val) {
    snprintf(out, cap, "%s", def_val);
    const char *p = strstr(json, key);
    if (!p) return;
    p += strlen(key);
    while (*p == ' ' || *p == ':' || *p == '\t') p++;
    if (*p != '"') return;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < cap) out[i++] = *p++;
    out[i] = '\0';
}

static long long proc_kv_u64(const char *text, const char *key, long long def_val) {
    const char *p = strstr(text, key);
    if (!p) return def_val;
    p += strlen(key);
    while (*p == ' ' || *p == '\t' || *p == ':') p++;
    char *end = NULL;
    long long v = strtoll(p, &end, 10);
    return (end && end != p) ? v : def_val;
}

static void print_recent_crashes(const char *crashes_txt) {
    const char *line = crashes_txt;
    int shown = 0;
    while (line && *line) {
        const char *nl = strchr(line, '\n');
        size_t l = nl ? (size_t)(nl - line) : strlen(line);
        if (l > 0 && line[0] >= '0' && line[0] <= '9') {
            printf("  %.*s\n", (int)l, line);
            shown++;
        }
        line = nl ? nl + 1 : NULL;
    }
    if (shown == 0) {
        printf("  (none recorded)\n");
    }
}

int main(int argc, char **argv) {
    static char sec[8192];
    static char crashes[4096];
    static char meminfo[4096];
    static char mounts[1024];
    static char version[256];

    if (argc > 1 && strcmp(argv[1], "--json") == 0) {
        if (read_file_all("/proc/fipsos/security", sec, sizeof(sec)) < 0) {
            fprintf(stderr, "fips_sec_audit: cannot read /proc/fipsos/security\n");
            return 1;
        }
        fputs(sec, stdout);
        return 0;
    }
    if (argc > 1 && strcmp(argv[1], "--crashes") == 0) {
        if (read_file_all("/proc/fipsos/crashes", crashes, sizeof(crashes)) < 0) {
            fprintf(stderr, "fips_sec_audit: cannot read /proc/fipsos/crashes\n");
            return 1;
        }
        fputs(crashes, stdout);
        return 0;
    }

    if (read_file_all("/proc/fipsos/security", sec, sizeof(sec)) < 0) {
        fprintf(stderr, "fips_sec_audit: /proc/fipsos/security unavailable\n");
        return 1;
    }
    if (read_file_all("/proc/fipsos/crashes", crashes, sizeof(crashes)) < 0) {
        crashes[0] = '\0';
    }
    if (read_file_all("/proc/meminfo", meminfo, sizeof(meminfo)) < 0) {
        meminfo[0] = '\0';
    }
    if (read_file_all("/proc/mounts", mounts, sizeof(mounts)) < 0) {
        mounts[0] = '\0';
    }
    if (read_file_all("/proc/version", version, sizeof(version)) < 0) {
        snprintf(version, sizeof(version), "FipSOs");
    } else {
        char *nl = strchr(version, '\n');
        if (nl) *nl = '\0';
    }

    int live_ro = json_bool(sec, "\"live_ro\"", 1);
    int wx_strict = json_bool(sec, "\"wx_strict\"", 1);
    char fw_def[16];
    json_str(sec, "\"fw_default\"", fw_def, sizeof(fw_def), "ALLOW");

    long long seq = json_u64(sec, "\"seq\"", 0);
    long long c_sec = json_u64(sec, "\"SECCOMP\"", 0);
    long long c_sig = json_u64(sec, "\"SIGRETURN_ABI\"", 0);
    long long c_iso = json_u64(sec, "\"ISOLATION\"", 0);
    long long c_mem = json_u64(sec, "\"MEMORY_ABI\"", 0);
    long long c_fw  = json_u64(sec, "\"FIREWALL\"", 0);

    long long fw_rules = json_u64(sec, "\"rules\"", 0);
    long long fw_drops = json_u64(sec, "\"drops\"", 0);
    long long fw_bans  = json_u64(sec, "\"auto_bans\"", 0);
    long long fw_act   = json_u64(sec, "\"active_bans\"", 0);
    long long fw_rdrop = json_u64(sec, "\"rate_drops\"", 0);

    long long sc_inst  = json_u64(sec, "\"installs\"", 0);
    long long sc_tsync = json_u64(sec, "\"tsync\"", 0);
    long long sc_traps = json_u64(sec, "\"traps\"", 0);
    long long sc_errno = json_u64(sec, "\"errnos\"", 0);
    long long sc_kills = json_u64(sec, "\"kills\"", 0);
    long long sc_rej   = json_u64(sec, "\"verifier_rejects\"", 0);

    const char *crash_sec = strstr(sec, "\"crashes\"");
    long long crash_total = crash_sec ? json_u64(crash_sec, "\"total\"", 0) : 0;

    long long mem_tot = proc_kv_u64(meminfo, "MemTotal:", 0);
    long long mem_free = proc_kv_u64(meminfo, "MemFree:", 0);
    long long used_fr = (mem_tot >= mem_free) ? (mem_tot - mem_free) / 4 : 0;
    long long quar_fr = proc_kv_u64(meminfo, "QuarantinedFr:", 0);
    long long tlb_to  = proc_kv_u64(meminfo, "TlbTimeouts:", 0);
    long long tlb_sh  = proc_kv_u64(meminfo, "TlbShootdowns:", 0);

    printf("======================================================================\n");
    printf("  FipSOs Blue Team Security Audit (/bin/fips_sec_audit)\n");
    printf("  Kernel: %s\n", version);
    printf("======================================================================\n");
    printf("  Live RO Policy : %s | W^X Enforcement : %s\n",
           live_ro ? "ACTIVE (RO internal disks)" : "RW_INTERNAL",
           wx_strict ? "STRICT (R^W^X)" : "DISABLED");
    printf("  Firewall       : default=%s rules=%lld drops=%lld auto_bans=%lld active_bans=%lld rate_drops=%lld\n",
           fw_def, fw_rules, fw_drops, fw_bans, fw_act, fw_rdrop);
    printf("  Seccomp-BPF    : installs=%lld tsync=%lld traps=%lld errnos=%lld kills=%lld rejects=%lld\n",
           sc_inst, sc_tsync, sc_traps, sc_errno, sc_kills, sc_rej);
    printf("  Audit Counters : seq=%lld | SECCOMP=%lld SIGRETURN=%lld ISOLATION=%lld MEMORY=%lld FIREWALL=%lld\n",
           seq, c_sec, c_sig, c_iso, c_mem, c_fw);
    printf("  Memory / TLB   : UsedFr=%lld FreeKiB=%lld QuarantinedFr=%lld TlbTimeouts=%lld Shootdowns=%lld\n",
           used_fr, mem_free, quar_fr, tlb_to, tlb_sh);
    printf("  User Crashes   : total=%lld (SIGSEGV/SIGBUS/SIGILL/SIGSYS/SIGKILL/SIGFPE/SIGABRT)\n",
           crash_total);
    printf("  ID   TICK     PID    SIG  NAME             CAUSE             CODE\n");
    print_recent_crashes(crashes);
    printf("======================================================================\n");
    return 0;
}
