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

#include "proc_snapshot.h"

/* A newline alone cannot distinguish a complete table from a prefix of rows. */
static int complete_crash_table(const char *buf) {
    const char *header = strchr(buf, '\n');
    const char *count = strstr(buf, " showing=");
    if (!header || !count || count >= header) return 0;
    count += sizeof(" showing=") - 1;
    if (*count < '0' || *count > '9') return 0;
    char *end;
    unsigned long expected = strtoul(count, &end, 10);
    if (end + 1 != header || *end != ')' || expected > 32) return 0;
    const char *row = strchr(header + 1, '\n');
    if (!row || strncmp(header + 1, "ID ", 3)) return 0;
    unsigned long seen = 0;
    while (*++row) {
        if (*row < '0' || *row > '9') return 0;
        row = strchr(row, '\n');
        if (!row) return 0;
        ++seen;
    }
    return seen == expected;
}

static ssize_t read_file_all(const char *path, char *buf, size_t cap) {
    if (!buf || !cap) return -1;
    buf[0] = '\0';
    int fd;
    do { fd = open(path, O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return -1;
    ssize_t len = read_snapshot(fd, buf, cap, !strcmp(path, "/proc/fipsos/security"));
    close(fd);
    if (len > 0 && !strcmp(path, "/proc/fipsos/crashes") && !complete_crash_table(buf)) len = -1;
    if (len < 0) buf[0] = '\0';
    return len;
}

static long long json_u64(const char *json, const char *key, long long def_val) {
    const char *p = strstr(json, key);
    if (!p) return def_val;
    p += strlen(key);
    while (*p == ' ' || *p == ':' || *p == '\t') p++;
    char *end = NULL;
    if (*p < '0' || *p > '9') return def_val;
    errno = 0;
    long long v = strtoll(p, &end, 10);
    return !errno && end != p ? v : def_val;
}

/* Allocation counters are saturating u64. Reject overflow or a field
 * outside this object instead of silently displaying a zero. */
static int allocation_count(const char *obj, const char *key, unsigned long long *out) {
    const char *limit = obj ? strchr(obj, '}') : NULL;
    const char *p = limit ? strstr(obj, key) : NULL;
    if (!p || p >= limit) return 0;
    p += strlen(key);
    while (p < limit && (*p == ' ' || *p == '\t')) ++p;
    if (p >= limit || *p++ != ':') return 0;
    while (p < limit && (*p == ' ' || *p == '\t')) ++p;
    if (p >= limit || *p < '0' || *p > '9') return 0;
    errno = 0;
    char *end;
    unsigned long long value = strtoull(p, &end, 10);
    if (errno || end > limit || (*end != ',' && *end != '}')) return 0;
    *out = value;
    return 1;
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
    if (!cap) return;
    snprintf(out, cap, "%s", def_val);
    const char *p = strstr(json, key);
    if (!p) return;
    p += strlen(key);
    while (*p == ' ' || *p == ':' || *p == '\t') p++;
    if (*p != '"') return;
    p++;
    size_t n = strcspn(p, "\"\\\r\n");
    if (n >= cap || p[n] != '"') return;
    memcpy(out, p, n);
    out[n] = '\0';
}

static long long proc_kv_u64(const char *text, const char *key, long long def_val) {
    const char *p = strstr(text, key);
    if (!p) return def_val;
    p += strlen(key);
    while (*p == ' ' || *p == '\t' || *p == ':') p++;
    char *end = NULL;
    if (*p < '0' || *p > '9') return def_val;
    errno = 0;
    long long v = strtoll(p, &end, 10);
    return !errno && end != p ? v : def_val;
}

typedef struct {
    long long total, free_kib, quarantined, timeouts, shootdowns;
} AuditMemory;

static int parse_memory(const char *text, AuditMemory *m) {
    m->total = proc_kv_u64(text, "MemTotal:", -1);
    m->free_kib = proc_kv_u64(text, "MemFree:", -1);
    m->quarantined = proc_kv_u64(text, "QuarantinedFr:", -1);
    m->timeouts = proc_kv_u64(text, "TlbTimeouts:", -1);
    m->shootdowns = proc_kv_u64(text, "TlbShootdowns:", -1);
    return m->total > 0 && m->free_kib >= 0 && m->free_kib <= m->total
        && m->quarantined >= 0 && m->timeouts >= 0 && m->shootdowns >= 0;
}

static void print_recent_crashes(const char *crashes_txt) {
    if (!*crashes_txt) {
        puts("  (crash table unavailable)");
        return;
    }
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
    static char crashes[8192];
    static char meminfo[4096];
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
        fprintf(stderr, "fips_sec_audit: /proc/meminfo unavailable\n");
        return 1;
    }
    if (read_file_all("/proc/version", version, sizeof(version)) < 0) {
        snprintf(version, sizeof(version), "FipSOs");
    } else {
        char *nl = strchr(version, '\n');
        if (nl) *nl = '\0';
    }

    int live_ro = json_bool(sec, "\"live_ro\"", -1);
    int wx_strict = json_bool(sec, "\"wx_strict\"", -1);
    char fw_def[16];
    json_str(sec, "\"fw_default\"", fw_def, sizeof(fw_def), "UNKNOWN");
    if (live_ro < 0 || wx_strict < 0 || (strcmp(fw_def, "ALLOW") && strcmp(fw_def, "DENY"))) {
        fprintf(stderr, "fips_sec_audit: incomplete policy snapshot\n");
        return 1;
    }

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

    const char *af_sec = strstr(sec, "\"alloc_fail\"");
    unsigned long long af_total, af_va, af_vma, af_shm, af_oom, af_nofile, af_suppressed;
    if (!allocation_count(af_sec, "\"total\"", &af_total)
        || !allocation_count(af_sec, "\"suppressed\"", &af_suppressed)
        || !allocation_count(af_sec, "\"VA_EXHAUSTED\"", &af_va)
        || !allocation_count(af_sec, "\"VMA_LIMIT\"", &af_vma)
        || !allocation_count(af_sec, "\"SHM_TABLE_FULL\"", &af_shm)
        || !allocation_count(af_sec, "\"OOM_RESERVE\"", &af_oom)
        || !allocation_count(af_sec, "\"NOFILE_LIMIT\"", &af_nofile)) {
        fprintf(stderr, "fips_sec_audit: incomplete allocation counters\n");
        return 1;
    }

    AuditMemory memory;
    if (!parse_memory(meminfo, &memory)) {
        fprintf(stderr, "fips_sec_audit: incomplete memory snapshot\n");
        return 1;
    }
    long long used_fr = (memory.total - memory.free_kib) / 4;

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
           used_fr, memory.free_kib, memory.quarantined, memory.timeouts, memory.shootdowns);
    printf("  Alloc Failures : total=%llu (VA=%llu VMA=%llu SHM_TBL=%llu OOM=%llu NOFILE=%llu) suppressed=%llu\n",
           af_total, af_va, af_vma, af_shm, af_oom, af_nofile, af_suppressed);
    printf("  User Crashes   : total=%lld (SIGSEGV/SIGBUS/SIGILL/SIGSYS/SIGKILL/SIGFPE/SIGABRT)\n",
           crash_total);
    printf("  ID   TICK     PID    SIG  NAME             CAUSE             CODE\n");
    print_recent_crashes(crashes);
    printf("======================================================================\n");
    return 0;
}
