/*
 * FipSOs v9.12 Bare-Metal HDA/SMP, Bounded IPC & Stateful Firewall Probe
 * (/bin/v912_baremetal_ipc_probe.elf)
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define SYS_FIPS_CAP          501L
#define FIPS_CAP_CREATE_VMO   1L
#define FIPS_CAP_READ_VMO     2L
#define FIPS_CAP_WRITE_VMO    3L
#define FIPS_CAP_DUPLICATE    4L
#define FIPS_CAP_CHAN_CREATE  5L
#define FIPS_CAP_CHAN_SEND    6L
#define FIPS_CAP_CLOSE        8L
#define FIPS_CAP_COUNT        9L

#define RIGHT_READ            (1UL << 0)
#define RIGHT_WRITE           (1UL << 1)
#define RIGHT_TRANSFER        (1UL << 4)
#define RIGHT_DUPLICATE       (1UL << 5)

#define MAX_HANDLES_PER_PROC  1024

#define DSP_IOCTL_GET_STATUS  0xC0105010UL
#define DSP_IOCTL_PLAY_TONE   0xC0105011UL
#define FIPSOS_IOCTL_NET_PING 0xC010530BUL
#define FIPSOS_IOCTL_FW_CTL   0xC010530CUL

#define FW_MAX_RULES          32
#define FW_OP_STATUS          1U
#define FW_OP_SET_POLICY      5U
#define FW_ACT_ALLOW          0U
#define FW_ACT_DENY           1U

struct DspStatus {
    uint32_t present;
    uint32_t sample_rate;
    uint32_t last_lpib;
    uint32_t streams_played;
    uint64_t frames_played;
    uint32_t dac_nid;
    uint32_t pin_nid;
};

struct NetPingIoctl {
    uint8_t ip[4];
    uint16_t seq;
    uint16_t timeout_ms;
    uint32_t received;
    uint32_t ttl;
    uint32_t rtt_us;
};

struct FwCtlReq {
    uint32_t op;
    uint32_t id;
    uint8_t action;
    uint8_t proto;
    uint8_t src_prefix_len;
    uint8_t _pad;
    uint16_t dst_port;
    uint16_t _pad2;
    uint8_t src_ip[4];
    uint32_t _pad3;
    uint64_t data_ptr;
    uint64_t data_len;
};

struct FwRuleInfo {
    uint32_t id;
    uint8_t action;
    uint8_t proto;
    uint8_t src_prefix_len;
    uint8_t _pad;
    uint16_t dst_port;
    uint16_t _pad2;
    uint8_t src_ip[4];
    uint64_t hits;
};

struct FwStatusResp {
    uint32_t default_allow;
    uint32_t rule_count;
    uint64_t rx_allowed;
    uint64_t rx_dropped;
    uint64_t conntrack_hits;
    struct FwRuleInfo rules[FW_MAX_RULES];
};

_Static_assert(sizeof(struct DspStatus) == 32, "DspStatus ABI mismatch");
_Static_assert(sizeof(struct FwCtlReq) == 40, "FwCtlReq ABI mismatch");
_Static_assert(sizeof(struct FwStatusResp) == 800, "FwStatusResp ABI mismatch");

static inline long raw_sc6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
    long ret = syscall(n, a0, a1, a2, a3, a4, a5);
    return ret == -1 ? -errno : ret;
}

static int fail(const char *msg, long code) {
    printf("[v912_probe] FAIL: %s (code=%ld errno=%d)\n", msg, code, errno);
    fflush(stdout);
    return 1;
}

static int parse_quarantined_frames(long *out_val) {
    int fd = open("/proc/meminfo", O_RDONLY);
    if (fd < 0) return -1;
    char buf[2048];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    const char *p = strstr(buf, "QuarantinedFr:");
    if (!p) return -1;
    p += strlen("QuarantinedFr:");
    while (*p == ' ' || *p == '\t') p++;
    char *endp = NULL;
    long v = strtol(p, &endp, 10);
    if (!endp || endp == p) return -1;
    *out_val = v;
    return 0;
}

/* ======================== CHECK 1: HDA PCM + SMP TLB STRESS ======================== */
static int test_1_hda_pcm_and_smp_tlb(void) {
    int dsp_fd = open("/dev/dsp", O_RDWR);
    if (dsp_fd < 0) return fail("open /dev/dsp failed", dsp_fd);

    struct DspStatus st0;
    memset(&st0, 0, sizeof(st0));
    if (ioctl(dsp_fd, DSP_IOCTL_GET_STATUS, &st0) < 0 || !st0.present || st0.sample_rate != 48000U) {
        close(dsp_fd);
        return fail("HDA /dev/dsp not ready", (long)st0.present);
    }

    int aud_fd = open("/dev/audio", O_RDWR);
    if (aud_fd < 0) {
        close(dsp_fd);
        return fail("open /dev/audio failed", aud_fd);
    }

    pid_t child = fork();
    if (child < 0) {
        close(aud_fd);
        close(dsp_fd);
        return fail("fork TLB worker failed", child);
    }
    if (child == 0) {
        close(aud_fd);
        close(dsp_fd);
        for (int iter = 0; iter < 20; iter++) {
            size_t len = 32768;
            uint8_t *p = mmap(NULL, len, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (p == MAP_FAILED) _exit(10);
            for (size_t off = 0; off < len; off += 4096) {
                p[off] = (uint8_t)(iter + (off >> 12));
            }
            pid_t gc = fork();
            if (gc < 0) {
                munmap(p, len);
                _exit(11);
            }
            if (gc == 0) {
                p[0] ^= 0x5AU;
                _exit((p[4096] == (uint8_t)(iter + 1)) ? 0 : 12);
            }
            int gst = 0;
            if (waitpid(gc, &gst, 0) != gc || !WIFEXITED(gst) || WEXITSTATUS(gst) != 0) {
                munmap(p, len);
                _exit(13);
            }
            if (munmap(p, len) != 0) _exit(14);
        }
        _exit(0);
    }

    /* Parent streams real S16LE 48 kHz stereo PCM chunks to /dev/audio while child hammers TLB */
    uint8_t pcm[4096];
    for (size_t i = 0; i < sizeof(pcm) / 4; i++) {
        int16_t s = ((i / 54) & 1) ? 6000 : -6000;
        pcm[i * 4 + 0] = (uint8_t)(s & 0xFF);
        pcm[i * 4 + 1] = (uint8_t)((s >> 8) & 0xFF);
        pcm[i * 4 + 2] = (uint8_t)(s & 0xFF);
        pcm[i * 4 + 3] = (uint8_t)((s >> 8) & 0xFF);
    }

    ssize_t total_written = 0;
    for (int chunk = 0; chunk < 6; chunk++) {
        ssize_t w = write(aud_fd, pcm, sizeof(pcm));
        if (w != (ssize_t)sizeof(pcm)) {
            int cst = 0;
            waitpid(child, &cst, 0);
            close(aud_fd);
            close(dsp_fd);
            return fail("write /dev/audio PCM failed", (long)w);
        }
        total_written += w;
    }

    /* Exercise ioctl play_test_tone (440 Hz, 60 ms) concurrently as well */
    long tone_lpib = ioctl(dsp_fd, DSP_IOCTL_PLAY_TONE, (unsigned long)(440U | (60U << 16)));

    int cst = 0;
    pid_t wr = waitpid(child, &cst, 0);
    struct DspStatus st1;
    memset(&st1, 0, sizeof(st1));
    int st_rc = ioctl(dsp_fd, DSP_IOCTL_GET_STATUS, &st1);
    close(aud_fd);
    close(dsp_fd);

    if (wr != child || !WIFEXITED(cst) || WEXITSTATUS(cst) != 0) {
        return fail("SMP fork/munmap worker failed during HDA playback", (long)cst);
    }
    if (tone_lpib <= 0 || st_rc < 0 || st1.frames_played <= st0.frames_played || st1.last_lpib == 0) {
        return fail("HDA DMA telemetry did not advance", tone_lpib);
    }

    long quarantined = -1;
    if (parse_quarantined_frames(&quarantined) != 0 || quarantined != 0) {
        return fail("QuarantinedFr != 0 after HDA + SMP TLB stress", quarantined);
    }

    printf("[v912_probe] PASS 1/3: HDA /dev/audio (%zd B PCM + tone LPIB=%ld) + SMP TLB fork/munmap OK (QuarantinedFr=%ld, DAC=%u, Pin=%u)\n",
           total_written, tone_lpib, quarantined, st1.dac_nid, st1.pin_nid);
    fflush(stdout);
    return 0;
}

/* ======================== CHECK 2: IPC CYCLES, FORK DUPLICATE & TABLE BOUNDS ======================== */
static int test_2_ipc_cycle_dup_and_bounds(void) {
    long init_cnt = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_COUNT, 0, 0, 0, 0, 0);
    if (init_cnt != 0) return fail("initial cap handle count != 0", init_cnt);

    uint32_t pair[2] = {0, 0};
    long rc = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CHAN_CREATE, (long)pair, 0, 0, 0, 0);
    if (rc != 0 || pair[0] == 0 || pair[1] == 0) {
        return fail("CHAN_CREATE failed", rc);
    }

    /* Self-transfer cycle (ha -> ha) and peer-transfer cycle (hb -> ha) must return -ELOOP (-40) */
    long self_rc = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CHAN_SEND, (long)pair[0], (long)pair[0], -1L, 0, 0);
    long peer_rc = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CHAN_SEND, (long)pair[0], (long)pair[1], -1L, 0, 0);
    uint32_t other[2] = {0};
    rc = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CHAN_CREATE, (long)other, 0, 0, 0, 0);
    if (rc != 0) return fail("second channel", rc);
    rc = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CHAN_SEND, pair[0], other[1], -1L, 0, 0);
    if (rc != 0) return fail("acyclic transfer", rc);
    rc = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CHAN_SEND, other[0], pair[1], -1L, 0, 0);
    if (rc != -ELOOP) return fail("indirect channel cycle", rc);
    (void)raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CLOSE, other[0], 0, 0, 0, 0);
    (void)raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CLOSE, (long)pair[0], 0, 0, 0, 0);
    (void)raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CLOSE, (long)pair[1], 0, 0, 0, 0);
    if (self_rc != -ELOOP) return fail("self-channel transfer did not return -ELOOP", self_rc);
    if (peer_rc != -ELOOP) return fail("peer-channel transfer did not return -ELOOP", peer_rc);

    /* Exercise full words and each possible tail through the real DMA VMO. */
    long dma = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CREATE_VMO, 4096, RIGHT_READ | RIGHT_WRITE, 0, 0, 0);
    if (dma <= 0) return fail("DMA VMO create", dma);
    unsigned char src[48], dst[48];
    for (unsigned i = 0; i < sizeof src; ++i) src[i] = (unsigned char)(17 * i + 3);
    for (long n = 1; n <= 32; ++n) {
        memset(dst, 0xa5, sizeof dst);
        rc = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_WRITE_VMO, dma, (long)(src + 1), n, 0, 0);
        if (rc != n) return fail("DMA VMO write tail", rc);
        rc = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_READ_VMO, dma, (long)(dst + 3), n, 0, 0);
        if (rc != n || memcmp(src + 1, dst + 3, (size_t)n) || dst[2] != 0xa5 || dst[n + 3] != 0xa5)
            return fail("DMA VMO read tail", rc);
    }
    raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CLOSE, dma, 0, 0, 0, 0);

    /* Verify clone_for_fork respects Rights::DUPLICATE */
    const char tag_dup[256] = "V912_DUP_OK";
    const char tag_nodup[256] = "V912_NODUP";
    long h_dup = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CREATE_VMO, 4096,
                         (long)(RIGHT_READ | RIGHT_WRITE | RIGHT_DUPLICATE), (long)tag_dup, 0, 0);
    long h_nodup = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CREATE_VMO, 4096,
                           (long)(RIGHT_READ | RIGHT_WRITE), (long)tag_nodup, 0, 0);
    if (h_dup <= 0 || h_nodup <= 0) {
        if (h_dup > 0) raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CLOSE, h_dup, 0, 0, 0, 0);
        if (h_nodup > 0) raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CLOSE, h_nodup, 0, 0, 0, 0);
        return fail("CREATE_VMO for fork DUPLICATE test failed", h_dup);
    }

    pid_t child = fork();
    if (child < 0) {
        raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CLOSE, h_dup, 0, 0, 0, 0);
        raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CLOSE, h_nodup, 0, 0, 0, 0);
        return fail("fork for DUPLICATE check failed", child);
    }
    if (child == 0) {
        char buf[32];
        memset(buf, 0, sizeof(buf));
        long c_cnt = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_COUNT, 0, 0, 0, 0, 0);
        long r_dup = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_READ_VMO, h_dup, (long)buf, 16, 0, 0);
        long r_nodup = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_READ_VMO, h_nodup, (long)buf, 16, 0, 0);
        raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CLOSE, h_dup, 0, 0, 0, 0);
        if (c_cnt != 1) _exit(21);
        if (r_dup < 11 || memcmp(buf, tag_dup, 11) != 0) _exit(22);
        if (r_nodup != -EBADF) _exit(23);
        _exit(0);
    }
    int cst = 0;
    pid_t wr = waitpid(child, &cst, 0);
    raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CLOSE, h_nodup, 0, 0, 0, 0);
    if (wr != child || !WIFEXITED(cst) || WEXITSTATUS(cst) != 0) {
        raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CLOSE, h_dup, 0, 0, 0, 0);
        return fail("fork Rights::DUPLICATE isolation failed", (long)cst);
    }

    /* Verify HandleTable MAX_HANDLES_PER_PROCESS (1024) cap and clean close */
    static uint32_t dups[MAX_HANDLES_PER_PROC];
    int created = 0;
    for (int i = 0; i < MAX_HANDLES_PER_PROC - 1; i++) {
        long dh = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_DUPLICATE, h_dup, (long)RIGHT_READ, 0, 0, 0);
        if (dh <= 0) {
            for (int j = 0; j < created; j++) {
                raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CLOSE, (long)dups[j], 0, 0, 0, 0);
            }
            raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CLOSE, h_dup, 0, 0, 0, 0);
            return fail("duplicate before 1024 cap failed", dh);
        }
        dups[created++] = (uint32_t)dh;
    }

    long full_cnt = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_COUNT, 0, 0, 0, 0, 0);
    long over_rc = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_DUPLICATE, h_dup, (long)RIGHT_READ, 0, 0, 0);

    for (int j = 0; j < created; j++) {
        raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CLOSE, (long)dups[j], 0, 0, 0, 0);
    }
    raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CLOSE, h_dup, 0, 0, 0, 0);
    long end_cnt = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_COUNT, 0, 0, 0, 0, 0);

    if (full_cnt != MAX_HANDLES_PER_PROC) return fail("HandleTable count != 1024", full_cnt);
    if (over_rc != -EMFILE) return fail("1025th handle did not return -EMFILE", over_rc);
    if (end_cnt != 0) return fail("HandleTable count != 0 after cleanup", end_cnt);

    printf("[v912_probe] PASS 2/3: Channel self/peer cycle=-ELOOP, fork Rights::DUPLICATE enforced, HandleTable cap=1024 (-EMFILE), clean=%ld\n",
           end_cnt);
    fflush(stdout);
    return 0;
}

/* ======================== CHECK 3: FIREWALL DEFAULT_DENY + CONNTRACK ======================== */
static int fw_query(int ctl_fd, struct FwStatusResp *resp) {
    struct FwCtlReq req;
    memset(&req, 0, sizeof(req));
    memset(resp, 0, sizeof(*resp));
    req.op = FW_OP_STATUS;
    req.data_ptr = (uint64_t)(uintptr_t)resp;
    req.data_len = (uint64_t)sizeof(*resp);
    return ioctl(ctl_fd, FIPSOS_IOCTL_FW_CTL, &req);
}

static int fw_set_policy(int ctl_fd, uint8_t action) {
    struct FwCtlReq req;
    memset(&req, 0, sizeof(req));
    req.op = FW_OP_SET_POLICY;
    req.action = action;
    return ioctl(ctl_fd, FIPSOS_IOCTL_FW_CTL, &req);
}

static int test_3_firewall_default_deny_conntrack(void) {
    int ctl_fd = open("/dev/fipsos_ctl", O_RDWR);
    if (ctl_fd < 0) return fail("open /dev/fipsos_ctl failed", ctl_fd);

    struct FwStatusResp st_before;
    if (fw_query(ctl_fd, &st_before) < 0 || st_before.default_allow != 1U) {
        close(ctl_fd);
        return fail("initial firewall status not default_allow=1", (long)st_before.default_allow);
    }

    int err = 0;
    if (fw_set_policy(ctl_fd, FW_ACT_DENY) < 0) {
        err = fail("fw set policy DENY failed", -1);
        goto restore;
    }

    struct FwStatusResp st_deny;
    if (fw_query(ctl_fd, &st_deny) < 0 || st_deny.default_allow != 0U) {
        err = fail("firewall policy did not switch to default_deny", (long)st_deny.default_allow);
        goto restore;
    }

    /* Outbound ICMP to QEMU gateway 10.0.2.2 must succeed via stateful conntrack under default_deny */
    struct NetPingIoctl ping;
    int got_reply = 0;
    for (int attempt = 1; attempt <= 3 && !got_reply; attempt++) {
        memset(&ping, 0, sizeof(ping));
        ping.ip[0] = 10;
        ping.ip[1] = 0;
        ping.ip[2] = 2;
        ping.ip[3] = 2;
        ping.seq = (uint16_t)attempt;
        ping.timeout_ms = 800;
        if (ioctl(ctl_fd, FIPSOS_IOCTL_NET_PING, &ping) >= 0 && ping.received != 0) {
            got_reply = 1;
        }
    }
    if (!got_reply) {
        err = fail("outbound ICMP to 10.0.2.2 blocked under default_deny (conntrack miss)", 0);
        goto restore;
    }

    struct FwStatusResp st_after;
    if (fw_query(ctl_fd, &st_after) < 0 || st_after.conntrack_hits <= st_deny.conntrack_hits) {
        err = fail("conntrack_hits did not increment under default_deny", (long)st_after.conntrack_hits);
        goto restore;
    }

restore:
    if (fw_set_policy(ctl_fd, FW_ACT_ALLOW) < 0 && !err) {
        err = fail("restore firewall policy ALLOW failed", -1);
    }
    struct FwStatusResp st_restored;
    if (!err && (fw_query(ctl_fd, &st_restored) < 0 || st_restored.default_allow != 1U)) {
        err = fail("firewall policy did not restore to default_allow=1", (long)st_restored.default_allow);
    }
    close(ctl_fd);

    if (err != 0) return err;

    printf("[v912_probe] PASS 3/3: Firewall default_deny + outbound conntrack (hits %llu -> %llu, rtt=%u us) + restored default_allow=1\n",
           (unsigned long long)st_deny.conntrack_hits,
           (unsigned long long)st_after.conntrack_hits,
           ping.rtt_us);
    fflush(stdout);
    return 0;
}

int main(void) {
    if (test_1_hda_pcm_and_smp_tlb() != 0) return 1;
    if (test_2_ipc_cycle_dup_and_bounds() != 0) return 1;
    if (test_3_firewall_default_deny_conntrack() != 0) return 1;
    printf("[v912_probe] ALL_PASS\n");
    fflush(stdout);
    return 0;
}
