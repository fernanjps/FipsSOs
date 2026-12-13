// Run only the portable file helpers of the guest probe on the host.
#define main guest_probe_main
#include "c_std_userland/v97_hardening_probe.c"
#undef main
#include <assert.h>
#include <stddef.h>

const char *c_lookup_exception_mnemonic(uint64_t);
const char *c_lookup_exception_name(uint64_t);
int32_t c_lookup_posix_signal(uint64_t);
size_t c_format_panic_diagnostic(char *, size_t, uint64_t, uint64_t, uint64_t,
                                uint64_t, uint64_t, uint64_t, uint64_t);

static void test_vectors(void) {
    static const char *const names[32] = {
        "#DE", "#DB", "NMI", "#BP", "#OF", "#BR", "#UD", "#NM",
        "#DF", "#CSO", "#TS", "#NP", "#SS", "#GP", "#PF", "#RES",
        "#MF", "#AC", "#MC", "#XM", "#VE", "#CP", "#RES22", "#RES23",
        "#RES24", "#RES25", "#RES26", "#RES27", "#HV", "#VC", "#SX", "#RES31"
    };
    static const int signals[32] = {
        -8, -5, -11, -5, -11, -11, -4, -8, -11, -11, -11, -7, -11, -11, -11, -11,
        -8, -7, -11, -8, -11, -11, -11, -11, -11, -11, -11, -11, -11, -11, -11, -11
    };
    char buf[513];
    for (unsigned v = 0; v < 32; ++v) {
        assert(!strcmp(c_lookup_exception_mnemonic(v), names[v]));
        assert(c_lookup_posix_signal(v) == signals[v]);
        assert(strcmp(c_lookup_exception_name(v), "Unknown Exception"));
        for (size_t cap = 0; cap <= 512; ++cap) {
            memset(buf, 0x55, sizeof(buf));
            size_t n = c_format_panic_diagnostic(buf, cap, v, 23, UINT64_MAX,
                                                0x400000, 0x23, 0x202, 0x700000);
            assert(buf[cap] == 0x55);
            if (cap < 32) {
                assert(n == 0 && buf[0] == 0x55);
            } else {
                assert(n < cap && buf[n] == 0 && strlen(buf) == n);
            }
        }
        assert(strstr(buf, names[v]) && strstr(buf, c_lookup_exception_name(v)));
        assert(strstr(buf, "RIP=0x400000") && strstr(buf, "CR2=0xffffffffffffffff"));
        assert((strstr(buf, "[INSTRUCTION-FETCH]") != NULL) == (v == 14));
    }
    assert(c_lookup_posix_signal(13) == -11);
    assert(!strcmp(c_lookup_exception_name(13), "General Protection Fault"));
    assert(!strcmp(c_lookup_exception_mnemonic(32), "#UNK"));
    assert(c_lookup_posix_signal(UINT64_MAX) == -11);
    assert(!c_format_panic_diagnostic(NULL, 128, 13, 0, 0, 0, 0, 0, 0));
}

static void test_probe(void) {
    _Static_assert(sizeof(struct VmoSqEntry) == 32 && sizeof(struct VmoCqEntry) == 16, "ring ABI");
    _Static_assert(offsetof(struct VmoRingHeader, sq_head) == 16, "SQ head");
    _Static_assert(offsetof(struct VmoRingHeader, cq_tail) == 28, "CQ tail");
    char in[] = "/tmp/v971-in-XXXXXX", out[] = "/tmp/v971-out-XXXXXX";
    int src = mkstemp(in), dst = mkstemp(out);
    assert(src >= 0 && dst >= 0);
    unsigned char data[8193] = {0x7f, 'E', 'L', 'F'}, copy[sizeof(data) + 1];
    for (size_t i = 4; i < sizeof(data); ++i) data[i] = (unsigned char)i;
    assert(write(src, data, sizeof(data)) == (ssize_t)sizeof(data));
    assert(!close(src) && !ftruncate(dst, 10000));
    assert(!cmd_stage_copy(in, out));
    assert(read(dst, copy, sizeof(copy)) == (ssize_t)sizeof(data));
    assert(!memcmp(data, copy, sizeof(data)));
    char *argv[] = {"probe", "--stat", out, NULL};
    assert(!guest_probe_main(3, argv));
    assert(!close(dst) && !unlink(in) && !unlink(out));
}

// Exercise the real perf client without issuing guest ioctls on the host.
static int opens, calls, closes, failure;
static int ctl_open(const char *path, int flags) {
    assert(!strcmp(path, "/dev/fipsos_ctl") && flags == O_RDONLY);
    opens++;
    if (failure == 1) { errno = EACCES; return -1; }
    return 42;
}
static int ctl_ioctl(int fd, unsigned long req, void *arg) {
    assert(fd == 42 && req == 0xC0105308UL);
    unsigned char zero[120] = {0};
    assert(!memcmp(arg, zero, sizeof(zero)));
    calls++;
    if (failure == 2) { errno = ENOTTY; return -1; }
    return 0;
}
static int ctl_close(int fd) {
    assert(fd == 42);
    closes++;
    errno = EIO;
    return 0;
}
#define main guest_perf_main
#define open ctl_open
#define ioctl ctl_ioctl
#define close ctl_close
#include "c_std_userland/perf_cli.c"
#undef main
#undef open
#undef ioctl
#undef close

int main(void) {
    test_vectors();
    test_probe();
    struct perf_snapshot s;
    memset(&s, 0xaa, sizeof(s));
    assert(!read_perf_snapshot(&s));
    failure = 1;
    assert(read_perf_snapshot(&s) == -1 && errno == EACCES);
    failure = 2;
    assert(read_perf_snapshot(&s) == -1 && errno == ENOTTY);
    assert(opens == 3 && calls == 2 && closes == 2);
    puts("[v971] PASS 32 vectors, #GP -> -11, formatter bounds, probe and perf control FD");
    return 0;
}
