/* Exercise the actual HTTP reader and shell parser with deterministic I/O. */
#include <assert.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>

static const char *input;
static size_t remaining;
static int fail_after, interrupts;
static ssize_t read_fragment(int fd, void *dst, size_t n) {
    assert(fd == 42 && n);
    if (interrupts) { --interrupts; errno = EINTR; return -1; }
    if (fail_after == 0) { errno = EIO; return -1; }
    if (!remaining) return 0;
    --fail_after;
    --remaining;
    *(char *)dst = *input++;
    return 1;
}

static char sent_body[8192];
static size_t sent_len;
static ssize_t send_fragment(int fd, const void *src, size_t n, int flags) {
    assert(fd == 43 && n && flags == MSG_NOSIGNAL && sent_len < sizeof sent_body);
    if (interrupts) { --interrupts; errno = EINTR; return -1; }
    sent_body[sent_len++] = *(const char *)src;
    return 1;
}

#define read read_fragment
#define send send_fragment
#define main httpd_main
#include "c_std_userland/fipsos_httpd.c"
#undef main
#undef read
#undef send
#include "c_std_userland/sh/sh_fw.c"

static unsigned updates;
int sh_ctl_ioctl(unsigned long request, void *arg) {
    const uint32_t *params = arg;
    assert(request == FIPSOS_IOCTL_FIREWALL_CTL && params[0] == FW_OP_SET_RATE);
    assert(params[1] == 32 && params[2] == 360000 && params[3] == 1);
    ++updates;
    return 0;
}

static void test_shell(void) {
    char *args[] = {"fw", "rate", "32", "360000", "1"};
    cmd_fw(5, args);
    for (int i = 2; i < 5; ++i) {
        char *saved = args[i];
        char *bad[] = {"0", "-1", "+1", "", "2x", "18446744073709551616",
                       i == 2 ? "33" : "360001"};
        for (size_t k = 0; k < sizeof bad / sizeof *bad; ++k) {
            args[i] = bad[k];
            cmd_fw(5, args);
        }
        args[i] = saved;
    }
    cmd_fw(4, args);
    assert(updates == 1);
}

static void test_snapshot(void) {
    char data[8193], out[8192];
    const char head[] = "{\"events\":[";
    const char tail[] = "\n  ]\n}\n";
    memset(data, ' ', sizeof data);
    memcpy(data, head, sizeof head - 1);
    memcpy(data + sizeof out - sizeof tail, tail, sizeof tail);
    input = data;
    remaining = sizeof out - 1;
    fail_after = 9000;
    interrupts = 3;
    assert(read_security(42, out, sizeof out) == 8191);
    assert(!memcmp(data, out, sizeof out));
    interrupts = 2;
    send_all(43, out, 8191);
    assert(sent_len == 8191 && !memcmp(sent_body, data, sent_len));
    for (int mode = 0; mode < 4; ++mode) {
        input = data;
        remaining = mode == 0 ? 8192 : 8191;
        fail_after = mode == 1 ? 91 : 9000;
        if (mode == 2) { input = "{\"nested\":{}\n"; remaining = strlen(input); }
        if (mode == 3) data[150] = '\0';
        assert(read_security(42, out, sizeof out) == -1);
    }
}

int main(void) {
    test_shell();
    test_snapshot();
    puts("fw rate and HTTP snapshot checks passed");
    return 0;
}
