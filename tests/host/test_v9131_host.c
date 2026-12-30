/* Exercise the production webpanel parser and ioctl boundary. */
#include <assert.h>
#include <stddef.h>
#include "c_std_userland/sh/sh_webpanel.c"

static unsigned calls;
static struct WebPanelCtl last;
static int autostart = -1, saves;
int bootcfg_set_webpanel_autostart(int enabled) { autostart = enabled; return 0; }
int bootcfg_save_config(void) { ++saves; return 0; }

int sh_ctl_ioctl(unsigned long op, void *arg) {
    assert(op == FIPSOS_IOCTL_WEBPANEL_CTL);
    struct WebPanelCtl *ctl = arg;
    last = *ctl;
    ++calls;
    assert(ctl->reserved == 0 && ctl->token[127] == 0);
    /* A full reply without NUL must be bounded before printing. */
    memset(ctl->token, 'V', sizeof ctl->token);
    ctl->active = 1;
    return 0;
}

int main(void) {
    _Static_assert(offsetof(struct WebPanelCtl, token) == 24, "web token offset");
    _Static_assert(sizeof(struct WebPanelCtl) == 152, "web control ABI");
    char buf[257];
    char *args[] = {"webpanel", "token", buf, "extra"};
    size_t sizes[] = {0, 11, 12, 127, 128, 256};
    for (size_t i = 0; i < sizeof sizes / sizeof *sizes; ++i) {
        size_t n = sizes[i];
        memset(buf, '~', n);
        buf[n] = 0;
        unsigned before = calls;
        cmd_webpanel(3, args);
        if (n >= 12 && n <= 127) {
            assert(calls == before + 1 && last.op == 4);
            assert(memcmp(buf, last.token, n + 1) == 0);
        } else assert(calls == before);
    }
    buf[12] = 0;
    for (unsigned i = 1; i <= 255; ++i) {
        buf[5] = (char)i;
        assert(valid_token_chars(buf) == (i >= 33 && i <= 126));
    }
    unsigned before = calls;
    cmd_webpanel(3, args);
    cmd_webpanel(4, args);
    args[2] = NULL;
    cmd_webpanel(3, args);
    args[1] = "start";
    char *bad[] = {NULL, "", "-1", "0", "+1", "1x", "65536", "18446744073709551616"};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) {
        args[2] = bad[i];
        cmd_webpanel(3, args);
    }
    assert(calls == before);
    cmd_webpanel(2, args);
    assert(last.op == 1 && last.port == 8080);
    args[2] = "65535";
    cmd_webpanel(3, args);
    assert(last.op == 1 && last.port == UINT16_MAX);
    args[1] = "status";
    cmd_webpanel(2, args);
    assert(last.op == 3);
    args[1] = "stop";
    cmd_webpanel(2, args);
    assert(last.op == 2 && calls == before + 4);
    args[1] = "autostart";
    args[2] = "on";
    cmd_webpanel(3, args);
    assert(autostart == 1);
    args[1] = "save";
    cmd_webpanel(2, args);
    assert(saves == 1);
    puts("[PASS] v9.13.1 webpanel token, port, ioctl layout and control operations");
    return 0;
}
