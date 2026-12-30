/*
 * FipSOs v10.1 Real Wayland Client Probe (/bin/v101_wayland_client_probe.elf)
 * Speaks official wayland-1 binary wire protocol over /run/user/0/wayland-0:
 *   - Discovers globals, verifies wl_shm.format + wl_output.mode + wl_keyboard.keymap (XKB via SCM_RIGHTS)
 *   - Creates memfd + wl_shm_pool (with resize) + 320x200 XRGB8888 wl_buffer
 *   - Negotiates xdg_wm_base -> xdg_surface -> xdg_toplevel (ack_configure)
 *   - Draws vivid frame + commits + verifies wl_callback::done & wl_buffer::release
 *   - Modes: default (interactive click + key), --smoke, --hold-kill, --bad-wire
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include "v1011_wayland_checks.h"

#ifndef SYS_memfd_create
#define SYS_memfd_create 319
#endif
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif
#ifndef MSG_CMSG_CLOEXEC
#define MSG_CMSG_CLOEXEC 0x40000000
#endif

enum {
    ID_DISPLAY     = 1,
    ID_REGISTRY    = 2,
    ID_SYNC_INIT   = 3,
    ID_COMPOSITOR  = 4,
    ID_SHM         = 5,
    ID_XDG_BASE    = 6,
    ID_SEAT        = 7,
    ID_OUTPUT      = 8,
    ID_SUBCOMP     = 9,
    ID_DDM         = 10,
    ID_SYNC_BIND   = 11,
    ID_POINTER     = 12,
    ID_KEYBOARD    = 13,
    ID_SYNC_SEAT   = 14,
    ID_SURFACE     = 15,
    ID_XDG_SURF    = 16,
    ID_XDG_TOP     = 17,
    ID_SHM_POOL    = 18,
    ID_BUFFER      = 19,
    ID_FRAME_CB1   = 20,
    ID_FRAME_CB2   = 21,
    ID_SYNC_FINAL  = 22
};

typedef struct {
    int      fd;
    uint8_t  rx[8192];
    uint32_t rx_len;
    int      rx_fds[16];
    uint32_t rx_fd_cnt;

    uint32_t g_comp, g_shm, g_xdg, g_seat, g_out, g_sub, g_ddm;
    int      seen_argb, seen_xrgb;
    int      out_w, out_h, out_done;
    uint32_t seat_caps;
    int      got_keymap, got_repeat, got_mods;
    uint32_t cfg_serial;
    int      got_cfg, got_done1, got_done2, got_release, got_close;
    int      got_btn, got_key;
    uint32_t last_btn, last_key;
    int      got_error;
    uint32_t last_err_code;
    int      sync_hit[32];
    uint32_t focus, px, py, right, selected, configured, popup_serial, done;
} WlProbe;

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint32_t pad4(uint32_t n) { return (n + 3U) & ~3U; }

static int wl_send_raw(int fd, const void *buf, size_t len, int attach_fd) {
    struct iovec iov = { .iov_base = (void *)buf, .iov_len = len };
    union { char b[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } ctrl;
    memset(&ctrl, 0, sizeof(ctrl));
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    if (attach_fd >= 0) {
        mh.msg_control = ctrl.b;
        mh.msg_controllen = sizeof(ctrl.b);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type  = SCM_RIGHTS;
        cm->cmsg_len   = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cm), &attach_fd, sizeof(int));
    }
    return sendmsg(fd, &mh, MSG_NOSIGNAL) == (ssize_t)len ? 0 : -1;
}

static int wl_send_msg(int fd, uint32_t obj, uint16_t op, const uint32_t *words, uint32_t nwords, int attach_fd) {
    uint8_t pkt[256];
    uint32_t sz = 8U + nwords * 4U;
    if (sz > sizeof(pkt)) return -1;
    put32(pkt, obj);
    put32(pkt + 4, (sz << 16) | op);
    for (uint32_t i = 0; i < nwords; ++i) put32(pkt + 8 + i * 4, words[i]);
    return wl_send_raw(fd, pkt, sz, attach_fd);
}

static int wl_send_bind(int fd, uint32_t name, const char *iface, uint32_t ver, uint32_t new_id) {
    uint8_t pkt[128];
    uint32_t slen = (uint32_t)strlen(iface) + 1U;
    uint32_t sp = pad4(slen);
    uint32_t sz = 8U + 4U + 4U + sp + 4U + 4U;
    memset(pkt, 0, sz);
    put32(pkt, ID_REGISTRY);
    put32(pkt + 4, (sz << 16) | 0U);
    put32(pkt + 8, name);
    put32(pkt + 12, slen);
    memcpy(pkt + 16, iface, slen);
    put32(pkt + 16 + sp, ver);
    put32(pkt + 20 + sp, new_id);
    return wl_send_raw(fd, pkt, sz, -1);
}

static int wl_send_str_req(int fd, uint32_t obj, uint16_t op, const char *s) {
    uint8_t pkt[128];
    uint32_t slen = (uint32_t)strlen(s) + 1U;
    uint32_t sp = pad4(slen);
    uint32_t sz = 8U + 4U + sp;
    if (sz > sizeof(pkt)) return -1;
    memset(pkt, 0, sz);
    put32(pkt, obj);
    put32(pkt + 4, (sz << 16) | op);
    put32(pkt + 8, slen);
    memcpy(pkt + 12, s, slen);
    return wl_send_raw(fd, pkt, sz, -1);
}

static int pop_fd(WlProbe *p) {
    if (p->rx_fd_cnt == 0U) return -1;
    int fd = p->rx_fds[0];
    for (uint32_t i = 1; i < p->rx_fd_cnt; ++i) p->rx_fds[i - 1] = p->rx_fds[i];
    p->rx_fd_cnt -= 1U;
    return fd;
}

static int wl_pump(WlProbe *, int);
static int wl_roundtrip(WlProbe *, uint32_t);
#include "v108_wayland_popup.h"

static void handle_event(WlProbe *p, uint32_t id, uint16_t op, const uint8_t *pay, uint32_t plen) {
    if (id == ID_POINTER || id >= MENU) popup_event(p, id, op, pay, plen);
    if (id == ID_DISPLAY && op == 0U && plen >= 8U) {
        p->got_error = 1;
        p->last_err_code = get32(pay + 4);
    } else if (id == ID_REGISTRY && op == 0U && plen >= 16U) {
        uint32_t name = get32(pay);
        uint32_t slen = get32(pay + 4);
        if (slen > 0U && 8U + pad4(slen) + 4U <= plen) {
            const char *iface = (const char *)(pay + 8);
            if (!strcmp(iface, "wl_compositor")) p->g_comp = name;
            else if (!strcmp(iface, "wl_shm")) p->g_shm = name;
            else if (!strcmp(iface, "xdg_wm_base")) p->g_xdg = name;
            else if (!strcmp(iface, "wl_seat")) p->g_seat = name;
            else if (!strcmp(iface, "wl_output")) p->g_out = name;
            else if (!strcmp(iface, "wl_subcompositor")) p->g_sub = name;
            else if (!strcmp(iface, "wl_data_device_manager")) p->g_ddm = name;
        }
    } else if (id == ID_SHM && op == 0U && plen >= 4U) {
        uint32_t fmt = get32(pay);
        if (fmt == 0U) p->seen_argb = 1;
        if (fmt == 1U) p->seen_xrgb = 1;
    } else if (id == ID_OUTPUT) {
        if (op == 1U && plen >= 16U) {
            p->out_w = (int)get32(pay + 4);
            p->out_h = (int)get32(pay + 8);
        } else if (op == 2U) {
            p->out_done = 1;
        }
    } else if (id == ID_SEAT && op == 0U && plen >= 4U) {
        p->seat_caps = get32(pay);
    } else if (id == ID_KEYBOARD) {
        if (op == 0U && plen >= 8U) {
            uint32_t fmt = get32(pay);
            uint32_t ksz = get32(pay + 4);
            int kfd = pop_fd(p);
            if (fmt == 1U && kfd >= 0 && ksz >= 64U && ksz <= 65536U) {
                char *km = mmap(NULL, ksz, PROT_READ, MAP_PRIVATE, kfd, 0);
                if (km != MAP_FAILED) {
                    if (km[ksz - 1U] == '\0' && strstr(km, "xkb_keymap") && strstr(km, "xkb_symbols")) {
                        p->got_keymap = 1;
                    }
                    munmap(km, ksz);
                }
                close(kfd);
            } else if (kfd >= 0) {
                close(kfd);
            }
        } else if (op == 3U && plen >= 16U) {
            uint32_t key = get32(pay + 8);
            uint32_t state = get32(pay + 12);
            if (state == 1U) { p->got_key = 1; p->last_key = key; }
        } else if (op == 4U) {
            p->got_mods = 1;
        } else if (op == 5U) {
            p->got_repeat = 1;
        }
    } else if (id == ID_POINTER && op == 3U && plen >= 16U) {
        uint32_t btn = get32(pay + 8);
        uint32_t state = get32(pay + 12);
        if (state == 1U) { p->got_btn = 1; p->last_btn = btn; }
    } else if (id == ID_XDG_BASE && op == 0U && plen >= 4U) {
        uint32_t ser = get32(pay);
        (void)wl_send_msg(p->fd, ID_XDG_BASE, 3U, &ser, 1U, -1); /* pong */
    } else if (id == ID_XDG_SURF && op == 0U && plen >= 4U) {
        p->cfg_serial = get32(pay);
        p->got_cfg = 1;
    } else if (id == ID_XDG_TOP && op == 1U) {
        p->got_close = 1;
    } else if (id == ID_BUFFER && op == 0U) {
        p->got_release = 1;
    } else if (id < 32U && op == 0U) {
        p->sync_hit[id] = 1;
        if (id == ID_FRAME_CB1) p->got_done1 = 1;
        if (id == ID_FRAME_CB2) p->got_done2 = 1;
    }
}

static int wl_pump(WlProbe *p, int timeout_ms) {
    struct pollfd pfd = { .fd = p->fd, .events = POLLIN };
    int pr = poll(&pfd, 1, timeout_ms);
    if (pr <= 0) return pr;

    struct iovec iov = { .iov_base = p->rx + p->rx_len, .iov_len = sizeof(p->rx) - p->rx_len };
    union { char b[CMSG_SPACE(sizeof(int) * 8)]; struct cmsghdr align; } ctrl;
    memset(&ctrl, 0, sizeof(ctrl));
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = ctrl.b;
    mh.msg_controllen = sizeof(ctrl.b);
    ssize_t n = recvmsg(p->fd, &mh, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
    if (n <= 0) return -1;
    p->rx_len += (uint32_t)n;

    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mh); cm != NULL; cm = CMSG_NXTHDR(&mh, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            size_t cnt = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
            int fds[8];
            if (cnt > 8) cnt = 8;
            memcpy(fds, CMSG_DATA(cm), cnt * sizeof(int));
            for (size_t i = 0; i < cnt; ++i) {
                if (p->rx_fd_cnt < 16U) p->rx_fds[p->rx_fd_cnt++] = fds[i];
                else close(fds[i]);
            }
        }
    }

    uint32_t off = 0U;
    while (p->rx_len - off >= 8U) {
        uint32_t id = get32(p->rx + off);
        uint32_t w1 = get32(p->rx + off + 4);
        uint16_t op = (uint16_t)(w1 & 0xFFFFU);
        uint16_t sz = (uint16_t)(w1 >> 16);
        if (sz < 8U || p->rx_len - off < sz) break;
        handle_event(p, id, op, p->rx + off + 8, (uint32_t)(sz - 8U));
        off += sz;
    }
    if (off > 0U) {
        memmove(p->rx, p->rx + off, p->rx_len - off);
        p->rx_len -= off;
    }
    return 1;
}

static int wl_roundtrip(WlProbe *p, uint32_t sync_id) {
    p->sync_hit[sync_id] = 0;
    if (wl_send_msg(p->fd, ID_DISPLAY, 0U, &sync_id, 1U, -1) != 0) return -1;
    for (int i = 0; i < 60 && !p->sync_hit[sync_id]; ++i) {
        if (wl_pump(p, 100) < 0) return -1;
    }
    return p->sync_hit[sync_id] ? 0 : -1;
}

static int connect_wayland(char *sock_path, size_t cap) {
    const char *rt = getenv("XDG_RUNTIME_DIR");
    const char *disp = getenv("WAYLAND_DISPLAY");
    if (!rt || !*rt) rt = "/run/user/0";
    if (!disp || !*disp) disp = "wayland-0";
    snprintf(sock_path, cap, "%s/%s", rt, disp);

    struct stat st;
    if (stat(sock_path, &st) != 0 || !S_ISSOCK(st.st_mode)) {
        fprintf(stderr, "[v101_wl] FAIL stat(%s) not S_IFSOCK (mode=0%o errno=%d)\n",
                sock_path, (unsigned)st.st_mode, errno);
        return -1;
    }
    int found_in_dir = 0;
    DIR *d = opendir(rt);
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_type == DT_SOCK && !strcmp(de->d_name, disp)) { found_in_dir = 1; break; }
        }
        closedir(d);
    }
    if (!found_in_dir) {
        fprintf(stderr, "[v101_wl] FAIL socket %s not listed in %s\n", disp, rt);
        return -1;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&addr, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(addr.sun_path) + 1)) != 0) {
        fprintf(stderr, "[v101_wl] FAIL connect(%s) errno=%d\n", sock_path, errno);
        close(fd);
        return -1;
    }
    struct stat fst;
    if (fstat(fd, &fst) != 0 || !S_ISSOCK(fst.st_mode)) {
        fprintf(stderr, "[v101_wl] FAIL fstat(sock) not S_IFSOCK (mode=0%o)\n", (unsigned)fst.st_mode);
        close(fd);
        return -1;
    }
    return fd;
}

static void paint_frame(uint32_t *px, int w, int h, int phase2) {
    uint32_t bar_col = phase2 ? 0x00FFD700U : 0x0000E5FFU;
    uint32_t blk_a   = phase2 ? 0x0000FF66U : 0x00FF00AAU;
    uint32_t blk_b   = 0x001E293BU;
    for (int y = 0; y < h; ++y) {
        for (int x = 0; x < w; ++x) {
            uint32_t c = blk_b;
            if (y < 36) c = bar_col;
            else if (x >= 20 && x < 150 && y >= 52 && y < 176) c = blk_a;
            else if (x >= 170 && x < 300 && y >= 52 && y < 176) c = 0x0000E5FFU;
            px[y * w + x] = c;
        }
    }
}

static int run_bad_wire_checks(void) {
    /* 1. Malformed header size < 8, 2. unaligned size, 3. missing SCM_RIGHTS fd */
    for (int tc = 0; tc < 3; ++tc) {
        WlProbe p;
        memset(&p, 0, sizeof(p));
        char path_buf[128];
        p.fd = connect_wayland(path_buf, sizeof(path_buf));
        if (p.fd < 0) return 1;
        if (tc == 0) {
            uint8_t bad[8];
            put32(bad, 1U);
            put32(bad + 4, (4U << 16) | 0U);
            (void)wl_send_raw(p.fd, bad, sizeof(bad), -1);
        } else if (tc == 1) {
            uint8_t bad[12];
            memset(bad, 0, sizeof(bad));
            put32(bad, 1U);
            put32(bad + 4, (10U << 16) | 0U);
            (void)wl_send_raw(p.fd, bad, sizeof(bad), -1);
        } else {
            uint32_t reg = ID_REGISTRY;
            (void)wl_send_msg(p.fd, ID_DISPLAY, 1U, &reg, 1U, -1);
            (void)wl_roundtrip(&p, ID_SYNC_INIT);
            (void)wl_send_bind(p.fd, p.g_shm, "wl_shm", 1U, ID_SHM);
            uint32_t args[2] = { ID_SHM_POOL, 4096U };
            /* Send wl_shm.create_pool WITHOUT SCM_RIGHTS fd */
            (void)wl_send_msg(p.fd, ID_SHM, 0U, args, 2U, -1);
        }
        int eof = 0;
        for (int i = 0; i < 40; ++i) {
            int r = wl_pump(&p, 50);
            if (r < 0) { eof = 1; break; }
        }
        close(p.fd);
        if (!p.got_error || !eof) {
            fprintf(stderr, "[v101_wl] FAIL bad-wire case %d (err=%d eof=%d path=%s)\n", tc, p.got_error, eof, path_buf);
            return 1;
        }
    }
    puts("[v101_wl] BAD_WIRE_OK");
    fflush(stdout);
    return 0;
}

int main(int argc, char **argv) {
    int mode_smoke = 0, mode_hold_kill = 0, mode_bad_wire = 0;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--no-gui")) return check_no_gui();
        if (!strcmp(argv[i], "--smoke")) mode_smoke = 1;
        else if (!strcmp(argv[i], "--hold-kill")) mode_hold_kill = 1;
        else if (!strcmp(argv[i], "--bad-wire")) mode_bad_wire = 1;
    }

    char sock_path[128];
    if (mode_bad_wire) return run_bad_wire_checks();

    WlProbe p;
    memset(&p, 0, sizeof(p));
    p.fd = connect_wayland(sock_path, sizeof(sock_path));
    if (p.fd < 0) return 1;
    if (check_socket(p.fd, sock_path, mode_smoke && getenv("WAYLAND_DISPLAY"))) return 1;

    uint32_t reg_id = ID_REGISTRY;
    if (wl_send_msg(p.fd, ID_DISPLAY, 1U, &reg_id, 1U, -1) != 0 || wl_roundtrip(&p, ID_SYNC_INIT) != 0) {
        fprintf(stderr, "[v101_wl] FAIL registry roundtrip\n");
        close(p.fd);
        return 1;
    }
    if (!p.g_comp || !p.g_shm || !p.g_xdg || !p.g_seat || !p.g_out || !p.g_sub || !p.g_ddm) {
        fprintf(stderr, "[v101_wl] FAIL missing globals\n");
        close(p.fd);
        return 1;
    }

    (void)wl_send_bind(p.fd, p.g_comp, "wl_compositor", 4U, ID_COMPOSITOR);
    (void)wl_send_bind(p.fd, p.g_shm,  "wl_shm", 1U, ID_SHM);
    (void)wl_send_bind(p.fd, p.g_xdg,  "xdg_wm_base", 3U, ID_XDG_BASE);
    (void)wl_send_bind(p.fd, p.g_seat, "wl_seat", 5U, ID_SEAT);
    (void)wl_send_bind(p.fd, p.g_out,  "wl_output", 3U, ID_OUTPUT);
    (void)wl_send_bind(p.fd, p.g_sub,  "wl_subcompositor", 1U, ID_SUBCOMP);
    (void)wl_send_bind(p.fd, p.g_ddm,  "wl_data_device_manager", 3U, ID_DDM);
    if (wl_roundtrip(&p, ID_SYNC_BIND) != 0 || !p.seen_argb || !p.seen_xrgb ||
        !p.out_done || p.out_w <= 0 || p.out_h <= 0 || (p.seat_caps & 3U) != 3U) {
        fprintf(stderr, "[v101_wl] FAIL bind invariants (fmt=%d/%d out=%dx%d/%d caps=%u)\n",
                p.seen_argb, p.seen_xrgb, p.out_w, p.out_h, p.out_done, p.seat_caps);
        close(p.fd);
        return 1;
    }

    uint32_t ptr_id = ID_POINTER, kbd_id = ID_KEYBOARD;
    (void)wl_send_msg(p.fd, ID_SEAT, 0U, &ptr_id, 1U, -1);
    (void)wl_send_msg(p.fd, ID_SEAT, 1U, &kbd_id, 1U, -1);
    if (wl_roundtrip(&p, ID_SYNC_SEAT) != 0 || !p.got_keymap || !p.got_repeat || !p.got_mods) {
        fprintf(stderr, "[v101_wl] FAIL seat/keymap (km=%d rep=%d mods=%d)\n",
                p.got_keymap, p.got_repeat, p.got_mods);
        close(p.fd);
        return 1;
    }

    const int W = 320, H = 200;
    const size_t full_sz = (size_t)W * (size_t)H * 4U;
    int mfd = (int)syscall(SYS_memfd_create, "v101-wl-shm", (unsigned long)MFD_CLOEXEC);
    if (mfd < 0 || ftruncate(mfd, 4096) != 0) {
        fprintf(stderr, "[v101_wl] FAIL memfd create/truncate\n");
        close(p.fd);
        return 1;
    }
    uint32_t pool_args[2] = { ID_SHM_POOL, 4096U };
    if (wl_send_msg(p.fd, ID_SHM, 0U, pool_args, 2U, mfd) != 0) {
        close(mfd);
        close(p.fd);
        return 1;
    }
    /* Exercise wl_shm_pool::resize cleanly from 4096 -> full_sz */
    if (ftruncate(mfd, (off_t)full_sz) != 0) { close(mfd); close(p.fd); return 1; }
    uint32_t new_sz_w = (uint32_t)full_sz;
    (void)wl_send_msg(p.fd, ID_SHM_POOL, 2U, &new_sz_w, 1U, -1);

    uint32_t *pixels = mmap(NULL, full_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    if (pixels == MAP_FAILED) { close(mfd); close(p.fd); return 1; }
    paint_frame(pixels, W, H, 0);

    uint32_t buf_args[6] = { ID_BUFFER, 0U, (uint32_t)W, (uint32_t)H, (uint32_t)(W * 4), 1U /* XRGB8888 */ };
    (void)wl_send_msg(p.fd, ID_SHM_POOL, 0U, buf_args, 6U, -1);

    uint32_t surf_id = ID_SURFACE;
    (void)wl_send_msg(p.fd, ID_COMPOSITOR, 0U, &surf_id, 1U, -1);
    uint32_t xsurf_args[2] = { ID_XDG_SURF, ID_SURFACE };
    (void)wl_send_msg(p.fd, ID_XDG_BASE, 2U, xsurf_args, 2U, -1);
    uint32_t xtop_id = ID_XDG_TOP;
    (void)wl_send_msg(p.fd, ID_XDG_SURF, 1U, &xtop_id, 1U, -1);
    (void)wl_send_str_req(p.fd, ID_XDG_TOP, 2U, mode_hold_kill ? "Wayland KillTarget" : "FipSOs Wayland Probe");
    (void)wl_send_str_req(p.fd, ID_XDG_TOP, 3U, "fipsos.v101.probe");

    for (int i = 0; i < 60 && !p.got_cfg; ++i) {
        if (wl_pump(&p, 50) < 0) break;
    }
    if (!p.got_cfg) {
        fprintf(stderr, "[v101_wl] FAIL missing xdg_surface.configure\n");
        munmap(pixels, full_sz);
        close(mfd);
        close(p.fd);
        return 1;
    }
    (void)wl_send_msg(p.fd, ID_XDG_SURF, 4U, &p.cfg_serial, 1U, -1); /* ack_configure */

    uint32_t attach_args[3] = { ID_BUFFER, 0U, 0U };
    uint32_t dmg_args[4] = { 0U, 0U, (uint32_t)W, (uint32_t)H };
    uint32_t cb1 = ID_FRAME_CB1;
    (void)wl_send_msg(p.fd, ID_SURFACE, 1U, attach_args, 3U, -1);
    (void)wl_send_msg(p.fd, ID_SURFACE, 9U, dmg_args, 4U, -1);
    (void)wl_send_msg(p.fd, ID_SURFACE, 3U, &cb1, 1U, -1);
    (void)wl_send_msg(p.fd, ID_SURFACE, 6U, NULL, 0U, -1); /* commit */

    for (int i = 0; i < 80 && !(p.got_done1 && p.got_release); ++i) {
        if (wl_pump(&p, 50) < 0) break;
    }
    if (!p.got_done1 || !p.got_release) {
        fprintf(stderr, "[v101_wl] FAIL frame1 done=%d release=%d\n", p.got_done1, p.got_release);
        munmap(pixels, full_sz);
        close(mfd);
        close(p.fd);
        return 1;
    }

    if (mode_smoke) {
        printf("[v101_wl] SMOKE_OK out=%dx%d xkb=1\n", p.out_w, p.out_h);
        fflush(stdout);
    } else if (mode_hold_kill) {
        printf("[v101_wl] HOLD_KILL_READY pid=%d\n", (int)getpid());
        fflush(stdout);
        for (int i = 0; i < 300; ++i) {
            if (wl_pump(&p, 100) < 0) break;
        }
    } else {
        printf("[v101_wl] READY_FOR_INPUT out=%dx%d xkb=1\n", p.out_w, p.out_h);
        fflush(stdout);
        for (int i = 0; i < 200 && !(p.got_btn && p.got_key); ++i) {
            if (wl_pump(&p, 100) < 0) break;
        }
        if (!p.got_btn || !p.got_key) {
            fprintf(stderr, "[v101_wl] FAIL missing input btn=%d key=%d\n", p.got_btn, p.got_key);
            munmap(pixels, full_sz);
            close(mfd);
            close(p.fd);
            return 1;
        }
        p.got_release = 0;
        paint_frame(pixels, W, H, 1);
        uint32_t cb2 = ID_FRAME_CB2;
        (void)wl_send_msg(p.fd, ID_SURFACE, 1U, attach_args, 3U, -1);
        (void)wl_send_msg(p.fd, ID_SURFACE, 9U, dmg_args, 4U, -1);
        (void)wl_send_msg(p.fd, ID_SURFACE, 3U, &cb2, 1U, -1);
        (void)wl_send_msg(p.fd, ID_SURFACE, 6U, NULL, 0U, -1);
        for (int i = 0; i < 80 && !(p.got_done2 && p.got_release); ++i) {
            if (wl_pump(&p, 50) < 0) break;
        }
        if (!p.got_done2 || !p.got_release) {
            fprintf(stderr, "[v101_wl] FAIL frame2 done=%d release=%d\n", p.got_done2, p.got_release);
            munmap(pixels, full_sz);
            close(mfd);
            close(p.fd);
            return 1;
        }
        printf("[v101_wl] INPUT_VERIFIED btn=0x%x key=%u\n", p.last_btn, p.last_key);
        fflush(stdout);
        if (popup_session(&p, pixels)) return 1;
        for (int i = 0; i < 80 && !p.got_close; ++i) {
            if (wl_pump(&p, 100) < 0) break;
        }
        if (p.got_close) {
            puts("[v101_wl] GOT_CLOSE");
            fflush(stdout);
        }
    }

    (void)wl_send_msg(p.fd, ID_XDG_TOP, 0U, NULL, 0U, -1);
    (void)wl_send_msg(p.fd, ID_XDG_SURF, 0U, NULL, 0U, -1);
    (void)wl_send_msg(p.fd, ID_SURFACE, 0U, NULL, 0U, -1);
    (void)wl_send_msg(p.fd, ID_BUFFER, 0U, NULL, 0U, -1);
    (void)wl_send_msg(p.fd, ID_SHM_POOL, 1U, NULL, 0U, -1);
    (void)wl_roundtrip(&p, ID_SYNC_FINAL);

    munmap(pixels, full_sz);
    close(mfd);
    close(p.fd);
    puts("[v101_wl] CLEAN_EXIT");
    fflush(stdout);
    return 0;
}
