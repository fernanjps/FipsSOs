#include "fipsos_wm.h"

static uint32_t c_strlen(const char* s) {
    uint32_t n = 0;
    if (!s) return 0;
    while (s[n] != '\0') ++n;
    return n;
}

static int c_streq(const char* a, const char* b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (*a++ != *b++) return 0;
    }
    return *a == *b;
}

static void paint_pattern(FipsWindow* win, uint32_t accent) {
    uint32_t stride = 0;
    uint32_t* fb = fips_win_framebuffer(win, &stride);
    if (!fb) return;
    for (uint16_t y = 0; y < win->height; ++y) {
        uint32_t* row = fb + (uint32_t)y * stride;
        for (uint16_t x = 0; x < win->width; ++x) {
            if (x < 6 || y < 6 || x >= win->width - 6 || y >= win->height - 6) {
                row[x] = accent;
            } else {
                uint32_t r = (uint32_t)((x * 180U) / win->width) + 20U;
                uint32_t g = (uint32_t)((y * 140U) / win->height) + 24U;
                uint32_t b = 64U + (((uint32_t)x ^ (uint32_t)y) & 63U);
                row[x] = (r << 16) | (g << 8) | b;
            }
        }
    }
}

int c_demo_main(int argc, char** argv) {
    const int64_t pid = fips_get_pid();
    const char* mode = (argc > 1) ? argv[1] : "";

    FipsWindow* win = fips_win_create(240U, 160U, "Demo C11 (libfipsos)", 0x34D399U);
    if (!win) {
        fips_log_str("[fips_c_demo.elf] Error conectando con servidor IPC\n");
        return 1;
    }
    paint_pattern(win, 0x34D399U);
    fips_win_commit(win, 0, 0, win->width, win->height);

    fips_log_str("[fips_c_demo.elf] PID=");
    fips_log_i64(pid);
    fips_log_str(" C11 pure client ready\n");

    if (c_streq(mode, "--clip-set")) {
        const char* txt = (argc > 2) ? argv[2] : "FIPSOS_V76_IPC_CLIP_OK";
        const int rc = fips_clipboard_set(win, txt, c_strlen(txt));
        fips_sleep_ms(40);
        fips_win_destroy(win);
        if (rc == 0) {
            fips_log_str("[fips_c_demo.elf] C_CLIP_SET_OK\n");
            return 0;
        }
        return 2;
    }

    if (c_streq(mode, "--clip-get")) {
        char buf[512];
        const int n = fips_clipboard_get(win, buf, sizeof(buf));
        fips_win_destroy(win);
        if (n >= 0) {
            fips_log_str("[fips_c_demo.elf] C_CLIP_GET=");
            fips_log_str(buf);
            fips_log_str("\n");
            return 0;
        }
        return 3;
    }

    if (c_streq(mode, "--resize-stress")) {
        const uint16_t dims[3][2] = {{420U, 260U}, {320U, 200U}, {500U, 300U}};
        for (int i = 0; i < 3; ++i) {
            if (fips_win_resize(win, dims[i][0], dims[i][1]) != 0) {
                fips_win_destroy(win);
                fips_log_str("[fips_c_demo.elf] C_RESIZE_FAIL\n");
                return 4;
            }
            paint_pattern(win, 0xF59E0BU + (uint32_t)i * 0x112233U);
            fips_win_commit(win, 0, 0, win->width, win->height);
            fips_sleep_ms(30);
        }
        fips_win_destroy(win);
        fips_log_str("[fips_c_demo.elf] C_RESIZE_STRESS_OK\n");
        return 0;
    }

    if (c_streq(mode, "--resize-loop")) {
        fips_log_str("[fips_c_demo.elf] C_RESIZE_LOOP_ACTIVE\n");
        int toggle = 0;
        for (int step = 0; step < 400; ++step) {
            const uint16_t nw = toggle ? 260U : 440U;
            const uint16_t nh = toggle ? 180U : 280U;
            toggle = !toggle;
            if (fips_win_resize(win, nw, nh) != 0) break;
            paint_pattern(win, toggle ? 0x38BDF8U : 0xA855F7U);
            if (fips_win_commit(win, 0, 0, win->width, win->height) < 0) break;
            FipsEvent ev;
            while (fips_win_poll_event(win, &ev) > 0) {
                if (ev.kind == FIPS_EV_CLOSE_REQ) {
                    fips_win_destroy(win);
                    return 0;
                }
            }
            fips_sleep_ms(20);
        }
        fips_win_destroy(win);
        return 0;
    }

    int running = 1;
    while (running) {
        FipsEvent ev;
        while (1) {
            const int rc = fips_win_poll_event(win, &ev);
            if (rc < 0) { running = 0; break; }
            if (rc == 0) break;
            if (ev.kind == FIPS_EV_CLOSE_REQ ||
                (ev.kind == FIPS_EV_KEY_DOWN && (ev.code == 0x1BU || ev.code == 'q'))) {
                running = 0;
                break;
            }
            if (ev.kind == FIPS_EV_CONFIGURE) {
                if (fips_win_resize(win, (uint16_t)ev.x, (uint16_t)ev.y) == 0) {
                    paint_pattern(win, 0x34D399U);
                    fips_win_commit(win, 0, 0, win->width, win->height);
                }
            }
        }
        fips_sleep_ms(16);
    }
    fips_win_destroy(win);
    return 0;
}

__attribute__((naked, section(".text._start"))) void _start(void) {
    __asm__ volatile(
        "movq (%%rsp), %%rdi\n\t"
        "leaq 8(%%rsp), %%rsi\n\t"
        "andq $-16, %%rsp\n\t"
        "call c_demo_main\n\t"
        "movl %%eax, %%edi\n\t"
        "movl $60, %%eax\n\t"
        "syscall\n\t"
        ::: "memory"
    );
}
