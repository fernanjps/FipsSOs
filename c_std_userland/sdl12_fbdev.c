/*
 * Zero-dependency SDL 1.2 fbdev + evdev + /dev/input/mice shim for unmodified
 * Linux binaries (e.g. Alpine netsurf-framebuffer) on FipSOs.
 * Compiled with -shared -fPIC -nostdlib -Werror -> /opt/fipsos/lib/libSDL-1.2.so.0.
 */
#include "sdl12_fbdev.h"

#define O_RDONLY       0
#define O_RDWR         2
#define O_NONBLOCK     0x800
#define PROT_READ      0x1
#define PROT_WRITE     0x2
#define MAP_SHARED     0x1
#define POLLIN         0x0001

#define FBIOGET_VSCREENINFO 0x4600UL
#define FBIOPUT_VSCREENINFO 0x4601UL
#define FBIOGET_FSCREENINFO 0x4602UL
#define FBIOPAN_DISPLAY     0x4606UL
#define KDSETMODE           0x4B3AUL
#define KD_TEXT             0
#define KD_GRAPHICS         1

struct input_event_linux {
    int64_t tv_sec;
    int64_t tv_usec;
    uint16_t type;
    uint16_t code;
    int32_t value;
};

struct pollfd_linux {
    int32_t fd;
    int16_t events;
    int16_t revents;
};

struct timespec_linux {
    int64_t tv_sec;
    int64_t tv_nsec;
};

typedef uint32_t (*SDL_NewTimerCallback)(uint32_t interval, void *param);

static inline int64_t raw_sys3(int64_t n, uint64_t a, uint64_t b, uint64_t c) {
    int64_t ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
    return ret;
}

static inline int64_t raw_sys6(int64_t n, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) {
    register uint64_t r10 __asm__("r10") = d;
    register uint64_t r8 __asm__("r8") = e;
    register uint64_t r9 __asm__("r9") = f;
    int64_t ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}

static void mem_zero(void *dst, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) p[i] = 0;
}

static uint64_t monotonic_ms(void) {
    struct timespec_linux ts;
    if (raw_sys3(228, 1, (uint64_t)&ts, 0) < 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static struct fb_var_screeninfo g_vinfo;
static struct fb_fix_screeninfo g_finfo;
static SDL_PixelFormat g_pixfmt;
static SDL_Surface g_screen;
static void *g_fb_map = NULL;
static size_t g_fb_map_len = 0;
static int g_fb_fd = -1, g_tty_fd = -1, g_kbd_fd = -1, g_mice_fd = -1;
static int g_owns_vt;
static SdlInputState g_input;
static const char *g_err = "";

#define EVQ_CAP 64
static SDL_Event g_evq[EVQ_CAP];
static uint32_t g_ev_head = 0, g_ev_tail = 0;

struct timer_slot {
    int active;
    uint32_t interval_ms;
    uint64_t deadline_ms;
    SDL_NewTimerCallback cb;
    void *param;
};
#define MAX_TIMERS 8
static struct timer_slot g_timers[MAX_TIMERS];

static int push_event(const SDL_Event *ev) {
    uint32_t next = (g_ev_tail + 1U) % EVQ_CAP;
    if (next == g_ev_head) return -1;
    g_evq[g_ev_tail] = *ev;
    g_ev_tail = next;
    return 0;
}

static int pop_event(SDL_Event *ev) {
    if (g_ev_head == g_ev_tail) return 0;
    if (ev) *ev = g_evq[g_ev_head];
    g_ev_head = (g_ev_head + 1U) % EVQ_CAP;
    return 1;
}

static unsigned event_space(void) {
    return (g_ev_head + EVQ_CAP - g_ev_tail - 1) % EVQ_CAP;
}

static void drain_kbd(void) {
    if (g_kbd_fd < 0) return;
    struct input_event_linux events[16];
    size_t count = event_space();
    if (count > sizeof(events) / sizeof(events[0])) count = sizeof(events) / sizeof(events[0]);
    if (!count) return;
    size_t length = count * sizeof(events[0]);
    int64_t n = raw_sys3(0, (uint64_t)g_kbd_fd, (uint64_t)events, length);
    if (n <= 0 || (uint64_t)n > length) return;
    for (size_t i = 0; i < (size_t)n / sizeof(events[0]); i++) {
        SDL_Event ev;
        if (events[i].type == 1 && sdl12_key_event(&g_input, events[i].code, events[i].value, &ev)) {
            (void)push_event(&ev);
        }
    }
}

static void drain_mice(void) {
    if (g_mice_fd < 0 || !g_screen.pixels) return;
    uint8_t packets[48];
    /* Each decoded packet can emit one motion and three button events. */
    size_t length = (event_space() / 4) * 3;
    if (length > sizeof(packets)) length = sizeof(packets);
    if (!length) return;
    int64_t n = raw_sys3(0, (uint64_t)g_mice_fd, (uint64_t)packets, length);
    if (n <= 0 || (uint64_t)n > length) return;
    uint16_t max_x = (uint16_t)(g_screen.w - 1), max_y = (uint16_t)(g_screen.h - 1);
    for (size_t i = 0; i < (size_t)n; i++) {
        SDL_Event ev[4];
        unsigned num = sdl12_mouse_byte(&g_input, packets[i], max_x, max_y, ev);
        for (unsigned j = 0; j < num; j++) (void)push_event(&ev[j]);
    }
}

static void fire_expired_timers(void) {
    uint64_t now = monotonic_ms();
    for (int i = 0; i < MAX_TIMERS; i++) {
        if (!g_timers[i].active || now < g_timers[i].deadline_ms) continue;
        SDL_NewTimerCallback cb = g_timers[i].cb;
        void *param = g_timers[i].param;
        uint32_t interval = g_timers[i].interval_ms;
        g_timers[i].active = 0;
        uint32_t next_ms = cb(interval, param);
        if (next_ms > 0) {
            g_timers[i].active = 1;
            g_timers[i].interval_ms = next_ms;
            g_timers[i].deadline_ms = monotonic_ms() + next_ms;
        }
    }
}

static int next_timer_timeout_ms(void) {
    uint64_t now = monotonic_ms();
    int best = -1;
    for (int i = 0; i < MAX_TIMERS; i++) {
        if (!g_timers[i].active) continue;
        uint64_t remaining = now >= g_timers[i].deadline_ms ? 0 : g_timers[i].deadline_ms - now;
        int rem = remaining > INT32_MAX ? INT32_MAX : (int)remaining;
        if (best < 0 || rem < best) best = rem;
    }
    return best;
}

void SDL_Quit(void);

int SDL_Init(uint32_t flags) {
    (void)flags;
    if (g_fb_fd >= 0) return 0;
    g_err = "";
    mem_zero(&g_vinfo, sizeof(g_vinfo));
    mem_zero(&g_finfo, sizeof(g_finfo));
    mem_zero(g_timers, sizeof(g_timers));
    g_input = (SdlInputState){0};
    g_ev_head = g_ev_tail = 0;

    g_fb_fd = (int)raw_sys3(2, (uint64_t)"/dev/fb0", O_RDWR, 0);
    if (g_fb_fd < 0) {
        g_err = "Failed to open /dev/fb0";
        return -1;
    }
    if (raw_sys3(16, (uint64_t)g_fb_fd, FBIOGET_FSCREENINFO, (uint64_t)&g_finfo) < 0 ||
        raw_sys3(16, (uint64_t)g_fb_fd, FBIOGET_VSCREENINFO, (uint64_t)&g_vinfo) < 0) {
        g_err = "FBIOGET_* failed";
        SDL_Quit();
        return -1;
    }

    g_tty_fd = (int)raw_sys3(2, (uint64_t)"/dev/tty0", O_RDWR | O_NONBLOCK, 0);
    if (g_tty_fd < 0) {
        g_tty_fd = (int)raw_sys3(2, (uint64_t)"/dev/tty", O_RDWR | O_NONBLOCK, 0);
    }
    if (g_tty_fd < 0) {
        g_err = "Failed to open console TTY";
        SDL_Quit();
        return -1;
    }

    g_kbd_fd = (int)raw_sys3(2, (uint64_t)"/dev/input/event0", O_RDONLY | O_NONBLOCK, 0);
    g_mice_fd = (int)raw_sys3(2, (uint64_t)"/dev/input/mice", O_RDONLY | O_NONBLOCK, 0);
    return 0;
}

SDL_Surface *SDL_SetVideoMode(int width, int height, int bpp, uint32_t flags) {
    (void)flags;
    if (g_fb_fd < 0 && SDL_Init(0) < 0) return NULL;
    if (!g_owns_vt) {
        if (raw_sys3(16, (uint64_t)g_tty_fd, KDSETMODE, KD_GRAPHICS) < 0) {
            g_err = "KDSETMODE KD_GRAPHICS failed";
            SDL_Quit();
            return NULL;
        }
        g_owns_vt = 1;
    }

    struct fb_var_screeninfo req = g_vinfo;
    if (width > 0 && (uint32_t)width <= g_vinfo.xres) req.xres = (uint32_t)width;
    if (height > 0 && (uint32_t)height <= g_vinfo.yres) req.yres = (uint32_t)height;
    if (bpp > 0) req.bits_per_pixel = (uint32_t)bpp;
    req.xoffset = req.yoffset = 0;
    if (raw_sys3(16, (uint64_t)g_fb_fd, FBIOPUT_VSCREENINFO, (uint64_t)&req) == 0) {
        g_vinfo = req;
    }
    uint32_t w = width > 0 && (uint32_t)width <= g_vinfo.xres ? (uint32_t)width : g_vinfo.xres;
    uint32_t h = height > 0 && (uint32_t)height <= g_vinfo.yres ? (uint32_t)height : g_vinfo.yres;
    if (raw_sys3(16, (uint64_t)g_fb_fd, FBIOGET_FSCREENINFO, (uint64_t)&g_finfo) < 0
        || !sdl12_framebuffer_format(&g_vinfo, &g_finfo, w, h, &g_pixfmt)
        || (g_fb_map && g_fb_map_len < (size_t)g_finfo.line_length * h)) {
        g_err = "Unsupported framebuffer geometry or pixel format";
        SDL_Quit();
        return NULL;
    }
    if (raw_sys3(16, (uint64_t)g_fb_fd, FBIOPAN_DISPLAY, (uint64_t)&g_vinfo) < 0) {
        g_err = "FBIOPAN_DISPLAY failed";
        SDL_Quit();
        return NULL;
    }

    if (!g_fb_map) {
        size_t span = (size_t)g_finfo.smem_len;
        int64_t addr = raw_sys6(9, 0, span, PROT_READ | PROT_WRITE, MAP_SHARED, (uint64_t)g_fb_fd, 0);
        if (addr <= 0) {
            g_err = "mmap /dev/fb0 failed";
            SDL_Quit();
            return NULL;
        }
        g_fb_map = (void *)(uintptr_t)addr;
        g_fb_map_len = span;
    }
    g_screen = (SDL_Surface){
        .format = &g_pixfmt, .w = (int)w, .h = (int)h, .pitch = (uint16_t)g_finfo.line_length,
        .pixels = g_fb_map, .clip_rect = { 0, 0, (uint16_t)w, (uint16_t)h }, .refcount = 1
    };
    g_input.x = (uint16_t)(w / 2);
    g_input.y = (uint16_t)(h / 2);
    return &g_screen;
}

void SDL_Quit(void) {
    g_screen = (SDL_Surface){0};
    if (g_kbd_fd >= 0) { raw_sys3(3, (uint64_t)g_kbd_fd, 0, 0); g_kbd_fd = -1; }
    if (g_mice_fd >= 0) { raw_sys3(3, (uint64_t)g_mice_fd, 0, 0); g_mice_fd = -1; }
    if (g_fb_map && g_fb_map_len > 0) {
        raw_sys3(11, (uint64_t)(uintptr_t)g_fb_map, g_fb_map_len, 0);
        g_fb_map = NULL;
        g_fb_map_len = 0;
    }
    if (g_fb_fd >= 0) { raw_sys3(3, (uint64_t)g_fb_fd, 0, 0); g_fb_fd = -1; }
    if (g_tty_fd >= 0) {
        if (g_owns_vt) (void)raw_sys3(16, (uint64_t)g_tty_fd, KDSETMODE, KD_TEXT);
        raw_sys3(3, (uint64_t)g_tty_fd, 0, 0);
        g_tty_fd = -1;
    }
    g_owns_vt = 0;
}

const char *SDL_GetError(void) { return g_err; }
int SDL_ShowCursor(int toggle) { (void)toggle; return 0; }
int SDL_EnableKeyRepeat(int delay, int interval) { (void)delay; (void)interval; return 0; }
int SDL_SetColors(SDL_Surface *s, SDL_Color *c, int first, int n) { (void)s; (void)c; (void)first; (void)n; return 1; }
void SDL_UpdateRect(SDL_Surface *s, int32_t x, int32_t y, uint32_t w, uint32_t h) {
    (void)s; (void)x; (void)y; (void)w; (void)h;
}

int SDL_PushEvent(SDL_Event *ev) {
    if (!ev) return -1;
    return push_event(ev);
}

int SDL_PollEvent(SDL_Event *ev) {
    fire_expired_timers();
    drain_kbd();
    drain_mice();
    return pop_event(ev);
}

int SDL_WaitEvent(SDL_Event *ev) {
    for (;;) {
        if (SDL_PollEvent(ev)) return 1;
        struct pollfd_linux pfds[2];
        int nfds = 0;
        if (g_kbd_fd >= 0) { pfds[nfds].fd = g_kbd_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++; }
        if (g_mice_fd >= 0) { pfds[nfds].fd = g_mice_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++; }
        int tmo = next_timer_timeout_ms();
        if (tmo < 0) tmo = 250;
        (void)raw_sys3(7, (uint64_t)pfds, (uint64_t)nfds, (uint64_t)tmo);
    }
}

void *SDL_AddTimer(uint32_t interval, SDL_NewTimerCallback cb, void *param) {
    if (!cb) return NULL;
    for (int i = 0; i < MAX_TIMERS; i++) {
        if (!g_timers[i].active) {
            g_timers[i].active = 1;
            g_timers[i].interval_ms = interval > 0 ? interval : 10U;
            g_timers[i].deadline_ms = monotonic_ms() + g_timers[i].interval_ms;
            g_timers[i].cb = cb;
            g_timers[i].param = param;
            return (void *)(uintptr_t)(i + 1);
        }
    }
    return NULL;
}

int SDL_RemoveTimer(void *id) {
    uintptr_t idx = (uintptr_t)id;
    if (idx == 0 || idx > MAX_TIMERS) return 0;
    int was = g_timers[idx - 1].active;
    g_timers[idx - 1].active = 0;
    return was;
}
