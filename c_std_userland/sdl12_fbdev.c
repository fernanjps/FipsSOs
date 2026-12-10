/*
 * Zero-dependency SDL 1.2 fbdev + evdev + /dev/input/mice shim for unmodified
 * Linux binaries (e.g. Alpine netsurf-framebuffer) on FipSOs.
 * Compiled with -shared -fPIC -nostdlib -Werror -> /opt/fipsos/lib/libSDL-1.2.so.0.
 */
#include <stddef.h>
#include <stdint.h>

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
#define KDGETMODE           0x4B3BUL
#define KDGKBMODE           0x4B44UL
#define VT_GETSTATE         0x5603UL

#define SDL_KEYDOWN         2
#define SDL_KEYUP           3
#define SDL_MOUSEMOTION     4
#define SDL_MOUSEBUTTONDOWN 5
#define SDL_MOUSEBUTTONUP   6
#define SDL_QUIT            12
#define SDL_USEREVENT       24

#define SDLK_BACKSPACE 8
#define SDLK_TAB       9
#define SDLK_RETURN    13
#define SDLK_ESCAPE    27
#define SDLK_DELETE    127
#define SDLK_UP        273
#define SDLK_DOWN      274
#define SDLK_RIGHT     275
#define SDLK_LEFT      276
#define SDLK_INSERT    277
#define SDLK_HOME      278
#define SDLK_END       279
#define SDLK_PAGEUP    280
#define SDLK_PAGEDOWN  281
#define SDLK_F1        282
#define SDLK_F4        285
#define SDLK_F10       291
#define SDLK_CAPSLOCK  301
#define SDLK_RSHIFT    303
#define SDLK_LSHIFT    304
#define SDLK_RCTRL     305
#define SDLK_LCTRL     306
#define SDLK_RALT      307
#define SDLK_LALT      308

struct fb_bitfield {
    uint32_t offset;
    uint32_t length;
    uint32_t msb_right;
};

struct fb_var_screeninfo {
    uint32_t xres, yres, xres_virtual, yres_virtual;
    uint32_t xoffset, yoffset, bits_per_pixel, grayscale;
    struct fb_bitfield red, green, blue, transp;
    uint32_t nonstd, activate, height, width, accel_flags;
    uint32_t pixclock, left_margin, right_margin, upper_margin, lower_margin;
    uint32_t hsync_len, vsync_len, sync, vmode, rotate, colorspace;
    uint32_t reserved[4];
};

struct fb_fix_screeninfo {
    char id[16];
    uint64_t smem_start;
    uint32_t smem_len, type, type_aux, visual;
    uint16_t xpanstep, ypanstep, ywrapstep;
    uint32_t line_length;
    uint64_t mmio_start;
    uint32_t mmio_len, accel;
    uint16_t capabilities, reserved[2];
};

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

typedef struct {
    int16_t x, y;
    uint16_t w, h;
} SDL_Rect;

typedef struct {
    uint8_t r, g, b, unused;
} SDL_Color;

typedef struct {
    void *palette;
    uint8_t BitsPerPixel;
    uint8_t BytesPerPixel;
    uint8_t Rloss, Gloss, Bloss, Aloss;
    uint8_t Rshift, Gshift, Bshift, Ashift;
    uint32_t Rmask, Gmask, Bmask, Amask;
    uint32_t colorkey;
    uint8_t alpha;
} SDL_PixelFormat;

typedef struct {
    uint32_t flags;
    SDL_PixelFormat *format;
    int w, h;
    uint16_t pitch;
    void *pixels;
    int offset;
    void *hwdata;
    SDL_Rect clip_rect;
    uint32_t unused1, locked;
    void *map;
    uint32_t format_version;
    int refcount;
} SDL_Surface;

typedef struct {
    uint8_t scancode;
    uint8_t pad[3];
    uint32_t sym;
    uint32_t mod;
    uint16_t unicode;
} SDL_keysym;

typedef union {
    uint8_t type;
    struct { uint8_t type, which, state, pad; SDL_keysym keysym; } key;
    struct { uint8_t type, which, state, pad; uint16_t x, y; int16_t xrel, yrel; } motion;
    struct { uint8_t type, which, button, state; uint16_t x, y; } button;
    struct { uint8_t type; int code; void *data1, *data2; } user;
    uint8_t raw[24];
} SDL_Event;

_Static_assert(sizeof(SDL_Event) == 24, "SDL_Event size");
_Static_assert(offsetof(SDL_Event, key.keysym.sym) == 8, "keysym.sym offset");
_Static_assert(offsetof(SDL_Event, motion.x) == 4 && offsetof(SDL_Event, motion.y) == 6, "motion x/y");
_Static_assert(offsetof(SDL_Event, button.button) == 2, "button offset");
_Static_assert(offsetof(SDL_Surface, format) == 8 && offsetof(SDL_Surface, w) == 16, "SDL_Surface hdr");
_Static_assert(offsetof(SDL_Surface, pitch) == 24 && offsetof(SDL_Surface, pixels) == 32, "SDL_Surface pix");
_Static_assert(offsetof(SDL_PixelFormat, BitsPerPixel) == 8 && offsetof(SDL_PixelFormat, Rshift) == 14, "PixFmt");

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
static int g_prev_vt_mode = 0;
static int g_mx = 320, g_my = 240;
static uint8_t g_mouse_btns = 0;
static int g_shift = 0, g_ctrl = 0, g_alt = 0, g_caps = 0;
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

static void push_quit_event(void) {
    SDL_Event ev;
    mem_zero(&ev, sizeof(ev));
    ev.type = SDL_QUIT;
    (void)push_event(&ev);
}

static const uint16_t k_linux_sdlk[128] = {
    [1] = SDLK_ESCAPE, [2] = '1', [3] = '2', [4] = '3', [5] = '4', [6] = '5',
    [7] = '6', [8] = '7', [9] = '8', [10] = '9', [11] = '0', [12] = '-', [13] = '=',
    [14] = SDLK_BACKSPACE, [15] = SDLK_TAB, [16] = 'q', [17] = 'w', [18] = 'e', [19] = 'r',
    [20] = 't', [21] = 'y', [22] = 'u', [23] = 'i', [24] = 'o', [25] = 'p',
    [26] = '[', [27] = ']', [28] = SDLK_RETURN, [29] = SDLK_LCTRL,
    [30] = 'a', [31] = 's', [32] = 'd', [33] = 'f', [34] = 'g', [35] = 'h',
    [36] = 'j', [37] = 'k', [38] = 'l', [39] = ';', [40] = '\'', [41] = '`',
    [42] = SDLK_LSHIFT, [43] = '\\', [44] = 'z', [45] = 'x', [46] = 'c', [47] = 'v',
    [48] = 'b', [49] = 'n', [50] = 'm', [51] = ',', [52] = '.', [53] = '/',
    [54] = SDLK_RSHIFT, [55] = '*', [56] = SDLK_LALT, [57] = ' ',
    [58] = SDLK_CAPSLOCK, [59] = SDLK_F1, [60] = SDLK_F1 + 1, [61] = SDLK_F1 + 2,
    [62] = SDLK_F4, [63] = SDLK_F1 + 4, [64] = SDLK_F1 + 5, [65] = SDLK_F1 + 6,
    [66] = SDLK_F1 + 7, [67] = SDLK_F1 + 8, [68] = SDLK_F10,
    [87] = 292, [88] = 293, [96] = SDLK_RETURN, [97] = SDLK_RCTRL,
    [98] = '/', [100] = SDLK_RALT, [102] = SDLK_HOME, [103] = SDLK_UP,
    [104] = SDLK_PAGEUP, [105] = SDLK_LEFT, [106] = SDLK_RIGHT, [107] = SDLK_END,
    [108] = SDLK_DOWN, [109] = SDLK_PAGEDOWN, [110] = SDLK_INSERT, [111] = SDLK_DELETE,
};

static uint16_t translate_unicode(uint32_t sym) {
    if (sym >= 'a' && sym <= 'z') {
        if (g_ctrl) return (uint16_t)(sym - 'a' + 1);
        return (uint16_t)((g_shift ^ g_caps) ? (sym - 32) : sym);
    }
    if (g_shift) {
        switch (sym) {
            case '1': return '!'; case '2': return '@'; case '3': return '#';
            case '4': return '$'; case '5': return '%'; case '6': return '^';
            case '7': return '&'; case '8': return '*'; case '9': return '(';
            case '0': return ')'; case '-': return '_'; case '=': return '+';
            case '[': return '{'; case ']': return '}'; case '\\': return '|';
            case ';': return ':'; case '\'': return '"'; case ',': return '<';
            case '.': return '>'; case '/': return '?'; case '`': return '~';
            default: break;
        }
    }
    if (sym == '\r' || sym == '\t' || sym == '\b' || sym == 27 || (sym >= 32 && sym <= 126)) {
        return (uint16_t)sym;
    }
    return 0;
}

static void drain_kbd(void) {
    if (g_kbd_fd < 0) return;
    struct input_event_linux buf[16];
    int64_t n = raw_sys3(0, (uint64_t)g_kbd_fd, (uint64_t)buf, sizeof(buf));
    if (n <= 0) return;
    size_t count = (size_t)n / sizeof(buf[0]);
    for (size_t i = 0; i < count; i++) {
        if (buf[i].type != 1 || buf[i].code >= 128) continue;
        int pressed = buf[i].value != 0;
        uint32_t sym = k_linux_sdlk[buf[i].code];
        if (!sym) continue;
        if (buf[i].code == 42 || buf[i].code == 54) g_shift = pressed;
        else if (buf[i].code == 29 || buf[i].code == 97) g_ctrl = pressed;
        else if (buf[i].code == 56 || buf[i].code == 100) g_alt = pressed;
        else if (buf[i].code == 58 && buf[i].value == 1) g_caps = !g_caps;

        if (buf[i].value == 1 && (sym == SDLK_F10 || (g_ctrl && sym == 'q') || (g_alt && sym == SDLK_F4))) {
            push_quit_event();
            return;
        }

        SDL_Event ev;
        mem_zero(&ev, sizeof(ev));
        ev.type = pressed ? SDL_KEYDOWN : SDL_KEYUP;
        ev.key.state = pressed ? 1 : 0;
        ev.key.keysym.scancode = (uint8_t)buf[i].code;
        ev.key.keysym.sym = sym;
        ev.key.keysym.mod = (g_shift ? 1U : 0U) | (g_ctrl ? 0x40U : 0U) | (g_alt ? 0x100U : 0U);
        ev.key.keysym.unicode = pressed ? translate_unicode(sym) : 0;
        (void)push_event(&ev);
    }
}

static void drain_mice(void) {
    if (g_mice_fd < 0) return;
    uint8_t pkts[48];
    int64_t n = raw_sys3(0, (uint64_t)g_mice_fd, (uint64_t)pkts, sizeof(pkts));
    if (n <= 0) return;
    int max_x = g_screen.w > 1 ? g_screen.w - 1 : 1279;
    int max_y = g_screen.h > 1 ? g_screen.h - 1 : 799;
    static const struct { uint8_t ps2_mask; uint8_t sdl_btn; } bmap[3] = {
        { 0x01, 1 }, { 0x04, 2 }, { 0x02, 3 }
    };
    for (int64_t off = 0; off + 3 <= n; off += 3) {
        uint8_t b0 = pkts[off];
        if ((b0 & 0x08U) == 0) continue;
        int dx = (int)(int8_t)pkts[off + 1];
        int dy = -(int)(int8_t)pkts[off + 2];
        int old_x = g_mx, old_y = g_my;
        g_mx += dx; if (g_mx < 0) g_mx = 0; if (g_mx > max_x) g_mx = max_x;
        g_my += dy; if (g_my < 0) g_my = 0; if (g_my > max_y) g_my = max_y;
        uint8_t btns = b0 & 0x07U;
        if (g_mx != old_x || g_my != old_y) {
            SDL_Event ev;
            mem_zero(&ev, sizeof(ev));
            ev.type = SDL_MOUSEMOTION;
            ev.motion.state = btns;
            ev.motion.x = (uint16_t)g_mx;
            ev.motion.y = (uint16_t)g_my;
            ev.motion.xrel = (int16_t)(g_mx - old_x);
            ev.motion.yrel = (int16_t)(g_my - old_y);
            (void)push_event(&ev);
        }
        for (int b = 0; b < 3; b++) {
            uint8_t was = g_mouse_btns & bmap[b].ps2_mask;
            uint8_t now = btns & bmap[b].ps2_mask;
            if (was != now) {
                SDL_Event ev;
                mem_zero(&ev, sizeof(ev));
                ev.type = now ? SDL_MOUSEBUTTONDOWN : SDL_MOUSEBUTTONUP;
                ev.button.button = bmap[b].sdl_btn;
                ev.button.state = now ? 1 : 0;
                ev.button.x = (uint16_t)g_mx;
                ev.button.y = (uint16_t)g_my;
                (void)push_event(&ev);
            }
        }
        g_mouse_btns = btns;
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
        int rem = (now >= g_timers[i].deadline_ms) ? 0 : (int)(g_timers[i].deadline_ms - now);
        if (best < 0 || rem < best) best = rem;
    }
    return best;
}

int SDL_Init(uint32_t flags) {
    (void)flags;
    mem_zero(&g_vinfo, sizeof(g_vinfo));
    mem_zero(&g_finfo, sizeof(g_finfo));
    mem_zero(g_timers, sizeof(g_timers));
    g_ev_head = g_ev_tail = 0;

    g_fb_fd = (int)raw_sys3(2, (uint64_t)"/dev/fb0", O_RDWR, 0);
    if (g_fb_fd < 0) {
        g_err = "Failed to open /dev/fb0";
        return -1;
    }
    if (raw_sys3(16, (uint64_t)g_fb_fd, FBIOGET_FSCREENINFO, (uint64_t)&g_finfo) < 0 ||
        raw_sys3(16, (uint64_t)g_fb_fd, FBIOGET_VSCREENINFO, (uint64_t)&g_vinfo) < 0) {
        g_err = "FBIOGET_* failed";
        return -1;
    }

    g_tty_fd = (int)raw_sys3(2, (uint64_t)"/dev/tty0", O_RDWR | O_NONBLOCK, 0);
    if (g_tty_fd < 0) {
        g_tty_fd = (int)raw_sys3(2, (uint64_t)"/dev/tty", O_RDWR | O_NONBLOCK, 0);
    }
    if (g_tty_fd >= 0) {
        uint8_t vt_st[6];
        int kb_mode = 0;
        (void)raw_sys3(16, (uint64_t)g_tty_fd, VT_GETSTATE, (uint64_t)vt_st);
        (void)raw_sys3(16, (uint64_t)g_tty_fd, KDGETMODE, (uint64_t)&g_prev_vt_mode);
        (void)raw_sys3(16, (uint64_t)g_tty_fd, KDGKBMODE, (uint64_t)&kb_mode);
    }

    g_kbd_fd = (int)raw_sys3(2, (uint64_t)"/dev/input/event0", O_RDONLY | O_NONBLOCK, 0);
    g_mice_fd = (int)raw_sys3(2, (uint64_t)"/dev/input/mice", O_RDONLY | O_NONBLOCK, 0);
    return 0;
}

SDL_Surface *SDL_SetVideoMode(int width, int height, int bpp, uint32_t flags) {
    (void)flags;
    if (g_fb_fd < 0 && SDL_Init(0) < 0) return NULL;
    if (bpp <= 0) bpp = (int)g_vinfo.bits_per_pixel;

    struct fb_var_screeninfo req = g_vinfo;
    if (width > 0 && (uint32_t)width <= g_vinfo.xres) req.xres = (uint32_t)width;
    if (height > 0 && (uint32_t)height <= g_vinfo.yres) req.yres = (uint32_t)height;
    req.bits_per_pixel = (uint32_t)bpp;
    if (raw_sys3(16, (uint64_t)g_fb_fd, FBIOPUT_VSCREENINFO, (uint64_t)&req) == 0) {
        g_vinfo = req;
    } else {
        (void)raw_sys3(16, (uint64_t)g_fb_fd, FBIOGET_VSCREENINFO, (uint64_t)&g_vinfo);
    }
    (void)raw_sys3(16, (uint64_t)g_fb_fd, FBIOPAN_DISPLAY, (uint64_t)&g_vinfo);

    if (!g_fb_map) {
        size_t span = (size_t)g_finfo.smem_len;
        int64_t addr = raw_sys6(9, 0, span, PROT_READ | PROT_WRITE, MAP_SHARED, (uint64_t)g_fb_fd, 0);
        if (addr < 0) {
            g_err = "mmap /dev/fb0 failed";
            return NULL;
        }
        g_fb_map = (void *)(uintptr_t)addr;
        g_fb_map_len = span;
    }
    if (g_tty_fd >= 0) {
        (void)raw_sys3(16, (uint64_t)g_tty_fd, KDSETMODE, 1);
    }

    mem_zero(&g_pixfmt, sizeof(g_pixfmt));
    g_pixfmt.BitsPerPixel = (uint8_t)g_vinfo.bits_per_pixel;
    g_pixfmt.BytesPerPixel = (uint8_t)(g_vinfo.bits_per_pixel / 8U);
    g_pixfmt.Rshift = (uint8_t)g_vinfo.red.offset;
    g_pixfmt.Gshift = (uint8_t)g_vinfo.green.offset;
    g_pixfmt.Bshift = (uint8_t)g_vinfo.blue.offset;
    g_pixfmt.Rmask = 0xFFU << g_pixfmt.Rshift;
    g_pixfmt.Gmask = 0xFFU << g_pixfmt.Gshift;
    g_pixfmt.Bmask = 0xFFU << g_pixfmt.Bshift;

    mem_zero(&g_screen, sizeof(g_screen));
    g_screen.format = &g_pixfmt;
    g_screen.w = (width > 0 && (uint32_t)width <= g_vinfo.xres) ? width : (int)g_vinfo.xres;
    g_screen.h = (height > 0 && (uint32_t)height <= g_vinfo.yres) ? height : (int)g_vinfo.yres;
    g_screen.pitch = (uint16_t)g_finfo.line_length;
    g_screen.pixels = g_fb_map;
    g_screen.clip_rect.w = (uint16_t)g_screen.w;
    g_screen.clip_rect.h = (uint16_t)g_screen.h;
    g_mx = g_screen.w / 2;
    g_my = g_screen.h / 2;
    return &g_screen;
}

void SDL_Quit(void) {
    if (g_tty_fd >= 0) {
        (void)raw_sys3(16, (uint64_t)g_tty_fd, KDSETMODE, (uint64_t)g_prev_vt_mode);
        raw_sys3(3, (uint64_t)g_tty_fd, 0, 0);
        g_tty_fd = -1;
    }
    if (g_kbd_fd >= 0) { raw_sys3(3, (uint64_t)g_kbd_fd, 0, 0); g_kbd_fd = -1; }
    if (g_mice_fd >= 0) { raw_sys3(3, (uint64_t)g_mice_fd, 0, 0); g_mice_fd = -1; }
    if (g_fb_map && g_fb_map_len > 0) {
        raw_sys3(11, (uint64_t)(uintptr_t)g_fb_map, g_fb_map_len, 0);
        g_fb_map = NULL;
        g_fb_map_len = 0;
    }
    if (g_fb_fd >= 0) { raw_sys3(3, (uint64_t)g_fb_fd, 0, 0); g_fb_fd = -1; }
}

const char *SDL_GetError(void) { return g_err; }
int SDL_ShowCursor(int toggle) { (void)toggle; return 0; }
int SDL_EnableKeyRepeat(int delay, int interval) { (void)delay; (void)interval; return 0; }
int SDL_SetColors(SDL_Surface *s, SDL_Color *c, int first, int n) { (void)s; (void)c; (void)first; (void)n; return 1; }
void SDL_UpdateRect(SDL_Surface *s, int32_t x, int32_t y, uint32_t w, uint32_t h) {
    (void)s; (void)x; (void)y; (void)w; (void)h;
}

int SDL_UpperBlit(SDL_Surface *src, SDL_Rect *sr, SDL_Surface *dst, SDL_Rect *dr) {
    if (!src || !dst || !src->pixels || !dst->pixels) return -1;
    int sx = sr ? sr->x : 0, sy = sr ? sr->y : 0;
    int sw = sr ? sr->w : src->w, sh = sr ? sr->h : src->h;
    int dx = dr ? dr->x : 0, dy = dr ? dr->y : 0;
    if (sx < 0) { sw += sx; dx -= sx; sx = 0; }
    if (sy < 0) { sh += sy; dy -= sy; sy = 0; }
    if (dx < 0) { sw += dx; sx -= dx; dx = 0; }
    if (dy < 0) { sh += dy; sy -= dy; dy = 0; }
    if (sx + sw > src->w) sw = src->w - sx;
    if (dx + sw > dst->w) sw = dst->w - dx;
    if (sy + sh > src->h) sh = src->h - sy;
    if (dy + sh > dst->h) sh = dst->h - dy;
    if (sw <= 0 || sh <= 0) return 0;

    int rev = (src == dst && dy > sy);
    uint8_t *sp_base = (uint8_t *)src->pixels;
    uint8_t *dp_base = (uint8_t *)dst->pixels;
    size_t row_bytes = (size_t)sw * 4U;
    for (int row = 0; row < sh; row++) {
        int r = rev ? (sh - 1 - row) : row;
        uint32_t *srow = (uint32_t *)(void *)(sp_base + (size_t)(sy + r) * src->pitch + (size_t)sx * 4U);
        uint32_t *drow = (uint32_t *)(void *)(dp_base + (size_t)(dy + r) * dst->pitch + (size_t)dx * 4U);
        if (src == dst && drow > srow && (size_t)((uint8_t *)drow - (uint8_t *)srow) < row_bytes) {
            for (int c = sw - 1; c >= 0; c--) drow[c] = srow[c];
        } else {
            for (int c = 0; c < sw; c++) drow[c] = srow[c];
        }
    }
    return 0;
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
