#ifndef SDL12_FBDEV_H
#define SDL12_FBDEV_H

#include <stddef.h>
#include <stdint.h>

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

typedef struct {
    uint32_t modifiers;
    uint16_t x, y;
    uint8_t buttons;
    uint8_t packet[3];
    unsigned packet_len;
} SdlInputState;

#define SDL_LOCAL __attribute__((visibility("hidden")))

SDL_LOCAL int sdl12_key_event(SdlInputState *state, uint16_t code, int32_t value, SDL_Event *event);
SDL_LOCAL unsigned sdl12_mouse_byte(SdlInputState *state, uint8_t byte, uint16_t max_x,
                                    uint16_t max_y, SDL_Event events[4]);
SDL_LOCAL int sdl12_framebuffer_format(const struct fb_var_screeninfo *var,
                                       const struct fb_fix_screeninfo *fix,
                                       uint32_t width, uint32_t height, SDL_PixelFormat *format);
int SDL_UpperBlit(SDL_Surface *src, SDL_Rect *sr, SDL_Surface *dst, SDL_Rect *dr);

#endif
