#pragma once
#include <stdint.h>

namespace fipsos {

constexpr uint64_t FBIOGET_VSCREENINFO         = 0x4600ULL;
constexpr uint64_t FBIOGET_FSCREENINFO         = 0x4602ULL;
constexpr uint64_t FB_IOCTL_GET_VSCREENINFO    = 0xC0104600ULL;
constexpr uint64_t FB_IOCTL_GET_INFO           = FB_IOCTL_GET_VSCREENINFO;
constexpr uint64_t FB_IOCTL_PRESENT_RECT       = 0xC0104601ULL;
constexpr uint64_t FB_IOCTL_POLL_KEY           = 0xC0104602ULL;
constexpr uint64_t FB_IOCTL_SET_DESKTOP_MODE   = 0xC0104603ULL;
constexpr uint64_t FB_IOCTL_FLIP_BUFFER        = 0xC0104604ULL;
constexpr uint64_t FB_IOCTL_MAP_BACKBUF        = 0xC0104605ULL;

struct fb_info {
    uint32_t width;
    uint32_t height;
    uint32_t pitch;
    uint32_t bpp;
    uint32_t reserved[12];
};
static_assert(sizeof(fb_info) == 64);

struct linux_fb_bitfield {
    uint32_t offset;
    uint32_t length;
    uint32_t msb_right;
};
static_assert(sizeof(linux_fb_bitfield) == 12);

struct linux_fb_var_screeninfo {
    uint32_t xres;
    uint32_t yres;
    uint32_t xres_virtual;
    uint32_t yres_virtual;
    uint32_t xoffset;
    uint32_t yoffset;
    uint32_t bits_per_pixel;
    uint32_t grayscale;
    linux_fb_bitfield red;
    linux_fb_bitfield green;
    linux_fb_bitfield blue;
    linux_fb_bitfield transp;
    uint32_t nonstd;
    uint32_t activate;
    uint32_t height;
    uint32_t width;
    uint32_t accel_flags;
    uint32_t pixclock;
    uint32_t left_margin;
    uint32_t right_margin;
    uint32_t upper_margin;
    uint32_t lower_margin;
    uint32_t hsync_len;
    uint32_t vsync_len;
    uint32_t sync;
    uint32_t vmode;
    uint32_t rotate;
    uint32_t colorspace;
    uint32_t reserved[4];
};
static_assert(sizeof(linux_fb_var_screeninfo) == 160);

struct linux_fb_fix_screeninfo {
    char     id[16];
    uint64_t smem_start;
    uint32_t smem_len;
    uint32_t type;
    uint32_t type_aux;
    uint32_t visual;
    uint16_t xpanstep;
    uint16_t ypanstep;
    uint16_t ywrapstep;
    uint16_t pad;
    uint32_t line_length;
    uint32_t pad2;
    uint64_t mmio_start;
    uint32_t mmio_len;
    uint32_t accel;
    uint16_t capabilities;
    uint16_t reserved[2];
    uint16_t pad3;
};
static_assert(sizeof(linux_fb_fix_screeninfo) == 80);

} // namespace fipsos
