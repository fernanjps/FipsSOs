#include <linux/fb.h>
#include <linux/input.h>
#include <stddef.h>
#include <stdio.h>

#include "fipsos_wm.h"

_Static_assert(FBIOGET_VSCREENINFO == 0x4600 && FBIOGET_FSCREENINFO == 0x4602, "fbdev ioctl ABI");
_Static_assert(sizeof(struct fb_bitfield) == 12, "fbdev bitfield ABI");
_Static_assert(sizeof(struct fb_var_screeninfo) == 160, "fbdev variable info ABI");
_Static_assert(offsetof(struct fb_var_screeninfo, bits_per_pixel) == 24, "fbdev bpp offset");
_Static_assert(offsetof(struct fb_var_screeninfo, red) == 32, "fbdev color offset");
_Static_assert(offsetof(struct fb_var_screeninfo, colorspace) == 140, "fbdev colorspace offset");
_Static_assert(offsetof(struct fb_var_screeninfo, reserved) == 144, "fbdev reserved offset");
_Static_assert(sizeof(struct fb_fix_screeninfo) == 80, "fbdev fixed info ABI");
_Static_assert(offsetof(struct fb_fix_screeninfo, smem_start) == 16, "fbdev physical address offset");
_Static_assert(offsetof(struct fb_fix_screeninfo, smem_len) == 24, "fbdev memory length offset");
_Static_assert(offsetof(struct fb_fix_screeninfo, line_length) == 48, "fbdev pitch offset");
_Static_assert(offsetof(struct fb_fix_screeninfo, mmio_start) == 56, "fbdev MMIO address offset");
_Static_assert(offsetof(struct fb_fix_screeninfo, capabilities) == 72, "fbdev capabilities offset");

_Static_assert(sizeof(struct input_event) == 24, "evdev event ABI");
_Static_assert(offsetof(struct input_event, time.tv_sec) == 0, "evdev seconds offset");
_Static_assert(offsetof(struct input_event, time.tv_usec) == 8, "evdev microseconds offset");
_Static_assert(offsetof(struct input_event, type) == 16, "evdev type offset");
_Static_assert(offsetof(struct input_event, code) == 18, "evdev code offset");
_Static_assert(offsetof(struct input_event, value) == 20, "evdev value offset");
_Static_assert(sizeof(struct input_id) == 8, "evdev input id ABI");
_Static_assert(EVIOCGVERSION == 0x80044501UL && EVIOCGID == 0x80084502UL, "evdev fixed ioctl ABI");
_Static_assert(EVIOCGNAME(64) == 0x80404506UL && EVIOCGBIT(EV_KEY, 96) == 0x80604521UL,
               "evdev variable ioctl ABI");

_Static_assert(sizeof(FipsChanMsg) == 48 && offsetof(FipsChanMsg, reserved) == 40, "IPC descriptor ABI");
_Static_assert(sizeof(FipsWmHeader) == 16 && offsetof(FipsWmHeader, payload_sz) == 12, "WM header ABI");
_Static_assert(sizeof(FipsWmClipHeader) == 8 && offsetof(FipsWmClipHeader, len) == 0, "clipboard header ABI");
_Static_assert(FIPS_WM_CLIP_MAX == 16 * 1024, "clipboard limit");
_Static_assert(sizeof(FipsWmHeader) + sizeof(FipsWmClipHeader) + FIPS_WM_CLIP_MAX <= FIPS_WM_MSG_MAX,
               "a full clipboard must fit in the WM message");

int main(void) {
    puts("[v951_host] Linux fbdev/evdev and C11 clipboard protocol ABI OK");
    return 0;
}
