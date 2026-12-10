#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#define FBIOGET_VSCREENINFO 0x4600UL
#define FBIOGET_FSCREENINFO 0x4602UL

#define EVIOCGVERSION       0x80044501UL
#define EVIOCGID            0x80084502UL
#define EVIOCGNAME64        0x80404506UL
#define EVIOCGBIT0_8        0x80084520UL
#define EVIOCGBIT_KEY_96    0x80604521UL
#define EVIOCGBIT_REL_8     0x80084522UL

#define EV_SYN              0U
#define EV_KEY              1U
#define EV_REL              2U
#define SYN_REPORT          0U

struct linux_fb_bitfield {
    uint32_t offset;
    uint32_t length;
    uint32_t msb_right;
};

struct linux_fb_var_screeninfo {
    uint32_t xres, yres, xres_virtual, yres_virtual;
    uint32_t xoffset, yoffset, bits_per_pixel, grayscale;
    struct linux_fb_bitfield red, green, blue, transp;
    uint32_t nonstd, activate, height, width, accel_flags, pixclock;
    uint32_t left_margin, right_margin, upper_margin, lower_margin;
    uint32_t hsync_len, vsync_len, sync, vmode, rotate, colorspace;
    uint32_t reserved[4];
};
_Static_assert(sizeof(struct linux_fb_var_screeninfo) == 160, "fb_var ABI mismatch");

struct linux_fb_fix_screeninfo {
    char     id[16];
    uint64_t smem_start;
    uint32_t smem_len;
    uint32_t type, type_aux, visual;
    uint16_t xpanstep, ypanstep, ywrapstep, pad;
    uint32_t line_length, pad2;
    uint64_t mmio_start;
    uint32_t mmio_len, accel;
    uint16_t capabilities, reserved[2], pad3;
};
_Static_assert(sizeof(struct linux_fb_fix_screeninfo) == 80, "fb_fix ABI mismatch");

struct linux_input_event {
    int64_t  tv_sec;
    int64_t  tv_usec;
    uint16_t type;
    uint16_t code;
    int32_t  value;
};
_Static_assert(sizeof(struct linux_input_event) == 24, "input_event ABI mismatch");

static int test_fb0_bridge(void) {
    int fd = open("/dev/fb0", O_RDWR);
    if (fd < 0) {
        printf("[v95_probe] FAIL open /dev/fb0 errno=%d\n", errno);
        return -1;
    }

    struct linux_fb_var_screeninfo var;
    struct linux_fb_fix_screeninfo fix;
    memset(&var, 0, sizeof(var));
    memset(&fix, 0, sizeof(fix));

    if (ioctl(fd, FBIOGET_VSCREENINFO, &var) < 0 || ioctl(fd, FBIOGET_FSCREENINFO, &fix) < 0) {
        printf("[v95_probe] FAIL fb ioctl errno=%d\n", errno);
        close(fd);
        return -1;
    }
    if (var.xres < 640 || var.yres < 480 || var.bits_per_pixel != 32 ||
        var.red.length != 8 || var.green.length != 8 || var.blue.length != 8 ||
        strcmp(fix.id, "FipSOs-FB") != 0 || fix.line_length < var.xres * 4 ||
        fix.smem_len < fix.line_length * var.yres) {
        printf("[v95_probe] FAIL fb geometry x=%u y=%u bpp=%u id=%s smem=%u pitch=%u\n",
               var.xres, var.yres, var.bits_per_pixel, fix.id, fix.smem_len, fix.line_length);
        close(fd);
        return -1;
    }

    uint32_t pat[2] = {0x00A55A95U, 0x005AA595U};
    if (lseek(fd, (off_t)fix.smem_len + 4096, SEEK_SET) >= 0 ||
        lseek(fd, (off_t)fix.smem_len, SEEK_SET) != (off_t)fix.smem_len ||
        write(fd, pat, sizeof(pat)) >= 0 ||
        mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)fix.smem_len + 4096) != MAP_FAILED) {
        printf("[v95_probe] FAIL fb out-of-range offset accepted\n");
        close(fd);
        return -1;
    }

    void *map_ptr = mmap(NULL, fix.smem_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (map_ptr == MAP_FAILED) {
        printf("[v95_probe] FAIL fb mmap errno=%d\n", errno);
        close(fd);
        return -1;
    }
    volatile uint32_t *fb = (volatile uint32_t *)map_ptr;
    uint32_t saved[2] = {fb[0], fb[1]};
    fb[0] = pat[0];
    fb[1] = pat[1];

    uint32_t rbuf[2] = {0, 0};
    if (fb[0] != pat[0] || fb[1] != pat[1] ||
        lseek(fd, 0, SEEK_SET) != 0 ||
        read(fd, rbuf, sizeof(rbuf)) != (ssize_t)sizeof(rbuf) ||
        rbuf[0] != pat[0] || rbuf[1] != pat[1]) {
        printf("[v95_probe] FAIL fb mmap/readback mismatch (%#x,%#x)\n", rbuf[0], rbuf[1]);
        fb[0] = saved[0];
        fb[1] = saved[1];
        munmap(map_ptr, fix.smem_len);
        close(fd);
        return -1;
    }

    fb[0] = saved[0];
    fb[1] = saved[1];
    if (munmap(map_ptr, fix.smem_len) != 0) {
        printf("[v95_probe] FAIL fb munmap errno=%d\n", errno);
        close(fd);
        return -1;
    }
    close(fd);
    printf("[v95_probe] FB0 OK res=%ux%u bpp=%u id=%s smem=%u mmap_rw=OK oob_reject=OK\n",
           var.xres, var.yres, var.bits_per_pixel, fix.id, fix.smem_len);
    return 0;
}

static int test_evdev_bridge(void) {
    int ev0 = open("/dev/input/event0", O_RDONLY | O_NONBLOCK);
    int ev1 = open("/dev/input/event1", O_RDONLY | O_NONBLOCK);
    if (ev0 < 0 || ev1 < 0) {
        printf("[v95_probe] FAIL open event0=%d event1=%d errno=%d\n", ev0, ev1, errno);
        if (ev0 >= 0) close(ev0);
        if (ev1 >= 0) close(ev1);
        return -1;
    }

    uint32_t ver = 0;
    char name0[64] = {0}, name1[64] = {0};
    uint8_t evbits0[8] = {0}, evbits1[8] = {0}, keybits[96] = {0}, relbits[8] = {0};
    if (ioctl(ev0, EVIOCGVERSION, &ver) < 0 || ver != 0x00010001U ||
        ioctl(ev0, EVIOCGNAME64, name0) < 0 || ioctl(ev1, EVIOCGNAME64, name1) < 0 ||
        ioctl(ev0, EVIOCGBIT0_8, evbits0) < 0 || ioctl(ev1, EVIOCGBIT0_8, evbits1) < 0 ||
        ioctl(ev0, EVIOCGBIT_KEY_96, keybits) < 0 || ioctl(ev1, EVIOCGBIT_REL_8, relbits) < 0) {
        printf("[v95_probe] FAIL evdev ioctl errno=%d\n", errno);
        close(ev0);
        close(ev1);
        return -1;
    }
    if ((evbits0[0] & (1U << EV_KEY)) == 0 || (evbits1[0] & (1U << EV_REL)) == 0 ||
        (relbits[0] & 0x03U) != 0x03U) {
        printf("[v95_probe] FAIL evdev bits e0=%#x e1=%#x rel=%#x\n", evbits0[0], evbits1[0], relbits[0]);
        close(ev0);
        close(ev1);
        return -1;
    }

    struct linux_input_event ev;
    while (read(ev0, &ev, sizeof(ev)) == (ssize_t)sizeof(ev)) {}
    errno = 0;
    if (read(ev0, &ev, sizeof(ev)) >= 0 || errno != EAGAIN) {
        printf("[v95_probe] FAIL event0 nonblock expected EAGAIN got errno=%d\n", errno);
        close(ev0);
        close(ev1);
        return -1;
    }

    printf("[v95_probe] EVDEV_READY wait_keys\n");
    fflush(stdout);

    int saw_down = 0, saw_up = 0, syn_cnt = 0;
    uint16_t down_code = 0, up_code = 0;
    struct pollfd pfd = { .fd = ev0, .events = POLLIN, .revents = 0 };
    for (int iter = 0; iter < 60 && !(saw_down && saw_up && syn_cnt >= 2); ++iter) {
        pfd.revents = 0;
        (void)poll(&pfd, 1, 150);
        ssize_t n;
        while ((n = read(ev0, &ev, sizeof(ev))) == (ssize_t)sizeof(ev)) {
            if (ev.type == EV_KEY && ev.value == 1) {
                if (!saw_down) down_code = ev.code;
                saw_down = 1;
            } else if (ev.type == EV_KEY && ev.value == 0) {
                up_code = ev.code;
                if (saw_down) saw_up = 1;
            } else if (ev.type == EV_SYN && ev.code == SYN_REPORT && ev.value == 0) {
                syn_cnt++;
            }
        }
    }

    close(ev0);
    close(ev1);
    if (!saw_down || !saw_up || syn_cnt < 2) {
        printf("[v95_probe] FAIL missing key press/release down=%d up=%d syn=%d\n", saw_down, saw_up, syn_cnt);
        return -1;
    }
    printf("[v95_probe] EVDEV OK name0=%s name1=%s key_down=%u key_up=%u syn=%d nonblock_eagain=OK\n",
           name0, name1, down_code, up_code, syn_cnt);
    return 0;
}

int main(void) {
    if (test_fb0_bridge() != 0) return 1;
    if (test_evdev_bridge() != 0) return 1;
    printf("[v95_probe] PASS\n");
    fflush(stdout);
    return 0;
}
