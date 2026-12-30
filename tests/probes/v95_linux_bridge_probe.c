#include <errno.h>
#include <fcntl.h>
#include <linux/fb.h>
#include <linux/input.h>
#include <linux/kd.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

_Static_assert(sizeof(struct fb_var_screeninfo) == 160, "fb_var ABI mismatch");
_Static_assert(sizeof(struct fb_fix_screeninfo) == 80, "fb_fix ABI mismatch");
_Static_assert(sizeof(struct input_event) == 24, "input_event ABI mismatch");

int v95_clipboard_probe(void);

static int vt_mode(int tty, int expected) {
    int mode = -1;
    return ioctl(tty, KDGETMODE, &mode) == 0 && mode == expected;
}

static int wait_for(pid_t child, int expected_signal) {
    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited != child) return 0;
    return expected_signal ? WIFSIGNALED(status) && WTERMSIG(status) == expected_signal
                           : WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

enum vt_end { VT_EXIT, VT_KILL, VT_FAULT, VT_EXEC };

static int test_vt_lifetime(int tty, enum vt_end action) {
    int ready[2] = {-1, -1};
    if (action == VT_KILL && pipe(ready) != 0) return 0;
    pid_t child = fork();
    if (child == 0) {
        if (ioctl(tty, KDSETMODE, KD_GRAPHICS) != 0 || !vt_mode(tty, KD_GRAPHICS)) _exit(1);
        switch (action) {
        case VT_EXIT:
            _exit(0);
        case VT_KILL:
            close(ready[0]);
            if (write(ready[1], "!", 1) != 1) _exit(1);
            sleep(5);
            _exit(1);
        case VT_FAULT:
            __builtin_trap();
        case VT_EXEC:
            execl("/bin/v95_linux_bridge_probe.elf", "v95_linux_bridge_probe.elf", "--vt-text", (char *)0);
            _exit(1);
        }
        _exit(1);
    }
    int signal = action == VT_FAULT ? SIGILL : 0;
    int observed = 1;
    if (action == VT_KILL) {
        signal = SIGKILL;
        close(ready[1]);
        char byte;
        observed = child > 0 && read(ready[0], &byte, 1) == 1 && vt_mode(tty, KD_GRAPHICS) &&
                   ioctl(tty, KDSETMODE, KD_TEXT) == -1 && errno == EBUSY;
        close(ready[0]);
        if (child > 0 && kill(child, signal) != 0) observed = 0;
    }
    return child > 0 && wait_for(child, signal) && observed && vt_mode(tty, KD_TEXT);
}

static int test_graphics_ioctls(int fd, struct fb_var_screeninfo var) {
    enum { SYS_FIPS_SANDBOX = 450, CAP_RAW_FB = 1 << 4 };
    int tty = open("/dev/tty0", O_RDWR);
    if (tty < 0) return 0;
    int modes_ok = ioctl(fd, FBIOPUT_VSCREENINFO, &var) == 0 && ioctl(fd, FBIOPAN_DISPLAY, &var) == 0;
    var.yoffset = 1;
    int pan_denied = ioctl(fd, FBIOPAN_DISPLAY, &var) == -1 && errno == EINVAL;
    var.yoffset = 0;
    int on = 1, off = 0;
    int nonblock_ok = ioctl(fd, FIONBIO, &on) == 0 && (fcntl(fd, F_GETFL) & O_NONBLOCK) != 0 &&
                       ioctl(fd, FIONBIO, &off) == 0 && (fcntl(fd, F_GETFL) & O_NONBLOCK) == 0;

    pid_t child = fork();
    if (child == 0) {
        long caps = syscall(SYS_FIPS_SANDBOX, ~(unsigned long)CAP_RAW_FB, 0UL);
        int denied = caps >= 0 && (caps & CAP_RAW_FB) == 0 &&
                     ioctl(tty, KDSETMODE, KD_GRAPHICS) == -1 && errno == EACCES &&
                     ioctl(fd, FBIOPUT_VSCREENINFO, &var) == -1 && errno == EACCES &&
                     ioctl(fd, FBIOPAN_DISPLAY, &var) == -1 && errno == EACCES;
        _exit(denied ? 0 : 1);
    }
    int caps_ok = child > 0 && wait_for(child, 0);
    int vt_ok = test_vt_lifetime(tty, VT_EXIT) && test_vt_lifetime(tty, VT_KILL) &&
                test_vt_lifetime(tty, VT_FAULT) && test_vt_lifetime(tty, VT_EXEC);
    close(tty);
    if (!modes_ok || !pan_denied || !nonblock_ok || !caps_ok || !vt_ok) {
        printf("[v95_probe] FAIL VT/FB controls modes=%d pan=%d nonblock=%d caps=%d lifetime=%d\n",
               modes_ok, pan_denied, nonblock_ok, caps_ok, vt_ok);
        return 0;
    }
    printf("[v95_probe] VT ownership, CAP_RAW_FB, FB pan and FIONBIO OK\n");
    return 1;
}

static int test_fb0_lifetime(void *mapping, int fd, size_t bytes) {
    const size_t page = 4096;
    if (bytes < 3 * page) return -1;
    int rdonly = open("/dev/fb0", O_RDONLY);
    if (rdonly < 0) return -1;
    void *read_map = mmap(NULL, page, PROT_READ, MAP_SHARED, rdonly, 0);
    close(rdonly);
    if (read_map == MAP_FAILED) return -1;
    int denied = mprotect(read_map, page, PROT_READ | PROT_WRITE) < 0 && errno == EACCES;
    if (munmap(read_map, page) != 0 || !denied ||
        mprotect(mapping, page, PROT_READ) != 0 ||
        mprotect(mapping, page, PROT_READ | PROT_WRITE) != 0) return -1;

    volatile uint32_t *first_pixel = mapping;
    uint32_t saved_pixel = *first_pixel;
    uint32_t child_pixel = saved_pixel ^ 0x00204080U;
    pid_t child = fork();
    if (child < 0) return -1;
    if (child == 0) {
        if (close(fd) != 0 || munmap((char *)mapping + page, page) != 0) _exit(1);
        *first_pixel = child_pixel;
        _exit(0); /* The kernel must detach both mappings around the hole. */
    }
    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    int shared = *first_pixel == child_pixel;
    *first_pixel = saved_pixel;
    if (waited != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0 || !shared) return -1;
    return munmap((char *)mapping + page, page);
}

static int test_fb0_bridge(void) {
    int fd = open("/dev/fb0", O_RDWR);
    if (fd < 0) {
        printf("[v95_probe] FAIL open /dev/fb0 errno=%d\n", errno);
        return -1;
    }

    struct fb_var_screeninfo var;
    struct fb_fix_screeninfo fix;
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
    if (test_fb0_lifetime(map_ptr, fd, fix.smem_len) != 0) {
        printf("[v95_probe] FAIL fb fork, partial munmap or mprotect errno=%d\n", errno);
        munmap(map_ptr, fix.smem_len);
        close(fd);
        return -1;
    }
    if (munmap(map_ptr, fix.smem_len) != 0) {
        printf("[v95_probe] FAIL fb munmap errno=%d\n", errno);
        close(fd);
        return -1;
    }
    int graphics_ok = test_graphics_ioctls(fd, var);
    close(fd);
    if (!graphics_ok) return -1;
    printf("[v95_probe] FB0 OK res=%ux%u bpp=%u id=%s smem=%u mmap_rw=OK oob_reject=OK lifetime=OK\n",
           var.xres, var.yres, var.bits_per_pixel, fix.id, fix.smem_len);
    return 0;
}

static int test_evdev_overflow(int event_fd) {
    const unsigned long step_cmd = 0xC0104D02UL; /* FipSOs synthetic pointer step */
    int mouse_fd = open("/dev/input/mouse0", O_RDWR);
    if (mouse_fd < 0) return -1;
    for (unsigned i = 0; i < 88; ++i) {
        unsigned long step = i % 2 == 0 ? 0x00010001UL : 0xFFFFFFFFUL;
        if (ioctl(mouse_fd, step_cmd, step) < 0) {
            close(mouse_fd);
            return -1;
        }
    }
    close(mouse_fd);

    struct input_event ev;
    if (read(event_fd, &ev, sizeof(ev)) != (ssize_t)sizeof(ev) ||
        ev.type != EV_SYN || ev.code != SYN_DROPPED) return -1;
    const uint16_t types[] = {EV_REL, EV_REL, EV_SYN};
    const uint16_t codes[] = {REL_X, REL_Y, SYN_REPORT};
    unsigned remaining = 0;
    while (read(event_fd, &ev, sizeof(ev)) == (ssize_t)sizeof(ev)) {
        unsigned part = remaining++ % 3;
        if (ev.type != types[part] || ev.code != codes[part]) return -1;
    }
    if (errno != EAGAIN || remaining != 255) return -1;
    printf("[v95_probe] EVDEV ring wrapped, SYN_DROPPED and %u complete records\n", remaining);
    return 0;
}

static int test_mice_reads(void) {
    int mice = open("/dev/input/mice", O_RDONLY | O_NONBLOCK);
    if (mice < 0) return 0;
    int mouse = open("/dev/input/mouse0", O_RDWR);
    if (mouse < 0) {
        close(mice);
        return 0;
    }
    const unsigned long synth = 0xC0104D02UL;
    const unsigned long step = 0x0005FFFCUL; /* dx=-4 and dy=+5 on screen. */
    struct pollfd watch = {.fd = mice, .events = POLLIN};
    uint8_t packet[3];
    int ok = ioctl(mouse, synth, step) >= 0 && poll(&watch, 1, 0) == 1 &&
             (watch.revents & POLLIN) != 0 && read(mice, packet, 1) == 1 &&
             poll(&watch, 1, 0) == 1 && (watch.revents & POLLIN) != 0 &&
             read(mice, packet + 1, 2) == 2 && packet[0] == 0x38 &&
             packet[1] == 0xFC && packet[2] == 0xFB && read(mice, packet, 1) == -1 && errno == EAGAIN;
    close(mouse);
    close(mice);
    if (ok) printf("[v95_probe] Mice partial reads, sign and poll OK\n");
    else printf("[v95_probe] FAIL /dev/input/mice partial read errno=%d\n", errno);
    return ok;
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
    struct input_id id = {0};
    char short_name[] = {0, 'Z'};
    char name0[64] = {0}, name1[64] = {0};
    uint8_t evbits0[8] = {0}, evbits1[8] = {0}, keybits[96] = {0}, relbits[8] = {0};
    if (ioctl(ev0, EVIOCGVERSION, &ver) < 0 || ver != 0x00010001U ||
        ioctl(ev0, EVIOCGID, &id) != 0 || id.bustype != BUS_I8042 ||
        ioctl(ev0, EVIOCGNAME(sizeof(name0)), name0) != (int)sizeof("FipSOs Keyboard") ||
        ioctl(ev1, EVIOCGNAME(sizeof(name1)), name1) != (int)sizeof("FipSOs Mouse") ||
        ioctl(ev0, EVIOCGNAME(1), short_name) != 1 || short_name[0] != 'F' || short_name[1] != 'Z' ||
        ioctl(ev0, EVIOCGNAME(0), (void *)0) != 0 ||
        ioctl(ev0, EVIOCGBIT(0, sizeof(evbits0)), evbits0) != (int)sizeof(evbits0) ||
        ioctl(ev1, EVIOCGBIT(0, sizeof(evbits1)), evbits1) != (int)sizeof(evbits1) ||
        ioctl(ev0, EVIOCGBIT(EV_KEY, sizeof(keybits)), keybits) != (int)sizeof(keybits) ||
        ioctl(ev1, EVIOCGBIT(EV_REL, 1), relbits) != 1) {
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
    if (test_evdev_overflow(ev1) != 0) {
        printf("[v95_probe] FAIL evdev ring overflow errno=%d\n", errno);
        close(ev0);
        close(ev1);
        return -1;
    }

    struct input_event ev;
    errno = 0;
    if (ioctl(ev0, _IOC(_IOC_READ, 'E', 1, 3), &ver) != -1 || errno != ENOTTY ||
        read(ev0, &ev, sizeof(ev) - 1) != -1 || errno != EINVAL) {
        printf("[v95_probe] FAIL evdev short fixed command or read errno=%d\n", errno);
        close(ev0);
        close(ev1);
        return -1;
    }
    while (read(ev0, &ev, sizeof(ev)) == (ssize_t)sizeof(ev)) {}
    errno = 0;
    if (read(ev0, &ev, sizeof(ev)) >= 0 || errno != EAGAIN) {
        printf("[v95_probe] FAIL event0 nonblock expected EAGAIN got errno=%d\n", errno);
        close(ev0);
        close(ev1);
        return -1;
    }

    int mirror = open("/dev/input/event0", O_RDONLY | O_NONBLOCK);
    int epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event watch = {.events = EPOLLIN | EPOLLET, .data.u64 = 95};
    if (mirror < 0 || epoll_fd < 0 || epoll_ctl(epoll_fd, EPOLL_CTL_ADD, ev0, &watch) != 0 ||
        epoll_wait(epoll_fd, &watch, 1, 0) != 0) {
        printf("[v95_probe] FAIL evdev epoll setup errno=%d\n", errno);
        if (epoll_fd >= 0) close(epoll_fd);
        if (mirror >= 0) close(mirror);
        close(ev0);
        close(ev1);
        return -1;
    }
    printf("[v95_probe] EVDEV_READY wait_keys\n");
    fflush(stdout);

    unsigned down[2] = {0}, up[2] = {0}, syn[2] = {0}, edges = 0;
    int poll_seen = 0;
    int fds[] = {ev0, mirror};
    struct pollfd pfd = {.fd = mirror, .events = POLLIN};
    for (unsigned iter = 0; iter < 60 && (up[0] != 3 || up[1] != 3); ++iter) {
        int ready = epoll_wait(epoll_fd, &watch, 1, 150);
        if (ready < 0 || (ready == 1 && (!(watch.events & EPOLLIN) || watch.data.u64 != 95))) break;
        if (ready == 1) ++edges;
        int polled = poll(&pfd, 1, 0);
        if (polled < 0) break;
        if (polled == 1 && (pfd.revents & POLLIN)) poll_seen = 1;
        for (unsigned j = 0; j < 2; ++j) {
            unsigned char raw[sizeof(ev) + 1];
            ssize_t count;
            while ((count = read(fds[j], raw, sizeof(raw))) == (ssize_t)sizeof(ev)) {
                memcpy(&ev, raw, sizeof(ev));
                if (ev.type == EV_SYN && ev.code == SYN_REPORT) ++syn[j];
                if (ev.type != EV_KEY || (ev.code != KEY_A && ev.code != KEY_BACKSPACE)) continue;
                unsigned bit = ev.code == KEY_A ? 1U : 2U;
                if (ev.value == 1) down[j] |= bit;
                if (ev.value == 0) up[j] |= bit;
            }
        }
    }

    close(epoll_fd);
    close(mirror);
    close(ev0);
    close(ev1);
    if (down[0] != 3 || up[0] != 3 || down[1] != 3 || up[1] != 3 ||
        syn[0] < 4 || syn[1] < 4 || edges < 2 || !poll_seen) {
        printf("[v95_probe] FAIL evdev presses=%u/%u releases=%u/%u syn=%u/%u edges=%u\n",
               down[0], down[1], up[0], up[1], syn[0], syn[1], edges);
        return -1;
    }
    printf("[v95_probe] EVDEV OK name0=%s name1=%s syn=%u epoll_edges=%u independent_open=OK\n",
           name0, name1, syn[0], edges);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--vt-text") == 0) {
        int tty = open("/dev/tty0", O_RDWR);
        return tty < 0 || !vt_mode(tty, KD_TEXT);
    }
    if (test_fb0_bridge() != 0) return 1;
    if (!test_mice_reads()) return 1;
    if (test_evdev_bridge() != 0) return 1;
    if (v95_clipboard_probe() != 0) return 1;
    printf("[v95_probe] PASS\n");
    fflush(stdout);
    return 0;
}
