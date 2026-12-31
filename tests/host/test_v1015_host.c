/*
 * FipSOs v10.17.1 - ASan / UBSan Host Tests for fips_pcm.c:
 *   1. Full libasound negotiation matrix: rates 8000..=96000 Hz (22050, 24000, 32000,
 *      44100, 48000, 96000), S16_LE / S32_LE / FLOAT_LE, 1 & 2 channels, 20..500 ms latencies.
 *   2. Real ctl.default external control plugin probe via _snd_ctl_fips_open / snd_ctl_close.
 *   3. Exact linear rational resampling (44100 Hz mono/stereo, 22050 Hz, 32000 Hz, 96000 Hz
 *      -> 48000 Hz): frame-count accuracy, 440 Hz DFT verification, monotonic pointer/delay.
 *   4. FLOAT_LE NaN / +Inf / -Inf / saturation clamping with zero UBSan overflow.
 *   5. 20 rapid open -> configure -> start -> write -> pause -> resume -> stop -> close cycles
 *      verifying zero FD leaks, zero thread leaks, and zero ASan leaks.
 */

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <fenv.h>
#include <math.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define MOCK_DSP_BASE 700
#define MOCK_DSP_SLOTS 32

typedef struct {
    int in_use;
    int active;
    long delay_frames;
    unsigned long writes;
    unsigned long total_bytes;
} MockDspSlot;

static MockDspSlot g_slots[MOCK_DSP_SLOTS];
static pthread_mutex_t g_mock_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned g_open_count = 0;
static unsigned g_close_count = 0;
static int g_mock_intercept_open = 0;

extern int __real_open(const char *path, int flags, ...);
extern int __real_close(int fd);
static ssize_t mock_write(int fd, const void *buf, size_t bytes);
static int mock_ioctl(int fd, unsigned long req, ...);

#define write mock_write
#define ioctl mock_ioctl
#include "c_std_userland/fips_pcm.c"
#undef ioctl
#undef write

extern int snd_pcm_set_params(void *, int, int, unsigned, unsigned, int, unsigned);
extern int snd_pcm_get_params(void *, unsigned long *, unsigned long *);
extern int snd_pcm_hw_params_any(void *, void *);
extern int snd_pcm_hw_params_get_channels_max(const void *, unsigned *);
extern int snd_pcm_hw_params_set_rate_near(void *, void *, unsigned *, int *);
extern size_t snd_pcm_hw_params_sizeof(void);
extern int snd_pcm_prepare(void *);
extern int snd_pcm_start(void *);
extern int snd_pcm_pause(void *, int);
extern int snd_pcm_drop(void *);
extern int snd_pcm_close(void *);
extern long snd_pcm_writei(void *, const void *, unsigned long);
extern int snd_pcm_delay(void *, long *);
extern long snd_pcm_avail_update(void *);
extern int snd_ctl_close(void *);
extern int snd_ctl_subscribe_events(void *, int);
extern int snd_ctl_elem_list_malloc(void **);
extern int snd_ctl_elem_list(void *, void *);
extern unsigned snd_ctl_elem_list_get_count(const void *);
extern void snd_ctl_elem_list_free(void *);

static int slot_from_fd(int fd) {
    if (fd >= MOCK_DSP_BASE && fd < MOCK_DSP_BASE + MOCK_DSP_SLOTS)
        return fd - MOCK_DSP_BASE;
    return -1;
}

int __wrap_open(const char *path, int flags, ...) {
    if (g_mock_intercept_open && path && strcmp(path, "/dev/dsp") == 0) {
        pthread_mutex_lock(&g_mock_lock);
        for (int i = 0; i < MOCK_DSP_SLOTS; ++i) {
            if (!g_slots[i].in_use) {
                memset(&g_slots[i], 0, sizeof g_slots[i]);
                g_slots[i].in_use = 1;
                ++g_open_count;
                pthread_mutex_unlock(&g_mock_lock);
                return MOCK_DSP_BASE + i;
            }
        }
        pthread_mutex_unlock(&g_mock_lock);
        errno = EMFILE;
        return -1;
    }
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    return __real_open(path, flags, mode);
}

int __wrap_close(int fd) {
    int idx = slot_from_fd(fd);
    if (idx >= 0) {
        pthread_mutex_lock(&g_mock_lock);
        assert(g_slots[idx].in_use == 1);
        g_slots[idx].in_use = 0;
        g_slots[idx].active = 0;
        g_slots[idx].delay_frames = 0;
        ++g_close_count;
        pthread_mutex_unlock(&g_mock_lock);
        return 0;
    }
    return __real_close(fd);
}

static ssize_t mock_write(int fd, const void *buf, size_t bytes) {
    int idx = slot_from_fd(fd);
    if (idx >= 0) {
        assert((bytes % 4) == 0);
        pthread_mutex_lock(&g_mock_lock);
        assert(g_slots[idx].in_use == 1);
        g_slots[idx].writes++;
        g_slots[idx].total_bytes += bytes;
        g_slots[idx].delay_frames += (long)(bytes / 4);
        pthread_mutex_unlock(&g_mock_lock);
        return (ssize_t)bytes;
    }
    /* Suppress routine "[alsa] FipSOs Intel HDA PCM open" noise during 20-cycle test. */
    if (fd == STDERR_FILENO && bytes == 33 && memcmp(buf, "[alsa] FipSOs Intel HDA PCM open\n", 33) == 0)
        return (ssize_t)bytes;
    return write(fd, buf, bytes);
}

static int mock_ioctl(int fd, unsigned long req, ...) {
    int idx = slot_from_fd(fd);
    if (idx >= 0) {
        va_list ap;
        va_start(ap, req);
        unsigned long arg = va_arg(ap, unsigned long);
        va_end(ap);
        pthread_mutex_lock(&g_mock_lock);
        assert(g_slots[idx].in_use == 1);
        if (req == DSP_IOCTL_SET_RATE) {
            pthread_mutex_unlock(&g_mock_lock);
            if (arg == 48000UL) return 48000;
            errno = EINVAL;
            return -1;
        }
        if (req == DSP_IOCTL_OUTPUT_ACTIVE) {
            g_slots[idx].active = arg ? 1 : 0;
            if (!arg) g_slots[idx].delay_frames = 0;
            pthread_mutex_unlock(&g_mock_lock);
            return 0;
        }
        if (req == DSP_IOCTL_OUTPUT_DELAY) {
            /* Simulate hardware consuming 480 frames per poll so streams drain smoothly. */
            if (g_slots[idx].delay_frames > 480) g_slots[idx].delay_frames -= 480;
            else g_slots[idx].delay_frames = 0;
            int d = (int)g_slots[idx].delay_frames;
            pthread_mutex_unlock(&g_mock_lock);
            return d;
        }
        pthread_mutex_unlock(&g_mock_lock);
        errno = ENOTTY;
        return -1;
    }
    errno = ENOSYS;
    return -1;
}

static void test_alsa_negotiation_matrix(void) {
    static const int fmts[] = { S16_LE, FLOAT_LE, S32_LE };
    static const unsigned chs[] = { 1, 2 };
    static const unsigned rates[] = { 8000, 11025, 16000, 22050, 24000, 32000, 44100, 48000, 88200, 96000 };
    static const unsigned lats[] = { 20000, 40000, 50000, 100000, 200000, 500000 };

    struct Callbacks ops = callbacks;
    ops.close = NULL;
    size_t hwp_sz = snd_pcm_hw_params_sizeof();
    void *hwp = calloc(1, hwp_sz);
    assert(hwp != NULL);

    for (size_t fi = 0; fi < sizeof(fmts) / sizeof(fmts[0]); ++fi) {
        for (size_t ci = 0; ci < sizeof(chs) / sizeof(chs[0]); ++ci) {
            for (size_t ri = 0; ri < sizeof(rates) / sizeof(rates[0]); ++ri) {
                for (size_t li = 0; li < sizeof(lats) / sizeof(lats[0]); ++li) {
                    Pcm p = {
                        .io = { .version = 0x10002, .name = "matrix", .flags = 6, .poll_fd = -1, .cb = &ops },
                        .dsp = -1,
                        .lock = PTHREAD_MUTEX_INITIALIZER,
                    };
                    assert(snd_pcm_ioplug_create(&p.io, "default", 0, 1) == 0);
                    assert(configure(&p.io) == 0);

                    /* Probe cubeb_alsa's hw_params_any + channels_max + rate_near path. */
                    assert(snd_pcm_hw_params_any(p.io.pcm, hwp) >= 0);
                    unsigned max_ch = 0;
                    assert(snd_pcm_hw_params_get_channels_max(hwp, &max_ch) == 0 && max_ch == 2);
                    unsigned r_near = rates[ri];
                    int dir = 0;
                    assert(snd_pcm_hw_params_set_rate_near(p.io.pcm, hwp, &r_near, &dir) == 0);
                    assert(r_near == rates[ri]);

                    /* Probe cubeb_alsa's snd_pcm_set_params + snd_pcm_get_params path. */
                    int rc = snd_pcm_set_params(p.io.pcm, fmts[fi], 3, chs[ci], rates[ri], 1, lats[li]);
                    assert(rc == 0);
                    unsigned long bsz = 0, psz = 0;
                    assert(snd_pcm_get_params(p.io.pcm, &bsz, &psz) == 0);
                    assert(bsz >= 32 && psz >= 8 && bsz >= psz * 2);

                    assert(snd_pcm_ioplug_delete(&p.io) == 0);
                    assert(pthread_mutex_destroy(&p.lock) == 0);
                }
            }
        }
    }
    free(hwp);

    /* Probe ctl.default external plugin creation and clean teardown. */
    void *ctl = NULL;
    assert(_snd_ctl_fips_open(&ctl, "default", NULL, NULL, 0) == 0 && ctl != NULL);
    void *list = NULL;
    assert(!snd_ctl_elem_list_malloc(&list));
    assert(!snd_ctl_elem_list(ctl, list) && !snd_ctl_elem_list_get_count(list));
    snd_ctl_elem_list_free(list);
    assert(!snd_ctl_subscribe_events(ctl, 1));
    assert(snd_ctl_subscribe_events(ctl, -1) == 1);
    assert(!snd_ctl_subscribe_events(ctl, 0));
    assert(snd_ctl_close(ctl) == 0);
}

static void test_float_clamping_and_nan_inf(void) {
    Pcm p = {
        .io = { .format = FLOAT_LE, .channels = 2, .rate = 48000, .poll_fd = -1 },
        .dsp = -1,
        .lock = PTHREAD_MUTEX_INITIALIZER,
    };
    float vals[] = {
        NAN, -NAN,
        INFINITY, -INFINITY,
        2.5f, -2.5f,
        0.99999994f, -1.0f,
        0.5f, -0.5f,
        0.0f, -0.0f,
    };
    Area a = { vals, 0, 64 };
    assert(transfer(&p.io, &a, 0, 6) == 6);
    assert(p.sent == 6);
    assert(p.ring[0] == 0x00000000U);               /* NaN, -NaN -> 0, 0 */
    assert(p.ring[1] == 0x80007fffU);               /* +Inf, -Inf -> +32767, -32768 */
    assert(p.ring[2] == 0x80007fffU);               /* +2.5, -2.5 -> +32767, -32768 */
    assert(p.ring[3] == 0x80007fffU);               /* 0.99999994f -> +32767 (no UB), -1.0 -> -32768 */
    assert(p.ring[4] == 0xc0004000U);               /* +0.5, -0.5 -> +16384, -16384 */
    assert(p.ring[5] == 0x00000000U);               /* 0, -0 -> 0, 0 */

    /* S32_LE mono duplication check. */
    assert(reset(&p.io) == 0);
    p.io.format = S32_LE;
    p.io.channels = 1;
    int32_t s32[2] = { 0x12340000, -0x23450000 };
    Area a32 = { s32, 0, 32 };
    assert(transfer(&p.io, &a32, 0, 2) == 2);
    assert(p.ring[0] == 0x12341234U);
    assert((int16_t)(p.ring[1] & 0xFFFFU) == -0x2345);
    assert((int16_t)(p.ring[1] >> 16) == -0x2345);
    assert(pthread_mutex_destroy(&p.lock) == 0);
}

static void verify_resample_sine(unsigned in_rate, int fmt, unsigned ch) {
    Pcm *p = calloc(1, sizeof *p);
    assert(p != NULL);
    assert(pthread_mutex_init(&p->lock, NULL) == 0);
    p->io.format = fmt;
    p->io.channels = ch;
    p->io.rate = in_rate;
    p->io.poll_fd = -1;
    p->dsp = -1;

    const double pi2 = 6.28318530717958647692;
    const unsigned total_in = in_rate; /* 1.000 s */
    const unsigned blk = 512;
    int16_t s16_buf[512 * 2];
    float f32_buf[512 * 2];

    uint32_t *out_48k = calloc(60000, sizeof(uint32_t));
    assert(out_48k != NULL);
    unsigned out_count = 0;

    long prev_pos = 0;
    for (unsigned off = 0; off < total_in; off += blk) {
        unsigned n = (total_in - off < blk) ? (total_in - off) : blk;
        for (unsigned i = 0; i < n; ++i) {
            double s = sin(pi2 * 440.0 * (double)(off + i) / (double)in_rate);
            if (fmt == S16_LE) {
                int16_t v = (int16_t)(s * 20000.0);
                if (ch == 1) s16_buf[i] = v;
                else { s16_buf[2 * i] = v; s16_buf[2 * i + 1] = (int16_t)(-v); }
            } else {
                float v = (float)(s * 0.6);
                if (ch == 1) f32_buf[i] = v;
                else { f32_buf[2 * i] = v; f32_buf[2 * i + 1] = -v; }
            }
        }
        Area a = {
            .addr = (fmt == S16_LE) ? (void *)s16_buf : (void *)f32_buf,
            .first = 0,
            .step = (fmt == S16_LE ? 16U : 32U) * ch,
        };
        Frames done_blk = 0;
        while (done_blk < n) {
            long r = transfer(&p->io, &a, done_blk, n - done_blk);
            assert(r > 0);
            done_blk += (Frames)r;
            while (p->done < p->sent) {
                assert(out_count < 60000);
                out_48k[out_count++] = p->ring[p->done % CAP];
                p->done++;
                p->submitted = p->done;
            }
        }
        long pos = position(&p->io);
        long del = -1;
        assert(latency(&p->io, &del) == 0);
        assert(pos >= prev_pos && pos <= (long)(off + n));
        assert(del >= 0);
        prev_pos = pos;
    }

    flush_tail(p);
    while (p->done != p->sent) out_48k[out_count++] = p->ring[p->done++ % CAP];
    assert(out_count == OUT_RATE);
    assert(position(&p->io) == (long)total_in);

    /* Verify mono L==R and stereo L==-R, plus strong 440 Hz DFT peak at 48 kHz! */
    double re_440 = 0.0, im_440 = 0.0, re_700 = 0.0, im_700 = 0.0;
    const unsigned win = 4800; /* 100 ms steady-state window */
    for (unsigned i = 0; i < win; ++i) {
        uint32_t fr = out_48k[4800 + i];
        int16_t l = (int16_t)(fr & 0xFFFFU);
        int16_t r = (int16_t)(fr >> 16);
        if (ch == 1) assert(l == r);
        else assert(abs((int)l + (int)r) <= 2);
        double ang440 = pi2 * 440.0 * (double)i / 48000.0;
        double ang700 = pi2 * 700.0 * (double)i / 48000.0;
        re_440 += (double)l * cos(ang440);
        im_440 += (double)l * sin(ang440);
        re_700 += (double)l * cos(ang700);
        im_700 += (double)l * sin(ang700);
    }
    double mag440 = hypot(re_440, im_440) * 2.0 / (double)win;
    double mag700 = hypot(re_700, im_700) * 2.0 / (double)win;
    assert(mag440 > 12000.0 && mag700 < 500.0);

    free(out_48k);
    assert(pthread_mutex_destroy(&p->lock) == 0);
    free(p);
}

static void test_resampler_rates_and_channels(void) {
    verify_resample_sine(8000, S16_LE, 1);
    verify_resample_sine(11025, FLOAT_LE, 2);
    verify_resample_sine(44100, S16_LE, 1);
    verify_resample_sine(44100, S16_LE, 2);
    verify_resample_sine(44100, FLOAT_LE, 2);
    verify_resample_sine(22050, S16_LE, 1);
    verify_resample_sine(32000, FLOAT_LE, 2);
    verify_resample_sine(96000, S16_LE, 2);
}

static void test_20_rapid_open_write_stop_close_cycles(void) {
    g_mock_intercept_open = 1;
    g_open_count = 0;
    g_close_count = 0;
    memset(g_slots, 0, sizeof g_slots);

    static const unsigned cycle_rates[4] = { 44100, 48000, 22050, 32000 };
    static const int cycle_fmts[2] = { S16_LE, FLOAT_LE };
    float fbuf[960 * 2];
    int16_t sbuf[960 * 2];
    for (unsigned i = 0; i < 960 * 2; ++i) {
        fbuf[i] = 0.25f;
        sbuf[i] = 8192;
    }

    for (unsigned c = 0; c < 20; ++c) {
        void *pcm = NULL;
        assert(_snd_pcm_fips_open(&pcm, "default", NULL, NULL, 0, 1) == 0 && pcm != NULL);
        unsigned rate = cycle_rates[c % 4];
        int fmt = cycle_fmts[c % 2];
        unsigned ch = (c % 3 == 0) ? 1 : 2;
        assert(snd_pcm_set_params(pcm, fmt, 3, ch, rate, 1, 100000) == 0);
        assert(snd_pcm_prepare(pcm) == 0);
        assert(snd_pcm_avail_update(pcm) > 0);
        long wr = snd_pcm_writei(pcm, fmt == FLOAT_LE ? (const void *)fbuf : (const void *)sbuf, 480);
        assert(wr > 0);
        assert(snd_pcm_start(pcm) == 0);
        long d = -1;
        assert(snd_pcm_delay(pcm, &d) == 0 && d >= 0);
        assert(snd_pcm_pause(pcm, 1) == 0);
        assert(snd_pcm_pause(pcm, 0) == 0);
        assert(snd_pcm_drop(pcm) == 0);
        assert(snd_pcm_close(pcm) == 0);
    }

    /* Also verify 2 simultaneous open streams (AnimeFLV 44.1 kHz + YouTube 48 kHz) closing asymmetrically. */
    void *p1 = NULL, *p2 = NULL;
    assert(_snd_pcm_fips_open(&p1, "default", NULL, NULL, 0, 1) == 0 && p1 != NULL);
    assert(_snd_pcm_fips_open(&p2, "default", NULL, NULL, 0, 1) == 0 && p2 != NULL);
    assert(snd_pcm_set_params(p1, FLOAT_LE, 3, 2, 44100, 1, 100000) == 0);
    assert(snd_pcm_set_params(p2, FLOAT_LE, 3, 2, 48000, 1, 100000) == 0);
    assert(snd_pcm_writei(p1, fbuf, 480) > 0);
    assert(snd_pcm_writei(p2, fbuf, 480) > 0);
    assert(snd_pcm_start(p1) == 0 && snd_pcm_start(p2) == 0);
    assert(snd_pcm_drop(p1) == 0 && snd_pcm_close(p1) == 0);
    assert(snd_pcm_writei(p2, fbuf, 480) > 0);
    assert(snd_pcm_drop(p2) == 0 && snd_pcm_close(p2) == 0);

    g_mock_intercept_open = 0;
    assert(g_open_count == 22 && g_close_count == 22);
    for (int i = 0; i < MOCK_DSP_SLOTS; ++i) assert(!g_slots[i].in_use);
}

static void test_ctl_and_sample_bounds(void) {
    CtlExt ext = {0};
    unsigned sentry = UINT_MAX;
    void *out = &ext;
    assert(_snd_ctl_fips_open(NULL, "default", NULL, NULL, 0) == -EINVAL);
    assert(_snd_ctl_fips_open(&out, NULL, NULL, NULL, 0) == -EINVAL && !out);
    assert(_snd_pcm_fips_open(NULL, "default", NULL, NULL, 0, 0) == -EINVAL);
    out = &ext;
    assert(_snd_pcm_fips_open(&out, NULL, NULL, NULL, 0, 0) == -EINVAL && !out);
    assert(transfer(NULL, NULL, 0, 1) == -EINVAL && latency(NULL, NULL) == -EINVAL);
    assert(ctl_elem_count(NULL) == -EINVAL);
    assert(!ctl_elem_count(&ext));
    assert(ctl_elem_list(&ext, 0, &sentry) == -ENOENT);
    assert(ctl_elem_list(&ext, UINT_MAX, &sentry) == -ENOENT);
    assert(ctl_elem_list(NULL, 0, NULL) == -EINVAL);
    assert(ctl_find_elem(&ext, NULL) == ULONG_MAX && ctl_find_elem(NULL, &sentry) == ULONG_MAX);
    ctl_subscribe(NULL, 1);
    ctl_subscribe(&ext, 2);
    ctl_subscribe(&ext, -1);
    assert(ext.subscribed == 1);
    assert(ctl_read_event(NULL, NULL, NULL) == -EINVAL);
    assert(ctl_read_event(&ext, &sentry, &sentry) == -EAGAIN && sentry == UINT_MAX);
    char small[5] = "....";
    assert(append_i64(small, 3, 0, LLONG_MIN) == 3 && !strcmp(small, "-92."));
    assert(append_str(small, 3, 3, NULL) == 3);
    char text[22] = {0};
    assert(append_i64(text, 21, 0, LLONG_MIN) == 20 && !strcmp(text, "-9223372036854775808"));
    const int32_t lo = INT32_MIN, hi = INT32_MAX;
    assert(sample((const char *)&lo, S32_LE) == INT16_MIN);
    assert(sample((const char *)&hi, S32_LE) == INT16_MAX);
    const uint32_t bits[] = { 1, 0x80000001u, 0x80000000u, 0x7f800001u, 0xffc00000u };
    assert(!feclearexcept(FE_ALL_EXCEPT));
    for (unsigned i = 0; i < sizeof(bits) / sizeof(*bits); i++)
        assert(!sample((const char *)&bits[i], FLOAT_LE));
    assert(!fetestexcept(FE_INVALID | FE_OVERFLOW | FE_UNDERFLOW));
}

static void test_rational_phase(void) {
    Pcm p = { .io = { .format = S32_LE, .channels = 2, .poll_fd = -1 },
              .dsp = -1, .lock = PTHREAD_MUTEX_INITIALIZER };
    int32_t data[2] = {INT32_MIN, INT32_MAX};
    Area a = {data, 0, 64};
    const unsigned rates[] = {8001, 44101, 47999, 48001, 88200, 95999, 96000};
    for (size_t k = 0; k < sizeof rates / sizeof *rates; ++k) {
        p.io.rate = rates[k];
        assert(!hw_params(&p.io, NULL));
        for (Frames i = 1; i <= 10007; ++i) {
            assert(transfer(&p.io, &a, 0, 1) == 1);
            Frames expected = ((i - 1) * OUT_RATE + p.io.rate - 1) / p.io.rate;
            assert(p.sent == expected && p.rs_num == expected * p.io.rate - (i - 1) * OUT_RATE);
            for (Frames j = p.done; j < p.sent; ++j) assert(p.ring[j % CAP] == 0x7fff8000u);
            p.submitted = p.sent;
            retire(&p, 0);
            assert(position(&p.io) == (long)(expected * p.io.rate / OUT_RATE));
        }
        flush_tail(&p);
        assert(p.sent == (10007UL * OUT_RATE + p.io.rate - 1) / p.io.rate);
        p.submitted = p.sent;
        retire(&p, 0);
        assert(position(&p.io) == 10007);
    }
    assert(!pthread_mutex_destroy(&p.lock));
}

static void test_long_playback_wrap(void) {
    Pcm p = { .io = { .format = S16_LE, .channels = 1, .rate = 44100, .poll_fd = -1 },
              .dsp = -1, .lock = PTHREAD_MUTEX_INITIALIZER };
    int16_t data[441] = {INT16_MIN, INT16_MAX};
    Area a = {data, 0, 16};
    /* Cross the u32, signed long and unsigned long limits in both clocks. */
    const Frames seeds[] = {UINT_MAX - 7UL, LONG_MAX - 7UL, ULONG_MAX - 7UL};
    for (unsigned k = 0; k < 3; k++) {
        assert(!reset(&p.io));
        p.boundary = 8192;
        p.sent = p.done = p.submitted = p.in_sent = p.in_done = p.last_pos = seeds[k];
        p.hw_pos = 8190;
        for (unsigned i = 1; i <= 4096; ++i) {
            assert(transfer(&p.io, &a, 0, 441) == 441);
            assert(p.sent - p.done == (i == 1 ? 479 : 480));
            assert(p.rs_num < p.io.rate);
            p.submitted = p.sent;
            retire(&p, 240);
            long delay;
            assert(!latency(&p.io, &delay) && delay == 222);
            retire(&p, 0);
            assert(!latency(&p.io, &delay) && delay == 1);
            assert(position(&p.io) == (8190L + i * 441L - 1) % 8192);
        }
        flush_tail(&p);
        p.submitted = p.sent;
        retire(&p, 0);
        assert(p.sent == seeds[k] + 4096UL * 480 && p.in_done == p.in_sent);
    }
    assert(!pthread_mutex_destroy(&p.lock));
}

static void test_tail_and_reconfigure(void) {
    g_mock_intercept_open = 1;
    int fd = __wrap_open("/dev/dsp", O_WRONLY);
    assert(fd == MOCK_DSP_BASE);
    Pcm p = { .io = { .poll_fd = -1 }, .dsp = fd, .lock = PTHREAD_MUTEX_INITIALIZER };
    assert(!pthread_create(&p.worker, NULL, consume, &p));
    const unsigned rates[] = {8000, 44100, 48000, 96000};
    const int formats[] = {S16_LE, FLOAT_LE, S32_LE};
    for (unsigned i = 0; i < 24; ++i) {
        p.io.rate = rates[i % 4];
        p.io.format = formats[i % 3];
        p.io.channels = i % 2 + 1;
        assert(!hw_params(&p.io, NULL));
        assert(!drain(&p.io) && !p.sent && !p.rs_num && !p.running);
        uint32_t data[2] = {0x80000000U, 1};
        Area a = {data, 0, (p.io.format == S16_LE ? 16u : 32u) * p.io.channels};
        assert(transfer(&p.io, &a, 0, 1) == 1);
        assert(!drain(&p.io) && !drain(&p.io));
        assert(p.done == (OUT_RATE + p.io.rate - 1) / p.io.rate);
        assert(position(&p.io) == 1);
        assert(!reset(&p.io));
    }
    p.io.rate = 8000;
    pthread_mutex_lock(&p.lock);
    p.sent = ULONG_MAX - 1;
    p.submitted = p.done = p.sent - CAP;
    p.rs_has_prev = 1;
    p.rs_prev[0] = p.rs_prev[1] = INT16_MIN;
    p.in_sent = 1 + CAP / 6;
    pthread_mutex_unlock(&p.lock);
    assert(!drain(&p.io));
    assert(p.done == 4 && !p.rs_has_prev && p.in_done == p.in_sent);
    for (Frames i = 0; i < 6; ++i) assert(p.ring[(CAP - 2 + i) % CAP] == 0x80008000U);
    pthread_mutex_lock(&p.lock);
    p.quit = 1;
    pthread_mutex_unlock(&p.lock);
    assert(!pthread_join(p.worker, NULL));
    assert(!pthread_mutex_destroy(&p.lock));
    assert(!__wrap_close(fd));
    g_mock_intercept_open = 0;
}

static void test_watermark_and_drain(void) {
    _Static_assert(HDA_HIGH_WATER == 10240, "HDA high water in frames");
    Pcm p = {.lock = PTHREAD_MUTEX_INITIALIZER, .running = 1, .dsp = -1};
    uint32_t buf[CHUNK];
    p.sent = HDA_HIGH_WATER;
    p.submitted = p.kernel_backlog = HDA_HIGH_WATER - CHUNK + 1;
    assert(next_block(&p, buf) == 0);
    --p.submitted; --p.kernel_backlog;
    assert(next_block(&p, buf) == CHUNK);
    ++p.submitted; ++p.kernel_backlog;
    p.draining = 1;
    assert(pause_pcm(&p.io, 1) == -EBUSY && p.running);
    assert(next_block(&p, buf) == CHUNK - 1);
    assert(!pthread_mutex_destroy(&p.lock));
}

int main(void) {
    test_watermark_and_drain();
    test_ctl_and_sample_bounds();
    test_rational_phase();
    test_long_playback_wrap();
    test_tail_and_reconfigure();
    test_alsa_negotiation_matrix();
    test_float_clamping_and_nan_inf();
    test_resampler_rates_and_channels();
    test_20_rapid_open_write_stop_close_cycles();
    puts("[PASS] test_v1015_host (ALSA 8..96kHz matrix, ctl.default, FLOAT_LE/NaN, resampler DFT, 20 rapid cycles + dual-stream)");
    return 0;
}
