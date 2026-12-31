/* ALSA external PCM + CTL plugin for Alpine/musl x86-64.
 * Supports 8000..=96000 Hz (linear rational resampler -> 48000 Hz), mono/stereo,
 * S16_LE / S32_LE / FLOAT_LE, multi-stream /dev/dsp mixing, and ctl.default. */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <limits.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <unistd.h>

/* Public alsa-lib pcm_ioplug.h 1.0.2 ABI. No dependency on host libasound-dev. */
typedef struct Plug Plug;
typedef unsigned long Frames;
typedef struct { void *addr; unsigned first, step; } Area;
struct Callbacks {
    int (*start)(Plug *), (*stop)(Plug *);
    long (*pointer)(Plug *);
    long (*transfer)(Plug *, const Area *, Frames, Frames);
    int (*close)(Plug *);
    int (*hw_params)(Plug *, void *);
    int (*hw_free)(Plug *);
    int (*sw_params)(Plug *, void *);
    int (*prepare)(Plug *), (*drain)(Plug *), (*pause)(Plug *, int);
    void (*optional[3])(void);
    int (*revents)(Plug *, struct pollfd *, unsigned, unsigned short *);
    void (*dump)(void);
    int (*delay)(Plug *, long *);
    void (*maps[3])(void);
};
struct Plug {
    unsigned version;
    const char *name;
    unsigned flags;
    int poll_fd;
    unsigned poll_events, mmap_rw;
    const struct Callbacks *cb;
    void *private_data, *pcm;
    int stream, state;
    volatile Frames appl_ptr, hw_ptr;
    int nonblock, access, format;
    unsigned channels, rate;
    Frames period, size;
};
extern int snd_pcm_sw_params_get_boundary(const void *, Frames *);
extern int snd_pcm_ioplug_create(Plug *, const char *, int, int);
extern int snd_pcm_ioplug_delete(Plug *);
extern int snd_pcm_ioplug_set_param_list(Plug *, int, unsigned, const unsigned *);
extern int snd_pcm_ioplug_set_param_minmax(Plug *, int, unsigned, unsigned);

#define DSP_IOCTL_SET_RATE      0xc0105012UL
#define DSP_IOCTL_OUTPUT_DELAY  0xc0105016UL
#define DSP_IOCTL_OUTPUT_ACTIVE 0xc0105017UL
enum {
    CAP = 16384, CHUNK = 480, HDA_HIGH_WATER = 10240,
    OUT_RATE = 48000, MIN_RATE = 8000, MAX_RATE = 96000,
    S16_LE = 2, S32_LE = 10, FLOAT_LE = 14
};

typedef struct {
    Plug io;
    pthread_t worker;
    int dsp, error, running, quit, draining;
    uint64_t generation;
    unsigned waits, drains;
    pthread_mutex_t lock;
    Frames sent, submitted, done, kernel_backlog;
    Frames in_sent, in_done, boundary, last_pos, hw_pos;
    unsigned rs_num;
    int rs_has_prev;
    int16_t rs_prev[2];
    uint32_t ring[CAP];
} Pcm;

/* Pure-POSIX error-only logger (zero glibc stdio/fortify symbols under -nostdlib). */
static size_t append_str(char *dst, size_t cap, size_t pos, const char *s) {
    while (s && pos < cap && *s) dst[pos++] = *s++;
    return pos;
}

static size_t append_i64(char *dst, size_t cap, size_t pos, long long v) {
    char tmp[24];
    unsigned long long u;
    size_t n = 0;
    if (v < 0) {
        if (pos < cap) dst[pos++] = '-';
        u = (unsigned long long)(-(v + 1)) + 1ULL;
    } else {
        u = (unsigned long long)v;
    }
    do { tmp[n++] = (char)('0' + (u % 10ULL)); u /= 10ULL; } while (u && n < sizeof tmp);
    while (n && pos < cap) dst[pos++] = tmp[--n];
    return pos;
}

static void log_pcm_err(const char *op, unsigned rate, int fmt, unsigned ch, int err) {
    char buf[160];
    size_t pos = append_str(buf, sizeof buf, 0, "[alsa] fips_pcm err op=");
    pos = append_str(buf, sizeof buf, pos, op);
    pos = append_i64(buf, sizeof buf, append_str(buf, sizeof buf, pos, " rate="), (long long)rate);
    pos = append_i64(buf, sizeof buf, append_str(buf, sizeof buf, pos, " fmt="), (long long)fmt);
    pos = append_i64(buf, sizeof buf, append_str(buf, sizeof buf, pos, " ch="), (long long)ch);
    pos = append_i64(buf, sizeof buf, append_str(buf, sizeof buf, pos, " err="), (long long)err);
    if (pos < sizeof buf) buf[pos++] = '\n';
    if (write(STDERR_FILENO, buf, pos) < 0) { /* diagnostic best-effort */ }
}

static void notify(Pcm *p) {
    if (p->io.poll_fd < 0) return;
    uint64_t one = 1;
    while (write(p->io.poll_fd, &one, sizeof one) < 0 && errno == EINTR) {}
}

static int valid_format(int fmt) { return fmt == S16_LE || fmt == S32_LE || fmt == FLOAT_LE; }
static int valid_rate(unsigned rate) { return rate >= MIN_RATE && rate <= MAX_RATE; }
static int is_resampled(const Plug *io) { return valid_rate(io->rate) && io->rate != OUT_RATE; }
static void reset_resampler(Pcm *p) {
    p->in_sent = p->in_done = p->last_pos = p->hw_pos = 0;
    p->rs_num = 0;
    p->rs_has_prev = 0;
    p->rs_prev[0] = p->rs_prev[1] = 0;
}

/* Caller holds lock. Maps retired 48 kHz output frames back to monotonic input frames. */
static Frames sync_in_done(Pcm *p) {
    if (!is_resampled(&p->io)) return p->done;
    /* Relative distances survive unsigned wrap. One interpolation interval
     * is held until the next sample or drain. rs_num is the overshoot. */
    Frames num = (p->sent - p->done) * p->io.rate + (p->rs_has_prev ? OUT_RATE : 0);
    Frames pending = num > p->rs_num ? (num - p->rs_num + OUT_RATE - 1) / OUT_RATE : 0;
    if (pending < p->in_sent - p->in_done) p->in_done = p->in_sent - pending;
    return p->in_done;
}

/* Allow two blocks to collect before the first write. Bound the wait for
 * small negotiated ALSA buffers and always flush the exact tail on drain. */
static Frames next_block(Pcm *p, uint32_t *buf) {
    Frames n = p->sent - p->submitted;
    if (!p->running || p->error || !n) return 0;
    /* Units here are stereo frames, not bytes. A drain must flush the tail. */
    if (!p->draining && p->submitted != p->done && p->kernel_backlog > HDA_HIGH_WATER - CHUNK)
        return 0;
    Frames target = p->submitted ? CHUNK : CHUNK * 2;
    if (!p->draining && n < target && p->waits++ < 4) return 0;
    p->waits = 0;
    if (n > CHUNK) n = CHUNK;
    for (Frames i = 0; i < n; ++i) buf[i] = p->ring[(p->submitted + i) % CAP];
    return n;
}

static void retire(Pcm *p, Frames backlog) {
    if (backlog > CAP) backlog = CAP;
    p->kernel_backlog = backlog;
    /* Backlog can exceed submitted audio during the kernel's silence preroll. */
    if (backlog < p->submitted - p->done) {
        p->done = p->submitted - backlog;
        (void)sync_in_done(p);
        notify(p);
    }
}

static int permanent_error(int err) {
    return err && err != EINTR && err != EAGAIN && err != EBUSY;
}

/* Caller holds lock. A failed delay query is never a zero-frame backlog.
 * Account for accepted bytes even when the following query must be retried. */
static void complete_block(Pcm *p, Frames n, ssize_t bytes, int write_err,
                           long backlog, int delay_err) {
    int prev_err = p->error;
    if (bytes > 0 && !(bytes % 4) && (Frames)bytes / 4 <= n)
        p->submitted += (Frames)bytes / 4;
    else if (n && bytes >= 0) p->error = -EIO;
    else if (bytes < 0 && permanent_error(write_err)) p->error = -write_err;
    if (backlog < 0 && !p->error && (!delay_err || permanent_error(delay_err)))
        p->error = delay_err ? -delay_err : -EIO;
    if (p->error) {
        if (!prev_err && p->dsp >= 0)
            log_pcm_err("worker", p->io.rate, p->io.format, p->io.channels, p->error);
        notify(p);
    } else if (backlog >= 0) {
        retire(p, (Frames)backlog);
    }
}

static void *consume(void *arg) {
    Pcm *p = arg;
    uint32_t buf[CHUNK];
    for (;;) {
        pthread_mutex_lock(&p->lock);
        if (p->quit) { pthread_mutex_unlock(&p->lock); return NULL; }
        Frames n = next_block(p, buf);
        if (!n && (p->submitted == p->done || p->error)) {
            pthread_mutex_unlock(&p->lock);
            usleep(2000);
            continue;
        }
        uint64_t epoch = p->generation;
        /* Serialize one bounded block with pause/reset. Checking the generation
         * after write alone allowed an old block to restart a stopped stream. */
        ssize_t bytes = n ? write(p->dsp, buf, n * 4) : 0;
        int err = bytes < 0 ? errno : 0;
        pthread_mutex_unlock(&p->lock);
        long backlog = ioctl(p->dsp, DSP_IOCTL_OUTPUT_DELAY, 0UL);
        int delay_err = backlog < 0 ? errno : 0;
        pthread_mutex_lock(&p->lock);
        if (epoch == p->generation)
            complete_block(p, n, bytes, err, backlog, delay_err);
        pthread_mutex_unlock(&p->lock);
        if (bytes <= 0) usleep(2000);
    }
}

/* Called under lock. Updates only this descriptor's independent mixer session. */
static int set_running(Pcm *p, int active) {
    if (active == p->running) return 0;
    int rc;
    do { rc = ioctl(p->dsp, DSP_IOCTL_OUTPUT_ACTIVE, (unsigned long)active); }
    while (rc < 0 && errno == EINTR);
    if (rc < 0) {
        int err = -errno;
        if (p->dsp >= 0) log_pcm_err("active", p->io.rate, p->io.format, p->io.channels, err);
        return err;
    }
    p->running = active;
    return 0;
}

static int pause_pcm(Plug *io, int pause) {
    Pcm *p = (Pcm *)io;
    pthread_mutex_lock(&p->lock);
    /* A concurrent pause would discard the DMA tail and stall the drainer. */
    int rc = p->quit ? -ECANCELED : (p->draining && pause) ? -EBUSY :
        (!pause && p->error) ? p->error : set_running(p, !pause);
    if (!pause && rc == 0 && p->sent - p->done < CAP) notify(p);
    pthread_mutex_unlock(&p->lock);
    return rc;
}

static int start(Plug *io) { return pause_pcm(io, 0); }

static int reset(Plug *io) {
    Pcm *p = (Pcm *)io;
    pthread_mutex_lock(&p->lock);
    /* A final stop on an already inactive stream may discard software
     * counters after the worker exits. Never touch the DSP during close. */
    if (p->quit && p->running) { pthread_mutex_unlock(&p->lock); return -ECANCELED; }
    ++p->generation;
    p->sent = p->submitted = p->done = p->kernel_backlog = 0;
    p->draining = p->waits = 0;
    reset_resampler(p);
    p->error = set_running(p, 0);
    int rc = p->error;
    if (!p->quit) notify(p);
    pthread_mutex_unlock(&p->lock);
    return rc;
}

static int hw_params(Plug *io, void *params) {
    (void)params;
    Pcm *p = (Pcm *)io;
    if (!valid_format(io->format) || !valid_rate(io->rate) || !io->channels || io->channels > 2) {
        if (p->dsp >= 0) log_pcm_err("hw_params", io->rate, io->format, io->channels, -EINVAL);
        return -EINVAL;
    }
    return reset(io);
}

static int sw_params(Plug *io, void *params) {
    Frames boundary;
    int rc = snd_pcm_sw_params_get_boundary(params, &boundary);
    if (rc < 0 || !boundary || boundary > LONG_MAX) return rc < 0 ? rc : -EINVAL;
    Pcm *p = (Pcm *)io;
    pthread_mutex_lock(&p->lock);
    p->boundary = boundary;
    pthread_mutex_unlock(&p->lock);
    return 0;
}

static long position(Plug *io) {
    Pcm *p = (Pcm *)io;
    pthread_mutex_lock(&p->lock);
    Frames now = sync_in_done(p);
    Frames boundary = p->boundary ? p->boundary : (Frames)LONG_MAX + 1;
    p->hw_pos = (p->hw_pos + (now - p->last_pos) % boundary) % boundary;
    p->last_pos = now;
    long pos = p->error ? p->error : (long)p->hw_pos;
    pthread_mutex_unlock(&p->lock);
    return pos;
}

static int latency(Plug *io, long *frames) {
    if (!io || !frames) return -EINVAL;
    Pcm *p = (Pcm *)io;
    pthread_mutex_lock(&p->lock);
    if (!is_resampled(io)) {
        *frames = (long)(p->sent - p->done);
    } else {
        Frames done_in = sync_in_done(p);
        *frames = (long)(p->in_sent - done_in);
    }
    int err = p->error;
    pthread_mutex_unlock(&p->lock);
    return err;
}

static int16_t sample(const char *src, int format) {
    if (format == S16_LE) {
        int16_t value;
        memcpy(&value, src, sizeof value);
        return value;
    }
    if (format == S32_LE) {
        uint32_t value;
        memcpy(&value, src, sizeof value);
        return (int16_t)((int32_t)((value >> 16) ^ 0x8000U) - 32768);
    }
    /* Classify IEEE-754 bits before any FP operation, including sNaN. */
    uint32_t bits;
    memcpy(&bits, src, sizeof bits);
    uint32_t magnitude = bits & 0x7fffffffU;
    if (magnitude > 0x7f800000U || magnitude < 0x00800000U) return 0;
    if (magnitude >= 0x3f800000U) return bits >> 31 ? INT16_MIN : INT16_MAX;
    float value;
    memcpy(&value, &bits, sizeof value);
    float scaled = value * 32768.0f;
    if (scaled >= 32767.0f) return INT16_MAX;
    if (scaled <= -32768.0f) return INT16_MIN;
    return (int16_t)scaled;
}

static long transfer(Plug *io, const Area *a, Frames offset, Frames n) {
    if (!io) return -EINVAL;
    Pcm *p = (Pcm *)io;
    unsigned bytes = io->format == S16_LE ? 2 : 4;
    unsigned stride = bytes * io->channels;
    if (!valid_format(io->format) || !valid_rate(io->rate) ||
        !io->channels || io->channels > 2 || !a || a->step != stride * 8 ||
        a->first % 8 || !a->addr) {
        if (p->dsp >= 0) log_pcm_err("transfer", io->rate, io->format, io->channels, -EINVAL);
        return -EINVAL;
    }
    uintptr_t base = (uintptr_t)a->addr;
    if (a->first / 8 > UINTPTR_MAX - base) return -EINVAL;
    base += a->first / 8;
    Frames available = (UINTPTR_MAX - base) / stride;
    if (offset > available || n > available - offset) return -EINVAL;
    const char *data = (const char *)(base + offset * stride);

    pthread_mutex_lock(&p->lock);
    int err = p->quit ? -ECANCELED : p->draining ? -EBUSY : p->error;
    Frames consumed = 0;
    if (!err) {
        if (io->rate == OUT_RATE) {
            Frames free_frames = CAP - (p->sent - p->done);
            if (n > free_frames) n = free_frames;
            for (Frames i = 0; i < n; ++i, data += stride) {
                uint16_t left = (uint16_t)sample(data, io->format);
                uint16_t right = io->channels == 1 ? left : (uint16_t)sample(data + bytes, io->format);
                p->ring[p->sent++ % CAP] = (uint32_t)left | ((uint32_t)right << 16);
            }
            consumed = n;
            p->in_sent += n;
        } else {
            unsigned rate = io->rate;
            for (Frames i = 0; i < n; ++i, data += stride) {
                Frames free_out = CAP - (p->sent - p->done);
                Frames needed = 0;
                if (p->rs_has_prev && p->rs_num < OUT_RATE)
                    needed = ((OUT_RATE - 1U - p->rs_num) / rate) + 1U;
                if (free_out < needed) break;

                int16_t cur_l = sample(data, io->format);
                int16_t cur_r = io->channels == 1 ? cur_l : sample(data + bytes, io->format);
                if (!p->rs_has_prev) {
                    p->rs_prev[0] = cur_l;
                    p->rs_prev[1] = cur_r;
                    p->rs_has_prev = 1;
                    p->rs_num = 0;
                } else {
                    int32_t pl = p->rs_prev[0];
                    int32_t pr = p->rs_prev[1];
                    int32_t dl = (int32_t)cur_l - pl;
                    int32_t dr = (int32_t)cur_r - pr;
                    while (p->rs_num < OUT_RATE) {
                        int16_t ol = (int16_t)(pl + (int32_t)(((int64_t)dl * (int64_t)p->rs_num) / OUT_RATE));
                        int16_t or_ = (int16_t)(pr + (int32_t)(((int64_t)dr * (int64_t)p->rs_num) / OUT_RATE));
                        p->ring[p->sent++ % CAP] = (uint32_t)(uint16_t)ol | ((uint32_t)(uint16_t)or_ << 16);
                        p->rs_num += rate;
                    }
                    p->rs_num -= OUT_RATE;
                    p->rs_prev[0] = cur_l;
                    p->rs_prev[1] = cur_r;
                }
                ++consumed;
                ++p->in_sent;
            }
        }
        if (consumed > 0 && (CAP - (p->sent - p->done)) >= CHUNK) notify(p);
    }
    pthread_mutex_unlock(&p->lock);
    return err ? err : consumed ? (long)consumed : -EAGAIN;
}

static int revents(Plug *io, struct pollfd *fds, unsigned count, unsigned short *out) {
    if (!io || !fds || !out || !count) return -EINVAL;
    *out = fds[0].revents & (POLLERR | POLLHUP | POLLNVAL);
    if (fds[0].revents & POLLIN) {
        uint64_t v;
        while (read(io->poll_fd, &v, sizeof v) < 0 && errno == EINTR) {}
        *out |= POLLOUT;
    }
    return 0;
}

/* Extend the last sample over its remaining rational interval (0..6 outputs).
 * Leave the phase intact when full. The consumer will make room. */
static void flush_tail(Pcm *p) {
    if (!p->rs_has_prev) return;
    uint32_t frame = (uint16_t)p->rs_prev[0] | ((uint32_t)(uint16_t)p->rs_prev[1] << 16);
    while (p->rs_num < OUT_RATE) {
        if (p->sent - p->done >= CAP) return;
        p->ring[p->sent++ % CAP] = frame;
        p->rs_num += p->io.rate;
    }
    p->rs_num -= OUT_RATE;
    p->rs_has_prev = 0;
}

static int drain(Plug *io) {
    Pcm *p = (Pcm *)io;
    pthread_mutex_lock(&p->lock);
    if (p->quit || p->draining) {
        int err = p->quit ? -ECANCELED : -EBUSY;
        pthread_mutex_unlock(&p->lock);
        return err;
    }
    ++p->drains;
    uint64_t epoch = p->generation;
    int rc = p->error;
    if (!rc) flush_tail(p);
    if (!rc && p->done != p->sent) rc = set_running(p, 1);
    p->draining = !rc;
    /* A prepare/stop cancels this drain. Never wait on a new generation. */
    Frames progress = p->done;
    unsigned stalled = 0;
    while (!rc && (p->done != p->sent || p->rs_has_prev)) {
        pthread_mutex_unlock(&p->lock);
        usleep(1000);
        pthread_mutex_lock(&p->lock);
        if (p->generation != epoch) { rc = -ECANCELED; break; }
        rc = p->error;
        if (!rc) flush_tail(p);
        if (p->done != progress) { progress = p->done; stalled = 0; }
        else if (++stalled >= 1000 && !rc) rc = -ETIMEDOUT;
    }
    if (p->generation == epoch) {
        if (!rc) (void)sync_in_done(p);
        p->draining = 0;
    }
    if (rc < 0 && rc != -ECANCELED && p->dsp >= 0)
        log_pcm_err("drain", io->rate, io->format, io->channels, rc);
    --p->drains;
    pthread_mutex_unlock(&p->lock);
    return rc;
}

static int release(Plug *io) {
    Pcm *p = (Pcm *)io;
    pthread_mutex_lock(&p->lock);
    p->quit = 1;
    ++p->generation;
    /* A sleeping drain must observe cancellation before its lock is destroyed. */
    while (p->drains) {
        pthread_mutex_unlock(&p->lock);
        usleep(1000);
        pthread_mutex_lock(&p->lock);
    }
    pthread_mutex_unlock(&p->lock);
    pthread_join(p->worker, NULL);
    pthread_mutex_destroy(&p->lock);
    if (p->dsp >= 0) close(p->dsp);
    if (io->poll_fd >= 0) close(io->poll_fd);
    free(p);
    return 0;
}

static const struct Callbacks callbacks = {
    .start=start, .stop=reset, .pointer=position, .transfer=transfer, .close=release,
    .hw_params=hw_params, .sw_params=sw_params, .prepare=reset, .pause=pause_pcm, .drain=drain,
    .revents=revents, .delay=latency
};

static int configure(Plug *io) {
    const unsigned access_list[1] = { 3 }; /* SND_PCM_ACCESS_RW_INTERLEAVED */
    const unsigned format_list[3] = { S16_LE, FLOAT_LE, S32_LE };
    int rc = snd_pcm_ioplug_set_param_list(io, 0, 1, access_list);
    if (rc < 0) return rc;
    rc = snd_pcm_ioplug_set_param_list(io, 1, 3, format_list);
    if (rc < 0) return rc;
    const unsigned minmax[5][2] = {
        { 1, 2 },               /* HW_CHANNELS */
        { MIN_RATE, MAX_RATE }, /* HW_RATE (8000..=96000 Hz) */
        { 64, 32768 },          /* HW_PERIOD_BYTES */
        { 256, 65536 },         /* HW_BUFFER_BYTES */
        { 2, 32 },              /* HW_PERIODS */
    };
    for (int i = 0; i < 5; ++i) {
        rc = snd_pcm_ioplug_set_param_minmax(io, i + 2, minmax[i][0], minmax[i][1]);
        if (rc < 0) return rc;
    }
    return 0;
}

char __snd_pcm_fips_open_dlsym_pcm_001;
int _snd_pcm_fips_open(void **pcm, const char *name, void *root, void *conf, int stream, int mode) {
    (void)root;
    (void)conf;
    if (!pcm) return -EINVAL;
    *pcm = NULL;
    if (!name) return -EINVAL;
    if (stream) return -ENODEV;
    int dsp = open("/dev/dsp", O_WRONLY | O_CLOEXEC);
    if (dsp < 0) {
        int err = -errno;
        if (err != -ENOENT) log_pcm_err("open_dsp", OUT_RATE, 0, 0, err);
        return err == -ENOENT ? -ENODEV : err;
    }
    if (ioctl(dsp, DSP_IOCTL_SET_RATE, (unsigned long)OUT_RATE) < 0) {
        int rc = -errno;
        log_pcm_err("set_rate", OUT_RATE, 0, 0, rc);
        close(dsp);
        return rc;
    }
    Pcm *p = calloc(1, sizeof *p);
    if (!p) { close(dsp); return -ENOMEM; }
    p->dsp = dsp;
    Plug *io = &p->io;
    io->version = 0x10002;
    io->name = "FipSOs Intel HDA";
    io->flags = 6; /* monotonic, absolute pointer up to ALSA boundary */
    io->poll_fd = eventfd(1, EFD_NONBLOCK | EFD_CLOEXEC);
    io->poll_events = POLLIN;
    io->cb = &callbacks;
    if (io->poll_fd < 0 || pthread_mutex_init(&p->lock, NULL)) goto fail;
    if (pthread_create(&p->worker, NULL, consume, p)) {
        pthread_mutex_destroy(&p->lock);
        goto fail;
    }
    int rc = snd_pcm_ioplug_create(io, name, stream, mode);
    if (rc < 0) {
        log_pcm_err("ioplug_create", OUT_RATE, 0, 0, rc);
        release(io);
        return rc;
    }
    rc = configure(io);
    if (rc < 0) {
        log_pcm_err("configure", OUT_RATE, 0, 0, rc);
        snd_pcm_ioplug_delete(io);
        return rc;
    }
    static const char ready[] = "[alsa] FipSOs Intel HDA PCM open\n";
    if (write(STDERR_FILENO, ready, sizeof ready - 1) < 0) { /* optional diagnostic */ }
    *pcm = io->pcm;
    return 0;
fail:
    log_pcm_err("init", OUT_RATE, 0, 0, -EAGAIN);
    if (io->poll_fd >= 0) close(io->poll_fd);
    close(dsp);
    free(p);
    return -EAGAIN;
}

#include "fips_pcm_ctl.h"
