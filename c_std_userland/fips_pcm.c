/* ALSA external PCM for Alpine/musl x86-64. cubeb negotiates float or S16.
 * The worker submits 10 ms S16_LE blocks and retires only frames consumed by HDA. */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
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
    void (*params[3])(void);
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
extern int snd_pcm_ioplug_create(Plug *, const char *, int, int);
extern int snd_pcm_ioplug_delete(Plug *);
extern int snd_pcm_ioplug_set_param_list(Plug *, int, unsigned, const unsigned *);
extern int snd_pcm_ioplug_set_param_minmax(Plug *, int, unsigned, unsigned);

#define DSP_IOCTL_OUTPUT_DELAY 0xc0105016UL
#define DSP_IOCTL_OUTPUT_ACTIVE 0xc0105017UL
enum { CAP = 16384, CHUNK = 480, HDA_HIGH_WATER = 6144, S16_LE = 2, FLOAT_LE = 14 };
typedef struct {
    Plug io;
    pthread_t worker;
    int dsp, error, running, quit, draining;
    unsigned generation, waits, drains;
    pthread_mutex_t lock;
    Frames sent, submitted, done, kernel_backlog;
    uint32_t ring[CAP];
} Pcm;

static void notify(Pcm *p) {
    uint64_t one = 1;
    while (write(p->io.poll_fd, &one, sizeof one) < 0 && errno == EINTR) {}
}

/* Allow two blocks to collect before the first write. Bound the wait for
 * small negotiated ALSA buffers and always flush the exact tail on drain. */
static Frames next_block(Pcm *p, uint32_t *buf) {
    Frames n = p->sent - p->submitted;
    if (!p->running || p->error || !n) return 0;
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
    if (bytes > 0 && !(bytes % 4) && (Frames)bytes / 4 <= n)
        p->submitted += (Frames)bytes / 4;
    else if (n && bytes >= 0) p->error = -EIO;
    else if (bytes < 0 && permanent_error(write_err)) p->error = -write_err;
    if (backlog < 0 && !p->error && (!delay_err || permanent_error(delay_err)))
        p->error = delay_err ? -delay_err : -EIO;
    if (p->error) notify(p);
    else if (backlog >= 0) retire(p, (Frames)backlog);
}

static void *consume(void *arg) {
    Pcm *p = arg;
    uint32_t buf[CHUNK];
    for (;;) {
        pthread_mutex_lock(&p->lock);
        if (p->quit) { pthread_mutex_unlock(&p->lock); return NULL; }
        int ring_crowded = !p->draining && p->submitted > p->done
            && p->kernel_backlog > HDA_HIGH_WATER - CHUNK;
        Frames n = ring_crowded ? 0 : next_block(p, buf);
        if (!n && (p->submitted == p->done || p->error)) {
            pthread_mutex_unlock(&p->lock);
            usleep(2000);
            continue;
        }
        unsigned epoch = p->generation;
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

/* Called under lock. This only changes the file's playback state. The first
 * successful write owns RUN, and the timer stops it after the last tail. */
static int set_running(Pcm *p, int active) {
    if (active == p->running) return 0;
    int rc;
    do { rc = ioctl(p->dsp, DSP_IOCTL_OUTPUT_ACTIVE, (unsigned long)active); }
    while (rc < 0 && errno == EINTR);
    if (rc < 0) return -errno;
    p->running = active;
    return 0;
}

static int pause_pcm(Plug *io, int pause) {
    Pcm *p = (Pcm *)io;
    pthread_mutex_lock(&p->lock);
    int rc = p->quit ? -ECANCELED : (!pause && p->error) ? p->error : set_running(p, !pause);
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
    p->error = set_running(p, 0);
    int rc = p->error;
    if (!p->quit) notify(p);
    pthread_mutex_unlock(&p->lock);
    return rc;
}
static long position(Plug *io) {
    Pcm *p = (Pcm *)io;
    pthread_mutex_lock(&p->lock);
    long pos = p->error ? p->error : (long)p->done;
    pthread_mutex_unlock(&p->lock);
    return pos;
}
static int latency(Plug *io, long *frames) {
    Pcm *p = (Pcm *)io;
    pthread_mutex_lock(&p->lock);
    *frames = (long)(p->sent - p->done);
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
    float value;
    memcpy(&value, src, sizeof value);
    if (value != value) return 0;
    if (value >= 1.0f) return INT16_MAX;
    if (value <= -1.0f) return INT16_MIN;
    return (int16_t)(value * 32768.0f);
}

static long transfer(Plug *io, const Area *a, Frames offset, Frames n) {
    Pcm *p = (Pcm *)io;
    unsigned bytes = io->format == S16_LE ? 2 : 4;
    unsigned stride = bytes * io->channels;
    if ((io->format != S16_LE && io->format != FLOAT_LE) || io->rate != 48000 ||
        !io->channels || io->channels > 2 || !a || a->step != stride * 8 ||
        a->first % 8 || !a->addr) return -EINVAL;
    uintptr_t base = (uintptr_t)a->addr;
    if (a->first / 8 > UINTPTR_MAX - base) return -EINVAL;
    base += a->first / 8;
    Frames available = (UINTPTR_MAX - base) / stride;
    if (offset > available || n > available - offset) return -EINVAL;
    const char *data = (const char *)(base + offset * stride);
    pthread_mutex_lock(&p->lock);
    Frames free_frames = CAP - (p->sent - p->done);
    if (n > free_frames) n = free_frames;
    int err = p->error;
    if (!err) {
        for (Frames i = 0; i < n; ++i, data += stride) {
            uint16_t left = (uint16_t)sample(data, io->format);
            uint16_t right = io->channels == 1 ? left : (uint16_t)sample(data + bytes, io->format);
            p->ring[p->sent++ % CAP] = (uint32_t)left | ((uint32_t)right << 16);
        }
    }
    pthread_mutex_unlock(&p->lock);
    return err ? err : n ? (long)n : -EAGAIN;
}
static int revents(Plug *io, struct pollfd *fds, unsigned count, unsigned short *out) {
    if (!count) return -EINVAL;
    *out = fds[0].revents & (POLLERR | POLLHUP | POLLNVAL);
    if (fds[0].revents & POLLIN) {
        uint64_t v;
        while (read(io->poll_fd, &v, sizeof v) < 0 && errno == EINTR) {}
        *out |= POLLOUT;
    }
    return 0;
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
    unsigned epoch = p->generation;
    Frames target = p->sent;
    int rc = p->error;
    if (!rc && p->done < target) rc = set_running(p, 1);
    p->draining = !rc;
    // A prepare/stop cancels this drain. Never wait on a new generation.
    Frames progress = p->done;
    unsigned stalled = 0;
    while (!rc && p->done < target) {
        pthread_mutex_unlock(&p->lock);
        usleep(1000);
        pthread_mutex_lock(&p->lock);
        if (p->generation != epoch) { rc = -ECANCELED; break; }
        rc = p->error;
        if (p->done != progress) { progress = p->done; stalled = 0; }
        else if (++stalled >= 1000 && !rc) rc = -ETIMEDOUT;
    }
    if (p->generation == epoch) p->draining = 0;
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
    close(p->dsp);
    close(io->poll_fd);
    free(p);
    return 0;
}
static const struct Callbacks callbacks = {
    .start=start, .stop=reset, .pointer=position, .transfer=transfer, .close=release,
    .prepare=reset, .pause=pause_pcm, .drain=drain, .revents=revents, .delay=latency
};

static int configure(Plug *io) {
    const unsigned limits[][2] = {
        {3,3}, {S16_LE,FLOAT_LE}, {1,2}, {48000,48000}, {256,16384}, {1024,CAP*2}, {2,16}
    };
    for (int i = 0; i < 7; ++i) {
        int rc = i < 2 ? snd_pcm_ioplug_set_param_list(io, i, i + 1, limits[i])
                       : snd_pcm_ioplug_set_param_minmax(io, i, limits[i][0], limits[i][1]);
        if (rc < 0) return rc;
    }
    return 0;
}

char __snd_pcm_fips_open_dlsym_pcm_001;
int _snd_pcm_fips_open(void **pcm, const char *name, void *root, void *conf, int stream, int mode) {
    (void)root;
    (void)conf;
    if (stream) return -ENODEV;
    int dsp = open("/dev/dsp", O_WRONLY | O_CLOEXEC);
    if (dsp < 0) return -ENODEV;
    if (ioctl(dsp, 0xc0105012UL, 48000UL) < 0) {
        int rc = -errno;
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
    if (rc < 0) { release(io); return rc; }
    rc = configure(io);
    if (rc < 0) { snd_pcm_ioplug_delete(io); return rc; }
    static const char ready[] = "[alsa] FipSOs Intel HDA PCM open\n";
    if (write(STDERR_FILENO, ready, sizeof ready - 1) < 0) { /* optional diagnostic */ }
    *pcm = io->pcm;
    return 0;
fail:
    if (io->poll_fd >= 0) close(io->poll_fd);
    close(dsp);
    free(p);
    return -EAGAIN;
}
