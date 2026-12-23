#include <assert.h>
#include <unistd.h>

static ssize_t check_submit(int fd, const void *buf, size_t bytes);
#define write check_submit
#include "c_std_userland/fips_pcm.c"
#undef write

static Pcm *active;
static ssize_t check_submit(int fd, const void *buf, size_t bytes) {
    if (!active || fd != active->dsp) return write(fd, buf, bytes);
    /* Exactly at submission, a pause/reset must not pass the worker. */
    assert(pthread_mutex_trylock(&active->lock) == EBUSY);
    assert(active->running && bytes == CHUNK * 4);
    active->quit = 1;
    return (ssize_t)bytes;
}

static void test_stop_order(void) {
    Pcm p = {.io={.poll_fd=-1}, .dsp=-2, .running=1, .sent=2*CHUNK,
             .lock=PTHREAD_MUTEX_INITIALIZER};
    active = &p;
    assert(consume(&p) == NULL && p.quit && p.submitted == CHUNK);
    active = NULL;
    p.running = 0;
    assert(!reset(&p.io) && !p.submitted && !p.sent);
    assert(!pthread_mutex_destroy(&p.lock));
}

extern int snd_pcm_set_params(void *, int, int, unsigned, unsigned, int, unsigned);
static void test_blocks(void) {
    Pcm p = {.io={.format=S16_LE,.channels=2,.rate=48000,.poll_fd=-1},
             .lock=PTHREAD_MUTEX_INITIALIZER, .dsp=-1};
    uint32_t frames[CHUNK * 2 + 3], block[CHUNK];
    for (unsigned i=0; i<CHUNK*2+3; ++i) frames[i]=i+1;
    Area a={frames,0,32};
    Area wrap={(void *)UINTPTR_MAX,8,32};
    assert(transfer(&p.io,NULL,0,1)==-EINVAL);
    assert(transfer(&p.io,&wrap,0,1)==-EINVAL);
    assert(transfer(&p.io,&a,(Frames)-1,1)==-EINVAL);
    assert(transfer(&p.io,&a,1,(Frames)-1)==-EINVAL);
    assert(!p.sent);
    assert(transfer(&p.io,NULL,0,1)==-EINVAL);
    assert(transfer(&p.io,&a,UINTPTR_MAX,CHUNK)==-EINVAL);
    assert(transfer(&p.io,&a,0,CHUNK)==CHUNK);
    assert(!next_block(&p,block) && start(&p.io)==-EBADF && !p.running);
    p.running=1;
    assert(!next_block(&p,block)); /* first period waits for prebuffer */
    assert(transfer(&p.io,&a,CHUNK,CHUNK+3)==CHUNK+3);
    for (int i=0; i<2; ++i) {
        assert(next_block(&p,block)==CHUNK);
        assert(!memcmp(block,frames+i*CHUNK,sizeof block));
        p.submitted+=CHUNK;
        assert(p.running && !p.generation);
    }
    retire(&p,CHUNK*2+3072);
    assert(!position(&p.io)); /* initial silence */
    retire(&p,CHUNK);
    assert(position(&p.io)==CHUNK);
    assert(!next_block(&p,block));
    p.draining=1;
    assert(next_block(&p,block)==3 && block[2]==CHUNK*2+3);
    p.submitted+=3;
    retire(&p,0);
    p.running=0;
    assert(p.sent==p.done && !reset(&p.io));
    assert(!p.running && !p.submitted && !p.draining && p.generation==1);
    p.done=p.submitted=p.sent=CAP-10;
    p.running=1;
    assert(transfer(&p.io,NULL,0,1)==-EINVAL);
    assert(transfer(&p.io,&a,UINTPTR_MAX,CHUNK)==-EINVAL);
    assert(transfer(&p.io,&a,0,CHUNK)==CHUNK);
    assert(next_block(&p,block)==CHUNK && !memcmp(block,frames,sizeof block));
    assert(!pthread_mutex_destroy(&p.lock));
}

static void *cancel_drain(void *arg) {
    Pcm *p = arg;
    for (;;) {
        pthread_mutex_lock(&p->lock);
        if (p->draining) {
            p->running = 0; /* No host DSP ioctl in reset. */
            pthread_mutex_unlock(&p->lock);
            assert(!reset(&p->io));
            return NULL;
        }
        pthread_mutex_unlock(&p->lock);
        usleep(100);
    }
}

static void test_generation_change(void) {
    Pcm p = {.io={.poll_fd=-1}, .dsp=-1, .lock=PTHREAD_MUTEX_INITIALIZER};
    assert(!drain(&p.io) && !p.running && !p.draining);
    p.running = 1;
    p.sent = CHUNK;
    pthread_t stop;
    assert(!pthread_create(&stop, NULL, cancel_drain, &p));
    assert(drain(&p.io) == -ECANCELED);
    assert(!pthread_join(stop, NULL));
    assert(!p.drains && !p.draining && !p.sent && !p.done && p.generation == 1);
    p.draining = 1;
    assert(drain(&p.io) == -EBUSY && p.draining);
    p.quit = 1;
    assert(drain(&p.io) == -ECANCELED && !p.drains);
    assert(!pthread_mutex_destroy(&p.lock));
}

static void *wait_for_quit(void *arg) {
    Pcm *p = arg;
    for (;;) {
        pthread_mutex_lock(&p->lock);
        int quit = p->quit;
        pthread_mutex_unlock(&p->lock);
        if (quit) return NULL;
        usleep(100);
    }
}

static void *close_during_drain(void *arg) {
    Pcm *p = arg;
    for (;;) {
        pthread_mutex_lock(&p->lock);
        int active_drain = p->draining;
        pthread_mutex_unlock(&p->lock);
        if (active_drain) {
            assert(!release(&p->io));
            return NULL;
        }
        usleep(100);
    }
}

static void test_close_during_drain(void) {
    Pcm *p = calloc(1, sizeof(*p));
    assert(p && !pthread_mutex_init(&p->lock, NULL));
    p->io.poll_fd = p->dsp = -1;
    p->running = 1;
    p->sent = CHUNK;
    pthread_t closer;
    assert(!pthread_create(&p->worker, NULL, wait_for_quit, p));
    assert(!pthread_create(&closer, NULL, close_during_drain, p));
    assert(drain(&p->io) == -ECANCELED);
    assert(!pthread_join(closer, NULL));
}

void test_pcm(void) {
    test_close_during_drain();
    test_generation_change();
    test_stop_order();
    test_blocks();
    // Exercise real libasound negotiation without submitting any PCM on host.
    struct Callbacks ops = callbacks;
    ops.close = NULL;
    Pcm cfg = {.io={.version=0x10002,.name="format check",.flags=6,.poll_fd=-1,.cb=&ops},
               .lock=PTHREAD_MUTEX_INITIALIZER,.dsp=-1};
    assert(!snd_pcm_ioplug_create(&cfg.io,"test",0,1));
    assert(!configure(&cfg.io));
    assert(!snd_pcm_set_params(cfg.io.pcm,2,3,2,48000,0,50000));
    assert(cfg.io.size && cfg.io.period && cfg.io.size <= CAP);
    assert(!snd_pcm_ioplug_delete(&cfg.io));
    assert(!pthread_mutex_destroy(&cfg.lock));
    Pcm p = {.io={.format=2,.channels=2,.rate=48000,.size=1024},
             .lock=PTHREAD_MUTEX_INITIALIZER, .dsp=-1};
    uint32_t frames[4] = {0x12345678, 2, 3, 4};
    Area a={frames,0,32};
    Area wrap={(void *)UINTPTR_MAX,8,32};
    assert(transfer(&p.io,NULL,0,1)==-EINVAL);
    assert(transfer(&p.io,&wrap,0,1)==-EINVAL);
    assert(transfer(&p.io,&a,(Frames)-1,1)==-EINVAL);
    assert(transfer(&p.io,&a,1,(Frames)-1)==-EINVAL);
    assert(!p.sent);
    p.done=p.sent=CAP-2;
    assert(transfer(&p.io,&a,0,4)==4 && p.ring[0]==3 && p.ring[CAP-2]==frames[0]);
    long delay;
    assert(position(&p.io)==CAP-2 && !latency(&p.io,&delay) && delay==4);
    float floats[] = {1.5f,-1.5f,0.5f,-0.5f};
    Area stereo={floats,0,64};
    p.io.format=FLOAT_LE;
    assert(transfer(&p.io,&stereo,0,2)==2);
    assert(p.ring[2]==0x80007fffU && p.ring[3]==0xc0004000U);
    p.io.format=S16_LE;
    p.io.rate=44100;
    assert(transfer(&p.io,&a,0,4)==-EINVAL);
    p.io.rate=48000;
    p.sent=p.done+CAP;
    assert(transfer(&p.io,&a,0,4)==-EAGAIN);
    p.error=-ENODEV;
    assert(position(&p.io)==-ENODEV && transfer(&p.io,&a,0,4)==-ENODEV);
    assert(!pthread_mutex_destroy(&p.lock));
    void *pcm=NULL;
    if (access("/dev/dsp",F_OK)<0)
        assert(_snd_pcm_fips_open(&pcm,"default",NULL,NULL,0,0)==-ENODEV && !pcm);
}
