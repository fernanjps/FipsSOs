#include "c_std_userland/fips_pcm.c"
#include <assert.h>

extern int snd_pcm_set_params(void *, int, int, unsigned, unsigned, int, unsigned);
void test_pcm(void) {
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
