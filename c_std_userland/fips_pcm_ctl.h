/* Minimal ALSA external CTL plugin (control_external.h 1.0.0 ABI) so ctl.default
 * probes succeed cleanly without /dev/snd/controlC0. Included by fips_pcm.c. */
#ifndef FIPS_PCM_CTL_H
#define FIPS_PCM_CTL_H

typedef struct CtlExt CtlExt;
struct CtlExtCb {
    void (*close)(CtlExt *);
    int (*elem_count)(CtlExt *);
    int (*elem_list)(CtlExt *, unsigned, void *);
    unsigned long (*find_elem)(CtlExt *, const void *);
    void *elem_ops[16];
    void (*subscribe_events)(CtlExt *, int);
    int (*read_event)(CtlExt *, void *, unsigned *);
    void *poll_ops[3];
};
struct CtlExt {
    unsigned version;
    int card_idx;
    char id[16], driver[16], name[32], longname[80], mixername[80];
    int poll_fd;
    const struct CtlExtCb *callback;
    void *private_data, *handle;
    int nonblock, subscribed;
    void *tlv_rw_ops;
};
_Static_assert(offsetof(struct CtlExt, poll_fd) == 0xe8
               && offsetof(struct CtlExt, handle) == 0x100
               && offsetof(struct CtlExt, nonblock) == 0x108
               && offsetof(struct CtlExtCb, subscribe_events) == 20 * sizeof(void *),
               "snd_ctl_ext ABI mismatch");
extern int snd_ctl_ext_create(CtlExt *, const char *, int);
extern int snd_ctl_ext_delete(CtlExt *);

static void ctl_close(CtlExt *ext) { free(ext); }
static int ctl_elem_count(CtlExt *ext) { return ext ? 0 : -EINVAL; }
static int ctl_elem_list(CtlExt *ext, unsigned off, void *id) {
    (void)off; return ext && id ? -ENOENT : -EINVAL;
}
static unsigned long ctl_find_elem(CtlExt *ext, const void *id) {
    (void)ext; (void)id; return (unsigned long)-1;
}
static void ctl_subscribe(CtlExt *ext, int subscribe) { if (ext && subscribe >= 0) ext->subscribed = !!subscribe; }
static int ctl_read_event(CtlExt *ext, void *id, unsigned *mask) {
    return ext && id && mask ? -EAGAIN : -EINVAL;
}

static const struct CtlExtCb ctl_callbacks = {
    .close = ctl_close,
    .elem_count = ctl_elem_count,
    .elem_list = ctl_elem_list,
    .find_elem = ctl_find_elem,
    .subscribe_events = ctl_subscribe,
    .read_event = ctl_read_event,
};

char __snd_ctl_fips_open_dlsym_control_001;
int _snd_ctl_fips_open(void **handlep, const char *name, void *root, void *conf, int mode) {
    (void)root;
    (void)conf;
    if (!handlep) return -EINVAL;
    *handlep = NULL;
    if (!name) return -EINVAL;
    CtlExt *ext = calloc(1, sizeof *ext);
    if (!ext) return -ENOMEM;
    ext->version = 0x10000;
    ext->card_idx = 0;
#define CTL_COPY(field, literal) do { \
    _Static_assert(sizeof(literal) <= sizeof(ext->field), "oversize CTL field"); \
    memcpy(ext->field, literal, sizeof(literal)); \
} while (0)
    CTL_COPY(id, "fipsos");
    CTL_COPY(driver, "intel_hda");
    CTL_COPY(name, "FipSOs Intel HDA");
    CTL_COPY(longname, "FipSOs Intel HDA Multi-Stream Mixer");
    CTL_COPY(mixername, "FipSOs Mixer");
#undef CTL_COPY
    ext->poll_fd = -1;
    ext->callback = &ctl_callbacks;
    int rc = snd_ctl_ext_create(ext, name, mode);
    if (rc < 0) {
        free(ext);
        return rc;
    }
    *handlep = ext->handle;
    return 0;
}

#endif /* FIPS_PCM_CTL_H */
