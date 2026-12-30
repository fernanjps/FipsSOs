/* A freestanding dynamic client for the Alpine runtime libraries on the ext2 test disk.
 * Declare the small public ABI subset here so QA needs no host Wayland development kit. */
#include <stdint.h>
#include <stddef.h>

struct wl_interface;
struct wl_display;
typedef struct wl_proxy Proxy;
extern const struct wl_interface wl_registry_interface, wl_compositor_interface, wl_seat_interface,
    wl_subcompositor_interface, wl_data_device_manager_interface, wl_surface_interface,
    wl_pointer_interface, wl_data_source_interface, wl_data_device_interface, wl_subsurface_interface;
extern struct wl_display *wl_display_connect(const char *);
extern int wl_display_roundtrip(struct wl_display *);
extern void wl_display_disconnect(struct wl_display *);
extern Proxy *wl_proxy_marshal_flags(Proxy *, uint32_t, const struct wl_interface *,
                                     uint32_t, uint32_t, ...);
extern int wl_proxy_add_listener(Proxy *, void (**)(void), void *);
extern void wl_proxy_destroy(Proxy *);
extern uint32_t wl_proxy_get_version(Proxy *);
extern int strcmp(const char *, const char *);
extern long write(int, const void *, size_t);
extern void _exit(int);

struct global {
    const char *name;
    const struct wl_interface *interface;
    uint32_t version;
    Proxy *obj;
};
static struct global globals[] = {
    {"wl_compositor", &wl_compositor_interface, 4, NULL},
    {"wl_seat", &wl_seat_interface, 5, NULL},
    {"wl_subcompositor", &wl_subcompositor_interface, 1, NULL},
    {"wl_data_device_manager", &wl_data_device_manager_interface, 3, NULL},
};

static void bind_global(void *data, Proxy *registry, uint32_t id, const char *iface, uint32_t ver) {
    (void)data;
    for (size_t i = 0; i < sizeof globals / sizeof globals[0]; ++i) {
        struct global *g = &globals[i];
        if (strcmp(iface, g->name) || ver < g->version || g->obj) continue;
        g->obj = wl_proxy_marshal_flags(registry, 0, g->interface, g->version, 0,
                                        id, iface, g->version, NULL);
    }
}

static void destroy(Proxy *obj, uint32_t opcode) {
    wl_proxy_marshal_flags(obj, opcode, NULL, wl_proxy_get_version(obj), 1);
}

static int exercise(struct wl_display *display) {
    static void (*listener[])(void) = {(void (*)(void))bind_global, NULL};
    Proxy *registry = wl_proxy_marshal_flags((Proxy *)display, 1, &wl_registry_interface, 1, 0, NULL);
    if (!registry || wl_proxy_add_listener(registry, listener, NULL) ||
        wl_display_roundtrip(display) < 0) return 2;
    Proxy *comp = globals[0].obj, *seat = globals[1].obj;
    Proxy *sub = globals[2].obj, *mgr = globals[3].obj;
    if (!comp || !seat || !sub || !mgr) return 3;
    Proxy *ptr = wl_proxy_marshal_flags(seat, 0, &wl_pointer_interface, 5, 0, NULL);
    Proxy *dev = wl_proxy_marshal_flags(mgr, 1, &wl_data_device_interface, 3, 0, NULL, seat);
    if (!ptr || !dev) return 4;
    // Drain delete_id between batches so the library can reuse object IDs.
    for (int i = 0; i < 3; ++i) {
        Proxy *parent = wl_proxy_marshal_flags(comp, 0, &wl_surface_interface, 4, 0, NULL);
        Proxy *child = wl_proxy_marshal_flags(comp, 0, &wl_surface_interface, 4, 0, NULL);
        Proxy *source = wl_proxy_marshal_flags(mgr, 0, &wl_data_source_interface, 3, 0, NULL);
        if (!parent || !child || !source) return 5;
        Proxy *role = wl_proxy_marshal_flags(sub, 1, &wl_subsurface_interface, 1, 0, NULL, child, parent);
        if (!role) return 6;
        wl_proxy_marshal_flags(ptr, 0, NULL, 5, 0, 0U, NULL, 0, 0); // set_cursor
        wl_proxy_marshal_flags(parent, 7, NULL, 4, 0, i); // set_buffer_transform
        wl_proxy_marshal_flags(source, 0, NULL, 3, 0, "text/plain");
        destroy(source, 1);
        destroy(role, 0);
        destroy(child, 0);
        destroy(parent, 0);
        if (wl_display_roundtrip(display) < 0) return 7;
    }
    destroy(dev, 2);
    destroy(ptr, 1);
    destroy(sub, 0);
    destroy(seat, 3);
    wl_proxy_destroy(mgr);
    wl_proxy_destroy(comp);
    wl_proxy_destroy(registry);
    return wl_display_roundtrip(display) < 0 ? 8 : 0;
}

__attribute__((force_align_arg_pointer)) void _start(void) {
    struct wl_display *display = wl_display_connect(NULL);
    int rc = display ? exercise(display) : 1;
    if (display) wl_display_disconnect(display);
    if (rc) {
        char msg[] = "ALPINE_LIBWAYLAND_FAIL 0\n";
        msg[sizeof(msg) - 3] += rc;
        write(1, msg, sizeof(msg) - 1);
    } else {
        const char msg[] = "ALPINE_LIBWAYLAND_OK\n";
        write(1, msg, sizeof(msg) - 1);
    }
    _exit(rc);
}
