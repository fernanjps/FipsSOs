/* Exercise xdg-shell v3 over the probe's real socket, including a submenu
 * beyond the parent window. Each buffer uses its own part of the released pool. */
enum { MENU = 32, SUBMENU = 40, POS = 1, XDG = 2, ROLE = 3, BUF = 4 };

static void popup_event(WlProbe *p, uint32_t id, uint16_t op, const uint8_t *pay, uint32_t len) {
    if (id == ID_POINTER) {
        if (op == 0 && len == 16) p->focus = get32(pay + 4);
        if (op == 1) p->focus = 0;
        if ((op == 0 && len == 16) || (op == 2 && len == 12)) {
            p->px = get32(pay + len - 8) / 256;
            p->py = get32(pay + len - 4) / 256;
        }
        if (op == 3 && len == 16 && get32(pay + 12)) {
            if (get32(pay + 8) == 0x111 && p->focus == ID_SURFACE) p->right = get32(pay);
            if (get32(pay + 8) == 0x110 && p->focus == SUBMENU &&
                p->px < 96 && p->py < 60) p->selected = 1;
        }
        return;
    }
    const uint32_t base = id >= SUBMENU ? SUBMENU : MENU;
    if (id == base + ROLE && op == 0 && len == 16) {
        const int child = base == SUBMENU;
        p->configured = get32(pay) == (child ? 100U : 260U) && get32(pay + 4) == (child ? 28U : 100U)
            && get32(pay + 8) == (child ? 96U : 144U) && get32(pay + 12) == (child ? 60U : 94U);
    }
    if (id == base + XDG && op == 0 && len == 4 && p->configured) p->popup_serial = get32(pay);
    if (id == base + ROLE && op == 1 && !len) p->done = 100U * p->done + base;
}

static int map_popup(WlProbe *p, uint32_t *pixels, uint32_t base) {
    const int child = base == SUBMENU;
    const uint32_t w = child ? 96 : 144, h = child ? 60 : 94;
    const uint32_t offset = child ? 144 * 94 : 0;
    for (uint32_t i = 0; i < w * h; ++i) pixels[offset + i] = child ? 0x612CD6 : 0xE05A14;
#define REQUEST(id, op, ...) do { \
    const uint32_t args[] = {__VA_ARGS__}; \
    if (wl_send_msg(p->fd, id, op, args, sizeof(args) / sizeof(*args), -1)) return -1; \
} while (0)
    p->configured = p->popup_serial = 0;
    REQUEST(ID_COMPOSITOR, 0, base);
    REQUEST(ID_XDG_BASE, 2, base + XDG, base);
    REQUEST(ID_XDG_BASE, 1, base + POS);
    REQUEST(base + POS, 1, w, h);
    REQUEST(base + POS, 2, child ? 99 : 259, child ? 27 : 99, 1, 1);
    REQUEST(base + POS, 3, 8);
    REQUEST(base + POS, 4, 8);
    REQUEST(base + POS, 5, 63);
    REQUEST(base + XDG, 2, base + ROLE, child ? MENU + XDG : ID_XDG_SURF, base + POS);
    REQUEST(base + ROLE, 1, ID_SEAT, p->right);
    if (wl_send_msg(p->fd, base + POS, 0, NULL, 0, -1) ||
        wl_send_msg(p->fd, base, 6, NULL, 0, -1) || wl_roundtrip(p, ID_SYNC_FINAL) ||
        !p->popup_serial || p->got_error || p->done) return -1;
    REQUEST(base + XDG, 4, p->popup_serial);
    REQUEST(ID_SHM_POOL, 0, base + BUF, offset * 4, w, h, w * 4, 1);
    REQUEST(base, 1, base + BUF, 0, 0);
    REQUEST(base, 9, 0, 0, w, h);
#undef REQUEST
    if (wl_send_msg(p->fd, base, 6, NULL, 0, -1) || wl_roundtrip(p, ID_SYNC_FINAL)) return -1;
    return p->got_error || p->done ? -1 : 0;
}

static int popup_session(WlProbe *p, uint32_t *pixels) {
    for (int i = 0; i < 160 && !p->right && !p->got_close; ++i)
        if (wl_pump(p, 100) < 0) return -1;
    if (p->got_close) return 0;
    if (!p->right || map_popup(p, pixels, MENU) || map_popup(p, pixels, SUBMENU)) return -1;
    puts("[v108_wl] POPUPS_MAPPED");
    fflush(stdout);
    for (int i = 0; i < 160 && !p->selected; ++i)
        if (wl_pump(p, 100) < 0) return -1;
    if (!p->selected) return -1;
    printf("[v108_wl] SUBMENU_CLICK x=%u y=%u\n", p->px, p->py);
    fflush(stdout);
    for (int i = 0; i < 160 && p->done != SUBMENU * 100 + MENU; ++i)
        if (wl_pump(p, 100) < 0) return -1;
    if (p->done != SUBMENU * 100 + MENU) return -1;
    for (uint32_t base = SUBMENU; base >= MENU; base -= SUBMENU - MENU) {
        const uint32_t ids[] = {base + ROLE, base + XDG, base, base + BUF};
        for (unsigned i = 0; i < 4; ++i)
            if (wl_send_msg(p->fd, ids[i], 0, NULL, 0, -1)) return -1;
    }
    if (wl_roundtrip(p, ID_SYNC_FINAL) || p->got_error) return -1;
    puts("[v108_wl] POPUPS_CLOSED");
    fflush(stdout);
    return 0;
}
