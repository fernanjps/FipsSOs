#include "ui_login.hpp"

namespace fipsos::ui {

namespace {

bool ct_str_eq(const char* a, size_t alen, const char* b, size_t blen) noexcept {
    size_t max_len = (alen > blen) ? alen : blen;
    uint8_t diff = static_cast<uint8_t>(alen ^ blen);
    for (size_t i = 0; i < max_len; ++i) {
        const uint8_t ca = (i < alen) ? static_cast<uint8_t>(a[i]) : 0U;
        const uint8_t cb = (i < blen) ? static_cast<uint8_t>(b[i]) : 0U;
        diff |= static_cast<uint8_t>(ca ^ cb);
    }
    return diff == 0U;
}

bool check_cfg_login_on(const char* path) noexcept {
    const int64_t fd = fipsos::sys_openat(fipsos::AT_FDCWD, path, fipsos::O_RDONLY, 0);
    if (fd < 0) return false;
    char buf[512];
    const int64_t n = fipsos::sys_read(static_cast<uint64_t>(fd), buf, sizeof(buf) - 1);
    fipsos::sys_close(static_cast<uint64_t>(fd));
    if (n <= 0) return false;
    buf[n] = '\0';
    for (int64_t i = 0; i + 8 <= n; ++i) {
        if ((i == 0 || buf[i - 1] == '\n') &&
            buf[i] == 'l' && buf[i + 1] == 'o' && buf[i + 2] == 'g' &&
            buf[i + 3] == 'i' && buf[i + 4] == 'n' && buf[i + 5] == '=' &&
            buf[i + 6] == 'o' && buf[i + 7] == 'n') {
            return true;
        }
    }
    return false;
}

void wipe(char* buf, size_t size) noexcept {
    volatile char* dest = buf;
    while (size--) *dest++ = 0;
}

bool verify_credentials(const char* user, const char* pass) noexcept {
    const int64_t fd = fipsos::sys_openat(fipsos::AT_FDCWD, "/etc/fipsos/users.conf", fipsos::O_RDONLY, 0);
    if (fd < 0) return false;
    char buf[1024];
    size_t used = 0;
    bool complete = false;
    while (used < sizeof(buf)) {
        const int64_t n = fipsos::sys_read(fd, buf + used, sizeof(buf) - used);
        if (n <= 0) {
            complete = n == 0;
            break;
        }
        used += static_cast<size_t>(n);
    }
    fipsos::sys_close(fd);
    bool matched = false;
    const size_t ulen = str_len(user), plen = str_len(pass);
    for (size_t start = 0; complete && start < used;) {
        size_t end = start;
        while (end < used && buf[end] != '\n') ++end;
        size_t next = end + 1;
        if (end > start && buf[end - 1] == '\r') --end;
        size_t sep = start;
        for (size_t i = start; i < end; ++i) {
            if (buf[i] < ' ' || buf[i] > '~') complete = false;
            if (buf[i] == ':' && sep == start) sep = i;
        }
        if (end > start && buf[start] != '#') {
            if (buf[start] == ':' || sep == start || sep + 1 >= end ||
                sep - start >= 32 || end - sep - 1 >= 32) {
                complete = false;
            } else {
                const bool user_ok = ct_str_eq(user, ulen, buf + start, sep - start);
                const bool pass_ok = ct_str_eq(pass, plen, buf + sep + 1, end - sep - 1);
                matched |= user_ok && pass_ok;
            }
        }
        start = next;
    }
    wipe(buf, sizeof(buf));
    return complete && matched;
}

void draw_login_ui(
    const char* user,
    const char* pass,
    int focus_field,
    const char* status_msg,
    bool is_error
) noexcept {
    g_ui.clip = Rect{0, 0, g_ui.screen_w, g_ui.screen_h};
    fill_rect(0, 0, g_ui.screen_w, g_ui.screen_h, 0x0B0812U);

    const int cw = 396;
    const int ch = 296;
    const int cx = (g_ui.screen_w - cw) / 2;
    const int cy = (g_ui.screen_h - ch) / 2;

    draw_soft_shadow(cx, cy, cw, ch, 14);
    fill_round_rect(cx, cy, cw, ch, 14, 0x161121U);
    stroke_round_rect(cx, cy, cw, ch, 14, 0x5B4575U);

    fill_round_rect(cx + 1, cy + 1, cw - 2, 54, 13, 0x221930U);
    draw_text_centered("FipSOs v10.10.0 \xE2\x80\x94 Inicio de Sesi\xC3\xB3" "n", cx, cy + 8, cw, 22, 0xFBBF24U);
    draw_text_centered("Framekernel x86_64 SMP | Escritorio", cx, cy + 30, cw, 18, 0xB4A9C8U);

    const int fx = cx + 28;
    const int fw = cw - 56;

    draw_text("Usuario:", fx, cy + 74, 0xE2D9F3U, fx + fw);
    fill_round_rect(fx, cy + 92, fw, 32, 6, 0x110C19U);
    stroke_round_rect(fx, cy + 92, fw, 32, 6, (focus_field == 0) ? 0xF59E0BU : 0x3A2C4DU);
    draw_mono_text(user, fx + 10, cy + 104, 0xF8FAFCU, fx + fw - 12);

    draw_text("Clave:", fx, cy + 138, 0xE2D9F3U, fx + fw);
    fill_round_rect(fx, cy + 156, fw, 32, 6, 0x110C19U);
    stroke_round_rect(fx, cy + 156, fw, 32, 6, (focus_field == 1) ? 0xF59E0BU : 0x3A2C4DU);
    char masked[40];
    const size_t plen = str_len(pass);
    size_t m = (plen < sizeof(masked) - 1) ? plen : (sizeof(masked) - 1);
    for (size_t i = 0; i < m; ++i) masked[i] = '*';
    masked[m] = '\0';
    draw_mono_text(masked, fx + 10, cy + 168, 0xFEF3C7U, fx + fw - 12);

    draw_button(fx, cy + 206, fw, 32, "Iniciar Sesi\xC3\xB3" "n [Enter]", 0x362417U, 0xF59E0BU, 0xFEF3C7U);

    if (status_msg != nullptr && status_msg[0] != '\0') {
        draw_text_centered(status_msg, fx, cy + 250, fw, 22, is_error ? 0xFB7185U : 0x34D399U);
    } else {
        draw_text_centered("Tab=Campo | Enter=Entrar | Esc=Salir TTY", fx, cy + 250, fw, 22, 0x94A3B8U);
    }
}

} // namespace

bool login_should_enable(int argc, const char* const* argv) noexcept {
    if (argv != nullptr) {
        for (int i = 1; i < argc; ++i) {
            if (argv[i] != nullptr && str_eq(argv[i], "--login")) {
                return true;
            }
        }
    }
    if (check_cfg_login_on("/mnt/ext2/fipsos.cfg")) return true;
    if (check_cfg_login_on("/mnt/fat0/fipsos.cfg")) return true;
    if (check_cfg_login_on("/mnt/usb0/fipsos.cfg")) return true;
    return false;
}

bool run_login_screen() noexcept {
    char user[32];
    char pass[32];
    set_cstr(user, sizeof(user), "fipsos");
    pass[0] = '\0';
    size_t ulen = str_len(user);
    size_t plen = 0;
    int focus_field = 1; // Focus password field directly for fast login
    char status[48];
    status[0] = '\0';
    bool is_error = false;

    fipsos::print_literal("[ui_login] Login screen active\n");
    draw_login_ui(user, pass, focus_field, status, is_error);
    flip_full();

    while (true) {
        const int64_t ev = fipsos::sys_ioctl(static_cast<uint64_t>(g_ui.fb_fd), fipsos::FB_IOCTL_POLL_KEY, 0ULL);
        if (ev <= 0) {
            fipsos::yield_sleep_ms(12);
            continue;
        }
        if (ev == fipsos::GUI_EV_SUPER_TAP || (static_cast<uint32_t>(ev) & 0xFF00U) == fipsos::GUI_EV_SUPER_COMBO_BASE) {
            continue;
        }
        const uint8_t key = static_cast<uint8_t>(ev & 0xFFU);
        if (key == 0x1BU) {
            wipe(user, sizeof(user));
            wipe(pass, sizeof(pass));
            fipsos::print_literal("[ui_login] Cancelled by user\n");
            return false;
        }
        if (key == '\t') {
            focus_field = 1 - focus_field;
        } else if (key == '\n' || key == '\r') {
            if (verify_credentials(user, pass)) {
                wipe(pass, sizeof(pass));
                wipe(user, sizeof(user));
                fipsos::print_literal("[ui_login] Authentication succeeded\n");
                return true;
            }
            fipsos::print_literal("[ui_login] Authentication failed\n");
            set_cstr(status, sizeof(status), "Credenciales invalidas");
            is_error = true;
            wipe(pass, sizeof(pass));
            plen = 0;
        } else if (key == 0x08U || key == 0x7FU) {
            if (focus_field == 0 && ulen > 0) {
                user[--ulen] = '\0';
            } else if (focus_field == 1 && plen > 0) {
                pass[--plen] = '\0';
            }
            status[0] = '\0';
            is_error = false;
        } else if (key >= 0x20U && key < 0x7FU) {
            if (focus_field == 0 && ulen + 1 < sizeof(user)) {
                user[ulen++] = static_cast<char>(key);
                user[ulen]   = '\0';
            } else if (focus_field == 1 && plen + 1 < sizeof(pass)) {
                pass[plen++] = static_cast<char>(key);
                pass[plen]   = '\0';
            }
            status[0] = '\0';
            is_error = false;
        }

        const int cw = 396;
        const int ch = 296;
        const int cx = (g_ui.screen_w - cw) / 2;
        const int cy = (g_ui.screen_h - ch) / 2;
        draw_login_ui(user, pass, focus_field, status, is_error);
        flip_dirty_rect(Rect{cx - 6, cy - 6, cw + 14, ch + 16});
    }
}

} // namespace fipsos::ui
