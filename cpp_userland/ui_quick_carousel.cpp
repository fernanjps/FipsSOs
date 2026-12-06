#include "ui_quick_carousel.hpp"
#include "ui_relief_fx.hpp"
#include "ui_split_dock.hpp"
#include "ui_app_manifest.hpp"
#include "ui_apps.hpp"
#include "ui_live_monitor.hpp"
#include "ui_wm.hpp"
#include "fips_surface.h"

namespace fipsos::ui {

namespace {

struct CarouselItem {
    const char* id;
    const char* title;
    const char* desc;
    const char* exec_path;
    int         wid;
    int         kind;
    uint32_t    accent_rgb;
};

constexpr int kCatalogCount = 12;
constexpr CarouselItem kCatalog[kCatalogCount] = {
    {"files",     "Archivos",     "Explorador VFS / ext2", "",                          2, 1, 0xFBBF24U},
    {"terminal",  "Terminal",     "PTY /dev/ptmx POSIX",   "",                          4, 0, 0xF59E0BU},
    {"monitor",   "Monitor HW",   "SMP | PageCache | perf","",                          0, 2, 0x34D399U},
    {"docker",    "Docker",       "Contenedores & Red",    "",                          3, 3, 0x38BDF8U},
    {"editor",    "Editor",       "Codigo C / Lua / Txt",  "",                          5, 4, 0x8B5CF6U},
    {"sphere3d",  "Esfera 3D",    "Z-Buffer SSE2 Phong",   "",                          1, 5, 0xA855F7U},
    {"security",  "Seguridad",    "IA Guard & Procesos",   "",                          6, 6, 0xF43F5EU},
    {"settings",  "Ajustes",      "Temas y Preferencias",  "",                          7, 7, 0xF59E0BU},
    {"browser",   "Navegador",    "Web Nativo HTTP/TLS",   "/bin/fips_browser.elf",    -1, 10, 0x38BDF8U},
    {"calc",      "Calculadora",  "IPC LibFipSOs FP64",    "/bin/fips_calc.elf",       -1, 8, 0xF59E0BU},
    {"sdk_demo",  "SDK Demo",     "PNG + Relieve libgfx",  "/bin/fips_sdk_demo.elf",   -1, 9, 0x38BDF8U},
    {"hello_win", "Hola Ventana", "Cliente IPC Nativo",    "/bin/fips_hello_win.elf",  -1, 9, 0x34D399U},
};

constexpr int kMaxPinned  = 16;
constexpr int kAnimSteps  = 6;
constexpr const char* kPrimaryCfgPath  = "/mnt/fat0/quick_carousel.cfg";
constexpr const char* kFallbackCfgPath = "/mnt/usb0/quick_carousel.cfg";

int     s_pinned[kMaxPinned]{};
int     s_pinned_count = 0;
int     s_focus        = 0;
bool    s_open         = false;
int     s_anim_step    = 0;
int     s_hover_card   = 0; // offset -2..2 when hovered, 99 if none
int     s_hover_nav    = 0; // -1 left '<', +1 right '>', 2 pin, 3 unpin, 0 none
float   s_px_off       = 0.0f;
float   s_py_off       = 0.0f;
bool    s_drag_active  = false;
int     s_drag_start_x = 0;

void log_line(const char* prefix, const char* msg) noexcept {
    char buf[160];
    size_t p = fmt_str_cap(buf, sizeof(buf), 0, prefix);
    p = fmt_str_cap(buf, sizeof(buf), p, msg);
    p = fmt_str_cap(buf, sizeof(buf), p, "\n");
    fipsos::sys_write(fipsos::FD_STDOUT, buf, p);
}

void log_kv_idx_id(const char* tag, int idx, const char* id, int count = -1) noexcept {
    char buf[160];
    size_t p = fmt_str_cap(buf, sizeof(buf), 0, "[ui_carousel] ");
    if (tag[0] != '\0') {
        p = fmt_str_cap(buf, sizeof(buf), p, tag);
        p = fmt_str_cap(buf, sizeof(buf), p, " ");
    }
    if (idx >= 0) {
        p = fmt_str_cap(buf, sizeof(buf), p, "focus=");
        p = fmt_u32(buf, p, static_cast<uint32_t>(idx), sizeof(buf));
        p = fmt_str_cap(buf, sizeof(buf), p, " app=");
        p = fmt_str_cap(buf, sizeof(buf), p, id);
    } else {
        p = fmt_str_cap(buf, sizeof(buf), p, id);
    }
    if (count >= 0) {
        p = fmt_str_cap(buf, sizeof(buf), p, " count=");
        p = fmt_u32(buf, p, static_cast<uint32_t>(count), sizeof(buf));
    }
    p = fmt_str_cap(buf, sizeof(buf), p, "\n");
    fipsos::sys_write(fipsos::FD_STDOUT, buf, p);
}

int find_catalog_by_id(const char* id) noexcept {
    for (int i = 0; i < kCatalogCount; ++i) {
        if (str_eq(kCatalog[i].id, id)) return i;
    }
    return -1;
}

bool is_catalog_pinned(int cat_idx) noexcept {
    for (int i = 0; i < s_pinned_count; ++i) {
        if (s_pinned[i] == cat_idx) return true;
    }
    return false;
}

void set_default_pinned() noexcept {
    s_pinned_count = 0;
    for (int i = 0; i < 10 && i < kCatalogCount; ++i) {
        s_pinned[s_pinned_count++] = i;
    }
    s_focus = 0;
}

Rect carousel_dirty_rect() noexcept {
    const int cw = min_i(g_ui.screen_w - 48, 860);
    const int ch = 168;
    const int cx = (g_ui.screen_w - cw) / 2;
    const int cy = g_ui.taskbar_y - ch - 12;
    return Rect{max_i(0, cx - 16), max_i(0, cy - 12), cw + 32, ch + 40};
}

void carousel_strip_rect(int& cx, int& cy, int& cw, int& ch) noexcept {
    const float u = static_cast<float>(s_anim_step) / static_cast<float>(kAnimSteps);
    const float inv = 1.0f - u;
    const float ease = 1.0f - inv * inv * inv;
    const int slide = static_cast<int>((1.0f - ease) * 24.0f + 0.5f);
    cw = min_i(g_ui.screen_w - 48, 860);
    ch = 168;
    cx = (g_ui.screen_w - cw) / 2;
    cy = g_ui.taskbar_y - ch - 8 + slide;
}

void invalidate_carousel() noexcept {
    mark_dirty(carousel_dirty_rect());
    int bx = 0, by = 0, bw = 0, bh = 0;
    split_dock_right_chevron_bounds(bx, by, bw, bh);
    mark_dirty(Rect{bx - 6, by - 6, bw + 12, bh + 12});
}

void quick_carousel_save() noexcept {
    char buf[512];
    size_t p = 0;
    for (int i = 0; i < s_pinned_count; ++i) {
        const int ci = s_pinned[i];
        if (ci >= 0 && ci < kCatalogCount) {
            p = fmt_str_cap(buf, sizeof(buf), p, kCatalog[ci].id);
            p = fmt_str_cap(buf, sizeof(buf), p, "\n");
        }
    }

    const char* paths[2] = {kPrimaryCfgPath, kFallbackCfgPath};
    for (int i = 0; i < 2; ++i) {
        const int64_t fd = fipsos::sys_openat(
            fipsos::AT_FDCWD, paths[i],
            fipsos::O_CREAT | fipsos::O_TRUNC | fipsos::O_WRONLY, 0644
        );
        if (fd >= 0) {
            fipsos::sys_write(static_cast<uint64_t>(fd), buf, p);
            fipsos::sys_close(static_cast<uint64_t>(fd));
            log_line("[ui_carousel] saved=", paths[i]);
            return;
        }
    }
    log_line("[ui_carousel] saved=", "memory");
}

void step_focus(int delta) noexcept {
    if (s_pinned_count <= 0) return;
    s_focus = (s_focus + delta) % s_pinned_count;
    if (s_focus < 0) s_focus += s_pinned_count;
    const int ci = s_pinned[s_focus];
    log_kv_idx_id("", s_focus, kCatalog[ci].id);
    invalidate_carousel();
}

void launch_focused_item() noexcept {
    if (s_pinned_count <= 0) return;
    const int ci = s_pinned[s_focus];
    const CarouselItem& item = kCatalog[ci];

    char msg[128];
    size_t p = fmt_str_cap(msg, sizeof(msg), 0, item.id);
    p = fmt_str_cap(msg, sizeof(msg), p, " title=");
    fmt_str_cap(msg, sizeof(msg), p, item.title);
    log_line("[ui_carousel] launch=", msg);

    s_open = false;
    s_anim_step = 0;
    if (item.wid < 0 && item.exec_path[0] != '\0') {
        uint64_t sflags = fipsos::CAP_ALL;
        app_manifest_spawn_flags_for_path(item.exec_path, sflags);
        const int64_t cpid = fipsos::sys_fips_spawn(item.exec_path, nullptr, nullptr, sflags);
        if (cpid > 0) {
            g_ui.app_launches += 1U;
            size_t lp = fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), 0, "Carrusel: ");
            fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), lp, item.title);
        }
        compose_all_to_backbuf();
        flip_full();
        return;
    }
    if (item.wid == 2) {
        open_explorer_at("/mnt/ext2");
    } else if (item.wid >= 0) {
        if (item.wid == 3) refresh_live_containers();
        open_window_instant(item.wid);
    }
}

void pin_next_available() noexcept {
    if (s_pinned_count >= kMaxPinned) return;
    for (int i = 0; i < kCatalogCount; ++i) {
        if (!is_catalog_pinned(i)) {
            s_pinned[s_pinned_count++] = i;
            s_focus = s_pinned_count - 1;
            char buf[96];
            size_t p = fmt_str_cap(buf, sizeof(buf), 0, kCatalog[i].id);
            p = fmt_str_cap(buf, sizeof(buf), p, " count=");
            fmt_u32(buf, p, static_cast<uint32_t>(s_pinned_count), sizeof(buf));
            log_line("[ui_carousel] pin=", buf);
            quick_carousel_save();
            invalidate_carousel();
            return;
        }
    }
}

void unpin_focused() noexcept {
    if (s_pinned_count <= 1) return;
    const int removed_ci = s_pinned[s_focus];
    for (int i = s_focus; i < s_pinned_count - 1; ++i) {
        s_pinned[i] = s_pinned[i + 1];
    }
    s_pinned_count -= 1;
    if (s_focus >= s_pinned_count) s_focus = 0;

    char buf[96];
    size_t p = fmt_str_cap(buf, sizeof(buf), 0, kCatalog[removed_ci].id);
    p = fmt_str_cap(buf, sizeof(buf), p, " count=");
    fmt_u32(buf, p, static_cast<uint32_t>(s_pinned_count), sizeof(buf));
    log_line("[ui_carousel] unpin=", buf);
    quick_carousel_save();
    invalidate_carousel();
}

void card_slot_rect(int cx, int cy, int cw, int offset, int& rx, int& ry, int& rw, int& rh, int& ic_sz) noexcept {
    const int center_x = cx + cw / 2;
    const int base_y   = cy + 38;
    if (offset == 0) {
        rw = 164; rh = 114; ic_sz = 42;
        rx = center_x - rw / 2;
        ry = base_y;
    } else if (offset == -1 || offset == 1) {
        rw = 128; rh = 92; ic_sz = 32;
        rx = center_x + (offset < 0 ? -224 : 96);
        ry = base_y + 11;
    } else {
        rw = 102; rh = 76; ic_sz = 26;
        rx = center_x + (offset < 0 ? -342 : 240);
        ry = base_y + 19;
    }
}

} // namespace

void quick_carousel_init() noexcept {
    app_manifest_load();
    set_default_pinned();
    s_open        = false;
    s_anim_step   = 0;
    s_hover_card  = 99;
    s_hover_nav   = 0;
    s_drag_active = false;

    const char* paths[2] = {kPrimaryCfgPath, kFallbackCfgPath};
    const char* loaded_from = "default";
    for (int pi = 0; pi < 2; ++pi) {
        const int64_t fd = fipsos::sys_openat(fipsos::AT_FDCWD, paths[pi], fipsos::O_RDONLY, 0);
        if (fd < 0) continue;
        char raw[512]{};
        const int64_t n = fipsos::sys_read(static_cast<uint64_t>(fd), raw, sizeof(raw) - 1);
        fipsos::sys_close(static_cast<uint64_t>(fd));
        if (n > 0) {
            raw[n] = '\0';
            int parsed[kMaxPinned]{};
            int pcnt = 0;
            const char* cur = raw;
            while (*cur != '\0' && pcnt < kMaxPinned) {
                while (*cur == '\r' || *cur == '\n' || *cur == ' ' || *cur == '\t') ++cur;
                if (*cur == '\0') break;
                if (*cur == '#') {
                    while (*cur != '\0' && *cur != '\n') ++cur;
                    continue;
                }
                char tok[24]{};
                int tlen = 0;
                while (*cur != '\0' && *cur != '\n' && *cur != '\r' && *cur != ' ' && *cur != '\t') {
                    if (tlen + 1 < static_cast<int>(sizeof(tok))) tok[tlen++] = *cur;
                    ++cur;
                }
                tok[tlen] = '\0';
                const int ci = find_catalog_by_id(tok);
                if (ci >= 0) {
                    bool dup = false;
                    for (int k = 0; k < pcnt; ++k) {
                        if (parsed[k] == ci) { dup = true; break; }
                    }
                    if (!dup) parsed[pcnt++] = ci;
                }
            }
            if (pcnt > 0) {
                for (int k = 0; k < pcnt; ++k) s_pinned[k] = parsed[k];
                s_pinned_count = pcnt;
                s_focus = 0;
                loaded_from = paths[pi];
            }
        }
        break;
    }

    char cfg_msg[128];
    size_t p = fmt_str_cap(cfg_msg, sizeof(cfg_msg), 0, loaded_from);
    p = fmt_str_cap(cfg_msg, sizeof(cfg_msg), p, " count=");
    fmt_u32(cfg_msg, p, static_cast<uint32_t>(s_pinned_count), sizeof(cfg_msg));
    log_line("[ui_carousel] config=", cfg_msg);

    int bx = 0, by = 0, bw = 0, bh = 0;
    int dx = 0, dy = 0, dw = 0, dh = 0;
    split_dock_right_chevron_bounds(bx, by, bw, bh);
    split_dock_slot0_bounds(dx, dy, dw, dh);
    char rdy[160];
    size_t rp = fmt_str_cap(rdy, sizeof(rdy), 0, "chevron=(");
    rp = fmt_u32(rdy, rp, static_cast<uint32_t>(bx), sizeof(rdy));
    rp = fmt_str_cap(rdy, sizeof(rdy), rp, ",");
    rp = fmt_u32(rdy, rp, static_cast<uint32_t>(by), sizeof(rdy));
    rp = fmt_str_cap(rdy, sizeof(rdy), rp, ",");
    rp = fmt_u32(rdy, rp, static_cast<uint32_t>(bw), sizeof(rdy));
    rp = fmt_str_cap(rdy, sizeof(rdy), rp, ",");
    rp = fmt_u32(rdy, rp, static_cast<uint32_t>(bh), sizeof(rdy));
    rp = fmt_str_cap(rdy, sizeof(rdy), rp, ") dock0=(");
    rp = fmt_u32(rdy, rp, static_cast<uint32_t>(dx), sizeof(rdy));
    rp = fmt_str_cap(rdy, sizeof(rdy), rp, ",");
    rp = fmt_u32(rdy, rp, static_cast<uint32_t>(dy), sizeof(rdy));
    rp = fmt_str_cap(rdy, sizeof(rdy), rp, ",");
    rp = fmt_u32(rdy, rp, static_cast<uint32_t>(dw), sizeof(rdy));
    rp = fmt_str_cap(rdy, sizeof(rdy), rp, ",");
    rp = fmt_u32(rdy, rp, static_cast<uint32_t>(dh), sizeof(rdy));
    fmt_str_cap(rdy, sizeof(rdy), rp, ")");
    log_line("[ui_carousel] ready ", rdy);
}

void quick_carousel_shutdown() noexcept {
    s_open      = false;
    s_anim_step = 0;
}

void quick_carousel_toggle() noexcept {
    if (s_open) {
        quick_carousel_close();
        return;
    }
    g_ui.start_open      = false;
    g_ui.quick_menu_open = false;
    g_ui.tray_open       = false;
    s_open      = true;
    s_anim_step = 1;
    const int ci = (s_pinned_count > 0) ? s_pinned[s_focus] : 0;
    log_kv_idx_id("opened", s_focus, kCatalog[ci].id, s_pinned_count);
    invalidate_carousel();
    flush_dirty_regions();
}

void quick_carousel_close() noexcept {
    if (!s_open) return;
    s_open      = false;
    s_anim_step = 0;
    s_drag_active = false;
    log_line("[ui_carousel] ", "closed");
    invalidate_carousel();
    flush_dirty_regions();
}

bool quick_carousel_is_open() noexcept {
    return s_open;
}

bool quick_carousel_is_visible() noexcept {
    return s_open || s_anim_step > 0;
}

bool quick_carousel_tick() noexcept {
    const int target = s_open ? kAnimSteps : 0;
    if (s_anim_step < target) {
        s_anim_step += 1;
        invalidate_carousel();
        return true;
    }
    if (s_anim_step > target) {
        s_anim_step -= 1;
        invalidate_carousel();
        return true;
    }
    return false;
}

void draw_quick_carousel() noexcept {
    if (!quick_carousel_is_visible() || s_pinned_count <= 0) return;
    const UiThemePalette& pal = current_theme();
    int cx = 0, cy = 0, cw = 0, ch = 0;
    carousel_strip_rect(cx, cy, cw, ch);

    draw_soft_shadow(cx, cy, cw, ch, 16);
    draw_glass_panel(cx, cy, cw, ch, 16, pal.glass_tint, pal.glass_alpha, pal.glass_border);
    blend_rect(cx + 18, cy + 1, cw - 36, 1, 0xFFFFFF, 56U);

    draw_text("Acceso R\xC3\xA1pido", cx + 20, cy + 12, pal.text_primary);
    char cnt_lbl[32];
    size_t cp = fmt_str_cap(cnt_lbl, sizeof(cnt_lbl), 0, "(");
    cp = fmt_u32(cnt_lbl, cp, static_cast<uint32_t>(s_focus + 1), sizeof(cnt_lbl));
    cp = fmt_str_cap(cnt_lbl, sizeof(cnt_lbl), cp, " / ");
    cp = fmt_u32(cnt_lbl, cp, static_cast<uint32_t>(s_pinned_count), sizeof(cnt_lbl));
    fmt_str_cap(cnt_lbl, sizeof(cnt_lbl), cp, ")");
    draw_text(cnt_lbl, cx + 130, cy + 12, pal.text_secondary);

    const int pin_x = cx + cw - 156;
    const int unp_x = cx + cw - 82;
    draw_button(pin_x, cy + 8, 68, 22, "+ Fijar",  s_hover_nav == 2 ? pal.hover_fill : pal.card_alt_bg, pal.accent, pal.text_primary);
    draw_button(unp_x, cy + 8, 68, 22, "\xC3\x97 Quitar", s_hover_nav == 3 ? pal.hover_fill : pal.card_alt_bg, pal.card_border, pal.text_secondary);

    const int lbx = cx + 12;
    const int rbx = cx + cw - 42;
    const int nby = cy + 62;
    draw_button(lbx, nby, 30, 64, "<", s_hover_nav == -1 ? pal.hover_fill : pal.card_bg, pal.accent, pal.text_primary);
    draw_button(rbx, nby, 30, 64, ">", s_hover_nav == 1  ? pal.hover_fill : pal.card_bg, pal.accent, pal.text_primary);

    constexpr int kOrder[5] = {-2, 2, -1, 1, 0};
    for (int oi = 0; oi < 5; ++oi) {
        const int off = kOrder[oi];
        if (off != 0 && s_pinned_count < 3 && (off == -2 || off == 2)) continue;
        if (off != 0 && s_pinned_count < 2) continue;

        int idx = (s_focus + off) % s_pinned_count;
        if (idx < 0) idx += s_pinned_count;
        const CarouselItem& item = kCatalog[s_pinned[idx]];

        int rx = 0, ry = 0, rw = 0, rh = 0, ic_sz = 32;
        card_slot_rect(cx, cy, cw, off, rx, ry, rw, rh, ic_sz);
        if (rx < cx + 44 || rx + rw > cx + cw - 44) continue;

        const bool is_foc = (off == 0);
        const float hov_t = (s_hover_card == off) ? 1.0f : 0.0f;
        relief_fx_draw_card_25d(
            rx, ry, rw, rh, item.kind, ic_sz, is_foc, hov_t,
            is_foc ? s_px_off : 0.0f, is_foc ? s_py_off : 0.0f, item.accent_rgb
        );

        const int lift = is_foc ? 4 : static_cast<int>(hov_t * 3.0f);
        const int title_y = ry - lift + (is_foc ? 66 : (rh - 24));
        draw_text_centered(item.title, rx + 4, title_y, rw - 8, 16, pal.text_primary);
        if (is_foc) {
            draw_text_centered(item.desc, rx + 6, ry - lift + 86, rw - 12, 16, pal.text_secondary);
        }
    }
}

bool quick_carousel_handle_left_click(int mx, int my) noexcept {
    if (!s_open) return false;
    int cx = 0, cy = 0, cw = 0, ch = 0;
    carousel_strip_rect(cx, cy, cw, ch);
    if (!pt_in_rect(mx, my, cx, cy, cw, ch)) {
        quick_carousel_close();
        return false;
    }

    if (pt_in_rect(mx, my, cx + cw - 156, cy + 8, 68, 22)) {
        pin_next_available();
        return true;
    }
    if (pt_in_rect(mx, my, cx + cw - 82, cy + 8, 68, 22)) {
        unpin_focused();
        return true;
    }
    if (pt_in_rect(mx, my, cx + 12, cy + 62, 30, 64)) {
        step_focus(-1);
        return true;
    }
    if (pt_in_rect(mx, my, cx + cw - 42, cy + 62, 30, 64)) {
        step_focus(1);
        return true;
    }

    constexpr int kCheck[5] = {0, -1, 1, -2, 2};
    for (int oi = 0; oi < 5; ++oi) {
        const int off = kCheck[oi];
        int rx = 0, ry = 0, rw = 0, rh = 0, ic_sz = 32;
        card_slot_rect(cx, cy, cw, off, rx, ry, rw, rh, ic_sz);
        if (pt_in_rect(mx, my, rx, ry - 6, rw, rh + 6)) {
            if (off == 0) launch_focused_item();
            else step_focus(off);
            return true;
        }
    }
    return true;
}

bool quick_carousel_handle_key(uint8_t key) noexcept {
    if (!s_open) return false;
    if (key == '\n' || key == '\r') {
        launch_focused_item();
        return true;
    }
    if (key == '+' || key == 'a' || key == 'A') {
        pin_next_available();
        return true;
    }
    if (key == '-' || key == 'x' || key == 'X') {
        unpin_focused();
        return true;
    }
    return false;
}

bool quick_carousel_handle_arrow(uint8_t csi_key) noexcept {
    if (!s_open) return false;
    if (csi_key == 'C') { step_focus(1);  return true; }
    if (csi_key == 'D') { step_focus(-1); return true; }
    return false;
}

void quick_carousel_update_hover(int mx, int my, uint8_t btns) noexcept {
    if (!s_open) return;
    if ((btns & 0x08U) != 0U) { step_focus(-1); return; }
    if ((btns & 0x10U) != 0U) { step_focus(1);  return; }

    int cx = 0, cy = 0, cw = 0, ch = 0;
    carousel_strip_rect(cx, cy, cw, ch);
    if ((btns & fipsos::MOUSE_BTN_LEFT) != 0U && pt_in_rect(mx, my, cx + 44, cy + 32, cw - 88, ch - 36)) {
        if (!s_drag_active) {
            s_drag_active  = true;
            s_drag_start_x = mx;
        } else if (mx - s_drag_start_x >= 48) {
            s_drag_start_x = mx;
            step_focus(-1);
        } else if (s_drag_start_x - mx >= 48) {
            s_drag_start_x = mx;
            step_focus(1);
        }
        return;
    }
    s_drag_active = false;

    if (!pt_in_rect(mx, my, cx, cy, cw, ch)) {
        if (s_hover_card != 99 || s_hover_nav != 0) {
            s_hover_card = 99;
            s_hover_nav  = 0;
            invalidate_carousel();
        }
        return;
    }

    int new_nav = 0;
    if (pt_in_rect(mx, my, cx + 12, cy + 62, 30, 64))       new_nav = -1;
    else if (pt_in_rect(mx, my, cx + cw - 42, cy + 62, 30, 64)) new_nav = 1;
    else if (pt_in_rect(mx, my, cx + cw - 156, cy + 8, 68, 22)) new_nav = 2;
    else if (pt_in_rect(mx, my, cx + cw - 82, cy + 8, 68, 22))  new_nav = 3;

    int new_card = 99;
    constexpr int kCheck[5] = {0, -1, 1, -2, 2};
    for (int oi = 0; oi < 5; ++oi) {
        const int off = kCheck[oi];
        int rx = 0, ry = 0, rw = 0, rh = 0, ic_sz = 32;
        card_slot_rect(cx, cy, cw, off, rx, ry, rw, rh, ic_sz);
        if (pt_in_rect(mx, my, rx, ry - 6, rw, rh + 6)) {
            new_card = off;
            if (off == 0) {
                const float nx = clamp_f((static_cast<float>(mx) - static_cast<float>(rx + rw / 2)) / 82.0f, -1.0f, 1.0f);
                const float ny = clamp_f((static_cast<float>(my) - static_cast<float>(ry + rh / 2)) / 57.0f, -1.0f, 1.0f);
                s_px_off = nx * 3.0f;
                s_py_off = ny * 3.0f;
            }
            break;
        }
    }

    if (new_nav != s_hover_nav || new_card != s_hover_card || new_card == 0) {
        s_hover_nav  = new_nav;
        s_hover_card = new_card;
        invalidate_carousel();
    }
}

} // namespace fipsos::ui
