#include "ui_renderer.hpp"
#include "ui_font_aa.hpp"
#include "ui_icons.hpp"
#include "simd_gfx3d.hpp"

namespace fipsos::ui {

namespace {

inline int corner_inset(int dy_from_edge, int r) noexcept {
    if (r <= 0 || dy_from_edge >= r) {
        return 0;
    }
    const int d = r - 1 - dy_from_edge;
    int inset = 0;
    while ((r - inset - 1) * (r - inset - 1) + d * d > r * r && inset < r) {
        inset += 1;
    }
    return inset;
}

inline void blend_px_aa(int x, int y, uint32_t fg, uint32_t cov4) noexcept {
    if (cov4 == 0U ||
        x < 0 || x >= g_ui.screen_w || y < 0 || y >= g_ui.screen_h ||
        x < g_ui.clip.x || x >= (g_ui.clip.x + g_ui.clip.w) ||
        y < g_ui.clip.y || y >= (g_ui.clip.y + g_ui.clip.h)) {
        return;
    }
    uint32_t& dst = g_ui.backbuf[y * (g_ui.fb_pitch / 4) + x];
    if (cov4 >= 15U) {
        dst = fg;
    } else {
        dst = blend_rgb(dst, fg, cov4 * 17U);
    }
}

void draw_sans_glyph(const font_aa::SansGlyph& g, int x, int y_cell, uint32_t fg) noexcept {
    if (g.w == 0U ||
        x + static_cast<int>(g.w) <= g_ui.clip.x || x >= g_ui.clip.x + g_ui.clip.w ||
        y_cell + 16 <= g_ui.clip.y || y_cell >= g_ui.clip.y + g_ui.clip.h) {
        return;
    }
    for (int gy = 0; gy < 16; ++gy) {
        const uint64_t row = g.rows[gy];
        if (row == 0ULL) continue;
        for (int gx = 0; gx < static_cast<int>(g.w); ++gx) {
            const uint32_t nib = static_cast<uint32_t>((row >> (gx * 4)) & 0xFULL);
            if (nib != 0U) {
                blend_px_aa(x + gx, y_cell + gy, fg, nib);
            }
        }
    }
}

} // namespace

size_t str_len(const char* s) noexcept {
    size_t n = 0;
    while (s[n] != '\0') {
        n += 1;
    }
    return n;
}

bool str_eq(const char* a, const char* b) noexcept {
    while (*a != '\0' && *b != '\0') {
        if (*a != *b) return false;
        ++a;
        ++b;
    }
    return *a == *b;
}

void set_cstr(char* dst, size_t cap, const char* src) noexcept {
    if (cap == 0) return;
    size_t i = 0;
    while (i + 1 < cap && src[i] != '\0') {
        dst[i] = src[i];
        i += 1;
    }
    dst[i] = '\0';
}

size_t fmt_str(char* buf, size_t pos, const char* s) noexcept {
    return fmt_str_cap(buf, 128, pos, s);
}

size_t fmt_str_cap(char* buf, size_t cap, size_t pos, const char* s) noexcept {
    if (cap == 0) return pos;
    while (*s != '\0' && pos + 1 < cap) {
        buf[pos++] = *s++;
    }
    if (pos < cap) buf[pos] = '\0';
    return pos;
}

size_t fmt_u32(char* buf, size_t pos, uint32_t val, size_t cap) noexcept {
    if (cap == 0) return pos;
    char tmp[12];
    size_t n = 0;
    if (val == 0) {
        tmp[n++] = '0';
    } else {
        while (val > 0 && n < sizeof(tmp)) {
            tmp[n++] = static_cast<char>('0' + (val % 10U));
            val /= 10U;
        }
    }
    while (n > 0 && pos + 1 < cap) {
        buf[pos++] = tmp[--n];
    }
    if (pos < cap) buf[pos] = '\0';
    return pos;
}

size_t fmt_u64(char* buf, size_t pos, uint64_t val, size_t cap) noexcept {
    if (cap == 0) return pos;
    char tmp[24];
    size_t n = 0;
    if (val == 0ULL) {
        tmp[n++] = '0';
    } else {
        while (val > 0ULL && n < sizeof(tmp)) {
            tmp[n++] = static_cast<char>('0' + static_cast<uint32_t>(val % 10ULL));
            val /= 10ULL;
        }
    }
    while (n > 0 && pos + 1 < cap) {
        buf[pos++] = tmp[--n];
    }
    if (pos < cap) buf[pos] = '\0';
    return pos;
}

size_t fmt_u32_pad2(char* buf, size_t pos, uint32_t val, size_t cap) noexcept {
    if (cap < 2) return pos;
    if (val < 10U && pos + 1 < cap) {
        buf[pos++] = '0';
    }
    return fmt_u32(buf, pos, val, cap);
}

size_t fmt_hex_byte(char* buf, size_t pos, uint8_t b, size_t cap) noexcept {
    constexpr char kHex[] = "0123456789ABCDEF";
    if (pos + 2 < cap) {
        buf[pos++] = kHex[(b >> 4) & 0xF];
        buf[pos++] = kHex[b & 0xF];
        buf[pos]   = '\0';
    }
    return pos;
}

size_t fmt_hex_u64(char* buf, size_t pos, uint64_t val, size_t cap) noexcept {
    if (cap == 0) return pos;
    constexpr char kHex[] = "0123456789abcdef";
    pos = fmt_str_cap(buf, cap, pos, "0x");
    if (val == 0ULL) {
        if (pos + 1 < cap) buf[pos++] = '0';
        if (pos < cap) buf[pos] = '\0';
        return pos;
    }
    char tmp[16];
    size_t n = 0;
    while (val > 0ULL && n < sizeof(tmp)) {
        tmp[n++] = kHex[val & 0xFULL];
        val >>= 4;
    }
    while (n > 0 && pos + 1 < cap) {
        buf[pos++] = tmp[--n];
    }
    if (pos < cap) buf[pos] = '\0';
    return pos;
}

const UiThemePalette& current_theme() noexcept {
    static constexpr UiThemePalette kThemes[3] = {
        // 0: Atardecer (defecto: cristal oscuro purpura-carbon + acento ambar)
        {
            0x160F20U, 160U, 0x583F6BU, 50U,
            0x16111FU, 0x221930U, 0x1B1426U, 0x5B4575U, 0x392B4BU, 0x3F2F56U, 0x2D213DU,
            0x1D1628U, 0x130E1CU, 0x3A2C4DU,
            0xF8FAFCU, 0xB4A9C8U,
            0xF59E0BU, 0xFBBF24U, 0x362417U,
            0xFBBF24U, 0xE2D9F3U, 0x462D54U, false
        },
        // 1: Grafito (cristal neutro oscuro + acento blanco/plata)
        {
            0x13151AU, 172U, 0x4B5262U, 54U,
            0x15181EU, 0x20242DU, 0x181B22U, 0x5A6275U, 0x343946U, 0x383E4CU, 0x262A34U,
            0x1C2028U, 0x12151BU, 0x353B48U,
            0xF8FAFCU, 0xA1A9B8U,
            0xE2E8F0U, 0xFFFFFFU, 0x2B303CU,
            0xFFFFFFU, 0x94A3B8U, 0x323846U, false
        },
        // 2: Claro (cristal claro translucido con texto oscuro)
        {
            0xF4EFFAU, 194U, 0xB9ABCBU, 150U,
            0xF5F2FAU, 0xE8E1F2U, 0xEFEAF7U, 0x9E8DB5U, 0xC6B9D8U, 0xCFC3E0U, 0xDDD4EAU,
            0xFFFFFFU, 0xEDE7F6U, 0xCFC4DFU,
            0x1D152BU, 0x584A6EU,
            0xD97706U, 0xB45309U, 0xFDE68AU,
            0xD97706U, 0x6D5B87U, 0xDDD2ECU, true
        }
    };
    const uint32_t idx = (g_ui.theme_id <= 2U) ? g_ui.theme_id : 0U;
    return kThemes[idx];
}

uint32_t blend_rgb(uint32_t dst, uint32_t src, uint32_t alpha) noexcept {
    const uint32_t inv = 256U - alpha;
    const uint32_t r   = (((src >> 16) & 0xFFU) * alpha + ((dst >> 16) & 0xFFU) * inv) >> 8;
    const uint32_t g   = (((src >> 8) & 0xFFU) * alpha + ((dst >> 8) & 0xFFU) * inv) >> 8;
    const uint32_t b   = ((src & 0xFFU) * alpha + (dst & 0xFFU) * inv) >> 8;
    return (r << 16) | (g << 8) | b;
}

void put_px(int x, int y, uint32_t rgb) noexcept {
    if (x >= 0 && x < g_ui.screen_w &&
        y >= 0 && y < g_ui.screen_h &&
        x >= g_ui.clip.x && x < (g_ui.clip.x + g_ui.clip.w) &&
        y >= g_ui.clip.y && y < (g_ui.clip.y + g_ui.clip.h)) {
        g_ui.backbuf[y * (g_ui.fb_pitch / 4) + x] = rgb;
    }
}

void fill_rect(int x, int y, int w, int h, uint32_t rgb) noexcept {
    const int x0 = max_i(max_i(x, g_ui.clip.x), 0);
    const int y0 = max_i(max_i(y, g_ui.clip.y), 0);
    const int x1 = min_i(min_i(x + w, g_ui.clip.x + g_ui.clip.w), g_ui.screen_w);
    const int y1 = min_i(min_i(y + h, g_ui.clip.y + g_ui.clip.h), g_ui.screen_h);
    if (x0 >= x1 || y0 >= y1) return;
    const int pitch_pixels = g_ui.fb_pitch / 4;
    for (int py = y0; py < y1; ++py) {
        uint32_t* row = g_ui.backbuf + py * pitch_pixels;
        for (int px = x0; px < x1; ++px) {
            row[px] = rgb;
        }
    }
}

void blend_rect(int x, int y, int w, int h, uint32_t rgb, uint32_t alpha_256) noexcept {
    const int x0 = max_i(max_i(x, g_ui.clip.x), 0);
    const int y0 = max_i(max_i(y, g_ui.clip.y), 0);
    const int x1 = min_i(min_i(x + w, g_ui.clip.x + g_ui.clip.w), g_ui.screen_w);
    const int y1 = min_i(min_i(y + h, g_ui.clip.y + g_ui.clip.h), g_ui.screen_h);
    if (x0 >= x1 || y0 >= y1) return;
    const int pitch_pixels = g_ui.fb_pitch / 4;
    for (int py = y0; py < y1; ++py) {
        uint32_t* row = g_ui.backbuf + py * pitch_pixels;
        for (int px = x0; px < x1; ++px) {
            row[px] = blend_rgb(row[px], rgb, alpha_256);
        }
    }
}

void fill_round_rect(int x, int y, int w, int h, int r, uint32_t rgb) noexcept {
    if (w <= 0 || h <= 0) return;
    const int y0 = max_i(y, g_ui.clip.y);
    const int y1 = min_i(y + h, g_ui.clip.y + g_ui.clip.h);
    const int pitch_pixels = g_ui.fb_pitch / 4;
    for (int py = y0; py < y1; ++py) {
        const int edge_d = min_i(py - y, (y + h - 1) - py);
        const int inset  = corner_inset(edge_d, r);
        const int x0     = max_i(x + inset, g_ui.clip.x);
        const int x1     = min_i(x + w - inset, g_ui.clip.x + g_ui.clip.w);
        if (x0 < x1) {
            uint32_t* row = g_ui.backbuf + py * pitch_pixels;
            for (int px = x0; px < x1; ++px) {
                row[px] = rgb;
            }
        }
    }
}

void blend_round_rect(int x, int y, int w, int h, int r, uint32_t rgb, uint32_t alpha_256) noexcept {
    if (w <= 0 || h <= 0) return;
    const int y0 = max_i(y, g_ui.clip.y);
    const int y1 = min_i(y + h, g_ui.clip.y + g_ui.clip.h);
    const int pitch_pixels = g_ui.fb_pitch / 4;
    for (int py = y0; py < y1; ++py) {
        const int edge_d = min_i(py - y, (y + h - 1) - py);
        const int inset  = corner_inset(edge_d, r);
        const int x0     = max_i(x + inset, g_ui.clip.x);
        const int x1     = min_i(x + w - inset, g_ui.clip.x + g_ui.clip.w);
        if (x0 < x1) {
            uint32_t* row = g_ui.backbuf + py * pitch_pixels;
            for (int px = x0; px < x1; ++px) {
                row[px] = blend_rgb(row[px], rgb, alpha_256);
            }
        }
    }
}

void stroke_round_rect(int x, int y, int w, int h, int r, uint32_t rgb) noexcept {
    if (w <= 2 || h <= 2) return;
    for (int py = y; py < y + h; ++py) {
        const int edge_d = min_i(py - y, (y + h - 1) - py);
        const int inset  = corner_inset(edge_d, r);
        if (py == y || py == y + h - 1) {
            fill_rect(x + inset, py, w - inset * 2, 1, rgb);
        } else {
            const int prev_d     = min_i(py - 1 - y, (y + h - 1) - (py - 1));
            const int next_d     = min_i(py + 1 - y, (y + h - 1) - (py + 1));
            const int prev_inset = corner_inset(prev_d, r);
            const int next_inset = corner_inset(next_d, r);
            const int span       = max_i(1, max_i(prev_inset - inset, next_inset - inset));
            fill_rect(x + inset, py, span, 1, rgb);
            fill_rect(x + w - inset - span, py, span, 1, rgb);
        }
    }
}

void draw_soft_shadow(int x, int y, int w, int h, int r) noexcept {
    blend_round_rect(x - 3, y + 6, w + 6, h + 4, r + 4, 0x05020A, 28);
    blend_round_rect(x - 1, y + 4, w + 3, h + 3, r + 2, 0x06020C, 46);
    blend_round_rect(x + 1, y + 2, w + 1, h + 2, r + 1, 0x080310, 68);
}

void draw_shadow(int x, int y, int w, int h) noexcept {
    draw_soft_shadow(x, y, w, h, 10);
}

int text_width(const char* s) noexcept {
    if (s == nullptr) return 0;
    int w = 0;
    const char* p = s;
    while (*p != '\0') {
        const uint32_t cp = font_aa::decode_utf8(p);
        w += static_cast<int>(font_aa::kSansGlyphs[font_aa::sans_glyph_index(cp)].adv);
    }
    return w;
}

void draw_char(char ch, int x, int y, uint32_t fg, int max_x) noexcept {
    const uint32_t cp = static_cast<uint8_t>(ch);
    const font_aa::SansGlyph& g = font_aa::kSansGlyphs[font_aa::sans_glyph_index(cp)];
    const int gx = x + static_cast<int>(g.xoff);
    if (gx + static_cast<int>(g.w) <= min_i(max_x, g_ui.screen_w)) {
        draw_sans_glyph(g, gx, y - 2, fg);
    }
}

void draw_text(const char* s, int x, int y, uint32_t fg, int max_x) noexcept {
    if (s == nullptr) return;
    const int limit_x = min_i(max_x, g_ui.screen_w);
    int cx = x;
    const char* p = s;
    while (*p != '\0') {
        const uint32_t cp = font_aa::decode_utf8(p);
        const font_aa::SansGlyph& g = font_aa::kSansGlyphs[font_aa::sans_glyph_index(cp)];
        const int gx = cx + static_cast<int>(g.xoff);
        if (gx + static_cast<int>(g.w) > limit_x) break;
        draw_sans_glyph(g, gx, y - 2, fg);
        cx += static_cast<int>(g.adv);
    }
}

void draw_text_centered(const char* s, int rx, int ry, int rw, int rh, uint32_t fg) noexcept {
    const int tw = text_width(s);
    const int tx = max_i(rx + 4, rx + (rw - tw) / 2);
    const int ty = ry + (rh - 9) / 2;
    draw_text(s, tx, ty, fg, rx + rw - 3);
}

void draw_mono_char(char ch, int x, int y, uint32_t fg, int max_x) noexcept {
    const int limit_x = min_i(max_x, g_ui.screen_w - 8);
    if (x < 0 || x > limit_x ||
        x + 8 <= g_ui.clip.x || x >= g_ui.clip.x + g_ui.clip.w ||
        y - 2 + 12 <= g_ui.clip.y || y - 2 >= g_ui.clip.y + g_ui.clip.h) {
        return;
    }
    const uint8_t uc = static_cast<uint8_t>(ch);
    const size_t idx = (uc >= 32U && uc <= 126U) ? static_cast<size_t>(uc - 32U) : 0U;
    const uint32_t* rows = font_aa::kMonoGlyphs[idx];
    for (int gy = 0; gy < 12; ++gy) {
        const uint32_t rbits = rows[gy];
        if (rbits == 0U) continue;
        for (int gx = 0; gx < 8; ++gx) {
            const uint32_t nib = (rbits >> (gx * 4)) & 0xFU;
            if (nib != 0U) {
                blend_px_aa(x + gx, y - 2 + gy, fg, nib);
            }
        }
    }
}

void draw_mono_text(const char* s, int x, int y, uint32_t fg, int max_x) noexcept {
    if (s == nullptr) return;
    const int limit_x = min_i(max_x, g_ui.screen_w - 8);
    int cx = x;
    while (*s != '\0') {
        if (cx > limit_x) break;
        draw_mono_char(*s, cx, y, fg, limit_x);
        cx += 8;
        ++s;
    }
}

void draw_button(int x, int y, int w, int h, const char* label, uint32_t bg, uint32_t border, uint32_t fg) noexcept {
    const UiThemePalette& th = current_theme();
    const bool hovered  = pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, x, y, w, h);
    uint32_t base_bg = bg;
    uint32_t base_fg = fg;
    if (th.is_light && bg < 0x505050U && fg > 0xC0C0C0U) {
        base_bg = blend_rgb(0xEAE4F4U, border, 46U);
        base_fg = 0x1D152BU;
    }
    const uint32_t fill = hovered ? blend_rgb(base_bg, th.is_light ? 0xFFFFFFU : 0xFFE8C2U, 40U) : base_bg;
    const uint32_t brd  = hovered ? th.accent_bright : border;
    fill_round_rect(x, y, w, h, 6, fill);
    if (w > 12) {
        blend_rect(x + 6, y + 1, w - 12, 1, 0xFFFFFF, hovered ? 52U : 26U);
    }
    stroke_round_rect(x, y, w, h, 6, brd);
    draw_text_centered(label, x, y, w, h, base_fg);
}

void draw_icon_pulse(int x, int y) noexcept    { draw_icon_pulse_sized(x, y, 26); }
void draw_icon_orb3d(int x, int y) noexcept    { draw_icon_orb3d_sized(x, y, 26); }
void draw_icon_folder(int x, int y) noexcept   { draw_icon_folder_sized(x, y, 26); }
void draw_icon_tty(int x, int y) noexcept      { draw_icon_tty_sized(x, y, 26); }
void draw_icon_trash(int x, int y) noexcept    { draw_icon_trash_sized(x, y, 26); }
void draw_icon_globe(int x, int y) noexcept    { draw_icon_globe_sized(x, y, 26); }
void draw_icon_docker(int x, int y) noexcept   { draw_icon_docker_sized(x, y, 26); }
void draw_icon_editor(int x, int y) noexcept   { draw_icon_editor_sized(x, y, 26); }
void draw_icon_settings(int x, int y) noexcept { draw_icon_settings_sized(x, y, 26); }
void draw_icon_shield(int x, int y) noexcept   { draw_icon_shield_sized(x, y, 26); }

void draw_icon_rust_elf(int x, int y) noexcept {
    icon_detail::draw_squircle_badge(x, y, 26, 0x3D1C12, 0x24100A, 0xFB923C);
    draw_text_centered("RS", x, y, 26, 26, 0xFED7AA);
}

void draw_mouse_cursor_sprite(int mx, int my, uint8_t btns) noexcept {
    constexpr uint8_t kArrow[14][10] = {
        {1,0,0,0,0,0,0,0,0,0},
        {1,1,0,0,0,0,0,0,0,0},
        {1,2,1,0,0,0,0,0,0,0},
        {1,2,2,1,0,0,0,0,0,0},
        {1,2,2,2,1,0,0,0,0,0},
        {1,2,2,2,2,1,0,0,0,0},
        {1,2,2,2,2,2,1,0,0,0},
        {1,2,2,2,2,2,2,1,0,0},
        {1,2,2,2,2,2,2,2,1,0},
        {1,2,2,2,2,1,1,1,1,1},
        {1,2,2,1,2,1,0,0,0,0},
        {1,2,1,0,1,2,1,0,0,0},
        {1,1,0,0,0,1,2,1,0,0},
        {1,0,0,0,0,0,1,1,0,0}
    };
    const uint32_t core = ((btns & fipsos::MOUSE_BTN_LEFT) != 0U) ? 0xFBBF24 : 0xF8FAFC;
    for (int dy = 0; dy < 14; ++dy) {
        for (int dx = 0; dx < 10; ++dx) {
            if (kArrow[dy][dx] == 1U)      put_px(mx + dx, my + dy, 0x120A18);
            else if (kArrow[dy][dx] == 2U) put_px(mx + dx, my + dy, core);
        }
    }
}

void recompute_sphere_tile() noexcept {
    fipsos::gfx3d::render_scene_zbuf_sse2(
        g_ui.sphere_tile,
        kSphereSize,
        g_ui.yaw_rad,
        g_ui.pitch_rad,
        g_ui.light_dir,
        g_ui.palette_mode,
        &g_ui.simd_trace
    );
}

void flip_full() noexcept {
    g_ui.dirty.record_full_blit();
    fipsos::sys_ioctl(static_cast<uint64_t>(g_ui.fb_fd), fipsos::FB_IOCTL_FLIP_BUFFER, 0ULL);
}

void flip_dirty_rect(const Rect& r) noexcept {
    const int x0 = clamp_i(r.x, 0, g_ui.screen_w);
    const int y0 = clamp_i(r.y, 0, g_ui.screen_h);
    const int x1 = clamp_i(r.x + r.w, 0, g_ui.screen_w);
    const int y1 = clamp_i(r.y + r.h, 0, g_ui.screen_h);
    if (x0 >= x1 || y0 >= y1) return;
    const int rw = x1 - x0;
    const int rh = y1 - y0;
    g_ui.dirty.record_dirty_blit(rw, rh, g_ui.screen_h, g_ui.fb_pitch);
    const uint64_t packed = fipsos::pack_dirty_rect(
        static_cast<uint16_t>(x0),
        static_cast<uint16_t>(y0),
        static_cast<uint16_t>(rw),
        static_cast<uint16_t>(rh)
    );
    fipsos::sys_ioctl(static_cast<uint64_t>(g_ui.fb_fd), fipsos::FB_IOCTL_FLIP_BUFFER, packed);
}

void mark_dirty(const Rect& r) noexcept {
    g_ui.dirty.add(r, g_ui.screen_w, g_ui.screen_h);
}

void mark_full_redraw() noexcept {
    g_ui.dirty.mark_full();
}

void log_dirty_telemetry() noexcept {
    char line[160];
    size_t p = 0;
    p = fmt_str_cap(line, sizeof(line), p, "[desktop_ui::dirty] dirty_blits=");
    p = fmt_u64(line, p, g_ui.dirty.dirty_blits, sizeof(line));
    p = fmt_str_cap(line, sizeof(line), p, " full_blits=");
    p = fmt_u64(line, p, g_ui.dirty.full_blits, sizeof(line));
    p = fmt_str_cap(line, sizeof(line), p, " saved_bytes=");
    p = fmt_u64(line, p, g_ui.dirty.bytes_saved, sizeof(line));
    p = fmt_str_cap(line, sizeof(line), p, " copied_bytes=");
    p = fmt_u64(line, p, g_ui.dirty.dirty_bytes_copied, sizeof(line));
    p = fmt_str_cap(line, sizeof(line), p, "\n");
    fipsos::sys_write(fipsos::FD_STDOUT, line, p);
}

} // namespace fipsos::ui
