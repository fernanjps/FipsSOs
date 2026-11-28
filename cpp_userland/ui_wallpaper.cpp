#include "ui_renderer.hpp"

namespace fipsos::ui {

namespace {

struct PolyVertex {
    int16_t  nx;
    int16_t  ny;
    uint32_t rgb;
};

struct PolyTri {
    uint8_t a;
    uint8_t b;
    uint8_t c;
};

// Geometric faceted polygonal mesh matching deep plum/violet left + angular amber/orange right.
constexpr PolyVertex kPolyVerts[17] = {
    {   0,    0, 0x16051A}, // 0: top-left
    { 360,    0, 0x260C2B}, // 1: top mid-left
    { 620,    0, 0xA83D12}, // 2: top ridge orange
    {1000,    0, 0x7A2713}, // 3: top-right burnt copper
    {   0,  470, 0x1B0721}, // 4: mid-left
    { 330,  390, 0x3D142E}, // 5: upper center facet apex
    { 540,  430, 0xB84A15}, // 6: bright amber crest
    { 790,  260, 0xDF6B1C}, // 7: upper-right orange flare
    {1000,  440, 0xC95216}, // 8: mid-right bright orange
    {   0, 1000, 0x0C0310}, // 9: bottom-left void
    { 240,  780, 0x290C24}, // 10: lower-left ridge
    { 480,  710, 0x521827}, // 11: lower center plum-copper
    { 640,  580, 0x7E2A19}, // 12: central facet apex
    { 820,  620, 0xDE681A}, // 13: lower-right orange shard
    {1000,  780, 0x5E1F16}, // 14: right mahogany edge
    { 580, 1000, 0x2B0C1E}, // 15: bottom center dark plum
    {1000, 1000, 0x1B0714}, // 16: bottom-right shadow
};

constexpr PolyTri kPolyTris[22] = {
    { 0,  1,  5}, { 0,  5,  4}, { 1,  2,  5}, { 2,  6,  5},
    { 2,  7,  6}, { 2,  3,  7}, { 3,  8,  7}, { 4,  5, 10},
    { 5, 11, 10}, { 5,  6, 12}, { 5, 12, 11}, { 6,  7, 13},
    { 6, 13, 12}, { 7,  8, 13}, { 4, 10,  9}, { 9, 10, 15},
    {10, 11, 15}, {11, 12, 15}, {12, 13, 14}, {12, 14, 15},
    { 8, 14, 13}, {14, 16, 15},
};

uint32_t s_qblur[(CompositorState::kMaxW / 4 + 2) * (CompositorState::kMaxH / 4 + 2)];
uint32_t s_blur_line[CompositorState::kMaxW / 4 + 4];

inline int64_t edge_fn(int x0, int y0, int x1, int y1, int px, int py) noexcept {
    return static_cast<int64_t>(px - x0) * static_cast<int64_t>(y1 - y0)
         - static_cast<int64_t>(py - y0) * static_cast<int64_t>(x1 - x0);
}

inline int glass_corner_inset(int dy_from_edge, int r) noexcept {
    if (r <= 0 || dy_from_edge >= r) return 0;
    const int d = r - 1 - dy_from_edge;
    int inset = 0;
    while ((r - inset - 1) * (r - inset - 1) + d * d > r * r && inset < r) ++inset;
    return inset;
}

uint32_t theme_shift_rgb(uint32_t rgb, uint32_t theme_id) noexcept {
    if (theme_id == 0U) return rgb;
    const int r = static_cast<int>((rgb >> 16) & 0xFFU);
    const int g = static_cast<int>((rgb >> 8) & 0xFFU);
    const int b = static_cast<int>(rgb & 0xFFU);
    if (theme_id == 1U) {
        // Grafito: neutral dark slate/charcoal + cool silver highlights
        const int lum = (r * 30 + g * 45 + b * 25) / 100;
        const uint32_t gr = static_cast<uint32_t>(clamp_i(14 + (lum * 56) / 100, 10, 140));
        const uint32_t gg = static_cast<uint32_t>(clamp_i(16 + (lum * 60) / 100, 12, 148));
        const uint32_t gb = static_cast<uint32_t>(clamp_i(22 + (lum * 70) / 100, 16, 168));
        return (gr << 16) | (gg << 8) | gb;
    }
    // Claro: warm pearl-lavender left + soft apricot-gold right
    const uint32_t lr = static_cast<uint32_t>(clamp_i(168 + (r * 82) / 255, 160, 252));
    const uint32_t lg = static_cast<uint32_t>(clamp_i(152 + (g * 88) / 255 + (r * 16) / 255, 148, 236));
    const uint32_t lb = static_cast<uint32_t>(clamp_i(188 + (b * 52) / 255 - (r * 22) / 255, 142, 240));
    return (lr << 16) | (lg << 8) | lb;
}

void raster_poly_tri(
    uint32_t* buf, int w, int h,
    const PolyVertex& va, const PolyVertex& vb, const PolyVertex& vc,
    int facet_idx, uint32_t theme_id
) noexcept {
    const int ax = (static_cast<int>(va.nx) * (w - 1)) / 1000;
    const int ay = (static_cast<int>(va.ny) * (h - 1)) / 1000;
    const int bx = (static_cast<int>(vb.nx) * (w - 1)) / 1000;
    const int by = (static_cast<int>(vb.ny) * (h - 1)) / 1000;
    const int cx = (static_cast<int>(vc.nx) * (w - 1)) / 1000;
    const int cy = (static_cast<int>(vc.ny) * (h - 1)) / 1000;

    const int64_t area = edge_fn(ax, ay, bx, by, cx, cy);
    if (area == 0) return;

    const int x0 = clamp_i(min_i(ax, min_i(bx, cx)), 0, w - 1);
    const int x1 = clamp_i(max_i(ax, max_i(bx, cx)), 0, w - 1);
    const int y0 = clamp_i(min_i(ay, min_i(by, cy)), 0, h - 1);
    const int y1 = clamp_i(max_i(ay, max_i(by, cy)), 0, h - 1);

    const uint32_t ca = theme_shift_rgb(va.rgb, theme_id);
    const uint32_t cb = theme_shift_rgb(vb.rgb, theme_id);
    const uint32_t cc = theme_shift_rgb(vc.rgb, theme_id);

    const int64_t ar = (ca >> 16) & 0xFF, ag = (ca >> 8) & 0xFF, ab = ca & 0xFF;
    const int64_t br = (cb >> 16) & 0xFF, bg = (cb >> 8) & 0xFF, bb = cb & 0xFF;
    const int64_t cr = (cc >> 16) & 0xFF, cg = (cc >> 8) & 0xFF, cbl = cc & 0xFF;
    const int64_t flat_r = (ar + br + cr) / 3;
    const int64_t flat_g = (ag + bg + cg) / 3;
    const int64_t flat_b = (ab + bb + cbl) / 3;
    const int64_t shade = ((facet_idx * 17) % 25) - 12;
    const bool pos = (area > 0);
    const int64_t abs_area = pos ? area : -area;
    const uint32_t tag = static_cast<uint32_t>((facet_idx + 1) & 0x1F) << 24;

    for (int py = y0; py <= y1; ++py) {
        uint32_t* row = buf + py * w;
        for (int px = x0; px <= x1; ++px) {
            int64_t w0 = edge_fn(bx, by, cx, cy, px, py);
            int64_t w1 = edge_fn(cx, cy, ax, ay, px, py);
            int64_t w2 = edge_fn(ax, ay, bx, by, px, py);
            if (!pos) { w0 = -w0; w1 = -w1; w2 = -w2; }
            if (w0 >= 0 && w1 >= 0 && w2 >= 0) {
                const int64_t gr = (w0 * ar + w1 * br + w2 * cr) / abs_area;
                const int64_t gg = (w0 * ag + w1 * bg + w2 * cg) / abs_area;
                const int64_t gb = (w0 * ab + w1 * bb + w2 * cbl) / abs_area;
                const uint32_t rr  = static_cast<uint32_t>(clamp_i(static_cast<int>((flat_r * 55 + gr * 45) / 100 + shade), 4, 255));
                const uint32_t ggc = static_cast<uint32_t>(clamp_i(static_cast<int>((flat_g * 55 + gg * 45) / 100 + shade / 2), 2, 255));
                const uint32_t bl  = static_cast<uint32_t>(clamp_i(static_cast<int>((flat_b * 55 + gb * 45) / 100 + shade / 3), 4, 255));
                row[px] = tag | (rr << 16) | (ggc << 8) | bl;
            }
        }
    }
}

void precompute_separable_box_blur(uint32_t* full_glass_dst, const uint32_t* src, int w, int h) noexcept {
    const int bw = max_i(1, (w + 3) / 4);
    const int bh = max_i(1, (h + 3) / 4);

    for (int by = 0; by < bh; ++by) {
        const int sy0 = by * 4;
        for (int bx = 0; bx < bw; ++bx) {
            const int sx0 = bx * 4;
            uint32_t sr = 0U, sg = 0U, sb = 0U;
            for (int dy = 0; dy < 4; ++dy) {
                const uint32_t* srow = src + min_i(sy0 + dy, h - 1) * w;
                for (int dx = 0; dx < 4; ++dx) {
                    const uint32_t c = srow[min_i(sx0 + dx, w - 1)] & 0x00FFFFFFU;
                    sr += (c >> 16) & 0xFFU;
                    sg += (c >> 8) & 0xFFU;
                    sb += c & 0xFFU;
                }
            }
            s_qblur[by * bw + bx] = ((sr >> 4) << 16) | ((sg >> 4) << 8) | (sb >> 4);
        }
    }

    constexpr int kRadius = 5;
    constexpr uint32_t kWin = static_cast<uint32_t>(kRadius * 2 + 1);
    for (int pass = 0; pass < 3; ++pass) {
        for (int y = 0; y < bh; ++y) {
            uint32_t* row = s_qblur + y * bw;
            for (int x = 0; x < bw; ++x) s_blur_line[x] = row[x];
            uint32_t sr = 0U, sg = 0U, sb = 0U;
            for (int k = -kRadius; k <= kRadius; ++k) {
                const uint32_t c = s_blur_line[clamp_i(k, 0, bw - 1)];
                sr += (c >> 16) & 0xFFU;
                sg += (c >> 8) & 0xFFU;
                sb += c & 0xFFU;
            }
            for (int x = 0; x < bw; ++x) {
                row[x] = ((sr / kWin) << 16) | ((sg / kWin) << 8) | (sb / kWin);
                const uint32_t c_out = s_blur_line[clamp_i(x - kRadius, 0, bw - 1)];
                const uint32_t c_in  = s_blur_line[clamp_i(x + kRadius + 1, 0, bw - 1)];
                sr += ((c_in >> 16) & 0xFFU) - ((c_out >> 16) & 0xFFU);
                sg += ((c_in >> 8) & 0xFFU)  - ((c_out >> 8) & 0xFFU);
                sb += (c_in & 0xFFU)         - (c_out & 0xFFU);
            }
        }
        for (int x = 0; x < bw; ++x) {
            for (int y = 0; y < bh; ++y) s_blur_line[y] = s_qblur[y * bw + x];
            uint32_t sr = 0U, sg = 0U, sb = 0U;
            for (int k = -kRadius; k <= kRadius; ++k) {
                const uint32_t c = s_blur_line[clamp_i(k, 0, bh - 1)];
                sr += (c >> 16) & 0xFFU;
                sg += (c >> 8) & 0xFFU;
                sb += c & 0xFFU;
            }
            for (int y = 0; y < bh; ++y) {
                s_qblur[y * bw + x] = ((sr / kWin) << 16) | ((sg / kWin) << 8) | (sb / kWin);
                const uint32_t c_out = s_blur_line[clamp_i(y - kRadius, 0, bh - 1)];
                const uint32_t c_in  = s_blur_line[clamp_i(y + kRadius + 1, 0, bh - 1)];
                sr += ((c_in >> 16) & 0xFFU) - ((c_out >> 16) & 0xFFU);
                sg += ((c_in >> 8) & 0xFFU)  - ((c_out >> 8) & 0xFFU);
                sb += (c_in & 0xFFU)         - (c_out & 0xFFU);
            }
        }
    }

    for (int py = 0; py < h; ++py) {
        const int by0 = min_i(py >> 2, bh - 1);
        const int by1 = min_i(by0 + 1, bh - 1);
        const uint32_t fy = static_cast<uint32_t>((py & 3) * 64);
        const uint32_t* r0 = s_qblur + by0 * bw;
        const uint32_t* r1 = s_qblur + by1 * bw;
        uint32_t* drow = full_glass_dst + py * w;
        for (int px = 0; px < w; ++px) {
            const int bx0 = min_i(px >> 2, bw - 1);
            const int bx1 = min_i(bx0 + 1, bw - 1);
            const uint32_t fx = static_cast<uint32_t>((px & 3) * 64);
            const uint32_t top = blend_rgb(r0[bx0], r0[bx1], fx);
            const uint32_t bot = blend_rgb(r1[bx0], r1[bx1], fx);
            drow[px] = blend_rgb(top, bot, fy);
        }
    }
}

} // namespace

void init_wallpaper_luts() noexcept {
    const int w = (g_ui.screen_w > 0 && g_ui.screen_w <= CompositorState::kMaxW) ? g_ui.screen_w : 1280;
    const int h = (g_ui.screen_h > 0 && g_ui.screen_h <= CompositorState::kMaxH) ? g_ui.screen_h : 800;
    const size_t raw_bytes = static_cast<size_t>(w) * static_cast<size_t>(h) * 4ULL;
    const size_t page_bytes = (raw_bytes + 4095ULL) & ~4095ULL;

    if (g_ui.wallpaper_buf == nullptr || g_ui.wallpaper_bytes != page_bytes) {
        destroy_wallpaper_buf();
        const int64_t p_sharp = fipsos::sys_mmap(
            0ULL, page_bytes, fipsos::PROT_READ | fipsos::PROT_WRITE,
            fipsos::MAP_PRIVATE | fipsos::MAP_ANONYMOUS, static_cast<uint64_t>(-1LL), 0ULL
        );
        if (p_sharp <= 0) {
            g_ui.wallpaper_buf = nullptr;
            g_ui.wallpaper_bytes = 0;
            return;
        }
        g_ui.wallpaper_buf = reinterpret_cast<uint32_t*>(p_sharp);
        g_ui.wallpaper_bytes = page_bytes;

        const int64_t p_blur = fipsos::sys_mmap(
            0ULL, page_bytes, fipsos::PROT_READ | fipsos::PROT_WRITE,
            fipsos::MAP_PRIVATE | fipsos::MAP_ANONYMOUS, static_cast<uint64_t>(-1LL), 0ULL
        );
        if (p_blur > 0) {
            g_ui.wallpaper_blur_buf = reinterpret_cast<uint32_t*>(p_blur);
            g_ui.wallpaper_blur_bytes = page_bytes;
        }
    }

    const size_t total_px = static_cast<size_t>(w) * static_cast<size_t>(h);
    const uint32_t base_col = (g_ui.theme_id == 2U) ? 0xDCCFE8U
                            : (g_ui.theme_id == 1U) ? 0x11151CU : 0x150618U;
    for (size_t i = 0; i < total_px; ++i) {
        g_ui.wallpaper_buf[i] = base_col;
    }

    for (size_t i = 0; i < 22; ++i) {
        raster_poly_tri(
            g_ui.wallpaper_buf, w, h,
            kPolyVerts[kPolyTris[i].a], kPolyVerts[kPolyTris[i].b], kPolyVerts[kPolyTris[i].c],
            static_cast<int>(i), g_ui.theme_id
        );
    }

    if (g_ui.wallpaper_blur_buf != nullptr) {
        precompute_separable_box_blur(g_ui.wallpaper_blur_buf, g_ui.wallpaper_buf, w, h);
    }
}

void draw_glass_panel(
    int x, int y, int w, int h, int r,
    uint32_t tint_rgb, uint32_t tint_alpha, uint32_t border_rgb
) noexcept {
    if (w <= 2 || h <= 2) return;
    draw_soft_shadow(x, y, w, h, r);

    const UiThemePalette& th = current_theme();
    const int y0 = max_i(max_i(y, g_ui.clip.y), 0);
    const int y1 = min_i(min_i(y + h, g_ui.clip.y + g_ui.clip.h), g_ui.screen_h);
    const int pitch_px = g_ui.fb_pitch / 4;

    for (int py = y0; py < y1; ++py) {
        const int edge_d = min_i(py - y, (y + h - 1) - py);
        const int inset  = glass_corner_inset(edge_d, r);
        const int x0     = max_i(max_i(x + inset, g_ui.clip.x), 0);
        const int x1     = min_i(min_i(x + w - inset, g_ui.clip.x + g_ui.clip.w), g_ui.screen_w);
        if (x0 >= x1) continue;
        uint32_t* dst = g_ui.backbuf + py * pitch_px;
        if (g_ui.wallpaper_blur_buf != nullptr) {
            const uint32_t* bsrc = g_ui.wallpaper_blur_buf + py * g_ui.screen_w;
            for (int px = x0; px < x1; ++px) {
                dst[px] = blend_rgb(bsrc[px], tint_rgb, tint_alpha);
            }
        } else {
            for (int px = x0; px < x1; ++px) {
                dst[px] = blend_rgb(dst[px], tint_rgb, tint_alpha);
            }
        }
    }

    const int top_in = glass_corner_inset(1, r) + 2;
    if (w > top_in * 2) {
        blend_rect(x + top_in, y + 1, w - top_in * 2, 1, 0xFFFFFF, th.glass_rim_alpha);
        blend_rect(x + top_in, y + h - 2, w - top_in * 2, 1, th.is_light ? 0x9C8CB4U : 0x09040EU, 54U);
    }
    stroke_round_rect(x, y, w, h, r, border_rgb);
}

void render_wallpaper_clipped() noexcept {
    const int x0 = max_i(0, g_ui.clip.x);
    const int y0 = max_i(0, g_ui.clip.y);
    const int x1 = min_i(g_ui.screen_w, g_ui.clip.x + g_ui.clip.w);
    const int y1 = min_i(g_ui.screen_h, g_ui.clip.y + g_ui.clip.h);
    if (x0 >= x1 || y0 >= y1) return;

    const int pitch_pixels = g_ui.fb_pitch / 4;
    if (g_ui.wallpaper_buf == nullptr) {
        fill_rect(x0, y0, x1 - x0, y1 - y0, 0x18071B);
        return;
    }

    const bool anim_on = (g_ui.wp_anim_mode == 1U) && g_ui.bat_ac_online;
    if (!anim_on) {
        for (int y = y0; y < y1; ++y) {
            uint32_t* dst = g_ui.backbuf + y * pitch_pixels;
            const uint32_t* src = g_ui.wallpaper_buf + y * g_ui.screen_w;
            for (int x = x0; x < x1; ++x) {
                dst[x] = src[x] & 0x00FFFFFFU;
            }
        }
        return;
    }

    int16_t dr[32]{}, dg[32]{}, db[32]{};
    for (int f = 1; f <= 22; ++f) {
        const float wave = sinf_fast(g_ui.wp_anim_phase + static_cast<float>(f) * 0.44f);
        dr[f] = static_cast<int16_t>(wave * 18.0f);
        dg[f] = static_cast<int16_t>(wave * 10.0f);
        db[f] = static_cast<int16_t>(wave * 5.0f);
    }
    for (int y = y0; y < y1; ++y) {
        uint32_t* dst = g_ui.backbuf + y * pitch_pixels;
        const uint32_t* src = g_ui.wallpaper_buf + y * g_ui.screen_w;
        for (int x = x0; x < x1; ++x) {
            const uint32_t raw = src[x];
            const uint32_t f = (raw >> 24) & 0x1FU;
            const int r = clamp_i(static_cast<int>((raw >> 16) & 0xFFU) + dr[f], 0, 255);
            const int g = clamp_i(static_cast<int>((raw >> 8) & 0xFFU)  + dg[f], 0, 255);
            const int b = clamp_i(static_cast<int>(raw & 0xFFU)         + db[f], 0, 255);
            dst[x] = (static_cast<uint32_t>(r) << 16) | (static_cast<uint32_t>(g) << 8) | static_cast<uint32_t>(b);
        }
    }
}

void destroy_wallpaper_buf() noexcept {
    if (g_ui.wallpaper_blur_buf != nullptr && g_ui.wallpaper_blur_bytes > 0) {
        fipsos::sys_munmap(g_ui.wallpaper_blur_buf, g_ui.wallpaper_blur_bytes);
    }
    g_ui.wallpaper_blur_buf = nullptr;
    g_ui.wallpaper_blur_bytes = 0;

    if (g_ui.wallpaper_buf != nullptr && g_ui.wallpaper_bytes > 0) {
        fipsos::sys_munmap(g_ui.wallpaper_buf, g_ui.wallpaper_bytes);
    }
    g_ui.wallpaper_buf = nullptr;
    g_ui.wallpaper_bytes = 0;
}

} // namespace fipsos::ui
