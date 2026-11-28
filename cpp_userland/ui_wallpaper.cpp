#include "ui_renderer.hpp"

namespace fipsos::ui {

namespace {

struct PolyVertex {
    int16_t  nx; // [0..1000] normalized X
    int16_t  ny; // [0..1000] normalized Y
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

constexpr PolyTri kPolyTris[20] = {
    { 0,  1,  5}, { 0,  5,  4}, { 1,  2,  5}, { 2,  6,  5},
    { 2,  7,  6}, { 2,  3,  7}, { 3,  8,  7}, { 4,  5, 10},
    { 5, 11, 10}, { 5,  6, 12}, { 5, 12, 11}, { 6,  7, 13},
    { 6, 13, 12}, { 7,  8, 13}, { 4, 10,  9}, { 9, 10, 15},
    {10, 11, 15}, {11, 12, 15}, {12, 13, 14}, {12, 14, 15},
};

constexpr PolyTri kPolyTrisTail[2] = {
    { 8, 14, 13}, {14, 16, 15},
};

inline int64_t edge_fn(int x0, int y0, int x1, int y1, int px, int py) noexcept {
    return static_cast<int64_t>(px - x0) * static_cast<int64_t>(y1 - y0)
         - static_cast<int64_t>(py - y0) * static_cast<int64_t>(x1 - x0);
}

uint32_t theme_shift_rgb(uint32_t rgb, bool slate) noexcept {
    if (!slate) return rgb;
    const uint32_t r = (rgb >> 16) & 0xFFU;
    const uint32_t g = (rgb >> 8) & 0xFFU;
    const uint32_t b = rgb & 0xFFU;
    const uint32_t sr = clamp_i(static_cast<int>((r * 2 + b) / 4), 10, 180);
    const uint32_t sg = clamp_i(static_cast<int>((g * 3 + b) / 3), 14, 175);
    const uint32_t sb = clamp_i(static_cast<int>((b * 3 + r) / 3 + 12), 20, 190);
    return (sr << 16) | (sg << 8) | sb;
}

void raster_poly_tri(
    uint32_t* buf,
    int w,
    int h,
    const PolyVertex& va,
    const PolyVertex& vb,
    const PolyVertex& vc,
    int facet_idx,
    bool slate
) noexcept {
    const int ax = (static_cast<int>(va.nx) * (w - 1)) / 1000;
    const int ay = (static_cast<int>(va.ny) * (h - 1)) / 1000;
    const int bx = (static_cast<int>(vb.nx) * (w - 1)) / 1000;
    const int by = (static_cast<int>(vb.ny) * (h - 1)) / 1000;
    const int cx = (static_cast<int>(vc.nx) * (w - 1)) / 1000;
    const int cy = (static_cast<int>(vc.ny) * (h - 1)) / 1000;

    int64_t area = edge_fn(ax, ay, bx, by, cx, cy);
    if (area == 0) return;

    int x0 = clamp_i(min_i(ax, min_i(bx, cx)), 0, w - 1);
    int x1 = clamp_i(max_i(ax, max_i(bx, cx)), 0, w - 1);
    int y0 = clamp_i(min_i(ay, min_i(by, cy)), 0, h - 1);
    int y1 = clamp_i(max_i(ay, max_i(by, cy)), 0, h - 1);

    const uint32_t ca = theme_shift_rgb(va.rgb, slate);
    const uint32_t cb = theme_shift_rgb(vb.rgb, slate);
    const uint32_t cc = theme_shift_rgb(vc.rgb, slate);

    const int64_t ar = (ca >> 16) & 0xFF, ag = (ca >> 8) & 0xFF, ab = ca & 0xFF;
    const int64_t br = (cb >> 16) & 0xFF, bg = (cb >> 8) & 0xFF, bb = cb & 0xFF;
    const int64_t cr = (cc >> 16) & 0xFF, cg = (cc >> 8) & 0xFF, cbl = cc & 0xFF;
    const int64_t flat_r = (ar + br + cr) / 3;
    const int64_t flat_g = (ag + bg + cg) / 3;
    const int64_t flat_b = (ab + bb + cbl) / 3;
    const int64_t shade = ((facet_idx * 17) % 25) - 12;
    const bool pos = (area > 0);
    const int64_t abs_area = pos ? area : -area;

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
                const uint32_t rr = static_cast<uint32_t>(clamp_i(static_cast<int>((flat_r * 55 + gr * 45) / 100 + shade), 4, 255));
                const uint32_t ggc = static_cast<uint32_t>(clamp_i(static_cast<int>((flat_g * 55 + gg * 45) / 100 + shade / 2), 2, 255));
                const uint32_t bl = static_cast<uint32_t>(clamp_i(static_cast<int>((flat_b * 55 + gb * 45) / 100 + shade / 3), 4, 255));
                row[px] = (rr << 16) | (ggc << 8) | bl;
            }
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
        const int64_t ptr = fipsos::sys_mmap(
            0ULL,
            page_bytes,
            fipsos::PROT_READ | fipsos::PROT_WRITE,
            fipsos::MAP_PRIVATE | fipsos::MAP_ANONYMOUS,
            static_cast<uint64_t>(-1LL),
            0ULL
        );
        if (ptr <= 0) {
            g_ui.wallpaper_buf = nullptr;
            g_ui.wallpaper_bytes = 0;
            return;
        }
        g_ui.wallpaper_buf = reinterpret_cast<uint32_t*>(ptr);
        g_ui.wallpaper_bytes = page_bytes;
    }

    const size_t total_px = static_cast<size_t>(w) * static_cast<size_t>(h);
    const uint32_t base_col = (g_ui.theme_id == 1U) ? 0x101828U : 0x150618U;
    for (size_t i = 0; i < total_px; ++i) {
        g_ui.wallpaper_buf[i] = base_col;
    }

    const bool slate = (g_ui.theme_id == 1U);
    for (size_t i = 0; i < 20; ++i) {
        raster_poly_tri(g_ui.wallpaper_buf, w, h, kPolyVerts[kPolyTris[i].a], kPolyVerts[kPolyTris[i].b], kPolyVerts[kPolyTris[i].c], static_cast<int>(i), slate);
    }
    for (size_t i = 0; i < 2; ++i) {
        raster_poly_tri(g_ui.wallpaper_buf, w, h, kPolyVerts[kPolyTrisTail[i].a], kPolyVerts[kPolyTrisTail[i].b], kPolyVerts[kPolyTrisTail[i].c], static_cast<int>(20 + i), slate);
    }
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
    for (int y = y0; y < y1; ++y) {
        uint32_t* dst = g_ui.backbuf + y * pitch_pixels;
        const uint32_t* src = g_ui.wallpaper_buf + y * g_ui.screen_w;
        for (int x = x0; x < x1; ++x) {
            dst[x] = src[x];
        }
    }
}

void destroy_wallpaper_buf() noexcept {
    if (g_ui.wallpaper_buf != nullptr && g_ui.wallpaper_bytes > 0) {
        fipsos::sys_munmap(g_ui.wallpaper_buf, g_ui.wallpaper_bytes);
    }
    g_ui.wallpaper_buf = nullptr;
    g_ui.wallpaper_bytes = 0;
}

} // namespace fipsos::ui
