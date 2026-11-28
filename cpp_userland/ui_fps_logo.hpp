#pragma once
#include "ui_renderer.hpp"

namespace fipsos::ui {

namespace detail {

struct SigilPt {
    int16_t x;
    int16_t y;
};

struct SigilPoly {
    const SigilPt* pts;
    int            count;
};

inline void blend_px_clipped(int x, int y, uint32_t rgb, uint32_t alpha_256) noexcept {
    if (alpha_256 == 0U ||
        x < 0 || x >= g_ui.screen_w || y < 0 || y >= g_ui.screen_h ||
        x < g_ui.clip.x || x >= g_ui.clip.x + g_ui.clip.w ||
        y < g_ui.clip.y || y >= g_ui.clip.y + g_ui.clip.h) {
        return;
    }
    uint32_t& dst = g_ui.backbuf[y * (g_ui.fb_pitch / 4) + x];
    dst = (alpha_256 >= 256U) ? rgb : blend_rgb(dst, rgb, alpha_256);
}

inline uint32_t popcnt16(uint16_t v) noexcept {
    uint32_t x = v;
    x = x - ((x >> 1) & 0x5555U);
    x = (x & 0x3333U) + ((x >> 2) & 0x3333U);
    return (((x + (x >> 4)) & 0x0F0FU) * 0x0101U) >> 8;
}

} // namespace detail

/// Renders the compact 1:1 square geometric `FPS` monogram centered at `(cx, cy)`:
/// - Left column (~43.4% width): straight vertical `F` stem (no top-left serif), flat top bar,
///   and 45-degree beveled middle bar.
/// - Right column (~50%..100%): stacked angular octagonal `P` loop (45-degree right bevels and
///   45-degree diagonal lower tail forming a clean parallel negative-space channel with `F`)
///   above a 45-degree beveled geometric `S` separated by a second parallel negative-space channel.
/// - 4x4 (16-sample) subpixel coverage antialiasing + vertical `#FFC233` -> `#FF5E00` gradient.
inline void draw_fps_sigil(int cx, int cy, int height, bool hovered, bool active) noexcept {
    const int sz = clamp_i(height, 16, 60);

    // Subtle warm radial halo (minimal when idle, warm amber glow on hover/active).
    const int rad = sz / 2 + (active ? 12 : (hovered ? 9 : 4));
    const int max_a = active ? 76 : (hovered ? 54 : 14);
    const int rad2 = max_i(1, rad * rad);
    for (int dy = -rad; dy <= rad; ++dy) {
        for (int dx = -rad; dx <= rad; ++dx) {
            const int d256 = ((dx * dx + dy * dy) * 256) / rad2;
            if (d256 >= 256) continue;
            const int falloff = 256 - d256;
            const uint32_t a = static_cast<uint32_t>((max_a * falloff * falloff) >> 16);
            detail::blend_px_clipped(cx + dx, cy + dy, 0xFF8A1F, a);
        }
    }

    static constexpr detail::SigilPt kPolyF[10] = {
        {0, 0}, {434, 0}, {434, 122}, {124, 122}, {124, 372},
        {416, 372}, {292, 496}, {124, 496}, {124, 1000}, {0, 1000}
    };
    static constexpr detail::SigilPt kPolyPTop[9] = {
        {500, 0}, {888, 0}, {1000, 112}, {1000, 122}, {624, 122},
        {624, 368}, {496, 496}, {372, 496}, {500, 368}
    };
    static constexpr detail::SigilPt kPolyPRight[7] = {
        {852, 122}, {1000, 122}, {1000, 384}, {852, 384},
        {852, 372}, {876, 348}, {876, 146}
    };
    static constexpr detail::SigilPt kPolyPSNeck[8] = {
        {700, 372}, {1000, 372}, {1000, 384}, {888, 496},
        {624, 496}, {624, 624}, {500, 624}, {500, 572}
    };
    static constexpr detail::SigilPt kPolySMid[6] = {
        {500, 624}, {888, 624}, {1000, 736}, {1000, 752}, {572, 752}, {500, 680}
    };
    static constexpr detail::SigilPt kPolySBot[9] = {
        {852, 752}, {1000, 752}, {1000, 888}, {888, 1000}, {404, 1000},
        {500, 876}, {852, 876}, {876, 852}, {876, 776}
    };
    static constexpr detail::SigilPoly kPolys[6] = {
        {kPolyF, 10}, {kPolyPTop, 9}, {kPolyPRight, 7},
        {kPolyPSNeck, 8}, {kPolySMid, 6}, {kPolySBot, 9}
    };

    const int ox = cx - sz / 2;
    const int oy = cy - sz / 2;
    const int sub_w = sz * 4;
    const bool lit = hovered || active;

    for (int py = 0; py < sz; ++py) {
        uint16_t cov[64]{};
        for (int sy = 0; sy < 4; ++sy) {
            const int ny = (((py * 4 + sy) * 2 + 1) * 1000) / (2 * sub_w);
            for (int p = 0; p < 6; ++p) {
                const detail::SigilPt* pts = kPolys[p].pts;
                const int cnt = kPolys[p].count;
                int nodes[12];
                int n_nodes = 0;
                int j = cnt - 1;
                for (int i = 0; i < cnt; ++i) {
                    const int yi = pts[i].y;
                    const int yj = pts[j].y;
                    if ((yi <= ny && yj > ny) || (yj <= ny && yi > ny)) {
                        const int xi = pts[i].x;
                        const int xj = pts[j].x;
                        if (n_nodes < 12) {
                            nodes[n_nodes++] = xi + ((ny - yi) * (xj - xi)) / (yj - yi);
                        }
                    }
                    j = i;
                }
                for (int a = 0; a + 1 < n_nodes; ++a) {
                    for (int b = a + 1; b < n_nodes; ++b) {
                        if (nodes[b] < nodes[a]) {
                            const int tmp = nodes[a];
                            nodes[a] = nodes[b];
                            nodes[b] = tmp;
                        }
                    }
                }
                for (int k = 0; k + 1 < n_nodes; k += 2) {
                    const int sx0 = max_i(0, (nodes[k] * sub_w + 499) / 1000);
                    const int sx1 = min_i(sub_w - 1, (nodes[k + 1] * sub_w - 1) / 1000);
                    for (int subx = sx0; subx <= sx1; ++subx) {
                        cov[subx >> 2] |= static_cast<uint16_t>(1U << ((sy << 2) | (subx & 3)));
                    }
                }
            }
        }

        // Vertical gradient: #FFC233 (255, 194, 51) -> #FF5E00 (255, 94, 0)
        const int t = (py * 255) / max_i(1, sz - 1);
        int cr = 255;
        int cg = 194 - (t * (194 - 94)) / 255;
        int cb = 51  - (t * 51) / 255;
        if (lit) {
            cg = min_i(255, cg + 20);
            cb = min_i(255, cb + 22);
        }
        const uint32_t fg = (static_cast<uint32_t>(cr) << 16) |
                            (static_cast<uint32_t>(cg) << 8)  |
                             static_cast<uint32_t>(cb);

        for (int px = 0; px < sz; ++px) {
            const uint32_t c = detail::popcnt16(cov[px]);
            if (c == 0U) continue;
            detail::blend_px_clipped(ox + px + 1, oy + py + 2, 0x0A030E, c * 8U);
            detail::blend_px_clipped(ox + px, oy + py, fg, c * 16U);
        }
    }
}

} // namespace fipsos::ui
