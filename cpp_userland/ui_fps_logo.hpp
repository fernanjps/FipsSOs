#pragma once
#include "ui_renderer.hpp"

namespace fipsos::ui {

namespace detail {

struct VecPt {
    int x;
    int y;
};

// Pure vector polygon scanline fill (integer scan conversion, normalized [0..140] x [0..100] coords).
inline void fill_norm_poly(
    int ox,
    int oy,
    int w,
    int h,
    const VecPt* pts,
    int count,
    bool shadow,
    bool highlight
) noexcept {
    if (count < 3) return;
    int min_py = oy + h;
    int max_py = oy;
    int px_buf[12];
    int py_buf[12];
    for (int i = 0; i < count; ++i) {
        px_buf[i] = ox + (pts[i].x * w) / 140;
        py_buf[i] = oy + (pts[i].y * h) / 100;
        if (py_buf[i] < min_py) min_py = py_buf[i];
        if (py_buf[i] > max_py) max_py = py_buf[i];
    }
    min_py = max_i(min_py, g_ui.clip.y);
    max_py = min_i(max_py, g_ui.clip.y + g_ui.clip.h - 1);

    for (int py = min_py; py <= max_py; ++py) {
        int nodes[12];
        int n_nodes = 0;
        int j = count - 1;
        for (int i = 0; i < count; ++i) {
            if ((py_buf[i] <= py && py_buf[j] > py) || (py_buf[j] <= py && py_buf[i] > py)) {
                const int den = py_buf[j] - py_buf[i];
                if (den != 0 && n_nodes < 12) {
                    nodes[n_nodes++] = px_buf[i] + ((py - py_buf[i]) * (px_buf[j] - px_buf[i])) / den;
                }
            }
            j = i;
        }
        for (int a = 0; a + 1 < n_nodes; ++a) {
            for (int b = a + 1; b < n_nodes; ++b) {
                if (nodes[b] < nodes[a]) {
                    const int t = nodes[a];
                    nodes[a] = nodes[b];
                    nodes[b] = t;
                }
            }
        }
        uint32_t col = 0xF5881E;
        if (shadow) {
            col = 0x16060E;
        } else {
            const int t = clamp_i(((py - oy) * 255) / max_i(1, h), 0, 255);
            uint32_t r = 255U - static_cast<uint32_t>((t * 28) / 255);
            uint32_t g = 216U - static_cast<uint32_t>((t * 134) / 255);
            uint32_t b = 88U  - static_cast<uint32_t>((t * 72) / 255);
            if (highlight) {
                r = min_i(255, static_cast<int>(r) + 16);
                g = min_i(255, static_cast<int>(g) + 26);
                b = min_i(255, static_cast<int>(b) + 20);
            }
            col = (r << 16) | (g << 8) | b;
        }
        for (int k = 0; k + 1 < n_nodes; k += 2) {
            const int sx = nodes[k];
            const int ex = nodes[k + 1];
            for (int x = sx; x <= ex; ++x) {
                put_px(x, py, col);
            }
        }
    }
}

} // namespace detail

/// Renders the pure-vector unified geometric `FPS` sigil centered at `(cx, cy)`.
/// Flush straight vertical left `F` stem (no serif/curve -> never `T` or `f`),
/// crisp angular `P`/`O` upper loop with diagonal negative-space cuts, and bold geometric `S`.
inline void draw_fps_sigil(int cx, int cy, int height, bool hovered, bool active) noexcept {
    const int w = (height * 140) / 100;
    const int h = height;

    // Warm radial ambient glow centered behind the monogram (intensifies on hover or open menu).
    const int rx = w / 2 + (active ? 14 : (hovered ? 11 : 7));
    const int ry = h / 2 + (active ? 12 : (hovered ? 9 : 6));
    const int base_alpha = active ? 92 : (hovered ? 74 : 36);
    const int rx2 = max_i(1, rx * rx);
    const int ry2 = max_i(1, ry * ry);
    for (int dy = -ry; dy <= ry; ++dy) {
        for (int dx = -rx; dx <= rx; ++dx) {
            const int norm_d = (dx * dx * 256) / rx2 + (dy * dy * 256) / ry2;
            if (norm_d >= 256) continue;
            const int a = (base_alpha * (256 - norm_d)) / 256;
            const int px = cx + dx;
            const int py = cy + dy;
            if (px < g_ui.clip.x || px >= g_ui.clip.x + g_ui.clip.w ||
                py < g_ui.clip.y || py >= g_ui.clip.y + g_ui.clip.h ||
                px < 0 || px >= g_ui.screen_w || py < 0 || py >= g_ui.screen_h) {
                continue;
            }
            const int pitch_px = g_ui.fb_pitch / 4;
            uint32_t& dst = g_ui.backbuf[py * pitch_px + px];
            dst = blend_rgb(dst, 0xF97316, static_cast<uint32_t>(a));
        }
    }

    const int ox = cx - w / 2;
    const int oy = cy - h / 2;
    const bool lit = hovered || active;

    // 'F': flush 90-degree straight vertical left stem (x=6..19), chamfered top & mid bars.
    constexpr detail::VecPt kFStem[4] = {{6, 8}, {19, 8}, {19, 92}, {6, 92}};
    constexpr detail::VecPt kFTop[4]  = {{18, 8}, {44, 8}, {38, 22}, {18, 22}};
    constexpr detail::VecPt kFMid[4]  = {{18, 42}, {38, 42}, {32, 56}, {18, 56}};

    // 'P': separated by clean diagonal negative-space channel; angular hollow P/O upper loop + vertical leg.
    constexpr detail::VecPt kPStem[4] = {{49, 18}, {61, 18}, {61, 92}, {49, 92}};
    constexpr detail::VecPt kPTop[4]  = {{54, 8}, {82, 8}, {76, 21}, {49, 21}};
    constexpr detail::VecPt kPRight[4]= {{77, 8}, {89, 16}, {89, 49}, {77, 56}};
    constexpr detail::VecPt kPBot[4]  = {{60, 43}, {79, 43}, {83, 56}, {60, 56}};

    // 'S': bold geometric S interlocked on right with crisp horizontal bays and diagonal cut.
    constexpr detail::VecPt kSTop[4]  = {{100, 8}, {134, 8}, {130, 21}, {96, 21}};
    constexpr detail::VecPt kSULeg[4] = {{96, 14}, {108, 14}, {108, 55}, {96, 48}};
    constexpr detail::VecPt kSMid[4]  = {{96, 42}, {134, 42}, {134, 55}, {100, 55}};
    constexpr detail::VecPt kSRLeg[4] = {{122, 48}, {134, 55}, {134, 86}, {122, 86}};
    constexpr detail::VecPt kSBot[4]  = {{94, 79}, {134, 79}, {128, 92}, {92, 92}};

    const detail::VecPt* polys[12] = {
        kFStem, kFTop, kFMid,
        kPStem, kPTop, kPRight, kPBot,
        kSTop, kSULeg, kSMid, kSRLeg, kSBot
    };

    for (int i = 0; i < 12; ++i) {
        detail::fill_norm_poly(ox + 1, oy + 1, w, h, polys[i], 4, true, false);
    }
    for (int i = 0; i < 12; ++i) {
        detail::fill_norm_poly(ox, oy, w, h, polys[i], 4, false, lit);
    }
}

} // namespace fipsos::ui
