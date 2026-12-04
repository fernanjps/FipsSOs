#pragma once
#include <stdint.h>

namespace fipsos::ui {

struct Rect {
    int x;
    int y;
    int w;
    int h;
};

inline int clipped_end(int origin, int extent, int limit) noexcept {
    const int64_t end = static_cast<int64_t>(origin) + extent;
    return end <= 0 ? 0 : (end >= limit ? limit : static_cast<int>(end));
}

inline bool pt_in_rect(int px, int py, int rx, int ry, int rw, int rh) noexcept {
    return px >= rx && px < (rx + rw) && py >= ry && py < (ry + rh);
}

inline bool rects_intersect(const Rect& a, const Rect& b) noexcept {
    return !(a.x + a.w <= b.x || b.x + b.w <= a.x || a.y + a.h <= b.y || b.y + b.h <= a.y);
}

inline bool rect_contains(const Rect& outer, const Rect& inner) noexcept {
    return inner.x >= outer.x && inner.y >= outer.y &&
           (inner.x + inner.w) <= (outer.x + outer.w) &&
           (inner.y + inner.h) <= (outer.y + outer.h);
}

inline bool rects_near_or_overlap(const Rect& a, const Rect& b, int pad = 8) noexcept {
    return !(a.x + a.w + pad <= b.x || b.x + b.w + pad <= a.x ||
             a.y + a.h + pad <= b.y || b.y + b.h + pad <= a.y);
}

inline Rect rect_union(const Rect& a, const Rect& b) noexcept {
    const int x0 = (a.x < b.x) ? a.x : b.x;
    const int y0 = (a.y < b.y) ? a.y : b.y;
    const int ax1 = a.x + a.w;
    const int bx1 = b.x + b.w;
    const int ay1 = a.y + a.h;
    const int by1 = b.y + b.h;
    const int x1 = (ax1 > bx1) ? ax1 : bx1;
    const int y1 = (ay1 > by1) ? ay1 : by1;
    return Rect{x0, y0, x1 - x0, y1 - y0};
}

struct DirtyRectList {
    static constexpr int kMaxRects = 16;

    Rect     rects[kMaxRects];
    int      count;
    bool     full_redraw;
    uint64_t dirty_blits;
    uint64_t full_blits;
    uint64_t dirty_bytes_copied;
    uint64_t bytes_saved;

    void reset_all() noexcept {
        count              = 0;
        full_redraw        = false;
        dirty_blits        = 0ULL;
        full_blits         = 0ULL;
        dirty_bytes_copied = 0ULL;
        bytes_saved        = 0ULL;
    }

    void clear_pending() noexcept {
        count       = 0;
        full_redraw = false;
    }

    bool has_pending() const noexcept {
        return full_redraw || count > 0;
    }

    void mark_full() noexcept {
        full_redraw = true;
        count       = 0;
    }

    void add(const Rect& raw, int screen_w, int screen_h) noexcept {
        if (full_redraw || screen_w <= 0 || screen_h <= 0) return;
        const int x0 = (raw.x < 0) ? 0 : (raw.x > screen_w ? screen_w : raw.x);
        const int y0 = (raw.y < 0) ? 0 : (raw.y > screen_h ? screen_h : raw.y);
        const int x1 = clipped_end(raw.x, raw.w, screen_w);
        const int y1 = clipped_end(raw.y, raw.h, screen_h);
        if (x0 >= x1 || y0 >= y1) return;

        Rect r{x0, y0, x1 - x0, y1 - y0};
        // If single rect covers >= 75% of screen, promote to full redraw
        const uint64_t area = static_cast<uint64_t>(r.w) * static_cast<uint64_t>(r.h);
        const uint64_t full_area = static_cast<uint64_t>(screen_w) * static_cast<uint64_t>(screen_h);
        if (area * 4ULL >= full_area * 3ULL) {
            mark_full();
            return;
        }

        for (int i = 0; i < count; ++i) {
            if (rect_contains(rects[i], r)) {
                return;
            }
            if (rects_near_or_overlap(rects[i], r, 8)) {
                rects[i] = rect_union(rects[i], r);
                const uint64_t uarea = static_cast<uint64_t>(rects[i].w) * static_cast<uint64_t>(rects[i].h);
                if (uarea * 4ULL >= full_area * 3ULL) {
                    mark_full();
                }
                return;
            }
        }

        if (count < kMaxRects) {
            rects[count++] = r;
        } else {
            mark_full();
        }
    }

    void record_dirty_blit(int w, int h, int screen_h, int fb_pitch) noexcept {
        dirty_blits += 1ULL;
        const uint64_t copied = static_cast<uint64_t>(w) * static_cast<uint64_t>(h) * 4ULL;
        const uint64_t full_b = static_cast<uint64_t>(screen_h) * static_cast<uint64_t>(fb_pitch);
        dirty_bytes_copied += copied;
        if (full_b > copied) {
            bytes_saved += (full_b - copied);
        }
    }

    void record_full_blit() noexcept {
        full_blits += 1ULL;
    }
};

} // namespace fipsos::ui
