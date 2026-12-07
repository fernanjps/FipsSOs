#include "ui_relief_fx.hpp"
#include "ui_icons.hpp"
#include "ui_ipc_server.hpp"
#include "fips_surface.h"

namespace fipsos::ui {

namespace {

constexpr int   kDockSlots        = 8;
constexpr int   kAnimSteps        = 7;
constexpr int   kScratchMaxSz     = 64;
constexpr uint32_t kSentinelPx    = 0x01020304U;

uint32_t s_icon_scratch[kScratchMaxSz * kScratchMaxSz];
uint8_t  s_step[kDockSlots];
bool     s_peak_logged[kDockSlots];
float    s_px_off[kDockSlots];
float    s_py_off[kDockSlots];
int      s_target_slot        = -1;
int      s_dock_ix0           = 0;
int      s_dock_by            = 0;
int      s_dock_slot_w        = 42;
int      s_dock_slot_h        = 38;
int      s_dock_stride        = 50;
int      s_dock_y             = 0;
uint32_t s_hover_anim_frames  = 0;

float ease_out_cubic(int step, int max_steps) noexcept {
    if (step <= 0) return 0.0f;
    if (step >= max_steps) return 1.0f;
    const float u = static_cast<float>(step) / static_cast<float>(max_steps);
    const float inv = 1.0f - u;
    return 1.0f - inv * inv * inv;
}

Rect dock_slot_dirty_rect(int slot) noexcept {
    const int cx = s_dock_ix0 + slot * s_dock_stride + s_dock_slot_w / 2;
    const int cy = s_dock_y + s_dock_slot_h / 2 - 4;
    return Rect{cx - 44, cy - 48, 88, 92};
}

fips_surface_t make_clip_surface(int& ox, int& oy) noexcept {
    ox = clamp_i(g_ui.clip.x, 0, g_ui.screen_w);
    oy = clamp_i(g_ui.clip.y, 0, g_ui.screen_h);
    const int x1 = clipped_end(g_ui.clip.x, g_ui.clip.w, g_ui.screen_w);
    const int y1 = clipped_end(g_ui.clip.y, g_ui.clip.h, g_ui.screen_h);
    const uint32_t stride_px = static_cast<uint32_t>(g_ui.fb_pitch / 4);
    fips_surface_t surf{};
    if (x1 > ox && y1 > oy && g_ui.backbuf != nullptr) {
        surf.pixels = g_ui.backbuf + static_cast<size_t>(oy) * stride_px + ox;
        surf.width  = static_cast<uint32_t>(x1 - ox);
        surf.height = static_cast<uint32_t>(y1 - oy);
        surf.stride = stride_px;
    }
    return surf;
}

bool capture_icon_to_surface(int kind, int base_sz, fips_surface_t& out_surf) noexcept {
    const int sz = clamp_i(base_sz, 16, kScratchMaxSz);
    for (int i = 0; i < sz * sz; ++i) {
        s_icon_scratch[i] = kSentinelPx;
    }

    uint32_t* saved_buf    = g_ui.backbuf;
    int       saved_w      = g_ui.screen_w;
    int       saved_h      = g_ui.screen_h;
    int       saved_pitch  = g_ui.fb_pitch;
    Rect      saved_clip   = g_ui.clip;

    g_ui.backbuf  = s_icon_scratch;
    g_ui.screen_w = sz;
    g_ui.screen_h = sz;
    g_ui.fb_pitch = sz * 4;
    g_ui.clip     = Rect{0, 0, sz, sz};

    relief_fx_draw_icon_by_kind(kind, 0, 0, sz);

    g_ui.backbuf  = saved_buf;
    g_ui.screen_w = saved_w;
    g_ui.screen_h = saved_h;
    g_ui.fb_pitch = saved_pitch;
    g_ui.clip     = saved_clip;

    for (int i = 0; i < sz * sz; ++i) {
        if (s_icon_scratch[i] == kSentinelPx) {
            s_icon_scratch[i] = 0x00000000U;
        } else {
            s_icon_scratch[i] = 0xFF000000U | (s_icon_scratch[i] & 0x00FFFFFFU);
        }
    }

    out_surf.pixels = s_icon_scratch;
    out_surf.width  = static_cast<uint32_t>(sz);
    out_surf.height = static_cast<uint32_t>(sz);
    out_surf.stride = static_cast<uint32_t>(sz);
    return true;
}

void log_hover_peak(int slot, int scale_pct, int lift_px) noexcept {
    char line[128];
    size_t p = 0;
    p = fmt_str_cap(line, sizeof(line), p, "[ui_relief] hover_anim_frames=");
    p = fmt_u32(line, p, s_hover_anim_frames, sizeof(line));
    p = fmt_str_cap(line, sizeof(line), p, " slot=");
    p = fmt_u32(line, p, static_cast<uint32_t>(slot), sizeof(line));
    p = fmt_str_cap(line, sizeof(line), p, " scale_pct=");
    p = fmt_u32(line, p, static_cast<uint32_t>(scale_pct), sizeof(line));
    p = fmt_str_cap(line, sizeof(line), p, " lift_px=");
    p = fmt_u32(line, p, static_cast<uint32_t>(lift_px), sizeof(line));
    p = fmt_str_cap(line, sizeof(line), p, "\n");
    fipsos::sys_write(fipsos::FD_STDOUT, line, p);
}

void draw_parallax_sheen(
    fips_surface_t* clip_surf, int ox, int oy,
    int dst_x, int dst_y, int w, int h,
    float px_off, float py_off, uint8_t alpha
) noexcept {
    if (alpha == 0U || w < 12 || h < 12) return;
    const int sx = dst_x + w / 4 + static_cast<int>(px_off);
    const int sy = dst_y + 2 + static_cast<int>(py_off);
    const int sw = max_i(6, w / 2);
    const int sh = max_i(3, h / 6);
    const uint32_t argb = (static_cast<uint32_t>(alpha) << 24) | 0x00FFFFFFU;
    fips_surface_rounded_rect(clip_surf, sx - ox, sy - oy, sw, sh, max_i(1, sh / 2), argb);
}

} // namespace

void relief_fx_init() noexcept {
    for (int i = 0; i < kDockSlots; ++i) {
        s_step[i]        = 0U;
        s_peak_logged[i] = false;
        s_px_off[i]      = 0.0f;
        s_py_off[i]      = 0.0f;
    }
    s_target_slot       = -1;
    s_hover_anim_frames = 0U;
}

void relief_fx_shutdown() noexcept {
    relief_fx_init();
}

int relief_fx_wid_to_kind(int wid) noexcept {
    if (wid >= CompositorState::kNativeWinCount) {
        if (ipc_server_is_calc(wid))   return 8;
        if (ipc_server_is_editor(wid)) return 4;
        return 9;
    }
    if (wid == 4) return 0;
    if (wid == 2) return 1;
    if (wid == 0) return 2;
    if (wid == 3) return 3;
    if (wid == 5) return 4;
    if (wid == 1) return 5;
    if (wid == 6) return 6;
    if (wid == 7) return 7;
    if (wid < 0)  return 10;
    return 9;
}

void relief_fx_draw_icon_by_kind(int kind, int x, int y, int sz) noexcept {
    if (kind == 0)      draw_icon_tty_sized(x, y, sz);
    else if (kind == 1) draw_icon_folder_sized(x, y, sz);
    else if (kind == 2) draw_icon_pulse_sized(x, y, sz);
    else if (kind == 3) draw_icon_docker_sized(x, y, sz);
    else if (kind == 4) draw_icon_editor_sized(x, y, sz);
    else if (kind == 5) draw_icon_orb3d_sized(x, y, sz);
    else if (kind == 6) draw_icon_shield_sized(x, y, sz);
    else if (kind == 7) draw_icon_settings_sized(x, y, sz);
    else if (kind == 8) draw_icon_calc_sized(x, y, sz);
    else if (kind == 10) {
        const float cx = static_cast<float>(x) + static_cast<float>(sz) * 0.5f;
        const float cy = static_cast<float>(y) + static_cast<float>(sz) * 0.5f;
        const float r  = static_cast<float>(sz) * 0.42f;
        icon_detail::draw_aa_disc(cx, cy, r, 0x0284C7U, 244U);
        icon_detail::draw_aa_disc(cx, cy, r * 0.72f, 0x38BDF8U, 180U);
        icon_detail::draw_aa_segment(cx - r * 0.75f, cy, cx + r * 0.75f, cy, 1.1f, 0xE0F2FEU);
        icon_detail::draw_aa_segment(cx, cy - r * 0.75f, cx, cy + r * 0.75f, 1.1f, 0xE0F2FEU);
    } else if (kind == 11) {
        const float cx = static_cast<float>(x) + static_cast<float>(sz) * 0.5f;
        const float cy = static_cast<float>(y) + static_cast<float>(sz) * 0.5f;
        const float r  = static_cast<float>(sz) * 0.42f;
        icon_detail::draw_aa_disc(cx, cy, r, 0xD97706U, 244U);
        icon_detail::draw_aa_disc(cx, cy, r * 0.68f, 0xFBBF24U, 220U);
        icon_detail::draw_aa_disc(cx, cy, r * 0.20f, 0x1E293BU, 244U);
    } else if (kind == 12) {
        const int pad = sz / 6;
        fill_round_rect(x + pad, y + pad, sz - pad * 2, sz - pad * 2, 4, 0x0EA5E9U);
        fill_round_rect(x + pad + 2, y + pad + 2, sz - pad * 2 - 4, sz - pad * 2 - 4, 3, 0x0F172AU);
        icon_detail::draw_aa_disc(static_cast<float>(x + sz / 3), static_cast<float>(y + sz / 3),
                                  static_cast<float>(sz) * 0.11f, 0xFBBF24U, 240U);
    } else if (kind == 13) {
        const int pad = sz / 7;
        fill_round_rect(x + pad, y + pad, sz - pad * 2, sz - pad * 2, 5, 0x16A34AU);
        fill_round_rect(x + pad + 4, y + pad + 4, sz - pad * 2 - 8, (sz - pad * 2) / 2, 2, 0x9BBC0FU);
        icon_detail::draw_aa_disc(static_cast<float>(x + sz * 2 / 3), static_cast<float>(y + sz * 3 / 4),
                                  static_cast<float>(sz) * 0.08f, 0xF43F5EU, 244U);
    }
    else                draw_icon_ext_app_sized(x, y, sz);
}

void relief_fx_on_dock_hover(
    int hovered_slot, int mx, int my,
    int ix0, int by_app, int slot_w, int slot_h, int stride, int dock_y
) noexcept {
    s_dock_ix0    = ix0;
    s_dock_by     = by_app;
    s_dock_slot_w = slot_w;
    s_dock_slot_h = slot_h;
    s_dock_stride = stride;
    s_dock_y      = dock_y;

    const int prev_target = s_target_slot;
    s_target_slot = (hovered_slot >= 0 && hovered_slot < kDockSlots) ? hovered_slot : -1;
    if (s_target_slot != prev_target) {
        if (prev_target >= 0 && prev_target < kDockSlots) {
            s_peak_logged[prev_target] = false;
            mark_dirty(dock_slot_dirty_rect(prev_target));
        }
        if (s_target_slot >= 0) {
            s_peak_logged[s_target_slot] = false;
            mark_dirty(dock_slot_dirty_rect(s_target_slot));
        }
    }

    if (s_target_slot >= 0) {
        const float cx = static_cast<float>(ix0 + s_target_slot * stride) + static_cast<float>(slot_w) * 0.5f;
        const float cy = static_cast<float>(by_app) + static_cast<float>(slot_h) * 0.5f;
        const float nx = clamp_f((static_cast<float>(mx) - cx) / max_i(8, slot_w / 2), -1.0f, 1.0f);
        const float ny = clamp_f((static_cast<float>(my) - cy) / max_i(8, slot_h / 2), -1.0f, 1.0f);
        const float new_px = nx * 2.5f;
        const float new_py = ny * 2.5f;
        const int old_ipx = static_cast<int>(s_px_off[s_target_slot]);
        const int old_ipy = static_cast<int>(s_py_off[s_target_slot]);
        s_px_off[s_target_slot] = new_px;
        s_py_off[s_target_slot] = new_py;
        if (static_cast<int>(new_px) != old_ipx || static_cast<int>(new_py) != old_ipy) {
            mark_dirty(dock_slot_dirty_rect(s_target_slot));
        }
    }
}

bool relief_fx_tick() noexcept {
    bool any = false;
    for (int i = 0; i < kDockSlots; ++i) {
        const uint8_t target = (i == s_target_slot) ? static_cast<uint8_t>(kAnimSteps) : 0U;
        if (s_step[i] < target) {
            s_step[i] += 1U;
            s_hover_anim_frames += 1U;
            any = true;
            mark_dirty(dock_slot_dirty_rect(i));
            if (s_step[i] == static_cast<uint8_t>(kAnimSteps) && !s_peak_logged[i]) {
                s_peak_logged[i] = true;
                log_hover_peak(i, 120, 6);
            }
        } else if (s_step[i] > target) {
            s_step[i] -= 1U;
            s_hover_anim_frames += 1U;
            any = true;
            mark_dirty(dock_slot_dirty_rect(i));
        }
    }
    return any;
}

void relief_fx_draw_dock_icon(
    int slot_idx, int wid,
    int bx, int by, int slot_w, int slot_h,
    int base_icon_sz, int dock_y,
    bool is_open, bool focused
) noexcept {
    const UiThemePalette& pal = current_theme();
    const int step = (slot_idx >= 0 && slot_idx < kDockSlots) ? static_cast<int>(s_step[slot_idx]) : 0;
    const float ease = ease_out_cubic(step, kAnimSteps);
    const int kind = relief_fx_wid_to_kind(wid);

    const int base_ic_x = bx + (slot_w - base_icon_sz) / 2;
    const int base_ic_y = dock_y + (slot_h + 10 - base_icon_sz) / 2 - 3;

    if (ease > 0.01f) {
        const float px_off = (slot_idx >= 0 && slot_idx < kDockSlots) ? s_px_off[slot_idx] : 0.0f;
        const float py_off = (slot_idx >= 0 && slot_idx < kDockSlots) ? s_py_off[slot_idx] : 0.0f;
        const int scaled_sz = base_icon_sz + static_cast<int>(static_cast<float>(base_icon_sz) * 0.20f * ease + 0.5f);
        const int lift_px   = static_cast<int>(5.5f * ease + 0.5f);
        const int dst_x     = base_ic_x - (scaled_sz - base_icon_sz) / 2 + static_cast<int>(px_off * 0.4f);
        const int dst_y     = base_ic_y - (scaled_sz - base_icon_sz) / 2 - lift_px;

        int ox = 0, oy = 0;
        fips_surface_t clip_surf = make_clip_surface(ox, oy);
        fips_surface_t src_surf{};
        if (clip_surf.pixels != nullptr && capture_icon_to_surface(kind, base_icon_sz, src_surf)) {
            const int blur   = 4 + static_cast<int>(4.0f * ease);
            const int sh_off = 2 + lift_px;
            const uint8_t sh_a = static_cast<uint8_t>(92.0f - 28.0f * ease);
            const int rad    = max_i(5, scaled_sz / 4);
            fips_surface_drop_shadow(&clip_surf, dst_x - ox, dst_y - oy, scaled_sz, scaled_sz, rad, blur, sh_off, sh_a);
            fips_surface_scale_bilinear(&clip_surf, &src_surf, dst_x - ox, dst_y - oy, scaled_sz, scaled_sz);
            fips_surface_bevel_rim(
                &clip_surf, dst_x - ox, dst_y - oy, scaled_sz, scaled_sz,
                rad, 0x90FFFFFFU, 0x60000000U
            );
            draw_parallax_sheen(&clip_surf, ox, oy, dst_x, dst_y, scaled_sz, scaled_sz, px_off, py_off, static_cast<uint8_t>(68.0f * ease));
        } else {
            relief_fx_draw_icon_by_kind(kind, dst_x, dst_y, scaled_sz);
        }
    } else {
        relief_fx_draw_icon_by_kind(kind, base_ic_x, base_ic_y, base_icon_sz);
    }

    if (is_open) {
        const float dot_x = static_cast<float>(bx) + static_cast<float>(slot_w) * 0.5f;
        const float dot_y = static_cast<float>(base_ic_y + base_icon_sz + 5);
        if (focused) {
            icon_detail::draw_aa_disc(dot_x, dot_y, 3.6f, pal.dot_focused, 74U);
            icon_detail::draw_aa_disc(dot_x, dot_y, 2.1f, pal.dot_focused, 256U);
        } else {
            icon_detail::draw_aa_disc(dot_x, dot_y, 1.7f, pal.dot_open, 232U);
        }
    }
    (void)by;
}

void relief_fx_draw_card_25d(
    int x, int y, int w, int h,
    int icon_kind, int icon_sz,
    bool focused, float hover_t,
    float px_off, float py_off,
    uint32_t accent_rgb
) noexcept {
    const UiThemePalette& pal = current_theme();
    const int lift = focused ? 4 : static_cast<int>(hover_t * 3.0f);
    const int cy = y - lift;
    const int rad = 12;

    int ox = 0, oy = 0;
    fips_surface_t clip_surf = make_clip_surface(ox, oy);
    if (clip_surf.pixels != nullptr) {
        const int blur = focused ? 8 : 5;
        const int off_y = focused ? 6 : 3;
        const uint8_t sh_a = focused ? 96U : 68U;
        fips_surface_drop_shadow(&clip_surf, x - ox, cy - oy, w, h, rad, blur, off_y, sh_a);

        const uint32_t base_rgb = focused ? (pal.is_light ? 0xF8F4FFU : 0x261B38U)
                                          : (pal.is_light ? 0xEAE2F6U : 0x1A1328U);
        const uint32_t card_a   = focused ? 0xE8000000U : 0xC8000000U;
        fips_surface_rounded_rect(&clip_surf, x - ox, cy - oy, w, h, rad, card_a | (base_rgb & 0x00FFFFFFU));

        const uint32_t top_rim = focused ? (0xC8000000U | (accent_rgb & 0x00FFFFFFU)) : 0x58FFFFFFU;
        const uint32_t bot_rim = 0x7007030DU;
        fips_surface_bevel_rim(&clip_surf, x - ox, cy - oy, w, h, rad, top_rim, bot_rim);
        draw_parallax_sheen(&clip_surf, ox, oy, x, cy, w, h, px_off, py_off, focused ? 52U : 28U);
    } else {
        fill_round_rect(x, cy, w, h, rad, pal.card_bg);
    }

    stroke_round_rect(x, cy, w, h, rad, focused ? accent_rgb : pal.card_border);

    const int base_cap = clamp_i(icon_sz, 24, 40);
    const int scaled_ic = focused ? (icon_sz + static_cast<int>(hover_t * 4.0f)) : icon_sz;
    const int ix = x + (w - scaled_ic) / 2;
    const int iy = cy + (focused ? 14 : 10);

    fips_surface_t src_surf{};
    if (clip_surf.pixels != nullptr && scaled_ic != base_cap && capture_icon_to_surface(icon_kind, base_cap, src_surf)) {
        fips_surface_scale_bilinear(&clip_surf, &src_surf, ix - ox, iy - oy, scaled_ic, scaled_ic);
    } else {
        relief_fx_draw_icon_by_kind(icon_kind, ix, iy, scaled_ic);
    }
}

} // namespace fipsos::ui
