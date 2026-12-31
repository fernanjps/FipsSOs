#include "ui_split_dock.hpp"
#include "ui_audio_ctl.hpp"
#include "ui_keyboard_es.hpp"
#include "ui_fps_logo.hpp"
#include "ui_icons.hpp"
#include "ui_tray_popup.hpp"
#include "ui_start_menu.hpp"
#include "ui_explorer.hpp"
#include "ui_apps.hpp"
#include "ui_live_monitor.hpp"
#include "ui_wm.hpp"
#include "ui_ipc_server.hpp"
#include "ui_relief_fx.hpp"
#include "ui_quick_carousel.hpp"
#include "ui_app_manifest.hpp"

namespace fipsos::ui {

namespace {

constexpr int kDockCount = 8;
constexpr int kDockWinMap[kDockCount] = {2, 4, 0, 3, 5, 1, 7, -1};
constexpr const char* kDockLabels[kDockCount] = {
    "Archivos", "Terminal", "Monitor HW", "Docker", "Editor", "Esfera 3D", "Ajustes", "Navegador"
};

struct DockMetrics {
    int dock_y;
    int dock_h;
    int icon_sz;
    int slot_w;
    int slot_h;
    int stride;
    int sigil_sz;
    int sigil_gap;
    int radius;
};

DockMetrics current_dock_metrics() noexcept {
    if (g_ui.dock_size == 0U) {
        return DockMetrics{g_ui.screen_h - 48, 40, 22, 34, 32, 42, 28, 28, 12};
    }
    if (g_ui.dock_size == 2U) {
        return DockMetrics{g_ui.screen_h - 66, 56, 31, 46, 44, 54, 40, 36, 16};
    }
    return DockMetrics{g_ui.screen_h - 58, 48, 27, 42, 38, 50, 34, 32, 14};
}

int sakamoto_weekday(uint16_t y, uint8_t m, uint8_t d) noexcept {
    static constexpr int t[12] = {0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4};
    int yi = static_cast<int>(y);
    int mi = clamp_i(static_cast<int>(m), 1, 12);
    int di = clamp_i(static_cast<int>(d), 1, 31);
    if (mi < 3) yi -= 1;
    return (yi + yi / 4 - yi / 100 + yi / 400 + t[mi - 1] + di) % 7;
}

void draw_battery_glyph(int x, int y, uint32_t pct, bool ac, bool low, uint32_t stroke_col) noexcept {
    const uint32_t col = low ? 0xF87171U : (ac ? 0x34D399U : 0xFBBF24U);
    stroke_round_rect(x, y, 17, 10, 2, stroke_col);
    fill_rect(x + 17, y + 3, 2, 4, stroke_col);
    const int fill_w = clamp_i(static_cast<int>((pct * 13U) / 100U), 2, 13);
    fill_rect(x + 2, y + 2, ac ? 13 : fill_w, 6, col);
}

void draw_net_glyph(int x, int y, bool up, uint32_t muted_col) noexcept {
    const uint32_t col = up ? 0x34D399U : 0xF87171U;
    fill_rect(x + 1, y + 7, 3, 3, col);
    fill_rect(x + 5, y + 4, 3, 6, col);
    fill_rect(x + 9, y + 1, 3, 9, up ? col : muted_col);
}

void draw_chevron_up_glyph(int bx, int by, int bw, int bh, uint32_t rgb) noexcept {
    const float cx = static_cast<float>(bx) + static_cast<float>(bw) * 0.5f;
    const float cy = static_cast<float>(by) + static_cast<float>(bh) * 0.5f;
    icon_detail::draw_aa_segment(cx - 4.4f, cy + 1.8f, cx, cy - 2.4f, 1.15f, rgb);
    icon_detail::draw_aa_segment(cx, cy - 2.4f, cx + 4.4f, cy + 1.8f, 1.15f, rgb);
}

void draw_win_icon_by_wid(int wid, int x, int y, int sz) noexcept {
    if (wid >= CompositorState::kNativeWinCount) {
        if (ipc_server_is_calc(wid))        draw_icon_calc_sized(x, y, sz);
        else if (ipc_server_is_editor(wid)) draw_icon_editor_sized(x, y, sz);
        else                                draw_icon_ext_app_sized(x, y, sz);
        return;
    }
    if (wid == 2)      draw_icon_folder_sized(x, y, sz);
    else if (wid == 4) draw_icon_tty_sized(x, y, sz);
    else if (wid == 0) draw_icon_pulse_sized(x, y, sz);
    else if (wid == 3) draw_icon_docker_sized(x, y, sz);
    else if (wid == 5) draw_icon_editor_sized(x, y, sz);
    else if (wid == 1) draw_icon_orb3d_sized(x, y, sz);
    else if (wid == 6) draw_icon_shield_sized(x, y, sz);
    else               draw_icon_settings_sized(x, y, sz);
}

int collect_open_windows(int* out_wids, int max_out) noexcept {
    int cnt = 0;
    for (int i = 0; i < CompositorState::kWinCount && cnt < max_out; ++i) {
        if (g_ui.wins[i].open && g_ui.wins[i].workspace == g_ui.current_ws) {
            out_wids[cnt++] = i;
        }
    }
    return cnt;
}

struct LeftCapsuleLayout {
    int lx;
    int lw;
    int vol_x;
    int vol_y;
    int vol_w;
    int vol_h;
    int chev_x;
    int chev_y;
    int chev_sz;
    int sep_x;
    int app_x0;
    int app_sz;
    int app_stride;
    int open_wids[16];
    int open_cnt;
};

LeftCapsuleLayout compute_left_layout(const DockMetrics& dm) noexcept {
    LeftCapsuleLayout L{};
    // Status span: [Date/Time 118] + [Bat/AC 54] + [ETH0 54] + [VOL 84] + [KB 24]
    L.chev_sz = clamp_i(dm.dock_h - 20, 22, 28);
    L.vol_w = 84;
    L.vol_h = clamp_i(dm.dock_h - 18, 22, 28);
    const int rel_vol = 16 + 118 + 54 + 54;
    const int status_rel_chev = rel_vol + L.vol_w + 8 + 24;
    const int base_after_chev = status_rel_chev + L.chev_sz;

    const int right_anchor = (g_ui.screen_w / 2) - dm.sigil_gap;
    const int max_total_w  = max_i(340, right_anchor - 18);
    L.app_sz     = max_i(20, dm.icon_sz - 4);
    L.app_stride = L.app_sz + 10;

    int cand[16]{};
    const int raw_open = collect_open_windows(cand, 16);
    const int rel_sep  = base_after_chev + 10;
    const int rel_app0 = rel_sep + 9;

    int fit = 0;
    while (fit < raw_open) {
        const int needed_w = rel_app0 + (fit + 1) * L.app_stride + 6;
        if (needed_w > max_total_w) break;
        L.open_wids[fit] = cand[fit];
        ++fit;
    }
    L.open_cnt = fit;
    L.lw     = (L.open_cnt > 0) ? (rel_app0 + L.open_cnt * L.app_stride + 6) : (base_after_chev + 14);
    L.lx     = max_i(18, right_anchor - L.lw);
    L.vol_x  = L.lx + rel_vol;
    L.vol_y  = dm.dock_y + (dm.dock_h - L.vol_h) / 2;
    L.chev_x = L.lx + status_rel_chev;
    L.chev_y = dm.dock_y + (dm.dock_h - L.chev_sz) / 2;
    L.sep_x  = L.lx + rel_sep;
    L.app_x0 = L.lx + rel_app0;
    return L;
}

void right_capsule_geom(const DockMetrics& dm, int& rx, int& rw, int& icon_x0,
                        int& rchev_x, int& rchev_y, int& rchev_sz) noexcept {
    const int cx = g_ui.screen_w / 2;
    const int pad = 16;
    rchev_sz = clamp_i(dm.dock_h - 20, 22, 28);
    rx = cx + dm.sigil_gap;
    const int content_w = (kDockCount - 1) * dm.stride + dm.slot_w;
    const int right_extra = 12 + rchev_sz;
    rw = min_i(g_ui.screen_w - rx - 18, pad * 2 + content_w + right_extra);
    icon_x0 = rx + pad;
    rchev_x = rx + rw - pad - rchev_sz + 4;
    rchev_y = dm.dock_y + (dm.dock_h - rchev_sz) / 2;
}

} // namespace

void apply_dock_size_metrics() noexcept {
    if (g_ui.dock_size == 0U)      g_ui.taskbar_h = 54;
    else if (g_ui.dock_size == 2U) g_ui.taskbar_h = 74;
    else                           g_ui.taskbar_h = 64;
    g_ui.taskbar_y = g_ui.screen_h - g_ui.taskbar_h;
    for (int i = 0; i < CompositorState::kWinCount; ++i) {
        if (g_ui.wins[i].h > 0 && g_ui.wins[i].y + g_ui.wins[i].h > g_ui.taskbar_y - 6) {
            g_ui.wins[i].y = max_i(8, g_ui.taskbar_y - g_ui.wins[i].h - 6);
        }
    }
}

void open_explorer_at(const char* preferred_dir) noexcept {
    const int64_t dfd = fipsos::sys_openat(fipsos::AT_FDCWD, preferred_dir, fipsos::O_RDONLY, 0);
    if (dfd >= 0) {
        fipsos::sys_close(static_cast<uint64_t>(dfd));
        set_cstr(g_ui.exp_dir, sizeof(g_ui.exp_dir), preferred_dir);
    } else {
        const int64_t fat = fipsos::sys_openat(fipsos::AT_FDCWD, "/mnt/fat0", fipsos::O_RDONLY, 0);
        if (fat >= 0) {
            fipsos::sys_close(static_cast<uint64_t>(fat));
            set_cstr(g_ui.exp_dir, sizeof(g_ui.exp_dir), "/mnt/fat0");
        } else {
            set_cstr(g_ui.exp_dir, sizeof(g_ui.exp_dir), "/home/user");
        }
    }
    explorer_load_directory(g_ui.exp_dir);
    open_window_instant(2);
}

void split_dock_sigil_bounds(int& cx, int& cy, int& half_w, int& half_h) noexcept {
    const DockMetrics dm = current_dock_metrics();
    cx = g_ui.screen_w / 2; cy = dm.dock_y + dm.dock_h / 2;
    half_w = dm.sigil_sz / 2 + 8; half_h = dm.dock_h / 2 + 2;
}

void split_dock_chevron_bounds(int& bx, int& by, int& bw, int& bh) noexcept {
    const LeftCapsuleLayout L = compute_left_layout(current_dock_metrics());
    bx = L.chev_x; by = L.chev_y; bw = L.chev_sz; bh = L.chev_sz;
}

void split_dock_right_chevron_bounds(int& bx, int& by, int& bw, int& bh) noexcept {
    int rx = 0, rw = 0, ix0 = 0;
    right_capsule_geom(current_dock_metrics(), rx, rw, ix0, bx, by, bw);
    bh = bw;
}

void split_dock_slot0_bounds(int& bx, int& by, int& bw, int& bh) noexcept {
    const DockMetrics dm = current_dock_metrics();
    int rx = 0, rw = 0, ix0 = 0, rcx = 0, rcy = 0, rcsz = 0;
    right_capsule_geom(dm, rx, rw, ix0, rcx, rcy, rcsz);
    bx = ix0; by = dm.dock_y + (dm.dock_h - dm.slot_h) / 2; bw = dm.slot_w; bh = dm.slot_h;
}

void split_dock_volume_bounds(int& bx, int& by, int& bw, int& bh) noexcept {
    const LeftCapsuleLayout L = compute_left_layout(current_dock_metrics());
    bx = L.vol_x; by = L.vol_y; bw = L.vol_w; bh = L.vol_h;
}

void draw_desktop_shortcuts() noexcept {
    const UiThemePalette& pal = current_theme();
    struct Shortcut { int y; const char* label; int kind; };
    constexpr Shortcut kShortcuts[4] = {
        {24,  "Archivos",   0},
        {112, "Papelera",   1},
        {200, "Red",        2},
        {288, "Monitor HW", 3},
    };
    for (int i = 0; i < 4; ++i) {
        const int sx = 20;
        const int sy = kShortcuts[i].y;
        const bool hov = (g_ui.hover_desktop_icon == i) ||
                         pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, sx, sy, 88, 78);
        if (hov) {
            blend_round_rect(sx, sy, 88, 78, 12, pal.accent, 48U);
            stroke_round_rect(sx, sy, 88, 78, 12, pal.accent);
        }
        const int ix = sx + (88 - 28) / 2;
        const int iy = sy + 10;
        if (kShortcuts[i].kind == 0)      draw_icon_folder_sized(ix, iy, 28);
        else if (kShortcuts[i].kind == 1) draw_icon_trash_sized(ix, iy, 28);
        else if (kShortcuts[i].kind == 2) draw_icon_globe_sized(ix, iy, 28);
        else                              draw_icon_pulse_sized(ix, iy, 28);
        if (!pal.is_light) {
            draw_text_centered(kShortcuts[i].label, sx + 1, sy + 46, 88, 20, 0x0A0410U);
        }
        draw_text_centered(kShortcuts[i].label, sx, sy + 45, 88, 20, pal.is_light ? 0x1A1128U : 0xF8FAFCU);
    }
}

void draw_taskbar() noexcept {
    const UiThemePalette& pal = current_theme();
    const DockMetrics dm = current_dock_metrics();
    const LeftCapsuleLayout L = compute_left_layout(dm);
    const int text_y = dm.dock_y + (dm.dock_h - 8) / 2;

    // 1. Dynamic Left Capsule: [Fecha/Hora CMOS] [Bat/AC] [ETH0] [ES] [^] (| [Open Apps])
    draw_glass_panel(L.lx, dm.dock_y, L.lw, dm.dock_h, dm.radius, pal.glass_tint, pal.glass_alpha, pal.glass_border);

    static constexpr const char* kWdays[7] = {"Dom", "Lun", "Mar", "Mi\xC3\xA9", "Jue", "Vie", "S\xC3\xA1" "b"};
    static constexpr const char* kMons[12] = {"Ene", "Feb", "Mar", "Abr", "May", "Jun", "Jul", "Ago", "Sep", "Oct", "Nov", "Dic"};
    const int wd = sakamoto_weekday(g_ui.sys_tel.rtc_year, g_ui.sys_tel.rtc_month, g_ui.sys_tel.rtc_day);
    const int mi = clamp_i(static_cast<int>(g_ui.sys_tel.rtc_month), 1, 12) - 1;
    size_t p = 0;
    p = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), p, kWdays[wd]);
    p = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), p, " ");
    p = fmt_u32_pad2(g_ui.fmt, p, g_ui.sys_tel.rtc_day, sizeof(g_ui.fmt));
    p = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), p, " ");
    p = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), p, kMons[mi]);
    p = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), p, ", ");
    p = fmt_u32_pad2(g_ui.fmt, p, g_ui.sys_tel.rtc_hour, sizeof(g_ui.fmt));
    p = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), p, ":");
    fmt_u32_pad2(g_ui.fmt, p, g_ui.sys_tel.rtc_min, sizeof(g_ui.fmt));

    const int x_date = L.lx + 16;
    draw_text(g_ui.fmt, x_date, text_y, pal.text_primary, x_date + 116);

    const int x_bat = x_date + 118;
    draw_battery_glyph(x_bat, dm.dock_y + (dm.dock_h - 10) / 2, g_ui.bat_capacity_pct,
                       g_ui.bat_ac_online && !g_ui.bat_present, g_ui.bat_low, pal.text_secondary);
    if (!g_ui.bat_present) {
        fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), 0, "AC");
    } else {
        size_t bp = fmt_u32(g_ui.fmt, 0, g_ui.bat_capacity_pct, sizeof(g_ui.fmt));
        fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), bp, "%");
    }
    draw_text(g_ui.fmt, x_bat + 22, text_y, g_ui.bat_low ? 0xEF4444U : pal.text_primary, x_bat + 52);

    const int x_net = x_bat + 54;
    const bool net_up = (g_ui.sys_tel.net_link_up != 0U);
    draw_net_glyph(x_net, dm.dock_y + (dm.dock_h - 10) / 2, net_up, pal.text_secondary);
    const uint32_t net_fg = net_up ? (pal.is_light ? 0x059669U : 0x6EE7B7U) : 0xF87171U;
    draw_text("ETH0", x_net + 15, text_y, net_fg, x_net + 52);

    const bool vol_hov = g_ui.hover_vol_btn ||
                         pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, L.vol_x, L.vol_y, L.vol_w, L.vol_h);
    draw_dock_volume_widget(L.vol_x, L.vol_y, L.vol_w, L.vol_h, vol_hov, pal);

    const int x_es = L.vol_x + L.vol_w + 8;
    draw_text(spanish_layout ? "ES" : "US", x_es, text_y, pal.text_secondary, x_es + 22);

    // Tray '^' toggle button
    const bool chev_hov = g_ui.hover_tray_btn ||
                          pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, L.chev_x, L.chev_y, L.chev_sz, L.chev_sz);
    if (chev_hov || g_ui.tray_open) {
        blend_round_rect(L.chev_x, L.chev_y, L.chev_sz, L.chev_sz, 7,
                         g_ui.tray_open ? pal.accent_soft_bg : pal.hover_fill, 196U);
        stroke_round_rect(L.chev_x, L.chev_y, L.chev_sz, L.chev_sz, 7, pal.accent);
    }
    draw_chevron_up_glyph(L.chev_x, L.chev_y, L.chev_sz, L.chev_sz,
                          (chev_hov || g_ui.tray_open) ? pal.accent_bright : pal.text_primary);

    // Optional active/open apps right of subtle vertical separator
    const int top_win = g_ui.z_order[CompositorState::kWinCount - 1];
    if (L.open_cnt > 0) {
        blend_rect(L.sep_x, dm.dock_y + 10, 1, dm.dock_h - 20, pal.is_light ? 0x6E5D88U : 0xFFFFFFU, 58U);
        for (int i = 0; i < L.open_cnt; ++i) {
            const int wid = L.open_wids[i];
            const int ax = L.app_x0 + i * L.app_stride;
            const int ay = dm.dock_y + (dm.dock_h - L.app_sz) / 2 - 3;
            const bool ahov = (g_ui.hover_left_app == i) ||
                              pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, ax - 3, ay - 2, L.app_sz + 6, L.app_sz + 10);
            if (ahov) {
                blend_round_rect(ax - 3, ay - 2, L.app_sz + 6, L.app_sz + 6, 7, pal.hover_fill, 150U);
            }
            draw_win_icon_by_wid(wid, ax, ay, L.app_sz);
            const bool foc = !g_ui.wins[wid].minimized && top_win == wid;
            const float dcx = static_cast<float>(ax) + static_cast<float>(L.app_sz) * 0.5f;
            const float dcy = static_cast<float>(ay + L.app_sz + 5);
            icon_detail::draw_aa_disc(dcx, dcy, foc ? 2.0f : 1.5f, foc ? pal.dot_focused : pal.dot_open, 248U);
        }
    }

    // 2. Centered Compact Square 1:1 FPS Monogram
    int scx = 0, scy = 0, shw = 0, shh = 0;
    split_dock_sigil_bounds(scx, scy, shw, shh);
    const bool sig_hov = g_ui.hover_fps_sigil || pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, scx - shw, scy - shh, shw * 2, shh * 2);
    draw_fps_sigil(scx, scy, dm.sigil_sz, sig_hov, g_ui.start_open || g_ui.quick_menu_open);

    // 3. Right Pinned Apps Capsule (2.5D relief icons + symmetrical '^' carousel chevron)
    int rx = 0, rw = 0, ix0 = 0, rcx = 0, rcy = 0, rcsz = 0;
    right_capsule_geom(dm, rx, rw, ix0, rcx, rcy, rcsz);
    draw_glass_panel(rx, dm.dock_y, rw, dm.dock_h, dm.radius, pal.glass_tint, pal.glass_alpha, pal.glass_border);

    for (int i = 0; i < kDockCount; ++i) {
        const int bx_app = ix0 + i * dm.stride;
        const int by_app = dm.dock_y + (dm.dock_h - dm.slot_h) / 2;
        const int wid = kDockWinMap[i];
        const bool is_open = (wid >= 0) && g_ui.wins[wid].open && g_ui.wins[wid].workspace == g_ui.current_ws;
        const bool focused = is_open && !g_ui.wins[wid].minimized && top_win == wid;
        const bool hov = (g_ui.hover_dock == i) ||
                         pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, bx_app, by_app, dm.slot_w, dm.slot_h);
        if (hov) {
            blend_round_rect(bx_app, by_app, dm.slot_w, dm.slot_h, 10, pal.hover_fill, 132U);
        }
        relief_fx_draw_dock_icon(i, wid, bx_app, by_app, dm.slot_w, dm.slot_h, dm.icon_sz, dm.dock_y, is_open, focused);
    }

    blend_rect(rcx - 8, dm.dock_y + 10, 1, dm.dock_h - 20, pal.is_light ? 0x6E5D88U : 0xFFFFFFU, 58U);
    const bool rchev_open = quick_carousel_is_open();
    const bool rchev_hov = g_ui.hover_carousel_btn ||
                           pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, rcx, rcy, rcsz, rcsz);
    if (rchev_hov || rchev_open) {
        blend_round_rect(rcx, rcy, rcsz, rcsz, 7,
                         rchev_open ? pal.accent_soft_bg : pal.hover_fill, 196U);
        stroke_round_rect(rcx, rcy, rcsz, rcsz, 7, pal.accent);
    }
    draw_chevron_up_glyph(rcx, rcy, rcsz, rcsz,
                          (rchev_hov || rchev_open) ? pal.accent_bright : pal.text_primary);

    if (g_ui.hover_dock >= 0 && g_ui.hover_dock < kDockCount &&
        !g_ui.start_open && !g_ui.quick_menu_open && !g_ui.tray_open && !quick_carousel_is_open()) {
        const char* tip = kDockLabels[g_ui.hover_dock];
        const int tw = text_width(tip) + 20;
        const int tx = clamp_i(ix0 + g_ui.hover_dock * dm.stride + dm.slot_w / 2 - tw / 2, 8, g_ui.screen_w - tw - 8);
        const int ty = dm.dock_y - 26;
        draw_glass_panel(tx, ty, tw, 22, 7, pal.glass_tint, 210U, pal.accent);
        draw_text_centered(tip, tx, ty, tw, 22, pal.text_primary);
    }
}

bool split_dock_handle_left_click(int mx, int my) noexcept {
    if (my < g_ui.taskbar_y) return false;
    int scx = 0, scy = 0, shw = 0, shh = 0;
    split_dock_sigil_bounds(scx, scy, shw, shh);
    if (pt_in_rect(mx, my, scx - shw, scy - shh, shw * 2, shh * 2)) {
        start_menu_toggle();
        return true;
    }

    const DockMetrics dm = current_dock_metrics();
    const LeftCapsuleLayout L = compute_left_layout(dm);
    if (pt_in_rect(mx, my, L.vol_x, L.vol_y, L.vol_w, L.vol_h)) {
        if (audio_ctl_toggle_mute()) {
            repaint_and_flip(Rect{L.lx, g_ui.taskbar_y, L.lw, g_ui.taskbar_h});
        }
        return true;
    }
    if (pt_in_rect(mx, my, L.chev_x, L.chev_y, L.chev_sz, L.chev_sz)) {
        tray_popup_toggle();
        return true;
    }

    for (int i = 0; i < L.open_cnt; ++i) {
        const int ax = L.app_x0 + i * L.app_stride;
        const int ay = dm.dock_y + (dm.dock_h - L.app_sz) / 2 - 2;
        if (pt_in_rect(mx, my, ax - 3, ay - 2, L.app_sz + 6, L.app_sz + 10)) {
            g_ui.start_open = false;
            g_ui.quick_menu_open = false;
            g_ui.tray_open = false;
            const int wid = L.open_wids[i];
            if (!g_ui.wins[wid].minimized && g_ui.z_order[CompositorState::kWinCount - 1] == wid) {
                g_ui.wins[wid].minimized = true;
                compose_all_to_backbuf();
                flip_full();
            } else {
                open_window_instant(wid);
            }
            return true;
        }
    }

    int rx = 0, rw = 0, ix0 = 0, rcx = 0, rcy = 0, rcsz = 0;
    right_capsule_geom(dm, rx, rw, ix0, rcx, rcy, rcsz);
    if (pt_in_rect(mx, my, rcx, rcy, rcsz, rcsz)) {
        quick_carousel_toggle();
        return true;
    }
    const int by_app = dm.dock_y + (dm.dock_h - dm.slot_h) / 2;
    for (int i = 0; i < kDockCount; ++i) {
        if (pt_in_rect(mx, my, ix0 + i * dm.stride, by_app, dm.slot_w, dm.slot_h)) {
            quick_carousel_close();
            g_ui.start_open = false;
            g_ui.quick_menu_open = false;
            g_ui.tray_open = false;
            const int wid = kDockWinMap[i];
            if (wid < 0) {
                uint64_t sflags = 0;
                if (app_manifest_spawn_flags_for_path("/bin/fips_browser.elf", sflags)) {
                    if (fipsos::sys_fips_spawn("/bin/fips_browser.elf", nullptr, nullptr, sflags) > 0) {
                        g_ui.app_launches += 1U;
                        set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "IPC Spawn: Navegador");
                    }
                }
                compose_all_to_backbuf();
                flip_full();
                return true;
            }
            if (wid == 3) refresh_live_containers();
            if (g_ui.wins[wid].open && g_ui.wins[wid].workspace == g_ui.current_ws &&
                !g_ui.wins[wid].minimized && g_ui.z_order[CompositorState::kWinCount - 1] == wid) {
                g_ui.wins[wid].minimized = true;
                compose_all_to_backbuf();
                flip_full();
            } else if (i == 0 && !g_ui.wins[2].open) {
                open_explorer_at("/mnt/ext2");
            } else {
                open_window_instant(wid);
            }
            return true;
        }
    }
    return true;
}

bool split_dock_handle_right_click(int mx, int my) noexcept {
    int scx = 0, scy = 0, shw = 0, shh = 0;
    split_dock_sigil_bounds(scx, scy, shw, shh);
    if (pt_in_rect(mx, my, scx - shw, scy - shh, shw * 2, shh * 2)) {
        quick_menu_toggle();
        return true;
    }
    return false;
}

bool split_dock_handle_wheel(int mx, int my, int32_t wheel_delta) noexcept {
    if (wheel_delta == 0 || my < g_ui.taskbar_y) return false;
    int vx = 0, vy = 0, vw = 0, vh = 0;
    split_dock_volume_bounds(vx, vy, vw, vh);
    if (!pt_in_rect(mx, my, vx, vy, vw, vh)) return false;
    const int step = (wheel_delta > 0) ? 5 : -5;
    if (audio_ctl_step_volume(step)) {
        repaint_and_flip(Rect{12, g_ui.taskbar_y, (g_ui.screen_w / 2) - 24, g_ui.taskbar_h});
    }
    return true;
}

bool split_dock_handle_desktop_click(int mx, int my) noexcept {
    if (mx < 20 || mx >= 108 || my < 24 || my >= 370) return false;
    if (pt_in_rect(mx, my, 20, 24, 88, 78))  { open_explorer_at("/mnt/ext2"); return true; }
    if (pt_in_rect(mx, my, 20, 112, 88, 78)) {
        fipsos::sys_mkdir("/tmp/.trash", 0755);
        set_cstr(g_ui.exp_dir, sizeof(g_ui.exp_dir), "/tmp/.trash");
        explorer_load_directory("/tmp/.trash");
        open_window_instant(2);
        return true;
    }
    if (pt_in_rect(mx, my, 20, 200, 88, 78)) { action_refresh_net(); open_window_instant(3); return true; }
    if (pt_in_rect(mx, my, 20, 288, 88, 78)) { open_window_instant(0); return true; }
    return false;
}

void split_dock_update_hover(int mx, int my) noexcept {
    const DockMetrics dm = current_dock_metrics();
    const LeftCapsuleLayout L = compute_left_layout(dm);
    int rx = 0, rw = 0, ix0 = 0, rcx = 0, rcy = 0, rcsz = 0;
    right_capsule_geom(dm, rx, rw, ix0, rcx, rcy, rcsz);

    int new_dock = -1;
    int new_lapp = -1;
    bool new_tray_btn = false;
    bool new_carousel_btn = false;
    bool new_vol_btn = false;
    const int by_app = dm.dock_y + (dm.dock_h - dm.slot_h) / 2;
    if (my >= g_ui.taskbar_y) {
        new_vol_btn = pt_in_rect(mx, my, L.vol_x, L.vol_y, L.vol_w, L.vol_h);
        new_tray_btn = pt_in_rect(mx, my, L.chev_x, L.chev_y, L.chev_sz, L.chev_sz);
        new_carousel_btn = pt_in_rect(mx, my, rcx, rcy, rcsz, rcsz);
        for (int i = 0; i < L.open_cnt; ++i) {
            const int ax = L.app_x0 + i * L.app_stride;
            const int ay = dm.dock_y + (dm.dock_h - L.app_sz) / 2 - 2;
            if (pt_in_rect(mx, my, ax - 3, ay - 2, L.app_sz + 6, L.app_sz + 10)) {
                new_lapp = i;
                break;
            }
        }
        for (int i = 0; i < kDockCount; ++i) {
            if (pt_in_rect(mx, my, ix0 + i * dm.stride, by_app, dm.slot_w, dm.slot_h)) {
                new_dock = i;
                break;
            }
        }
    }
    relief_fx_on_dock_hover(new_dock, mx, my, ix0, by_app, dm.slot_w, dm.slot_h, dm.stride, dm.dock_y);

    int scx = 0, scy = 0, shw = 0, shh = 0;
    split_dock_sigil_bounds(scx, scy, shw, shh);
    const bool new_sig = pt_in_rect(mx, my, scx - shw, scy - shh, shw * 2, shh * 2);

    int new_dsk = -1;
    constexpr int kYs[4] = {24, 112, 200, 288};
    for (int i = 0; i < 4; ++i) {
        if (pt_in_rect(mx, my, 20, kYs[i], 88, 78)) { new_dsk = i; break; }
    }
    if (new_dock != g_ui.hover_dock) {
        const int old_d = g_ui.hover_dock;
        g_ui.hover_dock = new_dock;
        if (old_d >= 0) mark_dirty(Rect{ix0 + old_d * dm.stride - 26, g_ui.taskbar_y - 30, dm.slot_w + 52, g_ui.taskbar_h + 30});
        if (new_dock >= 0) mark_dirty(Rect{ix0 + new_dock * dm.stride - 26, g_ui.taskbar_y - 30, dm.slot_w + 52, g_ui.taskbar_h + 30});
    }
    if (new_sig != g_ui.hover_fps_sigil || new_tray_btn != g_ui.hover_tray_btn ||
        new_carousel_btn != g_ui.hover_carousel_btn || new_vol_btn != g_ui.hover_vol_btn ||
        new_lapp != g_ui.hover_left_app) {
        g_ui.hover_fps_sigil = new_sig;
        g_ui.hover_tray_btn = new_tray_btn;
        g_ui.hover_carousel_btn = new_carousel_btn;
        g_ui.hover_vol_btn = new_vol_btn;
        g_ui.hover_left_app = new_lapp;
        repaint_and_flip(Rect{0, g_ui.taskbar_y - 30, g_ui.screen_w, g_ui.taskbar_h + 30});
    }
    if (new_dsk != g_ui.hover_desktop_icon) {
        g_ui.hover_desktop_icon = new_dsk;
        repaint_and_flip(Rect{16, 20, 96, 354});
    }
}

} // namespace fipsos::ui
