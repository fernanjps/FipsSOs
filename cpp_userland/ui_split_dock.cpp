#include "ui_split_dock.hpp"
#include "ui_fps_logo.hpp"
#include "ui_start_menu.hpp"
#include "ui_explorer.hpp"
#include "ui_apps.hpp"
#include "ui_live_monitor.hpp"
#include "ui_wm.hpp"

namespace fipsos::ui {

namespace {

constexpr int kDockCount = 7;
constexpr int kDockWinMap[kDockCount] = {2, 4, 0, 3, 5, 1, 6};
constexpr const char* kDockLabels[kDockCount] = {
    "Archivos", "Terminal", "Monitor HW", "Docker", "Editor", "Esfera 3D", "Ajustes"
};

int sakamoto_weekday(uint16_t y, uint8_t m, uint8_t d) noexcept {
    static constexpr int t[12] = {0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4};
    int yi = static_cast<int>(y);
    int mi = clamp_i(static_cast<int>(m), 1, 12);
    int di = clamp_i(static_cast<int>(d), 1, 31);
    if (mi < 3) yi -= 1;
    return (yi + yi / 4 - yi / 100 + yi / 400 + t[mi - 1] + di) % 7;
}

void draw_battery_glyph(int x, int y, uint32_t pct, bool ac, bool low) noexcept {
    const uint32_t col = low ? 0xF87171U : (ac ? 0x4ADE80U : 0xFBBF24U);
    stroke_round_rect(x, y, 16, 10, 2, 0xCBD5E1U);
    fill_rect(x + 16, y + 3, 2, 4, 0xCBD5E1U);
    const int fill_w = clamp_i(static_cast<int>((pct * 12U) / 100U), 2, 12);
    fill_rect(x + 2, y + 2, ac ? 12 : fill_w, 6, col);
}

void draw_net_glyph(int x, int y, bool up) noexcept {
    const uint32_t col = up ? 0x4ADE80U : 0xF87171U;
    fill_rect(x + 1, y + 7, 3, 3, col);
    fill_rect(x + 5, y + 4, 3, 6, col);
    fill_rect(x + 9, y + 1, 3, 9, up ? col : 0x475569U);
}

void draw_dock_app_icon(int idx, int x, int y) noexcept {
    if (idx == 0)      draw_icon_folder(x, y);
    else if (idx == 1) draw_icon_tty(x, y);
    else if (idx == 2) draw_icon_pulse(x, y);
    else if (idx == 3) draw_icon_docker(x, y);
    else if (idx == 4) draw_icon_editor(x, y);
    else if (idx == 5) draw_icon_orb3d(x, y);
    else               draw_icon_settings(x, y);
}

void right_capsule_geom(int& rx, int& rw, int& icon_x0, int& stride) noexcept {
    const int cx = g_ui.screen_w / 2;
    stride = 52;
    const int pad = 16;
    rx = cx + 50;
    rw = min_i(g_ui.screen_w - rx - 18, pad * 2 + kDockCount * stride - 8);
    icon_x0 = rx + (rw - (kDockCount * stride - 8)) / 2;
}

} // namespace

void draw_icon_trash(int x, int y) noexcept {
    fill_rect(x + 3, y + 2, 14, 2, 0xCBD5E1U);
    fill_rect(x + 7, y,     6,  2, 0x94A3B8U);
    fill_round_rect(x + 4, y + 5, 12, 13, 2, 0x64748BU);
    stroke_round_rect(x + 4, y + 5, 12, 13, 2, 0x94A3B8U);
    fill_rect(x + 7,  y + 8, 2, 7, 0x334155U);
    fill_rect(x + 11, y + 8, 2, 7, 0x334155U);
}

void draw_icon_globe(int x, int y) noexcept {
    fill_round_rect(x + 1, y + 1, 18, 18, 9, 0x1D4ED8U);
    fill_round_rect(x + 3, y + 3, 14, 14, 7, 0x0EA5E9U);
    fill_rect(x + 4, y + 6, 5, 4, 0x86EFACU);
    fill_rect(x + 11, y + 10, 4, 5, 0x4ADE80U);
    fill_rect(x + 2, y + 9, 16, 1, 0xBAE6FDU);
    fill_rect(x + 9, y + 2, 1, 16, 0xBAE6FDU);
}

void draw_icon_docker(int x, int y) noexcept {
    fill_round_rect(x, y, 20, 20, 4, 0x0C4A6EU);
    stroke_round_rect(x, y, 20, 20, 4, 0x38BDF8U);
    fill_rect(x + 4,  y + 5,  4, 4, 0x38BDF8U);
    fill_rect(x + 9,  y + 5,  4, 4, 0x7DD3FCU);
    fill_rect(x + 14, y + 5,  3, 4, 0x00F5D4U);
    fill_rect(x + 3,  y + 11, 14, 4, 0xE0F2FEU);
    fill_rect(x + 5,  y + 15, 10, 2, 0x38BDF8U);
}

void draw_icon_editor(int x, int y) noexcept {
    fill_round_rect(x + 2, y + 1, 14, 18, 2, 0x1E293BU);
    stroke_round_rect(x + 2, y + 1, 14, 18, 2, 0x64748BU);
    fill_rect(x + 5, y + 5,  8, 2, 0x38BDF8U);
    fill_rect(x + 5, y + 9,  8, 2, 0xE2E8F0U);
    fill_rect(x + 5, y + 13, 6, 2, 0x94A3B8U);
    fill_rect(x + 13, y + 10, 5, 8, 0xF59E0BU);
}

void draw_icon_settings(int x, int y) noexcept {
    fill_round_rect(x + 1, y + 1, 18, 18, 9, 0x334155U);
    stroke_round_rect(x + 1, y + 1, 18, 18, 9, 0x94A3B8U);
    fill_rect(x + 9, y, 2, 20, 0xCBD5E1U);
    fill_rect(x, y + 9, 20, 2, 0xCBD5E1U);
    fill_round_rect(x + 5, y + 5, 10, 10, 5, 0x1E293BU);
    stroke_round_rect(x + 5, y + 5, 10, 10, 5, 0xF59E0BU);
}

void draw_icon_shield(int x, int y) noexcept {
    fill_round_rect(x + 2, y + 1, 16, 13, 4, 0x4C0519U);
    stroke_round_rect(x + 2, y + 1, 16, 13, 4, 0xF43F5EU);
    fill_rect(x + 5, y + 12, 10, 5, 0x881337U);
    fill_rect(x + 8, y + 16, 4,  3, 0xF43F5EU);
    fill_rect(x + 9, y + 5,  2,  6, 0xFFE4E6U);
    fill_rect(x + 7, y + 7,  6,  2, 0xFFE4E6U);
}

void open_explorer_at(const char* preferred_dir) noexcept {
    const int64_t dfd = fipsos::sys_openat(fipsos::AT_FDCWD, preferred_dir, fipsos::O_RDONLY, 0);
    if (dfd >= 0) {
        fipsos::sys_close(static_cast<uint64_t>(dfd));
        set_cstr(g_ui.exp_dir, sizeof(g_ui.exp_dir), preferred_dir);
    } else {
        set_cstr(g_ui.exp_dir, sizeof(g_ui.exp_dir), "/mnt/fat0");
    }
    explorer_load_directory(g_ui.exp_dir);
    open_window_instant(2);
}

void split_dock_sigil_bounds(int& cx, int& cy, int& half_w, int& half_h) noexcept {
    cx = g_ui.screen_w / 2;
    cy = g_ui.taskbar_y + 30;
    half_w = 38;
    half_h = 26;
}

void draw_desktop_shortcuts() noexcept {
    struct Shortcut { int y; const char* label; int kind; };
    constexpr Shortcut kShortcuts[4] = {
        {26,  "Archivos",   0},
        {114, "Papelera",   1},
        {202, "Red",        2},
        {290, "Monitor HW", 3},
    };
    for (int i = 0; i < 4; ++i) {
        const int sx = 22;
        const int sy = kShortcuts[i].y;
        const bool hov = (g_ui.hover_desktop_icon == i) ||
                         pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, sx, sy, 84, 76);
        if (hov) {
            blend_round_rect(sx, sy, 84, 76, 10, 0xF59E0BU, 48);
            stroke_round_rect(sx, sy, 84, 76, 10, 0xF59E0BU);
        }
        if (kShortcuts[i].kind == 0)      draw_icon_folder(sx + 32, sy + 14);
        else if (kShortcuts[i].kind == 1) draw_icon_trash(sx + 32, sy + 14);
        else if (kShortcuts[i].kind == 2) draw_icon_globe(sx + 32, sy + 14);
        else                              draw_icon_pulse(sx + 32, sy + 14);
        draw_text_centered(kShortcuts[i].label, sx, sy + 46, 84, 16, 0xF8FAFCU);
    }
}

void draw_taskbar() noexcept {
    const int cx = g_ui.screen_w / 2;
    const int dock_y = g_ui.taskbar_y + 6;
    const int dock_h = 48;

    // 1. Floating Left Telemetry Capsule (CMOS Date/Time + BAT0 + ETH0 + ES + RAM/Containers + WS)
    const int lx = 18;
    const int lw = max_i(320, cx - 50 - lx);
    draw_shadow(lx, dock_y, lw, dock_h);
    blend_round_rect(lx, dock_y, lw, dock_h, 14, 0x1A1023U, 214);
    stroke_round_rect(lx, dock_y, lw, dock_h, 14, 0x4E375AU);

    static constexpr const char* kWdays[7] = {"Dom", "Lun", "Mar", "Mie", "Jue", "Vie", "Sab"};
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
    draw_text(g_ui.fmt, lx + 16, dock_y + 20, 0xF8FAFCU, lx + lw - 12);

    const int bx = lx + 162;
    draw_battery_glyph(bx, dock_y + 19, g_ui.bat_capacity_pct, g_ui.bat_ac_online && !g_ui.bat_present, g_ui.bat_low);
    size_t bp = 0;
    if (!g_ui.bat_present) {
        fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), 0, "AC");
    } else {
        bp = fmt_u32(g_ui.fmt, 0, g_ui.bat_capacity_pct, sizeof(g_ui.fmt));
        fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), bp, "%");
    }
    draw_text(g_ui.fmt, bx + 22, dock_y + 20, g_ui.bat_low ? 0xF87171U : 0xE2E8F0U);

    const int nx = bx + 58;
    const bool net_up = (g_ui.sys_tel.net_link_up != 0U);
    draw_net_glyph(nx, dock_y + 19, net_up);
    draw_text("ETH0", nx + 15, dock_y + 20, net_up ? 0x86EFACU : 0xFCA5A5U);
    draw_text("ES", nx + 53, dock_y + 20, 0xCBD5E1U);

    const uint32_t used_m = g_ui.sys_tel.ram_used_kib / 1024U;
    p = 0;
    p = fmt_u32(g_ui.fmt, p, used_m, sizeof(g_ui.fmt));
    p = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), p, "M C:");
    fmt_u32(g_ui.fmt, p, g_ui.live_ctr_count, sizeof(g_ui.fmt));
    draw_text(g_ui.fmt, nx + 76, dock_y + 20, 0xFCD34DU, lx + lw - 90);

    for (int wi = 0; wi < 4; ++wi) {
        const int wx = lx + lw - 86 + wi * 20;
        const int wy = dock_y + 12;
        const bool cur = (wi == g_ui.current_ws);
        fill_round_rect(wx, wy, 18, 24, 5, cur ? 0x9A3412U : 0x241630U);
        stroke_round_rect(wx, wy, 18, 24, 5, cur ? 0xF59E0BU : 0x4A3656U);
        char lbl[2] = {static_cast<char>('1' + wi), '\0'};
        draw_text_centered(lbl, wx, wy, 18, 24, cur ? 0xFEF3C7U : 0x94A3B8U);
    }

    // 2. Centered Vector FPS Sigil
    int scx = 0, scy = 0, shw = 0, shh = 0;
    split_dock_sigil_bounds(scx, scy, shw, shh);
    const bool sig_hov = g_ui.hover_fps_sigil || pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, scx - shw, scy - shh, shw * 2, shh * 2);
    draw_fps_sigil(scx, scy, 46, sig_hov, g_ui.start_open || g_ui.quick_menu_open);

    // 3. Floating Right Application Capsule (7 Native FipSOs Apps)
    int rx = 0, rw = 0, ix0 = 0, stride = 0;
    right_capsule_geom(rx, rw, ix0, stride);
    draw_shadow(rx, dock_y, rw, dock_h);
    blend_round_rect(rx, dock_y, rw, dock_h, 14, 0x1A1023U, 214);
    stroke_round_rect(rx, dock_y, rw, dock_h, 14, 0x4E375AU);

    const int top_win = g_ui.z_order[CompositorState::kWinCount - 1];
    for (int i = 0; i < kDockCount; ++i) {
        const int bx_app = ix0 + i * stride;
        const int by_app = dock_y + 4;
        const int wid = kDockWinMap[i];
        const bool open_ws = g_ui.wins[wid].open && g_ui.wins[wid].workspace == g_ui.current_ws;
        const bool focused = open_ws && !g_ui.wins[wid].minimized && top_win == wid;
        const bool hov = (g_ui.hover_dock == i) || pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, bx_app, by_app, 42, 40);
        if (hov || focused) {
            fill_round_rect(bx_app, by_app, 42, 38, 8, hov ? 0x3B2340U : 0x2B1932U);
            stroke_round_rect(bx_app, by_app, 42, 38, 8, focused ? 0xF59E0BU : 0x6B4A7AU);
        }
        draw_dock_app_icon(i, bx_app + 11, by_app + 7);
        if (open_ws) {
            const int ind_w = focused ? 18 : 8;
            fill_rect(bx_app + (42 - ind_w) / 2, by_app + 35, ind_w, 3, focused ? 0xF59E0BU : 0x94A3B8U);
        }
    }
    if (g_ui.hover_dock >= 0 && g_ui.hover_dock < kDockCount && !g_ui.start_open && !g_ui.quick_menu_open) {
        const char* tip = kDockLabels[g_ui.hover_dock];
        const int tw = static_cast<int>(str_len(tip)) * 8 + 14;
        const int tx = clamp_i(ix0 + g_ui.hover_dock * stride + 21 - tw / 2, 8, g_ui.screen_w - tw - 8);
        const int ty = dock_y - 24;
        blend_round_rect(tx, ty, tw, 20, 6, 0x1A1023U, 232);
        stroke_round_rect(tx, ty, tw, 20, 6, 0xF59E0BU);
        draw_text_centered(tip, tx, ty, tw, 20, 0xFEF3C7U);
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
    const int cx = g_ui.screen_w / 2;
    const int lx = 18;
    const int lw = max_i(320, cx - 50 - lx);
    const int dock_y = g_ui.taskbar_y + 6;
    for (int wi = 0; wi < 4; ++wi) {
        if (pt_in_rect(mx, my, lx + lw - 86 + wi * 20, dock_y + 12, 18, 24)) {
            switch_workspace(wi);
            return true;
        }
    }
    int rx = 0, rw = 0, ix0 = 0, stride = 0;
    right_capsule_geom(rx, rw, ix0, stride);
    for (int i = 0; i < kDockCount; ++i) {
        if (pt_in_rect(mx, my, ix0 + i * stride, dock_y + 4, 42, 40)) {
            g_ui.start_open = false;
            g_ui.quick_menu_open = false;
            const int wid = kDockWinMap[i];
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

bool split_dock_handle_desktop_click(int mx, int my) noexcept {
    if (mx < 22 || mx >= 106 || my < 26 || my >= 370) return false;
    if (pt_in_rect(mx, my, 22, 26, 84, 76)) {
        open_explorer_at("/mnt/ext2");
        return true;
    }
    if (pt_in_rect(mx, my, 22, 114, 84, 76)) {
        fipsos::sys_mkdir("/tmp/.trash", 0755);
        set_cstr(g_ui.exp_dir, sizeof(g_ui.exp_dir), "/tmp/.trash");
        explorer_load_directory("/tmp/.trash");
        open_window_instant(2);
        return true;
    }
    if (pt_in_rect(mx, my, 22, 202, 84, 76)) {
        action_refresh_net();
        open_window_instant(3);
        return true;
    }
    if (pt_in_rect(mx, my, 22, 290, 84, 76)) {
        open_window_instant(0);
        return true;
    }
    return false;
}

void split_dock_update_hover(int mx, int my) noexcept {
    int rx = 0, rw = 0, ix0 = 0, stride = 0;
    right_capsule_geom(rx, rw, ix0, stride);
    const int dock_y = g_ui.taskbar_y + 6;
    int new_dock = -1;
    if (my >= g_ui.taskbar_y) {
        for (int i = 0; i < kDockCount; ++i) {
            if (pt_in_rect(mx, my, ix0 + i * stride, dock_y + 4, 42, 40)) {
                new_dock = i;
                break;
            }
        }
    }
    int scx = 0, scy = 0, shw = 0, shh = 0;
    split_dock_sigil_bounds(scx, scy, shw, shh);
    const bool new_sig = pt_in_rect(mx, my, scx - shw, scy - shh, shw * 2, shh * 2);

    int new_dsk = -1;
    constexpr int kYs[4] = {26, 114, 202, 290};
    for (int i = 0; i < 4; ++i) {
        if (pt_in_rect(mx, my, 22, kYs[i], 84, 76)) { new_dsk = i; break; }
    }
    if (new_dock != g_ui.hover_dock || new_sig != g_ui.hover_fps_sigil) {
        g_ui.hover_dock = new_dock;
        g_ui.hover_fps_sigil = new_sig;
        repaint_and_flip(Rect{0, g_ui.taskbar_y - 28, g_ui.screen_w, g_ui.taskbar_h + 28});
    }
    if (new_dsk != g_ui.hover_desktop_icon) {
        g_ui.hover_desktop_icon = new_dsk;
        repaint_and_flip(Rect{18, 22, 92, 350});
    }
}

} // namespace fipsos::ui
