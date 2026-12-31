#pragma once
#include "ui_renderer.hpp"
#include "ui_audio_ctl.hpp"
#include "ui_icons.hpp"
#include "ui_split_dock.hpp"
#include "ui_apps.hpp"
#include "ui_live_monitor.hpp"
#include "ui_wm.hpp"
#include "ui_quick_carousel.hpp"

namespace fipsos::ui {

namespace tray_detail {

constexpr int kTrayItemCount = 5;

inline void draw_icon_audio_mini(int x, int y, int sz) noexcept {
    icon_detail::draw_squircle_badge(x, y, sz, 0x2A1D3D, 0x171024, 0xA855F7);
    fill_round_rect(x + 5, y + sz / 2 - 3, 4, 6, 1, 0xF8FAFC);
    const float sx = static_cast<float>(x + 8);
    const float cy = static_cast<float>(y) + static_cast<float>(sz) * 0.5f;
    icon_detail::draw_aa_segment(sx, cy - 2.0f, sx + 4.0f, cy - 5.5f, 1.3f, 0xF8FAFC);
    icon_detail::draw_aa_segment(sx, cy + 2.0f, sx + 4.0f, cy + 5.5f, 1.3f, 0xF8FAFC);
    fill_rect(x + 11, y + sz / 2 - 5, 2, 10, 0xF8FAFC);
    icon_detail::draw_aa_disc(static_cast<float>(x + 16), cy, 2.2f, 0xFBBF24, 210U);
}

inline void draw_icon_httpd_mini(int x, int y, int sz) noexcept {
    icon_detail::draw_squircle_badge(x, y, sz, 0x192E28, 0x101E1A, 0x34D399);
    fill_round_rect(x + 4, y + 5, sz - 8, 5, 2, 0x6EE7B7);
    fill_round_rect(x + 4, y + 12, sz - 8, 5, 2, 0x34D399);
    fill_rect(x + 6, y + 7, 2, 2, 0x064E3B);
    fill_rect(x + 6, y + 14, 2, 2, 0x064E3B);
}

} // namespace tray_detail

inline void tray_popup_rect(int& tx, int& ty, int& tw, int& th) noexcept {
    int bx = 0, by = 0, bw = 0, bh = 0;
    split_dock_chevron_bounds(bx, by, bw, bh);
    tw = 322;
    th = 248;
    const int cx = bx + bw / 2;
    tx = clamp_i(cx - tw / 2, 16, g_ui.screen_w - tw - 16);
    ty = max_i(16, (g_ui.taskbar_y + 4) - th - 10);
}

inline void tray_popup_toggle() noexcept {
    quick_carousel_close();
    g_ui.start_open = false;
    g_ui.quick_menu_open = false;
    g_ui.tray_open = !g_ui.tray_open;
    g_ui.hover_tray_item = -1;
    if (g_ui.tray_open) {
        refresh_kernel_telemetry();
        refresh_live_kernel_telemetry();
        audio_ctl_refresh();
    }
    compose_all_to_backbuf();
    flip_full();
}

inline void draw_tray_popup() noexcept {
    if (!g_ui.tray_open) return;
    const UiThemePalette& pal = current_theme();
    int tx = 0, ty = 0, tw = 0, th = 0;
    tray_popup_rect(tx, ty, tw, th);

    draw_glass_panel(tx, ty, tw, th, 14, pal.glass_tint, pal.glass_alpha, pal.glass_border);

    draw_text("Servicios en Segundo Plano", tx + 16, ty + 14, pal.text_primary, tx + tw - 84);

    uint32_t active_svcs = 2U; // SMP + HDA/ETH0
    if (g_ui.sys_tel.net_link_up != 0U) ++active_svcs;
    if (g_ui.bg_httpd.active != 0ULL)   ++active_svcs;
    if (g_ui.live_ctr_count > 0U)       ++active_svcs;

    char badge[20];
    size_t bp = fmt_str_cap(badge, sizeof(badge), 0, "Activos: ");
    fmt_u32(badge, bp, active_svcs, sizeof(badge));
    fill_round_rect(tx + tw - 82, ty + 9, 68, 20, 6, pal.accent_soft_bg);
    stroke_round_rect(tx + tw - 82, ty + 9, 68, 20, 6, pal.accent);
    draw_text_centered(badge, tx + tw - 82, ty + 9, 68, 20, pal.is_light ? pal.text_primary : pal.accent_bright);

    blend_rect(tx + 14, ty + 34, tw - 28, 1, pal.is_light ? 0x6E5D88U : 0xFFFFFFU, 38U);

    for (int i = 0; i < tray_detail::kTrayItemCount; ++i) {
        const int ry = ty + 41 + i * 40;
        const bool hov = (g_ui.hover_tray_item == i) ||
                         pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, tx + 10, ry, tw - 20, 36);
        if (hov) {
            blend_round_rect(tx + 10, ry, tw - 20, 36, 8, pal.hover_fill, 190U);
            stroke_round_rect(tx + 10, ry, tw - 20, 36, 8, pal.accent);
        }

        const int ix = tx + 18;
        const int iy = ry + 7;
        char sub[64]{};
        const char* title = "";
        bool ok_dot = true;

        if (i == 0) {
            draw_icon_globe_sized(ix, iy, 22);
            title = "Red Intel e1000e (ETH0)";
            ok_dot = (g_ui.sys_tel.net_link_up != 0U);
            size_t p = fmt_str_cap(sub, sizeof(sub), 0, ok_dot ? "LINK UP 1Gbps | TX:" : "LINK DOWN | TX:");
            p = fmt_u32(sub, p, g_ui.sys_tel.net_tx_packets, sizeof(sub));
            p = fmt_str_cap(sub, sizeof(sub), p, " RX:");
            fmt_u32(sub, p, g_ui.sys_tel.net_rx_packets, sizeof(sub));
        } else if (i == 1) {
            tray_detail::draw_icon_httpd_mini(ix, iy, 22);
            title = "Daemon Web (fipsos_httpd)";
            ok_dot = (g_ui.bg_httpd.active != 0ULL);
            if (ok_dot) {
                size_t p = fmt_str_cap(sub, sizeof(sub), 0, "Escuchando :8080 | PID ");
                fmt_u32(sub, p, static_cast<uint32_t>(g_ui.bg_httpd.pid), sizeof(sub));
            } else {
                set_cstr(sub, sizeof(sub), "En espera (:8080) | Clic para abrir");
            }
        } else if (i == 2) {
            draw_icon_docker_sized(ix, iy, 22);
            title = "Motor Docker (Alpine/ext2)";
            ok_dot = (g_ui.live_ctr_count > 0U);
            size_t p = fmt_str_cap(sub, sizeof(sub), 0, "Contenedores: ");
            p = fmt_u32(sub, p, g_ui.live_ctr_count, sizeof(sub));
            fmt_str_cap(sub, sizeof(sub), p, " | RootFS /mnt/ext2");
        } else if (i == 3) {
            tray_detail::draw_icon_audio_mini(ix, iy, 22);
            title = "HDA Audio (/dev/audio)";
            ok_dot = g_ui.audio_present && !g_ui.audio_muted;
            if (!g_ui.audio_present) {
                set_cstr(sub, sizeof(sub), "Dispositivo en espera");
            } else if (g_ui.audio_muted) {
                set_cstr(sub, sizeof(sub), "MUTE | Clic en VOL o Super+F1");
            } else {
                size_t p = fmt_str_cap(sub, sizeof(sub), 0, "VOL ");
                p = fmt_u32(sub, p, g_ui.audio_volume, sizeof(sub));
                fmt_str_cap(sub, sizeof(sub), p, "% | Mezclador HDA 48 kHz");
            }
        } else {
            draw_icon_pulse_sized(ix, iy, 22);
            title = "Kernel SMP & Procesos Ring3";
            ok_dot = true;
            size_t p = fmt_str_cap(sub, sizeof(sub), 0, "Cores: ");
            p = fmt_u32(sub, p, max_i(1, static_cast<int>(g_ui.live_tel.online_cores)), sizeof(sub));
            p = fmt_str_cap(sub, sizeof(sub), p, " | Procs: ");
            p = fmt_u32(sub, p, max_i(1, static_cast<int>(g_ui.live_tel.active_procs)), sizeof(sub));
            p = fmt_str_cap(sub, sizeof(sub), p, " | ");
            p = fmt_u32(sub, p, g_ui.sys_tel.ram_used_kib / 1024U, sizeof(sub));
            fmt_str_cap(sub, sizeof(sub), p, " MiB");
        }

        draw_text(title, tx + 48, ry + 5, pal.text_primary, tx + tw - 28);
        draw_text(sub,   tx + 48, ry + 20, pal.text_secondary, tx + tw - 28);

        const uint32_t dcol = ok_dot ? 0x34D399U : 0xF59E0BU;
        icon_detail::draw_aa_disc(static_cast<float>(tx + tw - 20), static_cast<float>(ry + 18), 3.4f, dcol, 240U);
    }
}

inline bool tray_popup_handle_left_click(int mx, int my) noexcept {
    if (!g_ui.tray_open) return false;
    int tx = 0, ty = 0, tw = 0, th = 0;
    tray_popup_rect(tx, ty, tw, th);
    if (!pt_in_rect(mx, my, tx, ty, tw, th)) {
        g_ui.tray_open = false;
        compose_all_to_backbuf();
        flip_full();
        return false;
    }
    for (int i = 0; i < tray_detail::kTrayItemCount; ++i) {
        const int ry = ty + 41 + i * 40;
        if (pt_in_rect(mx, my, tx + 10, ry, tw - 20, 36)) {
            g_ui.tray_open = false;
            if (i == 0) {
                action_refresh_net();
                open_window_instant(3);
            } else if (i == 1) {
                if (g_ui.bg_httpd.active == 0ULL) action_spawn_bg_task();
                open_window_instant(3);
            } else if (i == 2) {
                refresh_live_containers();
                open_window_instant(0);
            } else if (i == 3) {
                open_window_instant(6);
            } else {
                open_window_instant(0);
            }
            return true;
        }
    }
    return true;
}

inline void tray_popup_update_hover(int mx, int my) noexcept {
    if (!g_ui.tray_open) return;
    int tx = 0, ty = 0, tw = 0, th = 0;
    tray_popup_rect(tx, ty, tw, th);
    int ni = -1;
    for (int i = 0; i < tray_detail::kTrayItemCount; ++i) {
        if (pt_in_rect(mx, my, tx + 10, ty + 41 + i * 40, tw - 20, 36)) {
            ni = i;
            break;
        }
    }
    if (ni != g_ui.hover_tray_item) {
        g_ui.hover_tray_item = ni;
        repaint_and_flip(Rect{tx - 6, ty - 6, tw + 14, th + 16});
    }
}

} // namespace fipsos::ui
