#include "ui_wm.hpp"
#include "ui_theme.hpp"
#include "ui_split_dock.hpp"
#include "ui_tray_popup.hpp"
#include "ui_settings.hpp"
#include "ui_start_menu.hpp"
#include "ui_explorer.hpp"
#include "ui_apps.hpp"
#include "ui_live_monitor.hpp"
#include "ui_terminal.hpp"
#include "ui_pty_term.hpp"
#include "ui_security.hpp"
#include "ui_ipc_server.hpp"
#include "ui_quick_carousel.hpp"
#include "wayland/wl_server.hpp"
#include "fipsos_wm.h"

namespace fipsos::ui {

Rect win_shadow_rect(const FloatingWindow& w) noexcept {
    return Rect{w.x - 6, w.y - 4, w.w + 14, w.h + 16};
}

void focus_window(int wid) noexcept {
    if (wid < 0 || wid >= CompositorState::kWinCount) return;
    const int prev_top = g_ui.z_order[CompositorState::kWinCount - 1];
    g_ui.wins[wid].open      = true;
    g_ui.wins[wid].minimized = false;
    g_ui.wins[wid].workspace = g_ui.current_ws;
    int pos = 0;
    for (int i = 0; i < CompositorState::kWinCount; ++i) {
        if (g_ui.z_order[i] == wid) {
            pos = i;
            break;
        }
    }
    for (int i = pos; i < CompositorState::kWinCount - 1; ++i) {
        g_ui.z_order[i] = g_ui.z_order[i + 1];
    }
    g_ui.z_order[CompositorState::kWinCount - 1] = wid;
    if (prev_top != wid) {
        if (prev_top >= CompositorState::kNativeWinCount) ipc_server_send_focus(prev_top, false);
        if (wid >= CompositorState::kNativeWinCount) ipc_server_send_focus(wid, true);
    }
}

void wm_toggle_show_desktop() noexcept {
    quick_carousel_close();
    g_ui.start_open = false;
    g_ui.quick_menu_open = false;
    g_ui.tray_open = false;
    bool any_visible = false;
    for (int i = 0; i < CompositorState::kWinCount; ++i) {
        if (g_ui.wins[i].open && !g_ui.wins[i].minimized && g_ui.wins[i].workspace == g_ui.current_ws) {
            any_visible = true;
            break;
        }
    }
    for (int i = 0; i < CompositorState::kWinCount; ++i) {
        if (g_ui.wins[i].open && g_ui.wins[i].workspace == g_ui.current_ws) {
            g_ui.wins[i].minimized = any_visible;
        }
    }
    set_cstr(g_ui.last_action, sizeof(g_ui.last_action), any_visible ? "Super+D: Escritorio limpio" : "Super+D: Ventanas restauradas");
    compose_all_to_backbuf();
    flip_full();
}

void draw_window_chrome(const FloatingWindow& w, bool focused) noexcept {
    const UiThemePalette& pal = current_theme();
    const UnifiedThemeTokens t = unified_theme();
    draw_soft_shadow(w.x, w.y, w.w, w.h, theme_metrics::kRadiusWindow);
    blend_round_rect(w.x, w.y, w.w, w.h, theme_metrics::kRadiusWindow, pal.win_bg, 246);

    const uint32_t title_bg = focused ? pal.title_focused : pal.title_unfocused;
    fill_round_rect(w.x + 1, w.y + 1, w.w - 2, 32, theme_metrics::kRadiusWindow - 1, title_bg);
    fill_rect(w.x + 1, w.y + 24, w.w - 2, 9, title_bg);
    blend_rect(w.x + 10, w.y + 1, w.w - 20, 1, 0xFFFFFF, focused ? 38U : 20U);
    fill_rect(w.x + 1, w.y + 33, w.w - 2, 1, focused ? t.accent : t.divider);

    stroke_round_rect(w.x, w.y, w.w, w.h, theme_metrics::kRadiusWindow, focused ? t.border_focus : t.border_subtle);

    fill_round_rect(w.x + 12, w.y + 11, 10, 10, 3, focused ? w.accent_rgb : pal.text_secondary);
    draw_text(w.title, w.x + 28, w.y + 13, focused ? pal.text_primary : pal.text_secondary, w.x + w.w - (wl::wl_server_owns_wid(w.id) ? 96 : 68));
    if (wl::wl_server_owns_wid(w.id)) {
        const int x = w.x + w.w - 86;
        const bool hover = pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, x, w.y + 6, 24, 20);
        fill_round_rect(x, w.y + 6, 24, 20, 5, hover ? t.bg_hover : t.bg_card);
        stroke_round_rect(x + 7, w.y + 11, 10, 10, 1, pal.text_primary);
    }

    const int min_x = w.x + w.w - 58;
    const int btn_y = w.y + 6;
    const bool hov_min = pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, min_x, btn_y, 24, 20);
    fill_round_rect(min_x, btn_y, 24, 20, 5, hov_min ? t.bg_hover : t.bg_card);
    stroke_round_rect(min_x, btn_y, 24, 20, 5, hov_min ? t.accent : t.border_subtle);
    fill_rect(min_x + 7, btn_y + 10, 10, 2, pal.text_primary);

    const int cls_x = w.x + w.w - 30;
    const bool hov_cls = pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, cls_x, btn_y, 24, 20);
    fill_round_rect(cls_x, btn_y, 24, 20, 5, hov_cls ? 0xE11D48 : (pal.is_light ? 0xFCE7F3 : 0x361C29));
    stroke_round_rect(cls_x, btn_y, 24, 20, 5, hov_cls ? 0xFB7185 : (pal.is_light ? 0xF472B6 : 0x592D42));
    draw_text_centered("\xC3\x97", cls_x, btn_y, 24, 20, hov_cls ? 0xFFFFFF : pal.text_primary);
}

void draw_win_sphere(const FloatingWindow& w, bool focused) noexcept {
    draw_window_chrome(w, focused);
    const UiThemePalette& pal = current_theme();
    const int sx = w.x + 16;
    const int sy = w.y + 46;
    const int clip_r = w.x + w.w - 14;

    stroke_round_rect(sx - 2, sy - 2, kSphereSize + 4, kSphereSize + 4, 5, pal.card_border);
    for (int py = 0; py < kSphereSize; ++py) {
        for (int px = 0; px < kSphereSize; ++px) {
            put_px(sx + px, sy + py, g_ui.sphere_tile[py * kSphereSize + px]);
        }
    }

    const int dx = sx + kSphereSize + 14;
    const int dy = sy;
    draw_text("3D Z-Buffer Mesh", dx, dy + 4, pal.accent_bright, clip_r);
    draw_text("FP32 SSE2 Mat4x4", dx, dy + 22, pal.text_primary, clip_r);
    draw_text("12 Tris | Depth Z", dx, dy + 40, pal.text_secondary, clip_r);

    size_t p = 0;
    p = fmt_str(g_ui.fmt, p, "Yaw: ");
    p = fmt_u32(g_ui.fmt, p, static_cast<uint32_t>((g_ui.yaw_rad + kPi) * 57.29f));
    p = fmt_str(g_ui.fmt, p, " deg");
    draw_text(g_ui.fmt, dx, dy + 58, pal.text_primary, clip_r);

    p = 0;
    p = fmt_str(g_ui.fmt, p, "Pitch: ");
    p = fmt_u32(g_ui.fmt, p, static_cast<uint32_t>((g_ui.pitch_rad + kPi) * 57.29f));
    p = fmt_str(g_ui.fmt, p, " deg");
    draw_text(g_ui.fmt, dx, dy + 75, pal.text_primary, clip_r);

    draw_text("Blinn Spec: ^16", dx, dy + 93, pal.accent, clip_r);
    draw_text("Luz: [Drag Rat\xC3\xB3" "n]", dx, dy + 110, pal.text_secondary, clip_r);

    const char* pal_name = "Aurora Cyan";
    if ((g_ui.palette_mode & 3U) == 1U)      pal_name = "Emerald Neon";
    else if ((g_ui.palette_mode & 3U) == 2U) pal_name = "Violet Glow";
    else if ((g_ui.palette_mode & 3U) == 3U) pal_name = "Solar Amber";
    p = 0;
    p = fmt_str(g_ui.fmt, p, "Modo: ");
    p = fmt_str(g_ui.fmt, p, pal_name);
    draw_text(g_ui.fmt, dx, dy + 127, pal.is_light ? 0x7C3AEDU : 0xC084FCU, clip_r);

    const int by = w.y + w.h - 36;
    draw_button(w.x + 14,  by, 160, 26, "Rotar 3D (T)",  0x261C38, 0x8B5CF6, 0xF8FAFC);
    draw_button(w.x + 185, by, 165, 26, "Cambiar Color", 0x332218, 0xF59E0B, 0xFEF3C7);
}

void draw_floating_window(int wid, bool focused) noexcept {
    const FloatingWindow& w = g_ui.wins[wid];
    if (!w.open || w.minimized) return;
    if (wid >= CompositorState::kNativeWinCount) {
        ipc_server_draw_window(wid, focused);
        return;
    }
    if (wid == 0)      draw_win_live_monitor(w, focused);
    else if (wid == 1) draw_win_sphere(w, focused);
    else if (wid == 2) draw_win_explorer(w, focused);
    else if (wid == 3) draw_win_appcenter(w, focused);
    else if (wid == 4) draw_win_terminal(w, focused);
    else if (wid == 6) draw_win_security(w, focused);
    else if (wid == 7) draw_win_settings(w, focused);
}

void compose_region_to_backbuf(int rx, int ry, int rw, int rh) noexcept {
    const int x0 = clamp_i(rx, 0, g_ui.screen_w);
    const int y0 = clamp_i(ry, 0, g_ui.screen_h);
    const int x1 = clipped_end(rx, rw, g_ui.screen_w);
    const int y1 = clipped_end(ry, rh, g_ui.screen_h);
    if (x0 >= x1 || y0 >= y1) return;

    g_ui.clip = Rect{x0, y0, x1 - x0, y1 - y0};
    render_wallpaper_clipped();

    if (y0 < g_ui.taskbar_y) {
        draw_desktop_shortcuts();
        const int top_id = g_ui.z_order[CompositorState::kWinCount - 1];
        for (int z = 0; z < CompositorState::kWinCount; ++z) {
            const int wid = g_ui.z_order[z];
            const FloatingWindow& w = g_ui.wins[wid];
            if (w.open && !w.minimized && w.workspace == g_ui.current_ws) {
                const Rect wbounds = win_shadow_rect(w);
                if (rects_intersect(g_ui.clip, wbounds)) {
                    draw_floating_window(wid, wid == top_id && !g_ui.start_open && !g_ui.quick_menu_open && !g_ui.tray_open);
                }
                if (wl::wl_server_owns_wid(wid)) wl::wl_popup_draw(wid);
            }
        }
        if (g_ui.start_open)      draw_start_menu();
        if (g_ui.quick_menu_open) draw_quick_menu();
        if (g_ui.tray_open)       draw_tray_popup();
        if (quick_carousel_is_visible()) draw_quick_carousel();
    }

    if (y1 > g_ui.taskbar_y - 32) {
        draw_taskbar();
    }
    g_ui.clip = Rect{0, 0, g_ui.screen_w, g_ui.screen_h};
}

void compose_all_to_backbuf() noexcept {
    compose_region_to_backbuf(0, 0, g_ui.screen_w, g_ui.screen_h);
}

void flush_dirty_regions() noexcept {
    if (!g_ui.dirty.has_pending()) return;
    if (g_ui.dirty.full_redraw) {
        g_ui.dirty.clear_pending();
        compose_all_to_backbuf();
        flip_full();
        return;
    }
    const int n = g_ui.dirty.count;
    Rect local[DirtyRectList::kMaxRects];
    for (int i = 0; i < n; ++i) {
        local[i] = g_ui.dirty.rects[i];
    }
    g_ui.dirty.clear_pending();
    for (int i = 0; i < n; ++i) {
        compose_region_to_backbuf(local[i].x, local[i].y, local[i].w, local[i].h);
        flip_dirty_rect(local[i]);
    }
}

void repaint_and_flip(const Rect& r) noexcept {
    mark_dirty(r);
    flush_dirty_regions();
}

void switch_workspace(int ws) noexcept {
    if (ws < 0 || ws > 3 || ws == g_ui.current_ws) return;
    quick_carousel_close();
    g_ui.current_ws = ws;
    g_ui.start_open = false;
    g_ui.quick_menu_open = false;
    g_ui.dragging_win = -1;
    g_ui.resizing_win = -1;
    for (int z = CompositorState::kWinCount - 1; z >= 0; --z) {
        const int wid = g_ui.z_order[z];
        if (g_ui.wins[wid].open && !g_ui.wins[wid].minimized && g_ui.wins[wid].workspace == ws) {
            focus_window(wid);
            break;
        }
    }
    size_t p = fmt_str(g_ui.last_action, 0, "Escritorio Virtual WS");
    p = fmt_u32(g_ui.last_action, p, static_cast<uint32_t>(ws + 1), sizeof(g_ui.last_action));
    fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), p, " activo");
    compose_all_to_backbuf();
    flip_full();
}

void wm_handle_right_press(int mx, int my) noexcept {
    if (split_dock_handle_right_click(mx, my)) return;
    if (g_ui.start_open || g_ui.quick_menu_open || g_ui.tray_open || quick_carousel_is_open()) {
        quick_carousel_close();
        g_ui.start_open = false;
        g_ui.quick_menu_open = false;
        g_ui.tray_open = false;
        compose_all_to_backbuf();
        flip_full();
        return;
    }
    for (int z = CompositorState::kWinCount - 1; z >= 0; --z) {
        const int wid = g_ui.z_order[z];
        const FloatingWindow& w = g_ui.wins[wid];
        if (!w.open || w.minimized || w.workspace != g_ui.current_ws || !pt_in_rect(mx, my, w.x, w.y, w.w, w.h)) continue;
        if (wl::wl_server_owns_wid(wid) && my >= w.y + 34) {
            focus_window(wid);
            wl::wl_server_send_mouse(wid, 4U /* RIGHT_DOWN */, mx, my, g_ui.mouse_btns);
        }
        return;
    }
}

void wm_handle_left_press(int mx, int my) noexcept {
    if (split_dock_handle_left_click(mx, my)) return;
    if (quick_carousel_handle_left_click(mx, my)) return;
    if (tray_popup_handle_left_click(mx, my)) return;
    if (quick_menu_handle_left_click(mx, my)) return;
    if (start_menu_handle_left_click(mx, my)) return;

    for (int z = CompositorState::kWinCount - 1; z >= 0; --z) {
        const int wid = g_ui.z_order[z];
        FloatingWindow& w = g_ui.wins[wid];
        if (!w.open || w.minimized || w.workspace != g_ui.current_ws || !pt_in_rect(mx, my, w.x, w.y, w.w, w.h)) continue;

        const bool z_changed = (z != CompositorState::kWinCount - 1);
        focus_window(wid);
        if (z_changed && wid == 4) terminal_flush_keys();

        if (wl::wl_server_owns_wid(wid) && pt_in_rect(mx, my, w.x + w.w - 86, w.y + 6, 24, 20)) {
            wl::wl_toggle_maximize(wid);
            return;
        }
        if (pt_in_rect(mx, my, w.x + w.w - 58, w.y + 6, 24, 20)) {
            w.minimized = true;
            compose_all_to_backbuf();
            flip_full();
            return;
        }
        if (pt_in_rect(mx, my, w.x + w.w - 30, w.y + 6, 24, 20)) {
            if (wid >= CompositorState::kNativeWinCount) {
                ipc_server_request_close(wid);
            } else {
                w.open = false;
                if (wid == 4) pty_term_shutdown();
                compose_all_to_backbuf();
                flip_full();
            }
            return;
        }
        if (my < w.y + 33) {
            g_ui.dragging_win = wid;
            g_ui.drag_off_x   = mx - w.x;
            g_ui.drag_off_y   = my - w.y;
            if (z_changed) {
                compose_all_to_backbuf();
                flip_full();
            }
            return;
        }
        if (wid >= CompositorState::kNativeWinCount) {
            const bool on_grip = (mx >= w.x + w.w - 14 && my >= w.y + w.h - 14) ||
                                 (mx >= w.x + w.w - 5) || (my >= w.y + w.h - 5);
            if (on_grip && ipc_server_can_resize(wid)) {
                g_ui.resizing_win     = wid;
                g_ui.resize_orig_mx   = mx;
                g_ui.resize_orig_my   = my;
                g_ui.resize_start_w   = max_i(FIPS_WM_MIN_W, w.w - 2);
                g_ui.resize_start_h   = max_i(FIPS_WM_MIN_H, w.h - 35);
                g_ui.resize_preview_w = g_ui.resize_start_w;
                g_ui.resize_preview_h = g_ui.resize_start_h;
                compose_all_to_backbuf();
                flip_full();
                return;
            }
            if (z_changed) {
                compose_all_to_backbuf();
                flip_full();
            }
            ipc_server_send_mouse(wid, 2U /* MOUSE_DOWN */, mx, my, g_ui.mouse_btns);
            return;
        }

        if (wid == 1) {
            const int by = w.y + w.h - 36;
            if (pt_in_rect(mx, my, w.x + 14, by, 160, 26)) {
                g_ui.yaw_rad = wrap_pi(g_ui.yaw_rad + 0.35f);
                recompute_sphere_tile();
                repaint_and_flip(win_shadow_rect(w));
                return;
            }
            if (pt_in_rect(mx, my, w.x + 185, by, 165, 26)) {
                g_ui.palette_mode = (g_ui.palette_mode + 1U) & 3U;
                recompute_sphere_tile();
                repaint_and_flip(win_shadow_rect(w));
                return;
            }
        } else if (wid == 2) {
            explorer_handle_window_click(w, mx, my);
        } else if (wid == 4) {
            terminal_handle_window_click(w, mx, my);
        } else if (wid == 6) {
            security_handle_window_click(w, mx, my);
        } else if (wid == 7) {
            settings_handle_window_click(w, mx, my);
        } else if (wid == 0) {
            live_monitor_handle_click(w, mx, my);
        } else {
            apps_handle_window_click(wid, w, mx, my);
        }
        compose_all_to_backbuf();
        flip_full();
        return;
    }

    split_dock_handle_desktop_click(mx, my);
}

void wm_handle_pointer_motion(int mx, int my, uint8_t btns) noexcept {
    if ((btns & fipsos::MOUSE_BTN_LEFT) != 0U) {
        if (g_ui.resizing_win >= CompositorState::kNativeWinCount) {
            const int nw = clamp_i(g_ui.resize_start_w + (mx - g_ui.resize_orig_mx), FIPS_WM_MIN_W, FIPS_WM_MAX_W);
            const int nh = clamp_i(g_ui.resize_start_h + (my - g_ui.resize_orig_my), FIPS_WM_MIN_H, FIPS_WM_MAX_H);
            if (nw != g_ui.resize_preview_w || nh != g_ui.resize_preview_h) {
                g_ui.resize_preview_w = nw;
                g_ui.resize_preview_h = nh;
                compose_all_to_backbuf();
                flip_full();
            }
            return;
        }
        if (g_ui.dragging_win >= 0) {
            FloatingWindow& w = g_ui.wins[g_ui.dragging_win];
            const Rect old_r = win_shadow_rect(w);
            const int nx = clamp_i(mx - g_ui.drag_off_x, 8, g_ui.screen_w - w.w - 8);
            const int ny = clamp_i(my - g_ui.drag_off_y, 8, g_ui.taskbar_y - w.h - 6);
            if (nx != w.x || ny != w.y) {
                w.x = nx;
                w.y = ny;
                mark_dirty(old_r);
                mark_dirty(win_shadow_rect(w));
                flush_dirty_regions();
            }
            return;
        }
        const FloatingWindow& w1 = g_ui.wins[1];
        if (w1.open && !w1.minimized && w1.workspace == g_ui.current_ws && g_ui.z_order[CompositorState::kWinCount - 1] == 1) {
            const int vx = w1.x + 16;
            const int vy = w1.y + 46;
            if (pt_in_rect(mx, my, vx, vy, kSphereSize, kSphereSize)) {
                const float nx = (static_cast<float>(mx - vx) - 66.0f) * (1.0f / 66.0f);
                const float ny = (static_cast<float>(my - vy) - 66.0f) * (1.0f / 66.0f);
                const float lz = 0.72f;
                const float inv = 1.0f / sqrtf_sse2(nx * nx + ny * ny + lz * lz);
                g_ui.light_dir[0] = nx * inv;
                g_ui.light_dir[1] = ny * inv;
                g_ui.light_dir[2] = lz * inv;
                g_ui.yaw_rad      = wrap_pi(nx * 1.5f);
                g_ui.pitch_rad    = wrap_pi(ny * 1.1f);
                recompute_sphere_tile();
                repaint_and_flip(Rect{vx - 2, vy - 2, kSphereSize + 4, kSphereSize + 4});
                return;
            }
        }
    }

    split_dock_update_hover(mx, my);
    quick_carousel_update_hover(mx, my, btns);
    start_menu_update_hover(mx, my);
    tray_popup_update_hover(mx, my);
    wl::wl_server_update_pointer_hover(mx, my);
    const int top_w = g_ui.z_order[CompositorState::kWinCount - 1];
    if (top_w >= CompositorState::kNativeWinCount && !wl::wl_server_owns_wid(top_w) &&
        g_ui.wins[top_w].open && !g_ui.wins[top_w].minimized &&
        g_ui.wins[top_w].workspace == g_ui.current_ws &&
        !g_ui.start_open && !g_ui.quick_menu_open && !g_ui.tray_open) {
        ipc_server_send_mouse(top_w, 1U /* MOUSE_MOVE */, mx, my, btns);
    }
}

int64_t exec_child_capturing(const char* prog, const char* const* argv, const char* log_path, bool append, bool detach_stdin) noexcept {
    using namespace fipsos;
    g_ui.start_open = false;
    g_ui.quick_menu_open = false;
    const int64_t saved_in  = detach_stdin ? sys_dup(FD_STDIN) : -1;
    const int64_t saved_out = (log_path != nullptr) ? sys_dup(FD_STDOUT) : -1;
    const int64_t saved_err = (log_path != nullptr) ? sys_dup(FD_STDERR) : -1;
    if (detach_stdin) {
        const int64_t nfd = sys_open("/dev/null", O_RDONLY);
        if (nfd >= 0) {
            sys_dup2(static_cast<uint64_t>(nfd), FD_STDIN);
            sys_close(static_cast<uint64_t>(nfd));
        }
    }
    int64_t log_fd = -1;
    if (log_path != nullptr) {
        const uint64_t flags = O_CREAT | O_RDWR | O_APPEND | (append ? 0ULL : O_TRUNC);
        log_fd = sys_openat(AT_FDCWD, log_path, flags, 0644);
        if (log_fd >= 0) {
            sys_dup2(static_cast<uint64_t>(log_fd), FD_STDOUT);
            sys_dup2(static_cast<uint64_t>(log_fd), FD_STDERR);
            sys_close(static_cast<uint64_t>(log_fd));
        }
    }
    const int64_t rc = (argv != nullptr) ? sys_execve_args(prog, argv) : sys_execve(prog);
    if (saved_in >= 0) {
        sys_dup2(static_cast<uint64_t>(saved_in), FD_STDIN);
        sys_close(static_cast<uint64_t>(saved_in));
    }
    if (saved_out >= 0) {
        sys_dup2(static_cast<uint64_t>(saved_out), FD_STDOUT);
        sys_close(static_cast<uint64_t>(saved_out));
    } else if (log_fd >= 0) {
        sys_close(FD_STDOUT);
    }
    if (saved_err >= 0) {
        sys_dup2(static_cast<uint64_t>(saved_err), FD_STDERR);
        sys_close(static_cast<uint64_t>(saved_err));
    } else if (log_fd >= 0) {
        sys_close(FD_STDERR);
    }
    if (g_ui.fb_fd >= 0) {
        sys_ioctl(static_cast<uint64_t>(g_ui.fb_fd), FB_IOCTL_SET_DESKTOP_MODE, 1ULL);
    }
    return rc;
}

void init_compositor_windows() noexcept {
    const int margin_x = 24;
    const int margin_y = 24;
    const int half_w = (g_ui.screen_w - (margin_x * 2 + 16)) / 2;
    const int half_h = (g_ui.taskbar_y - (margin_y * 2 + 16)) / 2;

    g_ui.current_ws = 0;
    g_ui.wins[0] = FloatingWindow{0, margin_x, margin_y, 684, 448, false, false, 0xF59E0B, "Monitor Kernel en Vivo (SMP | ext2 | PageCache | perf)", 0};
    g_ui.wins[1] = FloatingWindow{1, margin_x + half_w + 16, margin_y, half_w, half_h, false, false, 0xA855F7, "Visor 3D Phong - FP32 SSE2", 0};
    set_cstr(g_ui.exp_win_title, sizeof(g_ui.exp_win_title), "Explorador (/home/user)");
    g_ui.wins[2] = FloatingWindow{2, margin_x, margin_y + half_h + 16, half_w, half_h, false, false, 0xFBBF24, g_ui.exp_win_title, 0};
    g_ui.wins[3] = FloatingWindow{3, margin_x + half_w + 16, margin_y + half_h + 16, half_w, half_h, false, false, 0xFB923C, "Centro de Aplicaciones & Red TCP", 0};
    g_ui.wins[4] = FloatingWindow{4, 180, 96, 684, 410, false, false, 0xF59E0B, "Terminal FipSOs (PTY /dev/ptmx)", 0};
    g_ui.wins[5] = FloatingWindow{5, 160, 82, 610, 386, false, false, 0xFBBF24, "Editor de C\xC3\xB3" "digo FipSOs (.c / .lua / .txt)", 0};
    g_ui.wins[6] = FloatingWindow{6, 170, 88, 636, 404, false, false, 0xF43F5E, "Centro de Seguridad IA & Procesos", 0};
    g_ui.wins[7] = FloatingWindow{7, max_i(32, (g_ui.screen_w - 576) / 2), max_i(28, (g_ui.taskbar_y - 420) / 2), 576, 420, false, false, 0xF59E0B, "Ajustes del Sistema & Personalizaci\xC3\xB3" "n", 0};
    for (int i = CompositorState::kNativeWinCount; i < CompositorState::kWinCount; ++i) {
        g_ui.wins[i] = FloatingWindow{i, 180, 90, 280, 220, false, false, 0xF59E0B, "", 0};
        g_ui.ext_owner[i - CompositorState::kNativeWinCount] = 0U;
        g_ui.z_order[i - CompositorState::kNativeWinCount] = i;
    }
    g_ui.z_order[8]  = 7;
    g_ui.z_order[9]  = 6;
    g_ui.z_order[10] = 5;
    g_ui.z_order[11] = 4;
    g_ui.z_order[12] = 0;
    g_ui.z_order[13] = 1;
    g_ui.z_order[14] = 3;
    g_ui.z_order[15] = 2;

    g_ui.yaw_rad      = 0.42f;
    g_ui.pitch_rad    = -0.24f;
    g_ui.light_dir[0] = -0.42f;
    g_ui.light_dir[1] = -0.48f;
    g_ui.light_dir[2] = 0.77f;
    g_ui.palette_mode = 0U;

    for (int i = 0; i < 24; ++i) {
        g_ui.sparkline[i] = static_cast<uint8_t>(10 + ((i * 7) % 22));
    }
    g_ui.spark_head = 0U;
    g_ui.appcenter_selected = 0;
    for (int i = 0; i < 3; ++i) g_ui.appcenter_installed[i] = false;
    set_cstr(g_ui.appcenter_console, sizeof(g_ui.appcenter_console), "Listo. Servidor http://10.0.2.2:8080/ [TCP]");
    set_cstr(g_ui.appcenter_last_exec, sizeof(g_ui.appcenter_last_exec), "Ninguna");
    set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "Escritorio FipSOs v10.8.0 (Super=Inicio | 1-8 | Q TTY)");
    g_ui.bat_capacity_pct = 0U;
    g_ui.bat_present      = false;
    g_ui.bat_ac_online    = true;
    g_ui.bat_low          = false;
    set_cstr(g_ui.bat_status, sizeof(g_ui.bat_status), "NotPresent");
    set_cstr(g_ui.bat_profile, sizeof(g_ui.bat_profile), "balanced");
    g_ui.ai_guard_raw[0]  = '\0';
    g_ui.ai_guard_len     = 0;
}

} // namespace fipsos::ui
