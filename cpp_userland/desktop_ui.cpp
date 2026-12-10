#include "ui_renderer.hpp"
#include "ui_wm.hpp"
#include "ui_split_dock.hpp"
#include "ui_tray_popup.hpp"
#include "ui_start_menu.hpp"
#include "ui_explorer.hpp"
#include "ui_apps.hpp"
#include "ui_live_monitor.hpp"
#include "ui_terminal.hpp"
#include "ui_pty_term.hpp"
#include "ui_login.hpp"
#include "ui_security.hpp"
#include "ui_ipc_server.hpp"
#include "ui_relief_fx.hpp"
#include "ui_quick_carousel.hpp"

namespace fipsos::ui {

CompositorState g_ui;

namespace {

int s_esc_state = 0;
uint32_t s_esc_idle = 0;

void handle_key_event(uint32_t ev) noexcept {
    if (ev == fipsos::GUI_EV_SUPER_TAP) {
        s_esc_state = 0;
        start_menu_toggle();
        return;
    }
    if ((ev & 0xFF00U) == fipsos::GUI_EV_SUPER_COMBO_BASE) {
        s_esc_state = 0;
        const uint8_t ch = static_cast<uint8_t>(ev & 0xFFU);
        if (ch == 'e' || ch == 'E')      open_explorer_at("/mnt/ext2");
        else if (ch == 'u' || ch == 'U') open_explorer_at("/mnt/usb0");
        else if (ch == 't' || ch == 'T') open_window_instant(4);
        else if (ch == 'm' || ch == 'M') open_window_instant(0);
        else if (ch == 'i' || ch == 'I') open_window_instant(7);
        else if (ch == 'b' || ch == 'B') tray_popup_toggle();
        else if (ch == 'c' || ch == 'C') quick_carousel_toggle();
        else if (ch == 'd' || ch == 'D') wm_toggle_show_desktop();
        else if (ch == 'x' || ch == 'X') quick_menu_toggle();
        else if (ch == 'k' || ch == 'K') ipc_server_kill_top_external();
        else if (ch == 'g' || ch == 'G') ipc_server_resize_top_external(80, 60);
        else if (ch == 'h' || ch == 'H') ipc_server_resize_top_external(-80, -60);
        else if (ch == 'q' || ch == 'Q') g_ui.should_exit = true;
        return;
    }
    const uint8_t key = static_cast<uint8_t>(ev & 0xFFU);
    if (s_esc_state == 0) {
        if (key == 0x1BU) {
            s_esc_state = 1;
            s_esc_idle  = 0;
            return;
        }
    } else if (s_esc_state == 1) {
        if (key == '[') {
            s_esc_state = 2;
            return;
        }
        s_esc_state = 0;
        if (quick_carousel_is_open()) {
            quick_carousel_close();
        } else if (g_ui.start_open || g_ui.quick_menu_open || g_ui.tray_open) {
            g_ui.start_open = false;
            g_ui.quick_menu_open = false;
            g_ui.tray_open = false;
            compose_all_to_backbuf();
            flip_full();
        } else {
            g_ui.should_exit = true;
        }
        return;
    } else if (s_esc_state == 2) {
        s_esc_state = 0;
        if (quick_carousel_handle_arrow(key)) return;
        const int top_w = g_ui.z_order[CompositorState::kWinCount - 1];
        if (top_w >= CompositorState::kNativeWinCount && g_ui.wins[top_w].open &&
            !g_ui.wins[top_w].minimized && g_ui.wins[top_w].workspace == g_ui.current_ws) {
            if (key == 'A' || key == 'B' || key == 'C' || key == 'D') {
                ipc_server_send_key(top_w, static_cast<uint8_t>(0x80U + (key - 'A')));
            }
            return;
        }
        if (top_w == 4 && g_ui.wins[4].open && !g_ui.wins[4].minimized && g_ui.wins[4].workspace == g_ui.current_ws) {
            if (pty_term_is_active() && key >= 'A' && key <= 'D') {
                pty_term_send_arrow(static_cast<char>(key));
            } else if (key == 'A' || key == 'B') {
                terminal_scroll(key == 'A' ? -2 : 2);
                repaint_and_flip(win_shadow_rect(g_ui.wins[4]));
            }
            return;
        }
        if ((key == 'A' || key == 'B') && top_w == 2 && g_ui.wins[2].workspace == g_ui.current_ws) {
            explorer_step(key == 'A' ? -1 : 1);
            repaint_and_flip(win_shadow_rect(g_ui.wins[2]));
            return;
        }
        if (g_ui.wins[1].open && !g_ui.wins[1].minimized && g_ui.wins[1].workspace == g_ui.current_ws) {
            if (key == 'A')      g_ui.pitch_rad = clamp_f(g_ui.pitch_rad + 0.15f, -1.3f, 1.3f);
            else if (key == 'B') g_ui.pitch_rad = clamp_f(g_ui.pitch_rad - 0.15f, -1.3f, 1.3f);
            else if (key == 'C') g_ui.yaw_rad   = wrap_pi(g_ui.yaw_rad + 0.15f);
            else if (key == 'D') g_ui.yaw_rad   = wrap_pi(g_ui.yaw_rad - 0.15f);
            recompute_sphere_tile();
            repaint_and_flip(win_shadow_rect(g_ui.wins[1]));
        }
        return;
    }

    if (quick_carousel_handle_key(key)) {
        return;
    }
    if (g_ui.start_open && start_menu_handle_key(key)) {
        return;
    }
    if (key >= 0x81U && key <= 0x84U) {
        switch_workspace(static_cast<int>(key - 0x81U));
        return;
    }
    const int top_w = g_ui.z_order[CompositorState::kWinCount - 1];
    if (top_w >= CompositorState::kNativeWinCount && g_ui.wins[top_w].open &&
        !g_ui.wins[top_w].minimized && g_ui.wins[top_w].workspace == g_ui.current_ws && !g_ui.start_open) {
        ipc_server_send_key(top_w, key);
        return;
    }
    if (top_w == 4 && g_ui.wins[4].open && !g_ui.wins[4].minimized && g_ui.wins[4].workspace == g_ui.current_ws && !g_ui.start_open) {
        terminal_handle_key(key);
        if (pty_term_is_active()) {
            mark_dirty(win_shadow_rect(g_ui.wins[4]));
        } else if (key == '\n' || key == '\r') {
            compose_all_to_backbuf();
            flip_full();
        } else {
            const FloatingWindow& tw = g_ui.wins[4];
            repaint_and_flip(Rect{tw.x + 12, tw.y + tw.h - 72, tw.w - 24, 34});
        }
        return;
    }

    if (key == 'q' || key == 'Q') {
        g_ui.should_exit = true;
    } else if (key == 'e' || key == 'E') {
        focus_window(2);
        explorer_edit_selected();
        compose_all_to_backbuf();
        flip_full();
    } else if (key == 'n' || key == 'N') {
        ipc_server_spawn_editor(g_ui.exp_dir, true);
        compose_all_to_backbuf();
        flip_full();
    } else if (key == '\n' || key == '\r' || key == 'x' || key == 'X') {
        focus_window(2);
        explorer_execute_selected();
        compose_all_to_backbuf();
        flip_full();
    } else if (key == 'g' || key == 'G') {
        focus_window(2);
        explorer_scroll(CompositorState::kVisibleDirRows);
        compose_all_to_backbuf();
        flip_full();
    } else if (key == ' ' || key == 0x11U) {
        start_menu_toggle();
    } else if (key >= '1' && key <= '8') {
        const int wid = static_cast<int>(key - '1');
        open_window_instant(wid);
    } else if (key == 'f' || key == 'F') {
        focus_window(2);
        explorer_cycle_file();
        compose_all_to_backbuf();
        flip_full();
    } else if (key == 'r' || key == 'R') {
        explorer_load_directory(g_ui.exp_dir);
        refresh_hwmon_file();
        refresh_live_kernel_telemetry();
        compose_all_to_backbuf();
        flip_full();
    } else if (key == 't' || key == 'T') {
        g_ui.yaw_rad      = wrap_pi(g_ui.yaw_rad + 0.35f);
        g_ui.palette_mode = (g_ui.palette_mode + 1U) & 3U;
        recompute_sphere_tile();
        repaint_and_flip(win_shadow_rect(g_ui.wins[1]));
    } else if (key == 'p' || key == 'P') {
        action_ping_gateway(true);
        refresh_hwmon_file();
        compose_all_to_backbuf();
        flip_full();
    } else if (key == 'u' || key == 'U') {
        action_run_npu();
        compose_all_to_backbuf();
        flip_full();
    } else if (key == 's' || key == 'S') {
        action_save_disk();
        compose_all_to_backbuf();
        flip_full();
    } else if (key == 'b' || key == 'B') {
        action_spawn_bg_task();
        compose_all_to_backbuf();
        flip_full();
    } else if (key == 'k' || key == 'K') {
        action_kill_task();
        compose_all_to_backbuf();
        flip_full();
    } else if (key == 'a' || key == 'A') {
        action_appcenter_cycle();
        compose_all_to_backbuf();
        flip_full();
    } else if (key == 'c' || key == 'C') {
        action_launch_elf("/bin/c_std_app.elf", "c_std_app.elf");
    }
}

void check_standalone_esc() noexcept {
    if (s_esc_state == 1) {
        s_esc_idle += 1U;
        if (s_esc_idle >= 3U) {
            s_esc_state = 0;
            if (quick_carousel_is_open()) {
                quick_carousel_close();
            } else if (g_ui.start_open || g_ui.quick_menu_open || g_ui.tray_open) {
                g_ui.start_open = false;
                g_ui.quick_menu_open = false;
                g_ui.tray_open = false;
                compose_all_to_backbuf();
                flip_full();
            } else {
                g_ui.should_exit = true;
            }
        }
    }
}

void query_framebuffer_geometry() noexcept {
    using namespace fipsos;
    fb_info finfo{};
    int64_t vres = sys_ioctl(static_cast<uint64_t>(g_ui.fb_fd), FB_IOCTL_GET_INFO, reinterpret_cast<uint64_t>(&finfo));
    if (vres >= 0 && finfo.width > 0 && finfo.height > 0) {
        g_ui.screen_w = static_cast<int>(finfo.width);
        g_ui.screen_h = static_cast<int>(finfo.height);
        g_ui.fb_pitch = static_cast<int>(finfo.pitch > 0 ? finfo.pitch : finfo.width * 4);
        g_ui.bpp      = static_cast<int>(finfo.bpp > 0 ? finfo.bpp : 32);
        return;
    }
    fb_var_screeninfo vinfo{};
    vres = sys_ioctl(static_cast<uint64_t>(g_ui.fb_fd), FBIOGET_VSCREENINFO, reinterpret_cast<uint64_t>(&vinfo));
    if (vres < 0) {
        vres = sys_ioctl(static_cast<uint64_t>(g_ui.fb_fd), FB_IOCTL_GET_VSCREENINFO, reinterpret_cast<uint64_t>(&vinfo));
    }
    if (vres >= 0 && vinfo.xres > 0 && vinfo.yres > 0) {
        g_ui.screen_w = static_cast<int>(vinfo.xres);
        g_ui.screen_h = static_cast<int>(vinfo.yres);
        g_ui.fb_pitch = static_cast<int>(vinfo.bytes_per_line > 0 ? vinfo.bytes_per_line : vinfo.xres * 4);
        g_ui.bpp      = static_cast<int>(vinfo.bits_per_pixel > 0 ? vinfo.bits_per_pixel : 32);
    } else {
        g_ui.screen_w = 1024;
        g_ui.screen_h = 768;
        g_ui.fb_pitch = 4096;
        g_ui.bpp      = 32;
    }
}

void init_compositor_windows() noexcept {
    const int margin_x = 24;
    const int margin_y = 24;
    const int half_w = (g_ui.screen_w - (margin_x * 2 + 16)) / 2;
    const int half_h = (g_ui.taskbar_y - (margin_y * 2 + 16)) / 2;

    g_ui.current_ws = 0;
    g_ui.wins[0] = FloatingWindow{0, margin_x, margin_y, 684, 448, false, false, 0xF59E0B, "Monitor Kernel en Vivo (SMP | ext2 | PageCache | perf)", 0};
    g_ui.wins[1] = FloatingWindow{1, margin_x + half_w + 16, margin_y, half_w, half_h, false, false, 0xA855F7, "Visor 3D Phong â€” FP32 SSE2", 0};
    set_cstr(g_ui.exp_win_title, sizeof(g_ui.exp_win_title), "Explorador VFS Real (/mnt/fat0)");
    g_ui.wins[2] = FloatingWindow{2, margin_x, margin_y + half_h + 16, half_w, half_h, false, false, 0xFBBF24, g_ui.exp_win_title, 0};
    g_ui.wins[3] = FloatingWindow{3, margin_x + half_w + 16, margin_y + half_h + 16, half_w, half_h, false, false, 0xFB923C, "Centro de Aplicaciones & Red TCP", 0};
    g_ui.wins[4] = FloatingWindow{4, 180, 96, 684, 410, false, false, 0xF59E0B, "Terminal FipSOs (PTY /dev/ptmx)", 0};
    g_ui.wins[5] = FloatingWindow{5, 160, 82, 610, 386, false, false, 0xFBBF24, "Editor de C\xC3\xB3" "digo FipSOs (.c / .lua / .txt)", 0};
    g_ui.wins[6] = FloatingWindow{6, 170, 88, 636, 404, false, false, 0xF43F5E, "Centro de Seguridad IA & Procesos", 0};
    g_ui.wins[7] = FloatingWindow{7, max_i(32, (g_ui.screen_w - 576) / 2), max_i(28, (g_ui.taskbar_y - 420) / 2), 576, 420, false, false, 0xF59E0B, "Ajustes del Sistema & Personalizaci\xC3\xB3" "n", 0};
    for (int i = CompositorState::kNativeWinCount; i < CompositorState::kWinCount; ++i) {
        g_ui.wins[i] = FloatingWindow{i, 180, 90, 280, 220, false, false, 0xF59E0B, "", 0};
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
    set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "Escritorio FipSOs v9.3.1 (Super=Inicio | 1-8 | Q TTY)");
    g_ui.bat_capacity_pct = 0U;
    g_ui.bat_present      = false;
    g_ui.bat_ac_online    = true;
    g_ui.bat_low          = false;
    set_cstr(g_ui.bat_status, sizeof(g_ui.bat_status), "NotPresent");
    set_cstr(g_ui.bat_profile, sizeof(g_ui.bat_profile), "balanced");
    g_ui.ai_guard_raw[0]  = '\0';
    g_ui.ai_guard_len     = 0;
}

void process_mouse_events() noexcept {
    using namespace fipsos;
    if (g_ui.mouse_fd < 0) return;
    const int64_t mraw = sys_ioctl(static_cast<uint64_t>(g_ui.mouse_fd), MOUSE_IOCTL_POLL_STATE, 0ULL);
    if (mraw < 0) return;

    const MousePacketState ms = unpack_mouse_state(static_cast<uint64_t>(mraw));
    if (ms.event_seq == g_ui.mouse_seq && ms.buttons == g_ui.mouse_btns) return;

    const bool left_down  = (ms.buttons & MOUSE_BTN_LEFT) != 0U;
    const bool was_down   = (g_ui.prev_btns & MOUSE_BTN_LEFT) != 0U;
    const bool right_down = (ms.buttons & MOUSE_BTN_RIGHT) != 0U;
    const bool was_rdown  = (g_ui.prev_btns & MOUSE_BTN_RIGHT) != 0U;
    g_ui.mouse_x    = ms.x;
    g_ui.mouse_y    = ms.y;
    g_ui.mouse_btns = ms.buttons;
    g_ui.mouse_seq  = ms.event_seq;

    if (right_down && !was_rdown)     wm_handle_right_press(ms.x, ms.y);
    else if (left_down && !was_down)  wm_handle_left_press(ms.x, ms.y);
    else if (!left_down && was_down) {
        const int was_drag   = g_ui.dragging_win;
        const int was_resize = g_ui.resizing_win;
        g_ui.dragging_win = -1;
        g_ui.resizing_win = -1;
        if (was_resize >= CompositorState::kNativeWinCount &&
            g_ui.resize_preview_w > 0 && g_ui.resize_preview_h > 0) {
            ipc_server_send_configure(
                was_resize,
                static_cast<uint16_t>(g_ui.resize_preview_w),
                static_cast<uint16_t>(g_ui.resize_preview_h)
            );
            g_ui.resize_preview_w = 0;
            g_ui.resize_preview_h = 0;
            compose_all_to_backbuf();
            flip_full();
        } else {
            const int top_w = g_ui.z_order[CompositorState::kWinCount - 1];
            if (was_drag < 0 && top_w >= CompositorState::kNativeWinCount && g_ui.wins[top_w].open &&
                !g_ui.wins[top_w].minimized && !g_ui.start_open && !g_ui.quick_menu_open && !g_ui.tray_open) {
                ipc_server_send_mouse(top_w, 3U /* MOUSE_UP */, ms.x, ms.y, ms.buttons);
            }
        }
    } else                            wm_handle_pointer_motion(ms.x, ms.y, ms.buttons);
    g_ui.prev_btns = ms.buttons;
}

} // namespace

void open_window_instant(int wid) noexcept {
    if (wid == 5) {
        g_ui.start_open = false;
        g_ui.quick_menu_open = false;
        g_ui.tray_open = false;
        ipc_server_spawn_editor(nullptr, false);
        compose_all_to_backbuf();
        flip_full();
        return;
    }
    if (wid < 0 || wid >= CompositorState::kWinCount) return;
    const bool need_load = (!g_ui.wins[wid].open) || (wid == 4 && !pty_term_is_active()) || (wid == 2 && g_ui.exp_count == 0);
    g_ui.start_open = false;
    g_ui.quick_menu_open = false;
    g_ui.tray_open = false;
    g_ui.wins[wid].workspace = g_ui.current_ws;
    focus_window(wid);
    compose_all_to_backbuf();
    flip_full();
    if (!need_load) return;
    if (wid == 0) {
        refresh_live_kernel_telemetry();
        refresh_ai_guard_cache();
        read_bat0_telemetry(false);
    } else if (wid == 2) {
        explorer_load_directory(g_ui.exp_dir);
    } else if (wid == 4) {
        terminal_flush_keys();
        pty_term_start(g_ui.wins[4].w, g_ui.wins[4].h);
    } else if (wid == 6) {
        security_refresh_state();
        refresh_ai_guard_cache();
    }
    repaint_and_flip(win_shadow_rect(g_ui.wins[wid]));
}

} // namespace fipsos::ui

extern "C" void desktop_main(int argc, const char* const* argv) noexcept {
    using namespace fipsos;
    using namespace fipsos::ui;

    g_ui.dirty.reset_all();
    g_ui.pid                = sys_getpid();
    g_ui.fb_fd              = sys_open("/dev/fb0", O_RDWR);
    g_ui.mouse_fd           = sys_open("/dev/input/mouse0", O_RDWR);
    g_ui.net_fd             = sys_open("/dev/net/eth0", O_RDWR);
    g_ui.accel_fd           = sys_open("/dev/accel/accel0", O_RDWR);
    g_ui.model_fd           = sys_open("/models/avatar_v1.bin", O_RDONLY);
    g_ui.dragging_win       = -1;
    g_ui.resizing_win       = -1;
    g_ui.resize_preview_w   = 0;
    g_ui.resize_preview_h   = 0;
    g_ui.hover_dock         = -1;
    g_ui.hover_left_app     = -1;
    g_ui.hover_tray_item    = -1;
    g_ui.hover_start_tile   = -1;
    g_ui.hover_quick_item   = -1;
    g_ui.hover_desktop_icon = -1;
    g_ui.hover_fps_sigil    = false;
    g_ui.hover_tray_btn     = false;
    g_ui.hover_carousel_btn = false;
    g_ui.start_open         = false;
    g_ui.quick_menu_open    = false;
    g_ui.tray_open          = false;
    g_ui.audio_present      = false;
    g_ui.should_exit        = false;
    g_ui.dock_size          = 1U;
    g_ui.theme_id           = 0U;
    g_ui.wp_anim_mode       = 0U;
    g_ui.wp_anim_phase      = 0.0f;
    g_ui.start_query[0]     = '\0';
    g_ui.start_query_len    = 0;
    g_ui.recent_count       = 0;
    g_ui.recents_loaded     = false;

    if (g_ui.fb_fd < 0) sys_exit(1);

    query_framebuffer_geometry();
    if (g_ui.screen_w <= 0 || g_ui.screen_w > 65535 || g_ui.screen_h <= 0 ||
        g_ui.screen_h > 65535 || g_ui.bpp != 32 || g_ui.fb_pitch < g_ui.screen_w * 4 ||
        g_ui.fb_pitch % 4 || int64_t(g_ui.fb_pitch) * g_ui.screen_h > INT32_MAX) sys_exit(2);
    g_ui.taskbar_h = 64;
    g_ui.taskbar_y = g_ui.screen_h - g_ui.taskbar_h;

    const size_t kBackbufBytes = static_cast<size_t>(g_ui.screen_h) * static_cast<size_t>(g_ui.fb_pitch);
    const int64_t mapped = sys_mmap(0, kBackbufBytes, PROT_READ | PROT_WRITE, MAP_SHARED, static_cast<uint64_t>(g_ui.fb_fd), 0);
    if (mapped <= 0) sys_exit(2);
    g_ui.backbuf = reinterpret_cast<uint32_t*>(mapped);
    g_ui.clip    = Rect{0, 0, g_ui.screen_w, g_ui.screen_h};

    init_compositor_windows();
    set_cstr(g_ui.exp_dir, sizeof(g_ui.exp_dir), "/mnt/fat0");
    terminal_init();
    load_desktop_config();
    init_wallpaper_luts();
    recompute_sphere_tile();

    // Populate real RAM/RTC/SMP live telemetry and cursor coordinates BEFORE rendering the very first frame
    refresh_kernel_telemetry();
    refresh_live_kernel_telemetry();
    refresh_live_containers();
    read_bat0_telemetry(true);
    refresh_ai_guard_cache();
    sys_ioctl(static_cast<uint64_t>(g_ui.fb_fd), FB_IOCTL_SET_DESKTOP_MODE, 1ULL);
    if (login_should_enable(argc, argv) && !run_login_screen()) {
        sys_ioctl(static_cast<uint64_t>(g_ui.fb_fd), FB_IOCTL_SET_DESKTOP_MODE, 0ULL);
        destroy_wallpaper_buf();
        if (g_ui.model_fd >= 0) sys_close(static_cast<uint64_t>(g_ui.model_fd));
        if (g_ui.accel_fd >= 0) sys_close(static_cast<uint64_t>(g_ui.accel_fd));
        if (g_ui.net_fd >= 0)   sys_close(static_cast<uint64_t>(g_ui.net_fd));
        if (g_ui.mouse_fd >= 0) sys_close(static_cast<uint64_t>(g_ui.mouse_fd));
        sys_close(static_cast<uint64_t>(g_ui.fb_fd));
        sys_exit(0);
    }
    if (g_ui.mouse_fd >= 0) {
        const int64_t mraw = sys_ioctl(static_cast<uint64_t>(g_ui.mouse_fd), MOUSE_IOCTL_POLL_STATE, 0ULL);
        if (mraw >= 0) {
            const MousePacketState ms = unpack_mouse_state(static_cast<uint64_t>(mraw));
            g_ui.mouse_x    = ms.x;
            g_ui.mouse_y    = ms.y;
            g_ui.mouse_btns = ms.buttons;
            g_ui.prev_btns  = ms.buttons;
            g_ui.mouse_seq  = ms.event_seq;
        }
    }

    ipc_server_init();
    relief_fx_init();
    quick_carousel_init();
    compose_all_to_backbuf();
    flip_full();
    print_literal("[desktop_ui.elf] FipSOs v9.3.1 Split Dock Window Server Compositor (FipSBrowser | DirtyRects | PTY | HDA) activo!\n");

    uint64_t last_tel_tick  = g_ui.sys_tel.irq0_ticks;
    uint64_t last_live_tick = g_ui.sys_tel.irq0_ticks;
    uint32_t anim_sub_ticks = 0U;

    while (!g_ui.should_exit) {
        const uint32_t seq_before = g_ui.mouse_seq;
        const uint8_t  btn_before = g_ui.mouse_btns;
        process_mouse_events();
        bool had_event = (g_ui.mouse_seq != seq_before || g_ui.mouse_btns != btn_before);

        const int64_t key = sys_ioctl(static_cast<uint64_t>(g_ui.fb_fd), FB_IOCTL_POLL_KEY, 0ULL);
        if (key > 0) {
            had_event = true;
            handle_key_event(static_cast<uint32_t>(key));
        } else {
            check_standalone_esc();
        }
        if (!g_ui.should_exit && ipc_server_poll()) {
            had_event = true;
        }
        if (!g_ui.should_exit && pty_term_poll()) {
            had_event = true;
            if (g_ui.wins[4].open && !g_ui.wins[4].minimized && g_ui.wins[4].workspace == g_ui.current_ws) {
                mark_dirty(win_shadow_rect(g_ui.wins[4]));
            }
        }
        flush_dirty_regions();

        if (!had_event && !g_ui.should_exit) {
            yield_sleep_ms(10);
            if (relief_fx_tick() || quick_carousel_tick()) {
                flush_dirty_regions();
            }
            refresh_kernel_telemetry();
            if (g_ui.wp_anim_mode == 1U && g_ui.bat_ac_online && g_ui.dragging_win < 0) {
                anim_sub_ticks += 1U;
                if (anim_sub_ticks >= 7U) { // ~15 FPS smooth low-CPU AC facet modulation
                    anim_sub_ticks = 0U;
                    g_ui.wp_anim_phase = wrap_pi(g_ui.wp_anim_phase + 0.14f);
                    compose_all_to_backbuf();
                    flip_full();
                }
            }
            if (g_ui.wins[0].open && !g_ui.wins[0].minimized && g_ui.wins[0].workspace == g_ui.current_ws &&
                g_ui.dragging_win < 0 && g_ui.sys_tel.irq0_ticks >= last_live_tick + 20ULL) {
                last_live_tick = g_ui.sys_tel.irq0_ticks;
                refresh_live_kernel_telemetry();
                repaint_and_flip(win_shadow_rect(g_ui.wins[0]));
            }
            if (g_ui.sys_tel.irq0_ticks >= last_tel_tick + 50ULL) {
                last_tel_tick = g_ui.sys_tel.irq0_ticks;
                read_bat0_telemetry(false);
                refresh_live_containers();
                push_spark_sample(static_cast<uint8_t>(10U + ((g_ui.sys_tel.daemon_switches * 5U) % 24U)));
                repaint_and_flip(Rect{12, g_ui.taskbar_y, (g_ui.screen_w / 2) - 24, g_ui.taskbar_h});
            }
        }
    }

    quick_carousel_shutdown();
    relief_fx_shutdown();
    pty_term_shutdown();
    ipc_server_shutdown();
    log_dirty_telemetry();
    sys_ioctl(static_cast<uint64_t>(g_ui.fb_fd), FB_IOCTL_SET_DESKTOP_MODE, 0ULL);
    destroy_wallpaper_buf();
    if (g_ui.model_fd >= 0) sys_close(static_cast<uint64_t>(g_ui.model_fd));
    if (g_ui.accel_fd >= 0) sys_close(static_cast<uint64_t>(g_ui.accel_fd));
    if (g_ui.net_fd >= 0)   sys_close(static_cast<uint64_t>(g_ui.net_fd));
    if (g_ui.mouse_fd >= 0) sys_close(static_cast<uint64_t>(g_ui.mouse_fd));
    sys_close(static_cast<uint64_t>(g_ui.fb_fd));

    print_literal("[desktop_ui.elf] Sesion grafica finalizada limpiamente. Retornando a TTY fipsos@v9.3.1:/$\n");
    sys_exit(0);
}

extern "C" [[noreturn]] __attribute__((naked, section(".text._start"))) void _start() noexcept {
    asm volatile(
        "movq (%%rsp), %%rdi\n\t"
        "leaq 8(%%rsp), %%rsi\n\t"
        "andq $-16, %%rsp\n\t"
        "call desktop_main\n\t"
        "xorl %%edi, %%edi\n\t"
        "movl $60, %%eax\n\t"
        "syscall\n\t"
        ::: "memory"
    );
}
