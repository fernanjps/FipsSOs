#include "ui_wm.hpp"
#include "ui_audio_ctl.hpp"
#include "ui_keyboard_es.hpp"
#include "ui_ipc_server.hpp"
#include "ui_pty_term.hpp"
#include "ui_quick_carousel.hpp"
#include "wayland/wl_server.hpp"

namespace fipsos::ui {
namespace {
constexpr int top = CompositorState::kWinCount - 1;
constexpr int terminal = 4;

bool local(int wid) noexcept {
    const auto& w = g_ui.wins[wid];
    return w.open && w.workspace == g_ui.current_ws;
}

void cycle(bool reverse) noexcept {
    int order[CompositorState::kWinCount];
    int n = 0;
    for (int i = top; i >= 0; --i) {
        const int wid = g_ui.z_order[i];
        if (local(wid)) order[n++] = wid;
    }
    if (!n) return;
    const int current = order[0];
    if (n == 1 || g_ui.z_order[top] != current || g_ui.wins[current].minimized) {
        // Even a single toplevel can own a nested grab.
        int ci, si;
        if (wl::wl_find_wid(current, ci, si) && wl::g_wl.clients[ci].popup_count) {
            auto& client = wl::g_wl.clients[ci];
            wl::wl_popup_dismiss(client, client.surfaces[si]);
            wl::wl_server_send_focus(current, true);
        }
        focus_window(current);
        return;
    }
    focus_window(reverse ? order[n - 1] : order[1]);
    if (!reverse) {
        // Rotate the former top to the bottom of this workspace. Merely
        // raising the second window would alternate between just two.
        int next = 2;
        for (int i = top - 1; i >= 0; --i) {
            if (local(g_ui.z_order[i])) g_ui.z_order[i] = next < n ? order[next++] : current;
        }
    }
}

bool firefox_name(const char* text) noexcept {
    constexpr char name[] = "firefox";
    for (; *text; ++text) {
        int i = 0;
        while (name[i] && (text[i] | 32) == name[i]) ++i;
        if (!name[i]) return true;
    }
    return false;
}

void firefox() noexcept {
    static int64_t launcher = -1;
    for (int i = top; i >= 0; --i) {
        const int wid = g_ui.z_order[i];
        int ci, si;
        if (!g_ui.wins[wid].open || !wl::wl_find_wid(wid, ci, si)) continue;
        const auto& s = wl::g_wl.clients[ci].surfaces[si];
        if (!s.xdg.has_toplevel || !s.xdg.mapped) continue;
        if (firefox_name(s.app_id) || (!s.app_id[0] && firefox_name(s.title))) {
            if (g_ui.z_order[top] == wid && wl::g_wl.clients[ci].popup_count) {
                auto& client = wl::g_wl.clients[ci];
                wl::wl_popup_dismiss(client, client.surfaces[si]);
                wl::wl_server_send_focus(wid, true);
            }
            focus_window(wid);
            return;
        }
    }
    // The launcher waits for Gecko and is auto-reaped. This also covers
    // repeats during Alpine startup, before the first surface is mapped.
    if (launcher > 0 && sys_kill(static_cast<uint64_t>(launcher), 0) == 0) return;
    launcher = spawn_firefox();
    set_cstr(g_ui.last_action, sizeof g_ui.last_action,
             launcher > 0 ? "Iniciando Firefox" : "No se pudo iniciar /bin/fips_firefox");
}

void close_focused() noexcept {
    const int wid = g_ui.z_order[top];
    if (!local(wid) || g_ui.wins[wid].minimized) return;
    if (wid >= CompositorState::kNativeWinCount) {
        ipc_server_request_close(wid, false);
        return;
    }
    if (wid == terminal) pty_term_shutdown();
    g_ui.wins[wid].open = false;
    for (int i = top - 1; i >= 0; --i) {
        const int next = g_ui.z_order[i];
        if (local(next) && !g_ui.wins[next].minimized) { focus_window(next); break; }
    }
}
} // namespace

void focus_window(int wid) noexcept {
    if (wid < 0 || wid > top) return;
    const int prev = g_ui.z_order[top];
    if (prev != wid) reset_dead_keys();
    // Wayland focus-out sends popup_done in reverse grab order and leaves
    // the old pointer and keyboard surfaces before activating the new one.
    if (prev != wid && prev >= CompositorState::kNativeWinCount) ipc_server_send_focus(prev, false);
    auto& w = g_ui.wins[wid];
    w.open = true;
    w.minimized = false;
    w.workspace = g_ui.current_ws;
    int pos = 0;
    while (pos < top && g_ui.z_order[pos] != wid) ++pos;
    for (; pos < top; ++pos) g_ui.z_order[pos] = g_ui.z_order[pos + 1];
    g_ui.z_order[top] = wid;
    if (prev != wid && wid >= CompositorState::kNativeWinCount) ipc_server_send_focus(wid, true);
}

bool dispatch_session_exit_shortcut(uint32_t event) noexcept {
    const bool super_q = (event & 0xff00U) == GUI_EV_SUPER_COMBO_BASE &&
                         (((event & 0xffU) | 32U) == 'q');
    if (event != GUI_EV_CTRL_ALT_BKSP && !super_q) return false;
    g_ui.should_exit = true;
    return true;
}

void handle_standalone_escape() noexcept {
    if (wl::wl_popup_escape()) return;
    if (quick_carousel_is_open()) {
        quick_carousel_close();
        return;
    }
    if (g_ui.start_open || g_ui.quick_menu_open || g_ui.tray_open) {
        g_ui.start_open = false;
        g_ui.quick_menu_open = false;
        g_ui.tray_open = false;
        g_ui.dirty.mark_full();
        return;
    }
    const int wid = g_ui.z_order[top];
    if (local(wid) && !g_ui.wins[wid].minimized) {
        if (wid >= CompositorState::kNativeWinCount) {
            ipc_server_send_key(wid, 0x1BU);
        } else if (wid == terminal && pty_term_is_active()) {
            pty_term_send_key(0x1BU);
            g_ui.dirty.mark_full();
        }
    }
}

bool dispatch_window_shortcut(uint32_t event) noexcept {
    if (event == GUI_EV_VOL_MUTE || event == GUI_EV_VOL_DOWN || event == GUI_EV_VOL_UP) {
        if (event == GUI_EV_VOL_MUTE)      audio_ctl_toggle_mute();
        else if (event == GUI_EV_VOL_DOWN) audio_ctl_step_volume(-5);
        else                               audio_ctl_step_volume(5);
        if (g_ui.tray_open) g_ui.dirty.mark_full();
        else                mark_dirty(Rect{0, g_ui.taskbar_y, g_ui.screen_w, g_ui.taskbar_h});
        return true;
    }
    const bool super = (event & 0xff00U) == GUI_EV_SUPER_COMBO_BASE;
    const uint32_t key = (event & 0xffU) | 32U;
    if (super && key == 'l') {
        spanish_layout = !spanish_layout;
        reset_dead_keys();
        set_cstr(g_ui.last_action, sizeof(g_ui.last_action), spanish_layout ? "Teclado ES" : "Teclado US");
        mark_dirty(Rect{12, g_ui.taskbar_y, (g_ui.screen_w / 2) - 24, g_ui.taskbar_h});
        return true;
    }
    if (!(super && (key == 't' || key == 'f')) && event != GUI_EV_ALT_TAB &&
        event != GUI_EV_ALT_SHIFT_TAB && event != GUI_EV_ALT_F4) return false;

    reset_dead_keys();
    quick_carousel_close();
    g_ui.start_open = g_ui.quick_menu_open = g_ui.tray_open = false;
    g_ui.dragging_win = g_ui.resizing_win = -1;
    if (super && key == 't') open_window_instant(terminal);
    else if (super) firefox();
    else if (event == GUI_EV_ALT_F4) close_focused();
    else cycle(event == GUI_EV_ALT_SHIFT_TAB);
    wl::wl_server_update_pointer_hover(g_ui.mouse_x, g_ui.mouse_y, false);
    g_ui.dirty.mark_full();
    return true;
}
} // namespace fipsos::ui
