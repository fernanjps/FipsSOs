// Host ASan/UBSan regression test for FipSOs v10.9.1 desktop_ui exit policy & Wayland EOF resilience.
#include "cpp_userland/wayland/wl_server.hpp"
#include "cpp_userland/ui_wm.hpp"
#include <cassert>
#include <cstdio>
#include <cstring>
#include <sys/socket.h>
#include <unistd.h>

namespace fipsos::ui {
CompositorState g_ui{};
int g_close_req_wid = -1;
uint8_t g_last_ext_key = 0;
int g_ext_key_wid = -1;
bool g_pty_active = false;
uint8_t g_last_pty_key = 0;
bool g_carousel_open = false;

bool quick_carousel_is_open() noexcept { return g_carousel_open; }
void quick_carousel_close() noexcept { g_carousel_open = false; }
bool pty_term_is_active() noexcept { return g_pty_active; }
void pty_term_send_key(uint8_t key) noexcept { g_last_pty_key = key; }
void pty_term_shutdown() noexcept { g_pty_active = false; }
void compose_all_to_backbuf() noexcept {}
void open_window_instant(int wid) noexcept { focus_window(wid); }
int64_t spawn_firefox() noexcept { return -1; }
void ipc_server_send_focus(int wid, bool on) noexcept { wl::wl_server_send_focus(wid, on); }
void ipc_server_send_key(int wid, uint8_t key) noexcept {
    g_ext_key_wid = wid;
    g_last_ext_key = key;
    wl::wl_server_send_key(wid, key);
}
void ipc_server_request_close(int wid, bool) noexcept {
    g_close_req_wid = wid;
    wl::wl_server_request_close(wid);
}
} // namespace fipsos::ui

using namespace fipsos;
using namespace fipsos::ui;
using namespace fipsos::wl;

static void reset_desktop_state() noexcept {
    std::memset(&g_ui, 0, sizeof(g_ui));
    std::memset(&g_wl, 0, sizeof(g_wl));
    g_ui.screen_w = 1280;
    g_ui.screen_h = 800;
    g_ui.taskbar_y = 736;
    g_wl.listen_fd = -1;
    g_wl.ptr_client = -1;
    g_wl.ptr_surf = -1;
    for (int i = 0; i < CompositorState::kWinCount; ++i) g_ui.z_order[i] = i;
    for (int i = 0; i < kWlMaxClients; ++i) g_wl.clients[i].fd = -1;
    g_close_req_wid = -1;
    g_last_ext_key = 0;
    g_ext_key_wid = -1;
    g_pty_active = false;
    g_last_pty_key = 0;
    g_carousel_open = false;
}

int main() {
    reset_desktop_state();

    // 1. Alt+F4 with NO open windows must be a no-op and NEVER terminate desktop_ui.
    assert(dispatch_window_shortcut(GUI_EV_ALT_F4));
    assert(!g_ui.should_exit && g_close_req_wid == -1);

    // 2. Standalone Escape with NO windows and NO menus must NEVER terminate desktop_ui.
    handle_standalone_escape();
    assert(!g_ui.should_exit);

    // 3. Standalone Escape with Start Menu / Quick Menu / Carousel closes only the overlay.
    g_ui.start_open = true;
    handle_standalone_escape();
    assert(!g_ui.start_open && !g_ui.should_exit);
    g_carousel_open = true;
    handle_standalone_escape();
    assert(!g_carousel_open && !g_ui.should_exit);

    // 4. Bare 'q', 'Q', Ctrl+Q (0x11), and Alt+F4 are NOT session exit shortcuts.
    assert(!dispatch_session_exit_shortcut('q'));
    assert(!dispatch_session_exit_shortcut('Q'));
    assert(!dispatch_session_exit_shortcut(0x11U));
    assert(!dispatch_session_exit_shortcut(0x1BU));
    assert(!dispatch_session_exit_shortcut(GUI_EV_ALT_F4));
    assert(!g_ui.should_exit);

    // 5. Focused Wayland client: Escape delivers KEY_ESC (evdev 1), Alt+F4 requests window close only,
    //    EAGAIN is non-fatal, and peer EOF disconnects only the client without ending desktop_ui.
    int pair[2] = {-1, -1};
    assert(socketpair(AF_UNIX, ::SOCK_STREAM | SOCK_NONBLOCK, 0, pair) == 0);
    WlClient& c = g_wl.clients[0];
    c.active = true;
    c.fd = pair[0];
    for (auto& pool : c.pools) pool.fd = -1;
    assert(wl_add_obj(c, WL_DISPLAY_ID, WlObjKind::Display, 1U, -1));
    assert(wl_add_obj(c, 10U, WlObjKind::Surface, 4U, 0));
    assert(wl_add_obj(c, 12U, WlObjKind::XdgToplevel, 3U, 0));
    assert(wl_add_obj(c, 13U, WlObjKind::Keyboard, 5U, -1));
    c.keyboard_id = 13U;
    c.keyboard_ver = 5U;

    const int wid = CompositorState::kNativeWinCount;
    g_ui.ext_owner[0] = 2U;
    g_ui.wins[wid] = FloatingWindow{wid, 40, 40, 800, 600, true, false, 0, "Firefox", 0};
    c.surfaces[0].active = true;
    c.surfaces[0].obj_id = 10U;
    c.surfaces[0].xdg_toplevel_id = 12U;
    c.surfaces[0].xdg.has_xdg_surface = true;
    c.surfaces[0].xdg.has_toplevel = true;
    c.surfaces[0].xdg.mapped = true;
    c.surfaces[0].wid = wid;
    focus_window(wid);

    // Escape forwards 0x1B to focused Wayland client and keeps session alive.
    handle_standalone_escape();
    assert(!g_ui.should_exit && g_ext_key_wid == wid && g_last_ext_key == 0x1BU);

    // Alt+F4 closes ONLY the focused Wayland window, never desktop_ui.
    assert(dispatch_window_shortcut(GUI_EV_ALT_F4));
    assert(!g_ui.should_exit && g_close_req_wid == wid);

    // Transient EAGAIN on empty client socket returns 0 (non-fatal) and keeps client active.
    assert(wl_client_recv(c) == 0);
    assert(c.active && !g_ui.should_exit);

    // Peer EOF disconnects only that Wayland client, never terminates desktop_ui.
    close(pair[1]);
    assert(wl_client_recv(c) == -1);
    wl_disconnect_client(0, "EOF");
    assert(!c.active && c.fd == -1 && !g_ui.wins[wid].open && !g_ui.should_exit);

    // 6. Focused PTY Terminal receives Escape directly without closing desktop_ui.
    g_pty_active = true;
    g_ui.wins[4] = FloatingWindow{4, 60, 60, 640, 360, true, false, 0, "Terminal", 0};
    focus_window(4);
    handle_standalone_escape();
    assert(g_last_pty_key == 0x1BU && !g_ui.should_exit);

    // 7. Dedicated Ctrl+Alt+Backspace explicitly terminates the graphical session.
    assert(dispatch_session_exit_shortcut(GUI_EV_CTRL_ALT_BKSP));
    assert(g_ui.should_exit);

    std::puts("[PASS] test_v1091_host_cpp (desktop_ui Alt+F4/Escape/Ctrl+Q/Wayland EOF & Ctrl+Alt+Bksp)");
    return 0;
}
