#include "cpp_userland/wayland/wl_server.hpp"
extern "C" {
#include "c_std_userland/firefox_config.h"
}
#include <cassert>
#include <initializer_list>
#include <cstring>
#include <sys/socket.h>
#include <unistd.h>

namespace fipsos::ui {
CompositorState g_ui{};
void focus_window(int wid) noexcept { (void)wid; }
void set_cstr(char* dst, size_t cap, const char* src) noexcept {
    if (!dst || cap == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t n = std::strlen(src);
    if (n >= cap) n = cap - 1;
    std::memcpy(dst, src, n);
    dst[n] = '\0';
}
}
namespace ui = fipsos::ui;
using namespace fipsos::wl;

static void test_browser_geometry_and_shm_cap() {
    int mw = 0, mh = 0;
    wl_compute_max_client_dims(1280, 800, mw, mh);
    assert(mw == 1262 && mh == 687);
    assert(mw >= 1024 && mh >= 640);

    wl_compute_max_client_dims(1920, 1080, mw, mh);
    assert(mw == 1902 && mh == 967);

    wl_compute_max_client_dims(0, 0, mw, mh);
    assert(mw == 1006 && mh == 655);

    /* Verify 128 MiB SHM pool ceiling accepted for large browser surfaces */
    assert(wl_validate_shm_buffer(128 * 1024 * 1024, 0, 1024, 640, 4096, WL_SHM_FORMAT_XRGB8888));
    assert(!wl_validate_shm_buffer(128 * 1024 * 1024 + 4, 0, 16, 16, 64, WL_SHM_FORMAT_XRGB8888));
    assert(wl_validate_shm_pool_resize(4096, 128 * 1024 * 1024, 128LL * 1024 * 1024));
    assert(!wl_validate_shm_pool_resize(4096, 128 * 1024 * 1024 + 4096, 256LL * 1024 * 1024));
}

static void test_positioner_popup_maximize_and_wheel() {
    int sv[2]{-1, -1};
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sv) == 0);

    std::memset(&g_wl, 0, sizeof(g_wl));
    g_wl.listen_fd = -1;
    g_wl.ptr_client = -1;
    g_wl.ptr_surf = -1;
    ui::g_ui.screen_w = 1280;
    ui::g_ui.screen_h = 800;
    ui::g_ui.taskbar_y = 740;

    WlClient& c = g_wl.clients[0];
    WlClient& peer = g_wl.clients[1];
    c.active = true;
    c.fd = sv[0];
    for (auto& p : c.pools) p.fd = -1;
    peer.active = true;
    peer.fd = sv[1];

    assert(wl_add_obj(c, WL_DISPLAY_ID, WlObjKind::Display, 1U, -1));
    assert(wl_add_obj(c, 2U, WlObjKind::Compositor, 4U, -1));
    assert(wl_add_obj(c, 3U, WlObjKind::XdgWmBase, 3U, -1));
    assert(wl_add_obj(c, 4U, WlObjKind::Seat, 5U, -1));

    WlMsgReader rd{};
    bool compose = false;

    /* Create main surface (10) -> xdg_surface (11) -> xdg_toplevel (12) */
    uint32_t req_surf[] = {0, 0, 10};
    rd.init(reinterpret_cast<uint8_t*>(req_surf), sizeof(req_surf));
    wl_compositor_handle_request(0, *wl_find_obj(c, 2U), WL_COMPOSITOR_CREATE_SURFACE, rd);

    uint32_t req_xs[] = {0, 0, 11, 10};
    rd.init(reinterpret_cast<uint8_t*>(req_xs), sizeof(req_xs));
    wl_xdg_base_handle_request(0, *wl_find_obj(c, 3U), XDG_WM_BASE_GET_XDG_SURFACE, rd);

    uint32_t req_top[] = {0, 0, 12};
    rd.init(reinterpret_cast<uint8_t*>(req_top), sizeof(req_top));
    wl_xdg_surface_handle_request(0, *wl_find_obj(c, 11U), XDG_SURFACE_GET_TOPLEVEL, rd);
    assert(!c.disconnecting && c.surfaces[0].xdg.has_toplevel);

    /* Maximize -> expects configure (1262, 687) with MAXIMIZED | ACTIVATED states */
    c.tx_len = 0;
    c.surfaces[0].width = 960;
    c.surfaces[0].height = 620;
    rd.init(nullptr, 8U);
    wl_xdg_toplevel_handle_request(0, *wl_find_obj(c, 12U), XDG_TOPLEVEL_SET_MAXIMIZED, rd, compose);
    assert(!c.disconnecting && c.surfaces[0].xdg.maximized);
    assert(wl_client_flush(c));
    peer.rx_len = 0;
    assert(wl_client_recv(peer) == 1);
    WlMsgHeader h{};
    assert(wl_parse_header(peer.rx_buf, peer.rx_len, h) == 1);
    assert(h.obj_id == 12U && h.opcode == XDG_TOPLEVEL_EV_CONFIGURE);
    rd.init(peer.rx_buf, h.size);
    int32_t cw = 0, ch = 0;
    const uint8_t* st_bytes = nullptr;
    uint32_t st_len = 0U;
    assert(rd.read_i32(cw) && rd.read_i32(ch) && rd.read_array(st_bytes, st_len) && rd.at_end());
    assert(cw == 1262 && ch == 687 && st_len == 8U);
    uint32_t s0 = 0, s1 = 0;
    std::memcpy(&s0, st_bytes, 4);
    std::memcpy(&s1, st_bytes + 4, 4);
    assert(s0 == XDG_TOPLEVEL_STATE_MAXIMIZED && s1 == XDG_TOPLEVEL_STATE_ACTIVATED);

    /* Unset maximized -> restores 960x620 with ACTIVATED only */
    peer.rx_len = 0;
    rd.init(nullptr, 8U);
    wl_xdg_toplevel_handle_request(0, *wl_find_obj(c, 12U), XDG_TOPLEVEL_UNSET_MAXIMIZED, rd, compose);
    assert(!c.disconnecting && !c.surfaces[0].xdg.maximized);
    assert(wl_client_flush(c));
    assert(wl_client_recv(peer) == 1);
    assert(wl_parse_header(peer.rx_buf, peer.rx_len, h) == 1 && h.obj_id == 12U);
    rd.init(peer.rx_buf, h.size);
    assert(rd.read_i32(cw) && rd.read_i32(ch) && rd.read_array(st_bytes, st_len) && rd.at_end());
    assert(cw == 960 && ch == 620 && st_len == 4U);

    // The compositor's title-bar button must also drive both configure events.
    constexpr int main_wid = ui::CompositorState::kNativeWinCount;
    ui::g_ui.ext_owner[0] = 2;
    c.surfaces[0].wid = main_wid;
    for (bool maximize : {true, false}) {
        peer.rx_len = 0;
        wl_toggle_maximize(main_wid);
        assert(!c.disconnecting && c.surfaces[0].xdg.maximized == maximize);
        assert(wl_client_recv(peer) == 1);
        assert(wl_parse_header(peer.rx_buf, peer.rx_len, h) == 1 && h.obj_id == 12U);
        rd.init(peer.rx_buf, h.size);
        assert(rd.read_i32(cw) && rd.read_i32(ch));
        assert(cw == (maximize ? 1262 : 960) && ch == (maximize ? 687 : 620));
    }
    c.surfaces[0].xdg.mapped = true;
    ui::g_ui.wins[main_wid] = ui::FloatingWindow{main_wid, 100, 50, 962, 655, true, false, 0, "FF", 0};
    ui::g_ui.z_order[ui::CompositorState::kWinCount - 1] = main_wid;

    /* Create positioner (20), configure it, create popup surface (21) -> xdg_surface (22) -> xdg_popup (23) */
    uint32_t req_pos[] = {0, 0, 20};
    rd.init(reinterpret_cast<uint8_t*>(req_pos), sizeof(req_pos));
    wl_xdg_base_handle_request(0, *wl_find_obj(c, 3U), XDG_WM_BASE_CREATE_POS, rd);
    const WlObject pos_obj = *wl_find_obj(c, 20U);

    uint32_t pos_sz[] = {0, 0, 240, 160};
    rd.init(reinterpret_cast<uint8_t*>(pos_sz), sizeof(pos_sz));
    wl_xdg_positioner_handle_request(0, pos_obj, XDG_POSITIONER_SET_SIZE, rd);
    uint32_t pos_anc[] = {0, 0, 10, 20, 40, 30};
    rd.init(reinterpret_cast<uint8_t*>(pos_anc), sizeof(pos_anc));
    wl_xdg_positioner_handle_request(0, pos_obj, XDG_POSITIONER_SET_ANCHOR_RECT, rd);
    uint32_t edge[] = {0, 0, 6}; // bottom_left anchor, bottom_right gravity
    rd.init(reinterpret_cast<uint8_t*>(edge), sizeof(edge));
    wl_xdg_positioner_handle_request(0, pos_obj, XDG_POSITIONER_SET_ANCHOR, rd);
    edge[2] = 8;
    rd.init(reinterpret_cast<uint8_t*>(edge), sizeof(edge));
    wl_xdg_positioner_handle_request(0, pos_obj, XDG_POSITIONER_SET_GRAVITY, rd);
    uint32_t pos_off[] = {0, 0, 5, 4};
    rd.init(reinterpret_cast<uint8_t*>(pos_off), sizeof(pos_off));
    wl_xdg_positioner_handle_request(0, pos_obj, XDG_POSITIONER_SET_OFFSET, rd);
    assert(!c.disconnecting);

    uint32_t req_psurf[] = {0, 0, 21};
    rd.init(reinterpret_cast<uint8_t*>(req_psurf), sizeof(req_psurf));
    wl_compositor_handle_request(0, *wl_find_obj(c, 2U), WL_COMPOSITOR_CREATE_SURFACE, rd);
    uint32_t req_pxs[] = {0, 0, 22, 21};
    rd.init(reinterpret_cast<uint8_t*>(req_pxs), sizeof(req_pxs));
    wl_xdg_base_handle_request(0, *wl_find_obj(c, 3U), XDG_WM_BASE_GET_XDG_SURFACE, rd);

    peer.rx_len = 0;
    uint32_t req_pop[] = {0, 0, 23, 11, 20};
    rd.init(reinterpret_cast<uint8_t*>(req_pop), sizeof(req_pop));
    wl_xdg_surface_handle_request(0, *wl_find_obj(c, 22U), XDG_SURFACE_GET_POPUP, rd);
    assert(!c.disconnecting && wl_find_obj(c, 23U) != nullptr);
    assert(wl_client_flush(c));
    assert(wl_client_recv(peer) == 1);
    assert(wl_parse_header(peer.rx_buf, peer.rx_len, h) == 1);
    assert(h.obj_id == 23U && h.opcode == XDG_POPUP_EV_CONFIGURE);
    rd.init(peer.rx_buf, h.size);
    int32_t px = 0, py = 0, pw = 0, ph = 0;
    assert(rd.read_i32(px) && rd.read_i32(py) && rd.read_i32(pw) && rd.read_i32(ph) && rd.at_end());
    assert(px == 15 && py == 54 && pw == 240 && ph == 160);

    /* Popup grab + reposition + destroy cleanly */
    c.button_serial = wl_next_serial();
    uint32_t grab_req[] = {0, 0, 4, c.button_serial};
    rd.init(reinterpret_cast<uint8_t*>(grab_req), sizeof(grab_req));
    wl_xdg_popup_handle_request(0, *wl_find_obj(c, 23U), XDG_POPUP_GRAB, rd);
    assert(c.grab_count == 1);
    uint32_t rep_req[] = {0, 0, 20, 77};
    rd.init(reinterpret_cast<uint8_t*>(rep_req), sizeof(rep_req));
    wl_xdg_popup_handle_request(0, *wl_find_obj(c, 23U), XDG_POPUP_REPOSITION, rd);
    rd.init(nullptr, 8U);
    wl_xdg_popup_handle_request(0, *wl_find_obj(c, 23U), XDG_POPUP_DESTROY, rd);
    rd.init(nullptr, 8U);
    wl_xdg_positioner_handle_request(0, pos_obj, XDG_POSITIONER_DESTROY, rd);
    assert(!c.disconnecting && wl_find_obj(c, 23U) == nullptr && wl_find_obj(c, 20U) == nullptr);
    assert(wl_client_flush(c));
    while (wl_client_recv(peer) == 1) peer.rx_len = 0;

    /* Pointer vertical scroll wheel sequence: enter -> axis_source -> axis_discrete -> axis -> frame */
    c.pointer_id = 30U;
    c.pointer_ver = 5U;
    assert(wl_add_obj(c, 30, WlObjKind::Pointer, 5, -1));
    assert(wl_add_obj(c, 31, WlObjKind::Pointer, 3, -1));
    const int wid = ui::CompositorState::kNativeWinCount;
    ui::g_ui.ext_owner[0] = 2U;
    ui::g_ui.wins[wid] = ui::FloatingWindow{wid, 100, 50, 962, 655, true, false, 0, "FF", 0};
    c.surfaces[0].wid = wid;
    uint32_t pixel = 0;
    c.surfaces[0].pixels = &pixel;
    c.surfaces[0].width = 960;
    c.surfaces[0].height = 620;
    peer.rx_len = 0;
    wl_server_send_wheel(wid, 300, 250, 2);
    assert(wl_client_recv(peer) == 1);

    uint32_t off = 0U;
    int seen_source = 0, seen_discrete = 0, seen_axis = 0, seen_frame = 0;
    int legacy_axis = 0;
    while (off < peer.rx_len) {
        assert(wl_parse_header(peer.rx_buf + off, peer.rx_len - off, h) == 1);
        rd.init(peer.rx_buf + off, h.size);
        if (h.obj_id == 31U) {
            assert(h.opcode < WL_POINTER_EV_FRAME);
            if (h.opcode == WL_POINTER_EV_AXIS) ++legacy_axis;
        } else if (h.obj_id == 30U && h.opcode == WL_POINTER_EV_AXIS_SOURCE) {
            uint32_t src = 99U;
            assert(rd.read_u32(src) && src == WL_POINTER_AXIS_SOURCE_WHEEL);
            seen_source++;
        } else if (h.obj_id == 30U && h.opcode == WL_POINTER_EV_AXIS_DISCRETE) {
            uint32_t ax = 99U;
            int32_t disc = 0;
            assert(rd.read_u32(ax) && rd.read_i32(disc) && ax == WL_POINTER_AXIS_VERTICAL && disc == 2);
            seen_discrete++;
        } else if (h.obj_id == 30U && h.opcode == WL_POINTER_EV_AXIS) {
            uint32_t tm = 0U, ax = 99U;
            int32_t val = 0;
            assert(rd.read_u32(tm) && rd.read_u32(ax) && rd.read_i32(val));
            assert(ax == WL_POINTER_AXIS_VERTICAL && val == 30 * 256);
            seen_axis++;
        } else if (h.obj_id == 30U && h.opcode == WL_POINTER_EV_FRAME) {
            seen_frame++;
        }
        off += h.size;
    }
    assert(seen_source == 1 && seen_discrete == 1 && seen_axis == 1 && seen_frame == 1);
    assert(legacy_axis == 1);

    auto& sub = c.surfaces[1];
    sub = {};
    sub.active = true;
    sub.obj_id = 40;
    sub.parent_id = c.surfaces[0].obj_id;
    sub.sub_id = 41;
    sub.layer = 1;
    sub.pixels = &pixel;
    sub.width = sub.height = 100;
    sub.sub_x = 150;
    sub.sub_y = 140;
    sub.wid = -1;
    peer.rx_len = 0;
    wl_server_send_mouse(wid, 2, 300, 250, 1);
    wl_server_send_mouse(wid, 3, 300, 250, 0);
    assert(wl_client_recv(peer) == 1);
    int phase = 0;
    for (off = 0; off < peer.rx_len; off += h.size) {
        assert(wl_parse_header(peer.rx_buf + off, peer.rx_len - off, h) == 1);
        if (h.obj_id != 30) continue;
        rd.init(peer.rx_buf + off, h.size);
        uint32_t serial, id, btn, state;
        if (h.opcode == WL_POINTER_EV_LEAVE) {
            assert(phase++ == 0 && rd.read_u32(serial) && rd.read_u32(id) && id == c.surfaces[0].obj_id);
        } else if (h.opcode == WL_POINTER_EV_ENTER) {
            int32_t x, y;
            assert(phase++ == 1 && rd.read_u32(serial) && rd.read_u32(id) && id == 40);
            assert(rd.read_i32(x) && rd.read_i32(y) && x == 49 * 256 && y == 26 * 256);
        } else if (h.opcode == WL_POINTER_EV_BUTTON) {
            assert(rd.read_u32(serial) && rd.read_u32(id) && rd.read_u32(btn) && rd.read_u32(state));
            assert(btn == WL_BTN_LEFT && phase >= 2 && state == (phase == 2 ? 1U : 0U));
            ++phase;
        }
    }
    assert(phase == 4);
    int x = 199, y = 166;
    sub.input_empty = true;
    assert(wl_sub_hit(c, 0, x, y) == 0);
    sub.input_empty = false;
    sub.sub_x = INT32_MIN;
    assert(wl_sub_hit(c, 0, x, y) == 0);
    sub.sub_x = INT32_MAX;
    assert(wl_sub_hit(c, 0, x, y) == 0);
    sub.pixels = c.surfaces[0].pixels = nullptr;

    close(sv[0]);
    close(sv[1]);
}

static void test_subsurface_roles() {
    auto& c = g_wl.clients[0];
    c = {};
    c.active = true;
    c.fd = -1;
    assert(wl_add_obj(c, 2, WlObjKind::Compositor, 4, -1));
    assert(wl_add_obj(c, 3, WlObjKind::Subcompositor, 1, -1));
    WlMsgReader rd{};
    bool compose = false;
    for (uint32_t id = 10; id <= 12; ++id) {
        uint32_t msg[] = {0, 0, id};
        rd.init(reinterpret_cast<uint8_t*>(msg), sizeof(msg));
        wl_compositor_handle_request(0, *wl_find_obj(c, 2), WL_COMPOSITOR_CREATE_SURFACE, rd);
    }
    auto bind = [&](uint32_t id, uint32_t child, uint32_t parent) {
        uint32_t msg[] = {0, 0, id, child, parent};
        rd.init(reinterpret_cast<uint8_t*>(msg), sizeof(msg));
        wl_sub_request(c, *wl_find_obj(c, 3), WL_SUBCOMP_GET_SUBSURF, rd, compose);
    };
    bind(20, 11, 10);
    bind(21, 12, 11);
    auto& child = c.surfaces[1];
    assert(child.parent_id == 10 && child.layer == 1 && wl_sub_synced(c, child));
    uint32_t pos[] = {0, 0, 26, 60};
    rd.init(reinterpret_cast<uint8_t*>(pos), sizeof(pos));
    wl_sub_request(c, *wl_find_obj(c, 20), WL_SUBSURF_POSITION, rd, compose);
    assert(!child.sub_x && !child.sub_y);
    wl_sub_apply_children(c, c.surfaces[0], compose);
    assert(child.sub_x == 26 && child.sub_y == 60);
    rd.init(nullptr, 8);
    wl_sub_request(c, *wl_find_obj(c, 21), WL_SUBSURF_DESYNC, rd, compose);
    assert(wl_sub_synced(c, c.surfaces[2]));
    wl_sub_request(c, *wl_find_obj(c, 20), WL_SUBSURF_DESYNC, rd, compose);
    assert(!wl_sub_synced(c, c.surfaces[2]));
    bind(22, 10, 12);
    assert(c.disconnecting && !wl_find_obj(c, 22));
    wl_sub_detach(c, child);
    assert(!child.sub_id && !c.surfaces[2].parent_id && wl_find_obj(c, 20)->slot == -1);
}

extern "C" void wl_v102_host_tests(void) {
    char js[4096];
    int n = firefox_build_user_js(js, sizeof(js));
    assert(n > 0 && static_cast<size_t>(n) == std::strlen(js));
    assert(std::strstr(js, "user_pref(\"dom.ipc.processPrelaunch.enabled\", false);"));
    assert(std::strstr(js, "user_pref(\"media.rdd-process.enabled\", false);"));
    assert(std::strstr(js, "user_pref(\"browser.tabs.remote.warmup.enabled\", false);"));
    assert(std::strstr(js, "user_pref(\"browser.ml.chat.enabled\", false);"));
    assert(std::strstr(js, "user_pref(\"browser.cache.disk.enable\", false);"));
    assert(std::strstr(js, "user_pref(\"browser.cache.memory.capacity\", 65536);"));
    assert(std::strstr(js, "user_pref(\"network.dns.disableIPv6\", true);"));
    assert(std::strstr(js, "user_pref(\"network.http.http2.enabled\", true);"));
    assert(std::strstr(js, "user_pref(\"media.ffmpeg.enabled\", true);"));
    assert(std::strstr(js, "user_pref(\"media.ffmpeg.vaapi.enabled\", false);"));
    assert(std::strstr(js, "user_pref(\"media.mediasource.enabled\", true);"));
    assert(std::strstr(js, "user_pref(\"media.mediasource.mp4.enabled\", true);"));
    assert(std::strstr(js, "user_pref(\"media.allow-audio-non-utility\", true);"));
    assert(std::strstr(js, "user_pref(\"javascript.options.wasm\", true);"));
    assert(std::strstr(js, "user_pref(\"javascript.options.blinterp\", true);"));
    assert(std::strstr(js, "user_pref(\"javascript.options.baselinejit\", true);"));
    assert(std::strstr(js, "user_pref(\"javascript.options.ion\", false);"));
    assert(std::strstr(js, "user_pref(\"javascript.options.content_process_write_protect_code\", true);"));
    assert(firefox_build_user_js(js, n) == -1);
    test_browser_geometry_and_shm_cap();
    test_positioner_popup_maximize_and_wheel();
    test_subsurface_roles();
}
