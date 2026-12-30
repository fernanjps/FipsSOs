// Exercise the production x86_64 Linux ABI on a local socket pair.
#include "cpp_userland/wayland/wl_server.hpp"
#include "cpp_userland/wayland/wl_keymap.hpp"
#include "cpp_userland/ui_wm.hpp"
#include <cassert>
#include <initializer_list>

#include <cstring>
#include <sys/socket.h>
#include <unistd.h>

namespace fipsos::ui {
CompositorState g_ui{};
int launches;
void quick_carousel_close() noexcept {}
void pty_term_shutdown() noexcept {}
void open_window_instant(int wid) noexcept { assert(wid == 4); focus_window(wid); }
int64_t spawn_firefox() noexcept { ++launches; return getpid(); }
void ipc_server_send_focus(int wid, bool on) noexcept { wl::wl_server_send_focus(wid, on); }
void ipc_server_request_close(int, bool) noexcept { assert(false); }
}
namespace ui = fipsos::ui;
using namespace fipsos::wl;

extern "C" const char* wl_host_keymap() { return kFipsosXkbKeymap; }

extern "C" void wl_host_stream(int server, int peer, int fd1, int fd2) {
    WlClient& c = g_wl.clients[0];
    c.active = true;
    c.fd = server;
    for (auto& pool : c.pools) pool.fd = -1;
    WlClient& other = g_wl.clients[1];
    other.active = true;
    other.fd = peer;
    // Fill the nonblocking queue before sending an ordinary event and two FDs.
    char fill[4096]{};
    int64_t total = 0;
    for (;;) {
        auto n = fipsos::sys_write(server, fill, sizeof(fill));
        if (n == -11) break;
        assert(n > 0);
        total += n;
    }
    assert(wl_add_obj(c, 42, WlObjKind::Callback, 1, -1));
    assert(!wl_add_obj(c, 42, WlObjKind::Buffer, 1, -1));
    wl_remove_obj(c, 42, true);
    wl_remove_obj(c, 42, true);
    assert(c.tx_len == 12 && wl_add_obj(c, 42, WlObjKind::Buffer, 1, -1));
    WlMsgBuilder b{};
    b.begin(3, WL_KEYBOARD_EV_KEYMAP);
    b.put_u32(1);
    b.put_u32(4096);
    assert(wl_client_queue_msg(c, b, fd1) && wl_client_queue_msg(c, b, fd2));
    assert(wl_client_flush(c) && c.tx_len == 44 && c.tx_fd_cnt == 2);
    while (total) {
        auto n = fipsos::sys_read(peer, fill, sizeof(fill));
        assert(n > 0 && n <= total);
        total -= n;
    }
    assert(wl_client_flush(c) && !c.tx_len && !c.tx_fd_cnt);
    assert(wl_sys_fcntl(fd1, 1, 0) == -9 && wl_sys_fcntl(fd2, 1, 0) == -9);
    while (other.rx_len < 44) assert(wl_client_recv(other) == 1);
    assert(other.rx_fd_cnt == 2);
    WlMsgHeader h{};
    assert(wl_parse_header(other.rx_buf, other.rx_len, h) == 1);
    assert(h.obj_id == 1 && h.opcode == WL_DISPLAY_EV_DELETE_ID && h.size == 12);
    assert(other.rx_buf[8] == 42);
    for (int i = 0; i < 2; ++i) {
        int fd = wl_client_pop_fd(other);
        StatBuf st{};
        assert(fd >= 0 && wl_sys_fstat(fd, &st) == 0 && st.st_size() == 4096 * (i + 1));
        fipsos::sys_close(fd);
    }

    // Split an actual stream header and coalesce two complete requests in the second chunk.
    uint32_t msgs[] = {1, 12U << 16, 7, 1, 12U << 16, 8};
    assert(fipsos::sys_write(peer, reinterpret_cast<const char*>(msgs), 5) == 5 && wl_client_recv(c) == 1);
    assert(wl_parse_header(c.rx_buf, c.rx_len, h) == 0);
    assert(fipsos::sys_write(peer, reinterpret_cast<const char*>(msgs) + 5, 19) == 19);
    assert(wl_client_recv(c) == 1 && c.rx_len == sizeof(msgs));
    assert(wl_parse_header(c.rx_buf, c.rx_len, h) == 1 && h.size == 12);
    assert(wl_parse_header(c.rx_buf + 12, 12, h) == 1 && h.size == 12);
}

extern "C" void wl_host_input() {
    using namespace fipsos::ui;
    auto& c = g_wl.clients[0];
    auto& peer = g_wl.clients[1];
    auto& s = c.surfaces[0];
    const int wid = CompositorState::kNativeWinCount;
    g_ui.z_order[CompositorState::kWinCount - 1] = wid;
    g_ui.ext_owner[0] = 2;
    g_ui.wins[wid].open = s.active = true;
    g_ui.wins[wid].w = g_ui.wins[wid].h = 100;
    s.wid = wid;
    s.obj_id = 17;
    uint32_t pixels[98 * 65]{};
    s.width = 98;
    s.height = 65;
    s.pixels = pixels;
    for (int i = 0; i < 64; ++i) {
        WlMsgReader rd{};
        uint32_t req[] = {0, 0, 13};
        rd.init(reinterpret_cast<uint8_t*>(req), sizeof(req));
        wl_seat_handle_request(0, {4, WlObjKind::Seat, 5, -1, 0}, WL_SEAT_GET_KEYBOARD, rd);
        assert(!c.disconnecting && c.tx_fd_cnt == 1);
        const int fd = c.tx_fds[0];
        assert(wl_sys_fcntl(fd, 1034, 0) == 15); // F_GET_SEALS
        rd.init(nullptr, 8);
        wl_keyboard_handle_request(0, *wl_find_obj(c, 13), WL_KEYBOARD_RELEASE, rd);
        assert(!wl_find_obj(c, 13) && wl_client_flush(c));
        assert(wl_sys_fcntl(fd, 1, 0) == -9);
        peer.rx_len = 0;
        while (peer.rx_len < 120) assert(wl_client_recv(peer) == 1);
        assert(peer.rx_fd_cnt == 1);
        const int keymap = wl_client_pop_fd(peer);
        StatBuf st{};
        assert(wl_sys_fstat(keymap, &st) == 0 && st.st_size() == kFipsosXkbKeymapSize);
        fipsos::sys_close(keymap);
        WlMsgHeader h{};
        assert(wl_parse_header(peer.rx_buf + 60, peer.rx_len - 60, h) == 1);
        assert(h.obj_id == 13 && h.opcode == WL_KEYBOARD_EV_ENTER && h.size == 20);
        rd.init(peer.rx_buf + 60, h.size);
        uint32_t serial, surface, len;
        const uint8_t* keys;
        assert(rd.read_u32(serial) && serial && rd.read_u32(surface) && surface == 17);
        assert(rd.read_array(keys, len) && !len && rd.at_end());
    }
    c.pointer_id = 14;
    c.pointer_ver = 5;
    peer.rx_len = 0;
    wl_server_send_mouse(wid, 1, 8, 43, 0);
    while (peer.rx_len < 52) assert(wl_client_recv(peer) == 1);
    WlMsgReader rd{};
    rd.init(peer.rx_buf, 24);
    uint32_t serial, surface;
    int32_t x, y;
    assert(rd.read_u32(serial) && rd.read_u32(surface) && surface == 17);
    assert(rd.read_i32(x) && rd.read_i32(y) && rd.at_end() && x == 7 * 256 && y == 9 * 256);
    s.pixels = nullptr;
    s.width = s.height = 0;
    s.active = false;
    g_ui.ext_owner[0] = 0;
}

extern "C" void wl_host_destroy_attached(int fd) {
    WlClient& c = g_wl.clients[0];
    WlMsgReader rd{};
    uint32_t words[] = {0, 0, 11, 4096, 1, 1, 4, WL_SHM_FORMAT_XRGB8888};
    rd.init(reinterpret_cast<uint8_t*>(words), 16);
    c.rx_fds[c.rx_fd_cnt++] = fd;
    wl_shm_handle_request(0, {2, WlObjKind::Shm, 1, -1, 0}, WL_SHM_CREATE_POOL, rd);
    WlObject pool = *wl_find_obj(c, 11);
    words[2] = 12;
    words[3] = 0;
    rd.init(reinterpret_cast<uint8_t*>(words), sizeof(words));
    wl_shm_pool_handle_request(0, pool, WL_SHM_POOL_CREATE_BUFFER, rd);
    WlObject buffer = *wl_find_obj(c, 12);
    auto& s = c.surfaces[0];
    s.active = s.pending_release = true;
    s.cur_buf_idx = buffer.slot;
    assert(wl_shm_snapshot(c, s, c.buffers[buffer.slot]));
    rd.init(nullptr, 8);
    wl_shm_pool_handle_request(0, pool, WL_SHM_POOL_DESTROY, rd);
    assert(!wl_find_obj(c, 11) && c.pools[0].active && c.pools[0].fd == -1);
    wl_buffer_handle_request(0, buffer, WL_BUFFER_DESTROY, rd);
    assert(!wl_find_obj(c, 12) && !c.pools[0].active && !c.pools[0].map_addr);
    assert(s.cur_buf_idx == -1 && !s.pending_release && s.pixels[0] == 0xff123456U);
    wl_shm_drop_snapshot(s);
    s.active = false;
    assert(wl_client_flush(c));
    uint32_t events[6]{};
    assert(fipsos::sys_read(g_wl.clients[1].fd, events, sizeof(events)) == sizeof(events));
    assert(events[0] == 1 && events[2] == 11 && events[3] == 1 && events[5] == 12);
    assert((events[1] & 65535) == WL_DISPLAY_EV_DELETE_ID && events[1] == events[4]);
}

extern "C" void wl_host_resize(int fd) {
    WlClient& c = g_wl.clients[0];
    WlMsgReader rd{};
    uint32_t words[] = {0, 0, 11, 4096};
    rd.init(reinterpret_cast<uint8_t*>(words), sizeof(words));
    c.rx_fds[c.rx_fd_cnt++] = fd;
    wl_shm_handle_request(0, {2, WlObjKind::Shm, 1, -1, 0}, WL_SHM_CREATE_POOL, rd);
    assert(!c.disconnecting && !c.rx_fd_cnt && c.pools[0].active);
    WlObject pool = *wl_find_obj(c, 11);
    for (int size : {8192, 4096}) {
        words[2] = size;
        rd.init(reinterpret_cast<uint8_t*>(words), 12);
        wl_shm_pool_handle_request(0, pool, WL_SHM_POOL_RESIZE, rd);
        assert(c.pools[0].size == 8192 && c.disconnecting == (size == 4096));
    }
    uint32_t err[4]{};
    assert(fipsos::sys_read(g_wl.clients[1].fd, err, sizeof(err)) == sizeof(err));
    assert(err[0] == 1 && (err[1] & 65535) == WL_DISPLAY_EV_ERROR && err[2] == 11);
    assert(err[3] == WL_SHM_ERR_INVALID_STRIDE);
    wl_shm_release_all(c);
    assert(!c.pools[0].active && !c.pools[0].map_addr && wl_sys_fcntl(fd, 1, 0) == -9);
}

namespace {
void check_placement() {
    WlXdgPosState pos{};
    pos.width = 100;
    pos.height = 60;
    pos.anchor_x = 70;
    pos.anchor_y = 50;
    pos.anchor_w = 20;
    pos.anchor_h = 10;
    pos.off_x = 4;
    pos.off_y = -3;
    auto expect = [&](int px, int py, int ex, int ey, int ew = 100, int eh = 60) {
        int x, y, w, h;
        wl_compute_popup_rect(pos, x, y, w, h, px, py, 640, 440);
        assert(x == ex && y == ey && w == ew && h == eh);
    };
    expect(100, 80, 34, 22);
    pos.anchor = 6;
    pos.gravity = 8;
    expect(100, 80, 74, 57);
    pos.constraint_adj = 12;
    pos.anchor = 8;
    expect(500, 360, -26, -13);
    pos.anchor = pos.gravity = 5;
    expect(0, 0, 94, 57);
    pos.constraint_adj = 3;
    expect(0, 0, 0, 0);
    pos.anchor = pos.gravity = 8;
    expect(500, 360, 40, 20);
    pos.constraint_adj = 48;
    expect(500, 360, 94, 57, 46, 23);
    pos.anchor = pos.gravity = 5;
    expect(0, 0, 0, 0, 74, 47);
    pos.anchor_x = pos.off_x = INT32_MIN;
    pos.anchor_y = pos.off_y = pos.width = pos.height = INT32_MAX;
    pos.constraint_adj = 63;
    expect(100, 80, -100, -80, 640, 440);
}

constexpr int wid = ui::CompositorState::kNativeWinCount;
auto& client = g_wl.clients[0];
auto& peer = g_wl.clients[1];

void request(uint32_t id, uint16_t op, std::initializer_list<uint32_t> args = {}) {
    uint32_t data[10]{};
    unsigned count = 2;
    for (auto v : args) data[count++] = v;
    WlMsgReader rd{};
    rd.init(reinterpret_cast<uint8_t*>(data), count * 4);
    const auto* found = wl_find_obj(client, id);
    assert(found);
    const auto obj = *found;
    bool redraw = false;
    switch (obj.kind) {
    case WlObjKind::Compositor: wl_compositor_handle_request(0, obj, op, rd); break;
    case WlObjKind::Surface: wl_surface_handle_request(0, obj, op, rd, redraw); break;
    case WlObjKind::XdgWmBase: wl_xdg_base_handle_request(0, obj, op, rd); break;
    case WlObjKind::XdgSurface: wl_xdg_surface_handle_request(0, obj, op, rd); break;
    case WlObjKind::XdgToplevel: wl_xdg_toplevel_handle_request(0, obj, op, rd, redraw); break;
    case WlObjKind::XdgPositioner: wl_xdg_positioner_handle_request(0, obj, op, rd); break;
    case WlObjKind::XdgPopup: wl_xdg_popup_handle_request(0, obj, op, rd); break;
    default: assert(false);
    }
    assert(!client.disconnecting && rd.at_end());
}

void drain() {
    assert(wl_client_flush(client));
    peer.rx_len = 0;
    while (wl_client_recv(peer) == 1) {}
}

unsigned event(uint32_t id, uint16_t op, unsigned offset = 0) {
    while (offset < peer.rx_len) {
        WlMsgHeader header{};
        assert(wl_parse_header(peer.rx_buf + offset, peer.rx_len - offset, header) == 1);
        if (header.obj_id == id && header.opcode == op) return offset;
        offset += header.size;
    }
    assert(false);
    return 0;
}

uint32_t word(unsigned offset) {
    uint32_t v;
    assert(offset + 4 <= peer.rx_len);
    std::memcpy(&v, peer.rx_buf + offset, 4);
    return v;
}

void position(uint32_t x, uint32_t y) {
    request(3, XDG_WM_BASE_CREATE_POS, {8});
    request(8, XDG_POSITIONER_SET_SIZE, {100, 60});
    request(8, XDG_POSITIONER_SET_ANCHOR_RECT, {x, y, 1, 1});
    request(8, XDG_POSITIONER_SET_ANCHOR, {5});
    request(8, XDG_POSITIONER_SET_GRAVITY, {8});
    request(8, XDG_POSITIONER_SET_CONSTRAINT_ADJ, {15});
    request(8, XDG_POSITIONER_SET_REACTIVE);
}

void open_menu(uint32_t id, uint32_t parent, uint32_t serial) {
    const bool child = parent != 11;
    position(child ? 60 : 140, child ? 20 : 100);
    request(2, WL_COMPOSITOR_CREATE_SURFACE, {id});
    request(3, XDG_WM_BASE_GET_XDG_SURFACE, {id + 1, id});
    request(id + 1, XDG_SURFACE_GET_POPUP, {id + 2, parent, 8});
    request(8, XDG_POSITIONER_DESTROY);
    request(id + 2, XDG_POPUP_GRAB, {4, serial});
    request(id, WL_SURFACE_COMMIT);
    drain();
    const unsigned cfg = event(id + 2, XDG_POPUP_EV_CONFIGURE);
    assert(word(cfg + 8) == (child ? 60U : 140U) && word(cfg + 12) == (child ? 20U : 100U));
    assert(event(id + 1, XDG_SURFACE_EV_CONFIGURE) == cfg + 24);
    request(id + 1, XDG_SURFACE_ACK_CONFIGURE, {word(cfg + 32)});
    request(id + 1, XDG_SURFACE_SET_GEOMETRY, {4, 5, 100, 60});
    request(id, WL_SURFACE_ATTACH, {7, 0, 0});
    request(id, WL_SURFACE_COMMIT);
}

void place_main_window() {
    ui::g_ui.wins[wid].x = 99;
    ui::g_ui.wins[wid].y = 46;
}

void destroy_role(uint32_t id, uint16_t op = XDG_POPUP_DESTROY) {
    request(id + 2, op);
    request(id + 1, XDG_SURFACE_DESTROY);
    request(id, WL_SURFACE_DESTROY);
}

void map_window(uint32_t id) {
    request(2, WL_COMPOSITOR_CREATE_SURFACE, {id});
    request(3, XDG_WM_BASE_GET_XDG_SURFACE, {id + 1, id});
    request(id + 1, XDG_SURFACE_GET_TOPLEVEL, {id + 2});
    if (id != 10) request(id + 2, XDG_TOPLEVEL_SET_PARENT, {12});
    const auto& s = client.surfaces[wl_find_obj(client, id)->slot];
    request(id + 1, XDG_SURFACE_ACK_CONFIGURE, {s.xdg.last_configure_serial});
    request(id, WL_SURFACE_ATTACH, {7, 0, 0});
    request(id, WL_SURFACE_COMMIT);
    if (id == 10) place_main_window();
}

void nested_menus() {
    wl_server_send_mouse(wid, 4, 150, 140, 0);
    wl_server_send_mouse(wid, 5, 150, 140, 0);
    drain();
    const uint32_t serial = word(event(5, WL_POINTER_EV_BUTTON) + 8);
    open_menu(20, 11, serial);
    assert(client.kbd_focus_surf == 20 && client.grab_count == 1);
    open_menu(30, 21, serial);
    assert(client.kbd_focus_surf == 30 && client.grab_count == 2);
    assert(client.surfaces[1].popup.bounds.x == 240 && client.surfaces[2].popup.bounds.x == 300);
    drain();
}

#include "test_v109_shortcuts.hpp"

void verify_dismissal(bool escape = false) {
    drain();
    if (escape) {
        const auto key = event(6, WL_KEYBOARD_EV_KEY);
        assert(word(key + 16) == 1 && word(key + 20) == 1);
        assert(key < event(32, XDG_POPUP_EV_POPUP_DONE));
    }
    assert(event(32, XDG_POPUP_EV_POPUP_DONE) < event(22, XDG_POPUP_EV_POPUP_DONE));
    assert(!client.grab_count && !client.popup_count && client.kbd_focus_surf == 10);
    assert(client.ptr_focus_surf == 10 && g_wl.ptr_surf == 0);
    assert(!client.surfaces[1].pixels && !client.surfaces[2].pixels);
    destroy_role(30);
    destroy_role(20);
    drain();
}

void check_menu_switches() {
    nested_menus();
    wl_server_update_pointer_hover(330, 212);
    const auto stale = client.grab_serial;
    wl_server_send_key(wid, 'a');
    const auto fresh = client.key_serial;
    open_menu(40, 21, stale);
    assert(event(42, XDG_POPUP_EV_POPUP_DONE) < peer.rx_len && client.grab_count == 2);
    assert(client.kbd_focus_surf == 30 && client.ptr_focus_surf == 30 && client.grab_stack[1] == 2);
    destroy_role(40);
    open_menu(40, 21, fresh);
    assert(event(32, XDG_POPUP_EV_POPUP_DONE) < peer.rx_len && client.kbd_focus_surf == 40);
    assert(client.grab_count == 2 && client.grab_stack[0] == 1 && client.grab_stack[1] == 3);
    assert(!client.ptr_focus_surf && g_wl.ptr_surf == -1);
    destroy_role(30);
    open_menu(30, 11, fresh); // Toolbar switches the whole branch, reusing the old child slot.
    assert(event(42, XDG_POPUP_EV_POPUP_DONE) < event(22, XDG_POPUP_EV_POPUP_DONE));
    destroy_role(40);
    destroy_role(20);
    assert(client.grab_count == 1 && client.grab_stack[0] == 2 && client.kbd_focus_surf == 30);
    position(0, 0);
    for (unsigned i = 1; i <= 32; ++i) {
        request(8, XDG_POSITIONER_SET_OFFSET, {i, 10});
        request(32, XDG_POPUP_REPOSITION, {8, i});
    }
    request(8, XDG_POSITIONER_DESTROY);
    drain();
    auto& s = client.surfaces[2];
    assert(s.popup.reposition_pending && s.popup.bounds.x == 240);
    request(31, XDG_SURFACE_ACK_CONFIGURE, {s.xdg.last_configure_serial});
    drain();
    const auto last = event(32, XDG_POPUP_EV_REPOSITIONED);
    assert(word(last + 8) == 32 && event(32, XDG_POPUP_EV_CONFIGURE) == last + 12);
    request(31, XDG_SURFACE_ACK_CONFIGURE, {word(event(31, XDG_SURFACE_EV_CONFIGURE) + 8)});
    request(30, WL_SURFACE_COMMIT);
    assert(!s.popup.count && s.popup.bounds.x == 132 && s.popup.bounds.y == 90);
    destroy_role(30);
    open_menu(20, 11, fresh);
    assert(event(22, XDG_POPUP_EV_POPUP_DONE) < peer.rx_len && !client.grab_count);
    destroy_role(20);
}
} // namespace

extern "C" void wl_host_popups() {
    check_placement();
    auto& ui_state = ui::g_ui;
    std::memset(&g_wl, 0, sizeof(g_wl));
    g_wl.ptr_client = g_wl.ptr_surf = -1;
    int pair[2];
    assert(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair));
    client.active = peer.active = true;
    client.fd = pair[0];
    peer.fd = pair[1];
    for (auto& pool : client.pools) pool.fd = -1;
    ui_state.screen_w = 640;
    ui_state.screen_h = 480;
    ui_state.taskbar_y = 440;
    for (int i = 0; i < ui::CompositorState::kWinCount; ++i) ui_state.z_order[i] = i;
    ui_state.dragging_win = ui_state.resizing_win = -1;
    ui_state.mouse_x = 150;
    ui_state.mouse_y = 140;
    assert(wl_add_obj(client, 2, WlObjKind::Compositor, 4, -1));
    assert(wl_add_obj(client, 3, WlObjKind::XdgWmBase, 3, -1));
    assert(wl_add_obj(client, 4, WlObjKind::Seat, 5, -1));
    assert(wl_add_obj(client, 5, WlObjKind::Pointer, 5, -1));
    assert(wl_add_obj(client, 6, WlObjKind::Keyboard, 5, -1));
    assert(wl_add_obj(client, 7, WlObjKind::Buffer, 1, 0));
    client.pointer_id = 5;
    client.pointer_ver = 5;
    client.keyboard_id = 6;
    constexpr int bytes = 192 * 140 * 4;
    const auto addr = wl_sys_mmap(nullptr, bytes, WL_PROT_READ | fipsos::PROT_WRITE,
                                  fipsos::MAP_PRIVATE | fipsos::MAP_ANONYMOUS, -1, 0);
    assert(addr > 0);
    client.pools[0] = {true, false, -1, reinterpret_cast<uint8_t*>(addr), bytes, 1};
    client.buffers[0] = {true, 7, 0, 0, 192, 140, 768, WL_SHM_FORMAT_XRGB8888};
    map_window(10);
    drain();
    check_shortcuts();

    // Reserve a lower slot, then reuse it for the child. Force the dirty clip
    // entirely outside the toplevel, with a four-pixel overlap at the menu edge.
    request(2, WL_COMPOSITOR_CREATE_SURFACE, {42});
    wl_server_send_mouse(wid, 4, 150, 140, 0);
    const auto serial = client.button_serial;
    open_menu(20, 11, serial);
    request(42, WL_SURFACE_DESTROY);
    open_menu(30, 21, serial);
    const int parent = client.popup_order[0], child = client.popup_order[1];
    assert(parent > child);
    static uint32_t fb[640 * 480]{};
    ui_state.fb_pitch = 640 * 4;
    ui_state.backbuf = fb;
    ui_state.clip = {296, 200, 12, 1};
    auto* row = fb + 200 * 640;
    for (unsigned i = 0; i < 192 * 140; ++i) {
        client.surfaces[parent].pixels[i] = 0xff224466;
        client.surfaces[child].pixels[i] = 0xff337755;
    }
    wl_popup_draw(wid);
    assert(!row[295] && row[296] == 0x224466 && row[299] == 0x224466);
    assert(row[300] == 0x337755 && row[307] == 0x337755 && !row[308]);
    destroy_role(30);
    assert(client.grab_count == 1 && client.kbd_focus_surf == 20);
    wl_popup_draw(wid);
    assert(row[300] == 0x224466);
    destroy_role(20);
    assert(!client.grab_count && client.kbd_focus_surf == 10);

    nested_menus();
    wl_server_update_pointer_hover(250, 190);
    wl_server_update_pointer_hover(330, 212);
    wl_server_update_pointer_hover(331, 215);
    assert(wl_popup_button(2, 331, 215) && wl_popup_button(3, 331, 215));
    drain();
    const unsigned first = event(5, WL_POINTER_EV_ENTER);
    assert(word(first + 12) == 20);
    const unsigned leave = event(5, WL_POINTER_EV_LEAVE, first + 24);
    const unsigned enter = event(5, WL_POINTER_EV_ENTER, leave + 16);
    assert(word(leave + 12) == 20 && word(enter + 12) == 30);
    assert(word(enter + 16) == 34 * 256 && word(enter + 20) == 17 * 256);
    const unsigned move = event(5, WL_POINTER_EV_MOTION, enter + 24);
    assert(word(move + 12) == 35 * 256 && word(move + 16) == 20 * 256);
    const unsigned click = event(5, WL_POINTER_EV_BUTTON, move + 20);
    assert(word(click + 16) == WL_BTN_LEFT && word(click + 20) == 1);
    assert(word(event(5, WL_POINTER_EV_BUTTON, click + 24) + 20) == 0);
    assert(wl_popup_button(2, 150, 140) && wl_popup_button(3, 150, 140));
    verify_dismissal();
    assert(!wl_popup_button(2, 150, 140));
    wl_server_send_mouse(wid, 2, 150, 140, 0);
    drain();
    assert(word(event(5, WL_POINTER_EV_BUTTON) + 20) == 1);

    nested_menus();
    position(40, 12);
    request(32, XDG_POPUP_REPOSITION, {8, 77});
    request(8, XDG_POSITIONER_DESTROY);
    drain();
    const unsigned token = event(32, XDG_POPUP_EV_REPOSITIONED);
    assert(word(token + 8) == 77 && event(32, XDG_POPUP_EV_CONFIGURE) == token + 12);
    assert(event(31, XDG_SURFACE_EV_CONFIGURE) == token + 36);
    request(31, XDG_SURFACE_ACK_CONFIGURE, {word(token + 44)});
    assert(client.surfaces[2].popup.bounds.x == 300);
    request(30, WL_SURFACE_COMMIT);
    assert(client.surfaces[2].popup.bounds.x == 280 && ui_state.dirty.has_pending());
    ui_state.wins[wid].x = 440;
    wl_popup_refresh();
    drain();
    assert(static_cast<int32_t>(word(event(22, XDG_POPUP_EV_CONFIGURE) + 8)) == 41);
    ui_state.wins[wid].x = 99;
    wl_popup_refresh();
    wl_server_send_key(wid, 0x1b);
    verify_dismissal(true);

    nested_menus();
    destroy_role(20); // Out-of-order parent destruction, then immediate slot reuse.
    assert(!client.popup_count && !client.grab_count && !client.surfaces[2].pixels);
    request(2, WL_COMPOSITOR_CREATE_SURFACE, {20});
    destroy_role(30);
    request(20, WL_SURFACE_DESTROY);
    nested_menus();
    wl_server_send_focus(wid, false);
    assert(!client.grab_count && !client.kbd_focus_surf && !client.ptr_focus_surf);
    position(1, 1);
    request(2, WL_COMPOSITOR_CREATE_SURFACE, {40});
    request(3, XDG_WM_BASE_GET_XDG_SURFACE, {41, 40});
    request(41, XDG_SURFACE_GET_POPUP, {42, 31, 8});
    request(8, XDG_POSITIONER_DESTROY);
    drain();
    assert(event(42, XDG_POPUP_EV_POPUP_DONE) < peer.rx_len && !client.popup_count);
    destroy_role(40);
    destroy_role(30);
    destroy_role(20);
    wl_server_send_focus(wid, true);
    // A denied grab is inert even if the client already queued a commit.
    open_menu(20, 11, 0);
    drain();
    assert(!client.popup_count && !client.grab_count && !client.surfaces[1].pixels);
    wl_xdg_after_flip();
    destroy_role(20);
    nested_menus();
    request(10, WL_SURFACE_ATTACH, {0, 0, 0});
    request(10, WL_SURFACE_COMMIT);
    drain();
    assert(event(32, XDG_POPUP_EV_POPUP_DONE) < event(22, XDG_POPUP_EV_POPUP_DONE));
    assert(!client.grab_count && !client.popup_count && !client.kbd_focus_surf && !client.ptr_focus_surf);
    destroy_role(30);
    destroy_role(20);
    request(10, WL_SURFACE_ATTACH, {7, 0, 0});
    request(10, WL_SURFACE_COMMIT);
    place_main_window();
    check_menu_switches();
    nested_menus();
    wl_server_update_pointer_hover(330, 212);
    map_window(40); // GTK save dialog takes focus from a grabbed submenu.
    drain();
    assert(event(32, XDG_POPUP_EV_POPUP_DONE) < event(22, XDG_POPUP_EV_POPUP_DONE));
    assert(!client.grab_count && !client.ptr_focus_surf && client.kbd_focus_surf == 40);
    destroy_role(20);
    destroy_role(30);
    request(40, WL_SURFACE_ATTACH, {0, 0, 0});
    request(40, WL_SURFACE_COMMIT);
    assert(client.kbd_focus_surf == 10 && !ui_state.ext_owner[1]);
    destroy_role(40, XDG_TOPLEVEL_DESTROY);
    nested_menus();
    wl_server_update_pointer_hover(330, 212);
    destroy_role(10, XDG_TOPLEVEL_DESTROY);
    drain();
    assert(event(32, XDG_POPUP_EV_POPUP_DONE) < event(22, XDG_POPUP_EV_POPUP_DONE));
    assert(!client.grab_count && !client.popup_count && !client.kbd_focus_surf && !client.ptr_focus_surf);
    assert(g_wl.ptr_surf == -1 && client.grab_stack[0] == -1 && client.grab_stack[1] == -1);
    map_window(10);
    destroy_role(30);
    destroy_role(20);
    nested_menus();
    wl_server_update_pointer_hover(330, 212);
    assert(g_wl.ptr_surf == 2);
    close(pair[1]);
    wl_disconnect_client(0, "host EOF");
    assert(!client.active && client.fd == -1 && !client.grab_count && !client.popup_count);
    assert(!client.kbd_focus_surf && !client.ptr_focus_surf && g_wl.ptr_surf == -1);
    assert(!client.pools[0].map_addr && !ui_state.ext_owner[0]);
    for (const auto& s : client.surfaces) assert(!s.active && !s.pixels && !s.cache.pixels);
}
