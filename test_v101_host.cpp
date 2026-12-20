// Exercise the production x86_64 Linux ABI on a local socket pair.
#include "cpp_userland/wayland/wl_server.hpp"
#include "cpp_userland/wayland/wl_keymap.hpp"
#include <cassert>
#include <initializer_list>

namespace fipsos::ui { CompositorState g_ui{}; }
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
