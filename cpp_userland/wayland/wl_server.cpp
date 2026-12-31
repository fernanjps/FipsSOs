#include "wl_server.hpp"
#include "../ui_wm.hpp"

namespace fipsos::wl {

WlServerState g_wl;

namespace {

constexpr char kWlSockPath[] = "/run/user/0/wayland-0";

struct GlobalEntry {
    uint32_t    name;
    const char* iface;
    uint32_t    version;
    WlObjKind   kind;
};

constexpr GlobalEntry kGlobals[] = {
    {kGlobalCompositor,    "wl_compositor",          4U, WlObjKind::Compositor},
    {kGlobalShm,           "wl_shm",                 1U, WlObjKind::Shm},
    {kGlobalXdgWmBase,     "xdg_wm_base",            3U, WlObjKind::XdgWmBase},
    {kGlobalSeat,          "wl_seat",                5U, WlObjKind::Seat},
    {kGlobalOutput,        "wl_output",              3U, WlObjKind::Output},
    {kGlobalSubcompositor, "wl_subcompositor",       1U, WlObjKind::Subcompositor},
    {kGlobalDataDevMgr,    "wl_data_device_manager", 3U, WlObjKind::DataDeviceManager},
};

void zero_mem(void* p, size_t n) noexcept {
    auto* b = reinterpret_cast<uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0U;
}

void send_output_info(WlClient& c, uint32_t out_id, uint8_t ver) noexcept {
    const int32_t sw = ui::g_ui.screen_w > 0 ? ui::g_ui.screen_w : 1024;
    const int32_t sh = ui::g_ui.screen_h > 0 ? ui::g_ui.screen_h : 768;
    WlMsgBuilder b{};
    b.begin(out_id, WL_OUTPUT_EV_GEOMETRY);
    b.put_i32(0);
    b.put_i32(0);
    b.put_i32((sw * 264) / 1000);
    b.put_i32((sh * 264) / 1000);
    b.put_i32(0);
    b.put_str("FipSOs");
    b.put_str("Compositor-FB");
    b.put_i32(0);
    (void)wl_client_queue_msg(c, b);

    b.begin(out_id, WL_OUTPUT_EV_MODE);
    b.put_u32(WL_OUTPUT_MODE_CURR_PREF);
    b.put_i32(sw);
    b.put_i32(sh);
    b.put_i32(60000);
    (void)wl_client_queue_msg(c, b);

    if (ver >= 2U) {
        b.begin(out_id, WL_OUTPUT_EV_SCALE);
        b.put_i32(1);
        (void)wl_client_queue_msg(c, b);

        b.begin(out_id, WL_OUTPUT_EV_DONE);
        (void)wl_client_queue_msg(c, b);
    }
}

void handle_display_req(int cidx, uint16_t op, WlMsgReader& rd) noexcept {
    WlClient& c = g_wl.clients[cidx];
    uint32_t new_id = 0U;
    if (!rd.read_u32(new_id) || !rd.at_end()) {
        wl_send_error(c, WL_DISPLAY_ID, WL_ERR_INVALID_METHOD, "malformed wl_display request");
        return;
    }
    if (op == WL_DISPLAY_SYNC) {
        if (new_id < 2U || new_id > kWlClientMaxObjId || wl_find_obj(c, new_id) != nullptr) {
            wl_send_error(c, WL_DISPLAY_ID, WL_ERR_INVALID_OBJECT, "invalid sync callback id");
            return;
        }
        WlMsgBuilder b{};
        b.begin(new_id, WL_CALLBACK_EV_DONE);
        b.put_u32(wl_next_serial());
        (void)wl_client_queue_msg(c, b);
        b.begin(WL_DISPLAY_ID, WL_DISPLAY_EV_DELETE_ID);
        b.put_u32(new_id);
        (void)wl_client_queue_msg(c, b);
        return;
    }
    if (op == WL_DISPLAY_GET_REGISTRY) {
        if (!wl_add_obj(c, new_id, WlObjKind::Registry, 1U, -1)) {
            wl_send_error(c, WL_DISPLAY_ID, WL_ERR_INVALID_OBJECT, "duplicate registry id");
            return;
        }
        for (const auto& g : kGlobals) {
            WlMsgBuilder b{};
            b.begin(new_id, WL_REGISTRY_EV_GLOBAL);
            b.put_u32(g.name);
            b.put_str(g.iface);
            b.put_u32(g.version);
            (void)wl_client_queue_msg(c, b);
        }
        return;
    }
    wl_send_error(c, WL_DISPLAY_ID, WL_ERR_INVALID_METHOD, "unknown wl_display opcode");
}

void handle_registry_req(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd) noexcept {
    WlClient& c = g_wl.clients[cidx];
    if (op != WL_REGISTRY_BIND) {
        wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "unknown wl_registry opcode");
        return;
    }
    uint32_t name = 0U, ver = 0U, new_id = 0U, ilen = 0U;
    const char* iface = nullptr;
    if (!rd.read_u32(name) || !rd.read_str(iface, ilen) || !rd.read_u32(ver) ||
        !rd.read_u32(new_id) || !rd.at_end()) {
        wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "malformed wl_registry.bind");
        return;
    }
    const GlobalEntry* match = nullptr;
    for (const auto& g : kGlobals) {
        if (g.name == name) { match = &g; break; }
    }
    if (match == nullptr || !ui::str_eq(iface, match->iface) || ver == 0U || ver > match->version) {
        wl_send_error(c, obj.id, WL_ERR_INVALID_OBJECT, "invalid global bind");
        return;
    }
    if (!wl_add_obj(c, new_id, match->kind, static_cast<uint8_t>(ver), -1)) {
        wl_send_error(c, WL_DISPLAY_ID, WL_ERR_INVALID_OBJECT, "duplicate bind id");
        return;
    }
    if (match->kind == WlObjKind::Shm) {
        wl_shm_send_formats(c, new_id);
    } else if (match->kind == WlObjKind::Seat) {
        wl_seat_send_announce(c, new_id, static_cast<uint8_t>(ver));
    } else if (match->kind == WlObjKind::Output) {
        c.output_id = new_id;
        send_output_info(c, new_id, static_cast<uint8_t>(ver));
    }
}

void dispatch_client_msg(int cidx, const WlMsgHeader& hdr, WlMsgReader& rd, bool& need_compose) noexcept {
    WlClient& c = g_wl.clients[cidx];
    const WlObject* found = wl_find_obj(c, hdr.obj_id);
    if (found == nullptr) {
        wl_send_error(c, WL_DISPLAY_ID, WL_ERR_INVALID_OBJECT, "unknown object id");
        return;
    }
    const WlObject obj = *found;
    switch (obj.kind) {
        case WlObjKind::Display:     handle_display_req(cidx, hdr.opcode, rd); return;
        case WlObjKind::Registry:    handle_registry_req(cidx, obj, hdr.opcode, rd); return;
        case WlObjKind::Compositor:  wl_compositor_handle_request(cidx, obj, hdr.opcode, rd); return;
        case WlObjKind::Surface:     wl_surface_handle_request(cidx, obj, hdr.opcode, rd, need_compose); return;
        case WlObjKind::Shm:         wl_shm_handle_request(cidx, obj, hdr.opcode, rd); return;
        case WlObjKind::ShmPool:     wl_shm_pool_handle_request(cidx, obj, hdr.opcode, rd); return;
        case WlObjKind::Buffer:      wl_buffer_handle_request(cidx, obj, hdr.opcode, rd); return;
        case WlObjKind::XdgWmBase:   wl_xdg_base_handle_request(cidx, obj, hdr.opcode, rd); return;
        case WlObjKind::XdgSurface:  wl_xdg_surface_handle_request(cidx, obj, hdr.opcode, rd); return;
        case WlObjKind::XdgToplevel: wl_xdg_toplevel_handle_request(cidx, obj, hdr.opcode, rd, need_compose); return;
        case WlObjKind::Seat:        wl_seat_handle_request(cidx, obj, hdr.opcode, rd); return;
        case WlObjKind::Pointer:     wl_pointer_handle_request(cidx, obj, hdr.opcode, rd); return;
        case WlObjKind::Keyboard:    wl_keyboard_handle_request(cidx, obj, hdr.opcode, rd); return;
        case WlObjKind::Region:
            if (hdr.opcode == WL_REGION_DESTROY) wl_remove_obj(c, obj.id, true);
            else if (hdr.opcode == WL_REGION_ADD || hdr.opcode == WL_REGION_SUBTRACT) {
                int32_t x, y, width, height;
                if (!rd.read_i32(x) || !rd.read_i32(y) || !rd.read_i32(width) ||
                    !rd.read_i32(height) || !rd.at_end() || width <= 0 || height <= 0) {
                    wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad region rectangle");
                } else if (hdr.opcode == WL_REGION_ADD) {
                    // A newly created (slot -1) region is empty until its first add.
                    wl_find_obj(c, obj.id)->slot = 0;
                }
            } else {
                wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "unknown wl_region opcode");
            }
            return;
        case WlObjKind::Output:
        case WlObjKind::Touch:
            if (hdr.opcode == 0U) {
                if (obj.kind == WlObjKind::Output && c.output_id == obj.id) c.output_id = 0U;
                wl_remove_obj(c, obj.id, true);
            } else {
                wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "unknown release opcode");
            }
            return;
        case WlObjKind::Subcompositor:
        case WlObjKind::Subsurface:
            wl_sub_request(c, obj, hdr.opcode, rd, need_compose);
            return;
        case WlObjKind::DataDeviceManager:
            if (hdr.opcode == WL_DDM_CREATE_SOURCE) {
                uint32_t sid = 0U;
                if (!rd.read_u32(sid) || !rd.at_end() || !wl_add_obj(c, sid, WlObjKind::DataSource, obj.version, 0)) {
                    wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad create_data_source");
                }
                return;
            }
            if (hdr.opcode == WL_DDM_GET_DEVICE) {
                uint32_t did = 0U, seat = 0U;
                if (!rd.read_u32(did) || !rd.read_u32(seat) || !rd.at_end() ||
                    !wl_is_obj(c, seat, WlObjKind::Seat) ||
                    !wl_add_obj(c, did, WlObjKind::DataDevice, obj.version, -1)) {
                    wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad get_data_device");
                } else wl_data_focus(c, did);
                return;
            }
            wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "unknown data_device_manager opcode");
            return;
        case WlObjKind::DataSource:
        case WlObjKind::DataOffer:
        case WlObjKind::DataDevice:
            wl_data_request(c, obj, hdr.opcode, rd);
            return;
        case WlObjKind::XdgPositioner:
            wl_xdg_positioner_handle_request(cidx, obj, hdr.opcode, rd);
            return;
        case WlObjKind::XdgPopup:
            wl_xdg_popup_handle_request(cidx, obj, hdr.opcode, rd);
            return;
        default:
            wl_send_error(c, obj.id, WL_ERR_INVALID_OBJECT, "unhandled object kind");
            return;
    }
}

} // namespace

uint32_t wl_next_serial() noexcept {
    g_wl.serial += 1U;
    if (g_wl.serial == 0U) g_wl.serial = 1U;
    return g_wl.serial;
}

void wl_log(const char* msg) noexcept {
    constexpr char prefix[] = "[wayland] ";
    char line[sizeof(prefix) + sizeof(ui::g_ui.fmt)]{};
    size_t end = ui::fmt_str_cap(line, sizeof(line), 0, prefix);
    end = ui::fmt_str_cap(line, sizeof(line), end, msg);
    line[end++] = '\n';
    fipsos::sys_write(fipsos::FD_STDOUT, line, end);
}

WlObject* wl_find_obj(WlClient& c, uint32_t id) noexcept {
    if (id == 0U) return nullptr;
    for (int i = 0; i < kWlMaxClientObjs; ++i) {
        if (c.objs[i].kind != WlObjKind::None && c.objs[i].id == id) return &c.objs[i];
    }
    return nullptr;
}

bool wl_add_obj(WlClient& c, uint32_t id, WlObjKind kind, uint8_t ver, int16_t slot) noexcept {
    if (kind != WlObjKind::DataOffer && (id == 0U || (kind != WlObjKind::Display && (id == 1U || id > kWlClientMaxObjId)))) return false;
    if (wl_find_obj(c, id) != nullptr) return false;
    for (int i = 0; i < kWlMaxClientObjs; ++i) {
        if (c.objs[i].kind == WlObjKind::None) {
            c.objs[i] = WlObject{id, kind, ver, slot, 0};
            return true;
        }
    }
    return false;
}

void wl_remove_obj(WlClient& c, uint32_t id, bool send_delete_id) noexcept {
    auto* obj = wl_find_obj(c, id);
    if (!obj) return;
    *obj = WlObject{};
    if (send_delete_id && c.active && !c.disconnecting) {
        WlMsgBuilder b{};
        b.begin(WL_DISPLAY_ID, WL_DISPLAY_EV_DELETE_ID);
        b.put_u32(id);
        (void)wl_client_queue_msg(c, b);
    }
}

void wl_send_error(WlClient& c, uint32_t obj_id, uint32_t code, const char* msg) noexcept {
    if (!c.active || c.disconnecting) return;
    WlMsgBuilder b{};
    b.begin(WL_DISPLAY_ID, WL_DISPLAY_EV_ERROR);
    b.put_u32(obj_id);
    b.put_u32(code);
    b.put_str(msg);
    (void)wl_client_queue_msg(c, b);
    (void)wl_client_flush(c);
    c.disconnecting = true;
}

int wl_alloc_ext_wid() noexcept {
    for (int i = 0; i < ui::CompositorState::kMaxExtWins; ++i) {
        if (ui::g_ui.ext_owner[i] == 0U) {
            ui::g_ui.ext_owner[i] = 2U;
            return ui::CompositorState::kNativeWinCount + i;
        }
    }
    return -1;
}

void wl_release_ext_wid(int wid) noexcept {
    const int idx = wid - ui::CompositorState::kNativeWinCount;
    if (idx < 0 || idx >= ui::CompositorState::kMaxExtWins) return;
    if (ui::g_ui.ext_owner[idx] != 2U) return;
    if (ui::g_ui.dragging_win == wid) ui::g_ui.dragging_win = -1;
    if (ui::g_ui.resizing_win == wid) {
        ui::g_ui.resizing_win = -1;
        ui::g_ui.resize_preview_w = 0;
        ui::g_ui.resize_preview_h = 0;
    }
    ui::g_ui.wins[wid].open = false;
    ui::g_ui.wins[wid].minimized = false;
    ui::g_ui.wins[wid].title = "";
    ui::g_ui.ext_owner[idx] = 0U;
    // Closing a background parent must leave the foreground dialog alone.
    if (!ui::g_ui.should_exit && ui::g_ui.z_order[ui::CompositorState::kWinCount - 1] == wid) {
        for (int z = ui::CompositorState::kWinCount - 1; z >= 0; --z) {
            const int cand = ui::g_ui.z_order[z];
            if (cand != wid && ui::g_ui.wins[cand].open && !ui::g_ui.wins[cand].minimized &&
                ui::g_ui.wins[cand].workspace == ui::g_ui.current_ws) {
                ui::focus_window(cand);
                break;
            }
        }
    }
}

bool wl_find_wid(int wid, int& out_cidx, int& out_sidx) noexcept {
    if (!wl_server_owns_wid(wid)) return false;
    for (int ci = 0; ci < kWlMaxClients; ++ci) {
        if (!g_wl.clients[ci].active) continue;
        for (int si = 0; si < kWlMaxClientSurfaces; ++si) {
            if (g_wl.clients[ci].surfaces[si].active && g_wl.clients[ci].surfaces[si].wid == wid) {
                out_cidx = ci;
                out_sidx = si;
                return true;
            }
        }
    }
    return false;
}

void wl_disconnect_client(int cidx, const char* reason) noexcept {
    if (cidx < 0 || cidx >= kWlMaxClients) return;
    WlClient& c = g_wl.clients[cidx];
    if (!c.active) return;

    const uint64_t pid = c.peer_pid;
    c.disconnecting = true;
    wl_data_disconnect(c);
    wl_input_on_client_teardown(cidx);
    wl_xdg_teardown_client(cidx);
    wl_shm_release_all(c);

    for (uint32_t i = 0; i < c.rx_fd_cnt; ++i) {
        if (c.rx_fds[i] >= 0) fipsos::sys_close(static_cast<uint64_t>(c.rx_fds[i]));
    }
    for (uint32_t i = 0; i < c.tx_fd_cnt; ++i) {
        if (c.tx_fds[i] >= 0) fipsos::sys_close(static_cast<uint64_t>(c.tx_fds[i]));
    }
    if (c.fd >= 0) fipsos::sys_close(static_cast<uint64_t>(c.fd));

    size_t p = ui::fmt_str_cap(ui::g_ui.fmt, sizeof(ui::g_ui.fmt), 0, "Cliente pid=");
    p = ui::fmt_u32(ui::g_ui.fmt, p, static_cast<uint32_t>(pid), sizeof(ui::g_ui.fmt));
    p = ui::fmt_str_cap(ui::g_ui.fmt, sizeof(ui::g_ui.fmt), p, " desconectado (");
    p = ui::fmt_str_cap(ui::g_ui.fmt, sizeof(ui::g_ui.fmt), p, reason);
    ui::fmt_str_cap(ui::g_ui.fmt, sizeof(ui::g_ui.fmt), p, ")");
    wl_log(ui::g_ui.fmt);

    zero_mem(&c, sizeof(c));
    c.fd = -1;
}

void wl_server_init() noexcept {
    // A paste target can close its pipe before the next compositor tick.
    const uint64_t ignore_pipe[4] = {1, 0, 0, 0};
    (void)fipsos::syscall6(13, 13, reinterpret_cast<uint64_t>(ignore_pipe), 0, 8, 0, 0);
    zero_mem(&g_wl, sizeof(g_wl));
    g_wl.listen_fd  = -1;
    g_wl.serial     = 1U;
    g_wl.ptr_client = -1;
    g_wl.ptr_surf   = -1;
    wl_data_reset();
    for (int i = 0; i < kWlMaxClients; ++i) g_wl.clients[i].fd = -1;

    (void)fipsos::sys_mkdir("/run", 0755);
    (void)fipsos::sys_mkdir("/run/user", 0755);
    (void)fipsos::sys_mkdir("/run/user/0", 0700);
    (void)wl_sys_unlink(kWlSockPath);

    const int64_t fd = wl_sys_socket(WL_AF_UNIX, WL_SOCK_STREAM | WL_SOCK_NONBLOCK | WL_SOCK_CLOEXEC, 0);
    if (fd < 0) {
        wl_log("Error creando socket AF_UNIX Wayland");
        return;
    }
    SockAddrUn addr{};
    addr.sun_family = static_cast<uint16_t>(WL_AF_UNIX);
    const size_t plen = ui::str_len(kWlSockPath);
    for (size_t i = 0; i <= plen && i < sizeof(addr.sun_path); ++i) addr.sun_path[i] = kWlSockPath[i];

    if (wl_sys_bind(fd, &addr, 2U + plen + 1U) < 0 || wl_sys_listen(fd, 16) < 0) {
        fipsos::sys_close(static_cast<uint64_t>(fd));
        wl_log("Error bind/listen en /run/user/0/wayland-0");
        return;
    }
    (void)wl_sys_chmod(kWlSockPath, 0666U);
    g_wl.listen_fd = fd;
    wl_log("Servidor Wayland nativo (wl_shm + xdg_wm_base + wl_seat + wl_output) activo en /run/user/0/wayland-0");
}

bool wl_server_poll() noexcept {
    if (g_wl.listen_fd < 0) return false;
    bool need_compose = false;

    wl_data_poll();
    for (int a = 0; a < 4; ++a) {
        const int64_t cfd = wl_sys_accept4(g_wl.listen_fd, nullptr, nullptr, WL_SOCK_NONBLOCK | WL_SOCK_CLOEXEC);
        if (cfd < 0) break;
        int free_idx = -1;
        for (int i = 0; i < kWlMaxClients; ++i) {
            if (!g_wl.clients[i].active) { free_idx = i; break; }
        }
        if (free_idx < 0) {
            fipsos::sys_close(static_cast<uint64_t>(cfd));
            break;
        }
        WlClient& c = g_wl.clients[free_idx];
        zero_mem(&c, sizeof(c));
        c.active = true;
        c.fd = cfd;
        for (int p = 0; p < kWlMaxClientPools; ++p) c.pools[p].fd = -1;
        UCred cred{};
        uint32_t clen = sizeof(cred);
        if (wl_sys_getsockopt(cfd, WL_SOL_SOCKET, WL_SO_PEERCRED, &cred, &clen) == 0 && cred.pid > 0) {
            c.peer_pid = static_cast<uint64_t>(cred.pid);
        }
        (void)wl_add_obj(c, WL_DISPLAY_ID, WlObjKind::Display, 1U, -1);
    }

    for (int ci = 0; ci < kWlMaxClients; ++ci) {
        WlClient& c = g_wl.clients[ci];
        if (!c.active) continue;
        if (!wl_client_flush(c)) {
            wl_disconnect_client(ci, "EPIPE");
            need_compose = true;
            continue;
        }
        if (c.tx_len && !c.disconnecting) continue; // backpressure, retry on next poll
        for (int r = 0; r < 8 && c.active && !c.disconnecting; ++r) {
            const int rc = wl_client_recv(c);
            if (rc < 0) {
                wl_disconnect_client(ci, "EOF");
                need_compose = true;
                break;
            }
            if (rc == 0) break;
        }
        if (!c.active) continue;

        uint32_t consumed = 0U;
        for (int m = 0; m < 64 && c.active && !c.disconnecting; ++m) {
            WlMsgHeader hdr{};
            const int st = wl_parse_header(c.rx_buf + consumed, c.rx_len - consumed, hdr);
            if (st == 0) break;
            if (st < 0) {
                wl_send_error(c, WL_DISPLAY_ID, WL_ERR_INVALID_METHOD, "invalid wire header");
                break;
            }
            WlMsgReader rd{};
            rd.init(c.rx_buf + consumed, hdr.size);
            consumed += hdr.size;
            dispatch_client_msg(ci, hdr, rd, need_compose);
            if (c.tx_len > kWlTxBufCap / 2 || c.tx_fd_cnt == kWlMaxTxFds) break;
        }
        if (c.active && consumed > 0U) {
            const uint32_t rem = c.rx_len - consumed;
            for (uint32_t i = 0; i < rem; ++i) c.rx_buf[i] = c.rx_buf[consumed + i];
            c.rx_len = rem;
        }
        if (c.active && (c.disconnecting || !wl_client_flush(c))) {
            wl_disconnect_client(ci, c.disconnecting ? "protocol error" : "write error");
            need_compose = true;
        }
    }

    wl_popup_refresh();
    if (g_wl.popup_dirty && !need_compose) {
        wl_server_update_pointer_hover(ui::g_ui.mouse_x, ui::g_ui.mouse_y, false);
        ui::flush_dirty_regions();
    }
    g_wl.popup_dirty = false;
    if (need_compose) {
        // A mapped surface can change the pointer target without mouse motion.
        wl_server_update_pointer_hover(ui::g_ui.mouse_x, ui::g_ui.mouse_y, false);
        ui::compose_all_to_backbuf();
        ui::flip_full();
    }
    wl_xdg_after_flip();
    return need_compose;
}

void wl_server_shutdown() noexcept {
    if (g_wl.listen_fd < 0) return;
    for (int ci = 0; ci < kWlMaxClients; ++ci) {
        WlClient& c = g_wl.clients[ci];
        if (!c.active) continue;
        for (int si = 0; si < kWlMaxClientSurfaces; ++si) {
            if (c.surfaces[si].active && c.surfaces[si].xdg_toplevel_id != 0U) {
                wl_xdg_send_close(c, c.surfaces[si]);
            }
        }
    }
    for (int step = 0; step < 12; ++step) {
        bool any = false;
        for (int ci = 0; ci < kWlMaxClients; ++ci) {
            if (!g_wl.clients[ci].active) continue;
            any = true;
            if (wl_client_recv(g_wl.clients[ci]) < 0) {
                wl_disconnect_client(ci, "clean shutdown");
            }
        }
        if (!any) break;
        fipsos::yield_sleep_ms(10);
    }
    for (int ci = 0; ci < kWlMaxClients; ++ci) {
        if (g_wl.clients[ci].active) wl_disconnect_client(ci, "compositor shutdown");
    }
    fipsos::sys_close(static_cast<uint64_t>(g_wl.listen_fd));
    g_wl.listen_fd = -1;
    (void)wl_sys_unlink(kWlSockPath);
    wl_log("Servidor Wayland detenido y /run/user/0/wayland-0 limpiado");
}

bool wl_server_owns_wid(int wid) noexcept {
    const int idx = wid - ui::CompositorState::kNativeWinCount;
    return idx >= 0 && idx < ui::CompositorState::kMaxExtWins && ui::g_ui.ext_owner[idx] == 2U;
}

bool wl_server_can_resize(int wid) noexcept {
    int cidx = -1, sidx = -1;
    return wl_find_wid(wid, cidx, sidx) && g_wl.clients[cidx].surfaces[sidx].xdg_toplevel_id != 0U;
}

void wl_toggle_maximize(int wid) noexcept {
    int ci, si;
    if (!wl_find_wid(wid, ci, si)) return;
    auto& c = g_wl.clients[ci];
    auto& s = c.surfaces[si];
    auto* obj = wl_find_obj(c, s.xdg_toplevel_id);
    if (!obj) return;
    WlMsgReader empty{};
    bool compose = false;
    wl_xdg_toplevel_handle_request(ci, *obj, s.xdg.maximized ?
        XDG_TOPLEVEL_UNSET_MAXIMIZED : XDG_TOPLEVEL_SET_MAXIMIZED, empty, compose);
    (void)wl_client_flush(c);
}

void wl_server_send_configure(int wid, uint16_t new_w, uint16_t new_h) noexcept {
    int cidx = -1, sidx = -1;
    if (!wl_find_wid(wid, cidx, sidx)) return;
    WlClient& c = g_wl.clients[cidx];
    WlSurface& s = c.surfaces[sidx];
    const bool focused = (ui::g_ui.z_order[ui::CompositorState::kWinCount - 1] == wid);
    int mw, mh;
    wl_compute_max_client_dims(ui::g_ui.screen_w, ui::g_ui.screen_h, mw, mh);
    s.xdg.maximized = false;
    wl_xdg_send_toplevel_configure(c, s, ui::min_i(new_w, mw), ui::min_i(new_h, mh), focused, false);
    (void)wl_client_flush(c);
}

void wl_server_request_close(int wid) noexcept {
    int cidx = -1, sidx = -1;
    if (!wl_find_wid(wid, cidx, sidx)) return;
    WlClient& c = g_wl.clients[cidx];
    WlSurface& s = c.surfaces[sidx];
    if (s.close_sent) {
        wl_disconnect_client(cidx, "cierre forzado");
        ui::compose_all_to_backbuf();
        ui::flip_full();
        return;
    }
    wl_xdg_send_close(c, s);
}

void wl_server_kill_wid(int wid) noexcept {
    int cidx = -1, sidx = -1;
    if (!wl_find_wid(wid, cidx, sidx)) return;
    const uint64_t pid = g_wl.clients[cidx].peer_pid;
    if (pid != 0ULL) {
        fipsos::sys_kill(pid, 9ULL);
        size_t p = ui::fmt_str_cap(ui::g_ui.fmt, sizeof(ui::g_ui.fmt), 0, "SIGKILL enviado a cliente Wayland pid=");
        ui::fmt_u32(ui::g_ui.fmt, p, static_cast<uint32_t>(pid), sizeof(ui::g_ui.fmt));
        wl_log(ui::g_ui.fmt);
    }
}

} // namespace fipsos::wl
