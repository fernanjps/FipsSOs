#include "wl_server.hpp"
#include "../ui_wm.hpp"

namespace fipsos::wl {

namespace {

void sanitize_wl_text(char* dst, size_t cap, const char* src, const char* fallback) noexcept {
    if (cap == 0U) return;
    size_t out = 0U;
    for (size_t i = 0; src != nullptr && src[i] != '\0' && out + 1U < cap; ++i) {
        const uint8_t ch = static_cast<uint8_t>(src[i]);
        dst[out++] = (ch >= 0x20U && ch <= 0x7EU) ? static_cast<char>(ch) : ' ';
    }
    if (out == 0U) {
        ui::set_cstr(dst, cap, fallback);
    } else {
        dst[out] = '\0';
    }
}

void finish_frames(WlClient& c, int surface, bool destroy, uint32_t now) noexcept {
    unsigned kept = 0;
    for (unsigned i = 0; i < c.frame_count; ++i) {
        const auto f = c.frames[i];
        if (f.surface != surface || (!destroy && !f.committed)) {
            c.frames[kept++] = f;
            continue;
        }
        if (!destroy) {
            WlMsgBuilder b{};
            b.begin(f.id, WL_CALLBACK_EV_DONE);
            b.put_u32(now);
            (void)wl_client_queue_msg(c, b);
        }
        wl_remove_obj(c, f.id, true);
    }
    c.frame_count = kept;
}

void unmap_surface_window(WlSurface& s) noexcept {
    if (s.wid >= ui::CompositorState::kNativeWinCount) {
        wl_release_ext_wid(s.wid);
        s.wid = -1;
    }
    s.xdg.mapped = false;
}

} // namespace

void wl_compositor_handle_request(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd) noexcept {
    WlClient& c = g_wl.clients[cidx];
    uint32_t new_id = 0U;
    if (!rd.read_u32(new_id) || !rd.at_end()) {
        wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "malformed wl_compositor request");
        return;
    }
    if (op == WL_COMPOSITOR_CREATE_SURFACE) {
        int sidx = -1;
        for (int i = 0; i < kWlMaxClientSurfaces; ++i) {
            if (!c.surfaces[i].active) { sidx = i; break; }
        }
        if (sidx < 0) {
            wl_send_error(c, WL_DISPLAY_ID, WL_ERR_NO_MEMORY, "surface limit reached");
            return;
        }
        if (!wl_add_obj(c, new_id, WlObjKind::Surface, obj.version, static_cast<int16_t>(sidx))) {
            wl_send_error(c, WL_DISPLAY_ID, WL_ERR_INVALID_OBJECT, "duplicate surface id");
            return;
        }
        WlSurface& s = c.surfaces[sidx];
        s = WlSurface{};
        s.active          = true;
        s.obj_id          = new_id;
        s.cur_buf_idx     = -1;
        s.pending_buf_idx = -1;
        s.scale           = 1;
        s.wid             = -1;
        ui::set_cstr(s.title, sizeof(s.title), "Wayland App");
        return;
    }
    if (op == WL_COMPOSITOR_CREATE_REGION) {
        if (!wl_add_obj(c, new_id, WlObjKind::Region, obj.version, -1)) {
            wl_send_error(c, WL_DISPLAY_ID, WL_ERR_INVALID_OBJECT, "duplicate region id");
        }
        return;
    }
    wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "unknown wl_compositor opcode");
}

void wl_surface_handle_request(int cidx, const WlObject& obj, uint16_t op,
                               WlMsgReader& rd, bool& need_compose) noexcept {
    WlClient& c = g_wl.clients[cidx];
    if (obj.slot < 0 || obj.slot >= kWlMaxClientSurfaces || !c.surfaces[obj.slot].active) {
        wl_send_error(c, obj.id, WL_ERR_INVALID_OBJECT, "invalid surface slot");
        return;
    }
    WlSurface& s = c.surfaces[obj.slot];

    switch (op) {
        case WL_SURFACE_DESTROY:
            if (!rd.at_end()) { wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad destroy"); return; }
            if (s.wid >= ui::CompositorState::kNativeWinCount) {
                unmap_surface_window(s);
                need_compose = true;
            }
            if (s.xdg_surface_id) {
                wl_send_error(c, obj.id, WL_ERR_INVALID_OBJECT, "destroy xdg_surface first");
                return;
            }
            if (s.sub_id) need_compose = true;
            wl_sub_detach(c, s);
            finish_frames(c, obj.slot, true, 0);
            wl_shm_release_buffer(c, s);
            wl_shm_drop_snapshot(s);
            if (c.kbd_focus_surf == s.obj_id) c.kbd_focus_surf = 0;
            s.active = false;
            wl_remove_obj(c, obj.id, true);
            return;

        case WL_SURFACE_ATTACH: {
            uint32_t buf_id = 0U;
            int32_t dx = 0, dy = 0;
            if (!rd.read_u32(buf_id) || !rd.read_i32(dx) || !rd.read_i32(dy) || !rd.at_end()) {
                wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "malformed attach");
                return;
            }
            if (buf_id == 0U) {
                s.pending_buf_idx = -1;
                s.has_pending_buf = true;
            } else {
                const WlObject* bo = wl_find_obj(c, buf_id);
                if (bo == nullptr || bo->kind != WlObjKind::Buffer) {
                    wl_send_error(c, obj.id, WL_ERR_INVALID_OBJECT, "attach invalid buffer");
                    return;
                }
                s.pending_buf_idx = bo->slot;
                s.has_pending_buf = true;
            }
            return;
        }

        case WL_SURFACE_DAMAGE:
        case WL_SURFACE_DAMAGE_BUFFER: {
            int32_t x = 0, y = 0, w = 0, h = 0;
            if (!rd.read_i32(x) || !rd.read_i32(y) || !rd.read_i32(w) || !rd.read_i32(h) || !rd.at_end()) {
                wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "malformed damage");
                return;
            }
            s.pending_damage = true;
            return;
        }

        case WL_SURFACE_FRAME: {
            uint32_t cb_id = 0U;
            if (!rd.read_u32(cb_id) || !rd.at_end()) {
                wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "malformed frame");
                return;
            }
            if (c.frame_count >= kWlMaxClientFrames) {
                wl_send_error(c, WL_DISPLAY_ID, WL_ERR_NO_MEMORY, "frame callback limit reached");
                return;
            }
            if (!wl_add_obj(c, cb_id, WlObjKind::Callback, 1, obj.slot)) {
                wl_send_error(c, WL_DISPLAY_ID, WL_ERR_INVALID_OBJECT, "invalid frame callback id");
                return;
            }
            c.frames[c.frame_count++] = {cb_id, obj.slot, false};
            return;
        }

        case WL_SURFACE_SET_OPAQUE:
        case WL_SURFACE_SET_INPUT: {
            uint32_t reg_id = 0U;
            if (!rd.read_u32(reg_id) || !rd.at_end()) {
                wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "malformed region set");
                return;
            }
            if (reg_id != 0U) {
                const WlObject* ro = wl_find_obj(c, reg_id);
                if (ro == nullptr || ro->kind != WlObjKind::Region) {
                    wl_send_error(c, obj.id, WL_ERR_INVALID_OBJECT, "invalid region id");
                    return;
                }
                if (op == WL_SURFACE_SET_INPUT) s.next_input_empty = ro->slot < 0;
            } else if (op == WL_SURFACE_SET_INPUT) {
                s.next_input_empty = false;
            }
            return;
        }

        case WL_SURFACE_SET_TRANSFORM: {
            int32_t tr = 0;
            if (!rd.read_i32(tr) || !rd.at_end() || tr < 0 || tr > 7) {
                wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "malformed transform");
            }
            return;
        }

        case WL_SURFACE_SET_SCALE: {
            int32_t sc = 0;
            if (!rd.read_i32(sc) || !rd.at_end() || sc <= 0) {
                wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "invalid buffer scale");
                return;
            }
            s.scale = sc;
            return;
        }

        case WL_SURFACE_COMMIT: {
            if (!rd.at_end()) {
                wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "malformed commit");
                return;
            }
            for (unsigned i = 0; i < c.frame_count; ++i)
                if (c.frames[i].surface == obj.slot) c.frames[i].committed = true;
            const bool synced = wl_sub_synced(c, s);
            wl_commit_input(c, s, synced, need_compose);
            if (s.has_pending_buf) {
                wl_shm_release_buffer(c, s);
                const int16_t nb = s.pending_buf_idx;
                s.has_pending_buf = false;
                s.pending_buf_idx = -1;
                if (s.sub_id) {
                    WlSnapshot& image = synced ? s.cache : static_cast<WlSnapshot&>(s);
                    if (nb < 0) {
                        wl_shm_drop_snapshot(image);
                    } else if (nb < kWlMaxClientBuffers && c.buffers[nb].active) {
                        if (!wl_shm_snapshot(c, image, c.buffers[nb])) return;
                        s.pending_release = true;
                    }
                    s.cur_buf_idx = nb;
                    s.cached = synced;
                    if (!synced) need_compose = true;
                } else if (nb < 0) {
                    wl_shm_drop_snapshot(s);
                    s.cur_buf_idx = -1;
                    (void)wl_xdg_commit_buffer(s.xdg, false);
                    if (s.wid >= ui::CompositorState::kNativeWinCount) {
                        ui::g_ui.wins[s.wid].open = false;
                        need_compose = true;
                    }
                } else if (nb < kWlMaxClientBuffers && c.buffers[nb].active) {
                    s.cur_buf_idx = nb;
                    s.pending_release = true;
                    if (s.xdg.has_toplevel) {
                        const WlBuffer& buf = c.buffers[nb];
                        if (!wl_shm_snapshot(c, s, buf)) return;
                        if (s.wid < ui::CompositorState::kNativeWinCount) {
                            s.wid = wl_alloc_ext_wid();
                        }
                        if (s.wid >= ui::CompositorState::kNativeWinCount) {
                            const int idx = s.wid - ui::CompositorState::kNativeWinCount;
                            int max_cw = 1264, max_ch = 704;
                            wl_compute_max_client_dims(ui::g_ui.screen_w, ui::g_ui.screen_h, max_cw, max_ch);
                            // GTK buffers include drop shadows outside xdg window geometry.
                            const int gw = s.geometry_w > 0 ? s.geometry_w : buf.width;
                            const int gh = s.geometry_h > 0 ? s.geometry_h : buf.height;
                            const int win_w = ui::clamp_i(gw, 64, max_cw) + 2;
                            const int win_h = ui::clamp_i(gh, 48, max_ch) + 35;
                            const bool first_map = !s.xdg.mapped || !ui::g_ui.wins[s.wid].open;
                            (void)wl_xdg_commit_buffer(s.xdg, true);
                            if (first_map) {
                                int wx = (win_w >= ui::g_ui.screen_w - 64) ? 8 : (196 + idx * 32);
                                int wy = (win_h >= ui::g_ui.taskbar_y - 40) ? 8 : (88 + idx * 24);
                                wx = ui::clamp_i(wx, 8, ui::max_i(8, ui::g_ui.screen_w - win_w - 8));
                                wy = ui::clamp_i(wy, 8, ui::max_i(8, ui::g_ui.taskbar_y - win_h - 6));
                                ui::g_ui.wins[s.wid] = ui::FloatingWindow{
                                    s.wid, wx, wy, win_w, win_h, true, false,
                                    0x38BDF8U, s.title, ui::g_ui.current_ws
                                };
                                ui::g_ui.start_open = false;
                                ui::g_ui.quick_menu_open = false;
                                ui::g_ui.tray_open = false;
                                ui::focus_window(s.wid);
                                if (c.keyboard_id != 0U && c.kbd_focus_surf != s.obj_id) {
                                    wl_server_send_focus(s.wid, true);
                                }
                                if (c.output_id != 0U) {
                                    WlMsgBuilder eb{};
                                    eb.begin(s.obj_id, WL_SURFACE_EV_ENTER);
                                    eb.put_u32(c.output_id);
                                    (void)wl_client_queue_msg(c, eb);
                                }
                                size_t p = ui::fmt_str_cap(ui::g_ui.fmt, sizeof(ui::g_ui.fmt), 0, "Ventana Wayland wid=");
                                p = ui::fmt_u32(ui::g_ui.fmt, p, static_cast<uint32_t>(s.wid), sizeof(ui::g_ui.fmt));
                                p = ui::fmt_str_cap(ui::g_ui.fmt, sizeof(ui::g_ui.fmt), p, " pid=");
                                p = ui::fmt_u32(ui::g_ui.fmt, p, static_cast<uint32_t>(c.peer_pid), sizeof(ui::g_ui.fmt));
                                p = ui::fmt_str_cap(ui::g_ui.fmt, sizeof(ui::g_ui.fmt), p, " (");
                                p = ui::fmt_u32(ui::g_ui.fmt, p, static_cast<uint32_t>(buf.width), sizeof(ui::g_ui.fmt));
                                p = ui::fmt_str_cap(ui::g_ui.fmt, sizeof(ui::g_ui.fmt), p, "x");
                                p = ui::fmt_u32(ui::g_ui.fmt, p, static_cast<uint32_t>(buf.height), sizeof(ui::g_ui.fmt));
                                ui::fmt_str_cap(ui::g_ui.fmt, sizeof(ui::g_ui.fmt), p, ")");
                                wl_log(ui::g_ui.fmt);
                            } else {
                                ui::FloatingWindow& fw = ui::g_ui.wins[s.wid];
                                fw.w = win_w;
                                fw.h = win_h;
                                fw.x = ui::clamp_i(fw.x, 8, ui::max_i(8, ui::g_ui.screen_w - fw.w - 8));
                                fw.y = ui::clamp_i(fw.y, 8, ui::max_i(8, ui::g_ui.taskbar_y - fw.h - 6));
                            }
                            if ((gw > max_cw || gh > max_ch) &&
                                (s.xdg.last_cfg_w != max_cw || s.xdg.last_cfg_h != max_ch)) {
                                wl_xdg_send_toplevel_configure(c, s, max_cw, max_ch, true, s.xdg.maximized);
                            }
                            need_compose = true;
                        }
                    }
                }
            } else if (s.pending_damage && s.cur_buf_idx >= 0 && s.wid >= ui::CompositorState::kNativeWinCount) {
                need_compose = true;
            }
            s.pending_damage = false;
            return;
        }

        default:
            wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "unknown wl_surface opcode");
            return;
    }
}

void wl_xdg_surface_handle_request(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd) noexcept {
    WlClient& c = g_wl.clients[cidx];
    if (obj.slot < 0 || obj.slot >= kWlMaxClientSurfaces || !c.surfaces[obj.slot].active) {
        wl_send_error(c, obj.id, WL_ERR_INVALID_OBJECT, "invalid xdg_surface slot");
        return;
    }
    WlSurface& s = c.surfaces[obj.slot];

    if (op == XDG_SURFACE_DESTROY) {
        if (!rd.at_end()) { wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad xdg_surface destroy"); return; }
        if (s.xdg_toplevel_id || s.xdg_popup_id) {
            wl_send_error(c, obj.id, 6U, "destroy xdg role first");
            return;
        }
        unmap_surface_window(s);
        s.xdg_surface_id = 0U;
        s.xdg.has_xdg_surface = false;
        wl_remove_obj(c, obj.id, true);
        return;
    }
    if (op == XDG_SURFACE_GET_TOPLEVEL) {
        uint32_t tid = 0U;
        if (!rd.read_u32(tid) || !rd.at_end()) {
            wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "malformed get_toplevel");
            return;
        }
        if (s.xdg.has_toplevel || s.xdg.has_popup) {
            wl_send_error(c, obj.id, 1U, "xdg_surface already has role");
            return;
        }
        if (!wl_add_obj(c, tid, WlObjKind::XdgToplevel, obj.version, obj.slot)) {
            wl_send_error(c, WL_DISPLAY_ID, WL_ERR_INVALID_OBJECT, "duplicate toplevel id");
            return;
        }
        s.xdg_toplevel_id = tid;
        s.xdg.has_toplevel = true;
        wl_xdg_send_toplevel_configure(c, s, 0, 0, true, false);
        return;
    }
    if (op == XDG_SURFACE_GET_POPUP) {
        uint32_t pid = 0U, parent = 0U, pos_id = 0U;
        if (!rd.read_u32(pid) || !rd.read_u32(parent) || !rd.read_u32(pos_id) || !rd.at_end()) {
            wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "malformed get_popup");
            return;
        }
        if (s.xdg.has_toplevel || s.xdg.has_popup) {
            wl_send_error(c, obj.id, 1U, "xdg_surface already has role");
            return;
        }
        const WlObject* po = wl_find_obj(c, pos_id);
        if (po == nullptr || po->kind != WlObjKind::XdgPositioner ||
            po->slot < 0 || po->slot >= kWlMaxClientPositioners || !c.positioners[po->slot].active) {
            wl_send_error(c, obj.id, WL_ERR_INVALID_OBJECT, "invalid positioner for get_popup");
            return;
        }
        if (parent != 0U && !wl_is_obj(c, parent, WlObjKind::XdgSurface)) {
            wl_send_error(c, obj.id, WL_ERR_INVALID_OBJECT, "invalid parent for get_popup");
            return;
        }
        if (!wl_add_obj(c, pid, WlObjKind::XdgPopup, obj.version, obj.slot)) {
            wl_send_error(c, WL_DISPLAY_ID, WL_ERR_INVALID_OBJECT, "duplicate popup id");
            return;
        }
        s.xdg_popup_id = pid;
        s.xdg.has_popup = true;
        wl_xdg_send_popup_configure(c, s, &c.positioners[po->slot]);
        return;
    }
    if (op == XDG_SURFACE_SET_GEOMETRY) {
        int32_t x = 0, y = 0, w = 0, h = 0;
        if (!rd.read_i32(x) || !rd.read_i32(y) || !rd.read_i32(w) || !rd.read_i32(h) || !rd.at_end() || w <= 0 || h <= 0) {
            wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "invalid window geometry");
        } else {
            s.geometry_x = ui::clamp_i(x, 0, 256);
            s.geometry_y = ui::clamp_i(y, 0, 256);
            s.geometry_w = w;
            s.geometry_h = h;
        }
        return;
    }
    if (op == XDG_SURFACE_ACK_CONFIGURE) {
        uint32_t serial = 0U;
        if (!rd.read_u32(serial) || !rd.at_end()) {
            wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "malformed ack_configure");
            return;
        }
        if (!wl_xdg_ack_configure(s.xdg, serial)) {
            wl_send_error(c, obj.id, 3U, "invalid configure serial");
        }
        return;
    }
    wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "unknown xdg_surface opcode");
}

void wl_xdg_toplevel_handle_request(int cidx, const WlObject& obj, uint16_t op,
                                    WlMsgReader& rd, bool& need_compose) noexcept {
    WlClient& c = g_wl.clients[cidx];
    if (obj.slot < 0 || obj.slot >= kWlMaxClientSurfaces || !c.surfaces[obj.slot].active) {
        wl_send_error(c, obj.id, WL_ERR_INVALID_OBJECT, "invalid toplevel slot");
        return;
    }
    WlSurface& s = c.surfaces[obj.slot];

    switch (op) {
        case XDG_TOPLEVEL_DESTROY:
            if (!rd.at_end()) { wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad toplevel destroy"); return; }
            if (s.wid >= ui::CompositorState::kNativeWinCount) {
                unmap_surface_window(s);
                need_compose = true;
            }
            s.xdg_toplevel_id = 0U;
            s.xdg.has_toplevel = false;
            wl_remove_obj(c, obj.id, true);
            return;

        case XDG_TOPLEVEL_SET_PARENT: {
            uint32_t parent = 0U;
            if (!rd.read_u32(parent) || !rd.at_end()) wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad set_parent");
            return;
        }

        case XDG_TOPLEVEL_SET_TITLE: {
            const char* title = nullptr;
            uint32_t tlen = 0U;
            if (!rd.read_str(title, tlen) || !rd.at_end()) {
                wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad set_title");
                return;
            }
            sanitize_wl_text(s.title, sizeof(s.title), title, "Wayland App");
            if (s.wid >= ui::CompositorState::kNativeWinCount) {
                ui::g_ui.wins[s.wid].title = s.title;
                need_compose = true;
            }
            return;
        }

        case XDG_TOPLEVEL_SET_APP_ID: {
            const char* aid = nullptr;
            uint32_t alen = 0U;
            if (!rd.read_str(aid, alen) || !rd.at_end()) {
                wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad set_app_id");
                return;
            }
            sanitize_wl_text(s.app_id, sizeof(s.app_id), aid, "wayland");
            return;
        }

        case XDG_TOPLEVEL_SHOW_MENU: {
            uint32_t seat = 0U, ser = 0U;
            int32_t x = 0, y = 0;
            if (!rd.read_u32(seat) || !rd.read_u32(ser) || !rd.read_i32(x) || !rd.read_i32(y) || !rd.at_end()) {
                wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad show_window_menu");
            }
            return;
        }

        case XDG_TOPLEVEL_MOVE: {
            uint32_t seat = 0U, ser = 0U;
            if (!rd.read_u32(seat) || !rd.read_u32(ser) || !rd.at_end()) {
                wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad toplevel move");
                return;
            }
            if ((ui::g_ui.mouse_btns & fipsos::MOUSE_BTN_LEFT) != 0U &&
                s.wid >= ui::CompositorState::kNativeWinCount && ui::g_ui.wins[s.wid].open) {
                ui::g_ui.dragging_win = s.wid;
                ui::g_ui.drag_off_x = static_cast<int>(ui::g_ui.mouse_x) - ui::g_ui.wins[s.wid].x;
                ui::g_ui.drag_off_y = static_cast<int>(ui::g_ui.mouse_y) - ui::g_ui.wins[s.wid].y;
            }
            return;
        }

        case XDG_TOPLEVEL_RESIZE: {
            uint32_t seat = 0U, ser = 0U, edges = 0U;
            if (!rd.read_u32(seat) || !rd.read_u32(ser) || !rd.read_u32(edges) || !rd.at_end()) {
                wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad toplevel resize");
            }
            return;
        }

        case XDG_TOPLEVEL_SET_MAX_SIZE:
        case XDG_TOPLEVEL_SET_MIN_SIZE: {
            int32_t w = 0, h = 0;
            if (!rd.read_i32(w) || !rd.read_i32(h) || !rd.at_end() || w < 0 || h < 0) {
                wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad min/max size");
                return;
            }
            if (op == XDG_TOPLEVEL_SET_MIN_SIZE) { s.xdg.min_w = w; s.xdg.min_h = h; }
            else { s.xdg.max_w = w; s.xdg.max_h = h; }
            return;
        }

        case XDG_TOPLEVEL_SET_MAXIMIZED: {
            if (!rd.at_end()) { wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad set_maximized"); return; }
            if (!s.xdg.maximized && s.width > 0 && s.height > 0) {
                s.xdg.saved_w = s.geometry_w > 0 ? s.geometry_w : s.width;
                s.xdg.saved_h = s.geometry_h > 0 ? s.geometry_h : s.height;
            }
            s.xdg.maximized = true;
            int max_cw = 1024, max_ch = 640;
            wl_compute_max_client_dims(ui::g_ui.screen_w, ui::g_ui.screen_h, max_cw, max_ch);
            wl_xdg_send_toplevel_configure(c, s, max_cw, max_ch, true, true);
            return;
        }

        case XDG_TOPLEVEL_UNSET_MAXIMIZED:
        case XDG_TOPLEVEL_UNSET_FULLSCREEN: {
            if (!rd.at_end()) { wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad toplevel state"); return; }
            s.xdg.maximized = false;
            const int rw = s.xdg.saved_w > 0 ? s.xdg.saved_w : 960;
            const int rh = s.xdg.saved_h > 0 ? s.xdg.saved_h : 620;
            wl_xdg_send_toplevel_configure(c, s, rw, rh, true, false);
            return;
        }

        case XDG_TOPLEVEL_SET_FULLSCREEN: {
            uint32_t out = 0U;
            if (!rd.read_u32(out) || !rd.at_end()) {
                wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad set_fullscreen");
                return;
            }
            if (!s.xdg.maximized && s.width > 0 && s.height > 0) {
                s.xdg.saved_w = s.geometry_w > 0 ? s.geometry_w : s.width;
                s.xdg.saved_h = s.geometry_h > 0 ? s.geometry_h : s.height;
            }
            s.xdg.maximized = true;
            int max_cw = 1024, max_ch = 640;
            wl_compute_max_client_dims(ui::g_ui.screen_w, ui::g_ui.screen_h, max_cw, max_ch);
            wl_xdg_send_toplevel_configure(c, s, max_cw, max_ch, true, true);
            return;
        }

        case XDG_TOPLEVEL_SET_MINIMIZED:
            if (!rd.at_end()) { wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad set_minimized"); return; }
            if (s.wid >= ui::CompositorState::kNativeWinCount && ui::g_ui.wins[s.wid].open) {
                ui::g_ui.wins[s.wid].minimized = true;
                need_compose = true;
            }
            return;

        default:
            wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "unknown xdg_toplevel opcode");
            return;
    }
}

void wl_xdg_after_flip() noexcept {
    const uint32_t now = wl_now_ms();
    for (int ci = 0; ci < kWlMaxClients; ++ci) {
        WlClient& c = g_wl.clients[ci];
        if (!c.active || c.disconnecting) continue;
        bool queued = false;
        for (int si = 0; si < kWlMaxClientSurfaces; ++si) {
            WlSurface& s = c.surfaces[si];
            if (!s.active) continue;
            queued |= s.pending_release || c.frame_count != 0;
            wl_shm_release_buffer(c, s);
            finish_frames(c, si, false, now);
        }
        if (queued && !wl_client_flush(c)) {
            wl_disconnect_client(ci, "flush error after flip");
        }
    }
}

void wl_xdg_teardown_client(int cidx) noexcept {
    WlClient& c = g_wl.clients[cidx];
    for (int si = 0; si < kWlMaxClientSurfaces; ++si) {
        if (!c.surfaces[si].active) continue;
        unmap_surface_window(c.surfaces[si]);
        wl_shm_drop_snapshot(c.surfaces[si]);
        wl_shm_drop_snapshot(c.surfaces[si].cache);
        c.surfaces[si].active = false;
    }
}

} // namespace fipsos::wl
