#include "wl_server.hpp"

namespace fipsos::wl {

void wl_compute_max_client_dims(int screen_w, int screen_h, int& out_w, int& out_h) noexcept {
    const int sw = screen_w > 0 ? screen_w : 1024;
    const int sh = screen_h > 0 ? screen_h : 768;
    const int avail_w = sw - 18;
    const int avail_h = sh - 113;
    out_w = ui::clamp_i(avail_w, 320, kWlMaxBufferDim);
    out_h = ui::clamp_i(avail_h, 200, kWlMaxBufferDim);
}

void wl_compute_popup_rect(const WlXdgPosState& pos, int32_t& out_x, int32_t& out_y,
                           int32_t& out_w, int32_t& out_h) noexcept {
    out_w = (pos.width > 0 && pos.width <= kWlMaxBufferDim) ? pos.width : 200;
    out_h = (pos.height > 0 && pos.height <= kWlMaxBufferDim) ? pos.height : 120;
    out_x = pos.anchor_x + pos.off_x;
    out_y = pos.anchor_y + pos.anchor_h + pos.off_y;
    if (out_x < 0) out_x = 0;
    if (out_y < 0) out_y = 0;
}

void wl_xdg_send_toplevel_configure(WlClient& c, WlSurface& s, int32_t w, int32_t h,
                                    bool activated, bool maximized) noexcept {
    if (s.xdg_toplevel_id == 0U || s.xdg_surface_id == 0U) return;
    const uint32_t serial = wl_next_serial();
    s.xdg.configure_sent = true;
    s.xdg.last_configure_serial = serial;
    s.xdg.last_cfg_w = w;
    s.xdg.last_cfg_h = h;

    uint32_t states[2]{};
    uint32_t n_states = 0U;
    if (maximized) states[n_states++] = XDG_TOPLEVEL_STATE_MAXIMIZED;
    if (activated) states[n_states++] = XDG_TOPLEVEL_STATE_ACTIVATED;
    WlMsgBuilder b{};
    b.begin(s.xdg_toplevel_id, XDG_TOPLEVEL_EV_CONFIGURE);
    b.put_i32(w);
    b.put_i32(h);
    b.put_array(states, n_states * 4U);
    (void)wl_client_queue_msg(c, b);

    b.begin(s.xdg_surface_id, XDG_SURFACE_EV_CONFIGURE);
    b.put_u32(serial);
    (void)wl_client_queue_msg(c, b);
}

void wl_xdg_send_close(WlClient& c, WlSurface& s) noexcept {
    if (s.xdg_toplevel_id == 0U) return;
    s.close_sent = true;
    WlMsgBuilder b{};
    b.begin(s.xdg_toplevel_id, XDG_TOPLEVEL_EV_CLOSE);
    (void)wl_client_queue_msg(c, b);
    (void)wl_client_flush(c);
}

void wl_xdg_send_popup_configure(WlClient& c, WlSurface& s, const WlXdgPosState* pos) noexcept {
    if (s.xdg_popup_id == 0U || s.xdg_surface_id == 0U) return;
    int32_t x = 0, y = 0, w = 200, h = 120;
    if (pos != nullptr) {
        wl_compute_popup_rect(*pos, x, y, w, h);
    }
    const uint32_t serial = wl_next_serial();
    s.xdg.configure_sent = true;
    s.xdg.last_configure_serial = serial;

    WlMsgBuilder b{};
    b.begin(s.xdg_popup_id, XDG_POPUP_EV_CONFIGURE);
    b.put_i32(x);
    b.put_i32(y);
    b.put_i32(w);
    b.put_i32(h);
    (void)wl_client_queue_msg(c, b);

    b.begin(s.xdg_surface_id, XDG_SURFACE_EV_CONFIGURE);
    b.put_u32(serial);
    (void)wl_client_queue_msg(c, b);
}

void wl_xdg_base_handle_request(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd) noexcept {
    WlClient& c = g_wl.clients[cidx];
    if (op == XDG_WM_BASE_DESTROY) {
        if (!rd.at_end()) { wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad xdg_wm_base destroy"); return; }
        wl_remove_obj(c, obj.id, true);
        return;
    }
    if (op == XDG_WM_BASE_CREATE_POS) {
        uint32_t pid = 0U;
        if (!rd.read_u32(pid) || !rd.at_end()) {
            wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "malformed create_positioner");
            return;
        }
        int pslot = -1;
        for (int i = 0; i < kWlMaxClientPositioners; ++i) {
            if (!c.positioners[i].active) { pslot = i; break; }
        }
        if (pslot < 0) {
            wl_send_error(c, WL_DISPLAY_ID, WL_ERR_NO_MEMORY, "positioner limit reached");
            return;
        }
        if (!wl_add_obj(c, pid, WlObjKind::XdgPositioner, obj.version, static_cast<int16_t>(pslot))) {
            wl_send_error(c, WL_DISPLAY_ID, WL_ERR_INVALID_OBJECT, "duplicate positioner id");
            return;
        }
        c.positioners[pslot] = WlXdgPosState{};
        c.positioners[pslot].active = true;
        return;
    }
    if (op == XDG_WM_BASE_GET_XDG_SURFACE) {
        uint32_t xid = 0U, sid = 0U;
        if (!rd.read_u32(xid) || !rd.read_u32(sid) || !rd.at_end()) {
            wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "malformed get_xdg_surface");
            return;
        }
        const WlObject* so = wl_find_obj(c, sid);
        if (so == nullptr || so->kind != WlObjKind::Surface ||
            so->slot < 0 || so->slot >= kWlMaxClientSurfaces || !c.surfaces[so->slot].active) {
            wl_send_error(c, obj.id, WL_ERR_INVALID_OBJECT, "invalid surface for xdg_surface");
            return;
        }
        WlSurface& s = c.surfaces[so->slot];
        if (s.sub_id || !wl_xdg_bind_surface(s.xdg)) {
            wl_send_error(c, obj.id, 1U, "surface already has xdg_surface");
            return;
        }
        if (!wl_add_obj(c, xid, WlObjKind::XdgSurface, obj.version, so->slot)) {
            s.xdg.has_xdg_surface = false;
            wl_send_error(c, WL_DISPLAY_ID, WL_ERR_INVALID_OBJECT, "duplicate xdg_surface id");
            return;
        }
        s.xdg_surface_id = xid;
        return;
    }
    if (op == XDG_WM_BASE_PONG) {
        uint32_t serial = 0U;
        if (!rd.read_u32(serial) || !rd.at_end()) {
            wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "malformed pong");
        }
        return;
    }
    wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "unknown xdg_wm_base opcode");
}

void wl_xdg_positioner_handle_request(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd) noexcept {
    WlClient& c = g_wl.clients[cidx];
    if (obj.slot < 0 || obj.slot >= kWlMaxClientPositioners || !c.positioners[obj.slot].active) {
        wl_send_error(c, obj.id, WL_ERR_INVALID_OBJECT, "invalid xdg_positioner slot");
        return;
    }
    WlXdgPosState& pos = c.positioners[obj.slot];

    switch (op) {
        case XDG_POSITIONER_DESTROY:
            if (!rd.at_end()) { wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad positioner destroy"); return; }
            pos.active = false;
            wl_remove_obj(c, obj.id, true);
            return;
        case XDG_POSITIONER_SET_SIZE: {
            int32_t w = 0, h = 0;
            if (!rd.read_i32(w) || !rd.read_i32(h) || !rd.at_end() || w <= 0 || h <= 0) {
                wl_send_error(c, obj.id, 0U, "invalid positioner size");
                return;
            }
            pos.width = w;
            pos.height = h;
            return;
        }
        case XDG_POSITIONER_SET_ANCHOR_RECT: {
            int32_t x = 0, y = 0, w = 0, h = 0;
            if (!rd.read_i32(x) || !rd.read_i32(y) || !rd.read_i32(w) || !rd.read_i32(h) ||
                !rd.at_end() || w < 0 || h < 0) {
                wl_send_error(c, obj.id, 0U, "invalid anchor rect");
                return;
            }
            pos.anchor_x = x;
            pos.anchor_y = y;
            pos.anchor_w = w;
            pos.anchor_h = h;
            return;
        }
        case XDG_POSITIONER_SET_ANCHOR: {
            uint32_t a = 0U;
            if (!rd.read_u32(a) || !rd.at_end() || a > 8U) {
                wl_send_error(c, obj.id, 0U, "invalid anchor");
                return;
            }
            pos.anchor = a;
            return;
        }
        case XDG_POSITIONER_SET_GRAVITY: {
            uint32_t g = 0U;
            if (!rd.read_u32(g) || !rd.at_end() || g > 8U) {
                wl_send_error(c, obj.id, 0U, "invalid gravity");
                return;
            }
            pos.gravity = g;
            return;
        }
        case XDG_POSITIONER_SET_CONSTRAINT_ADJ: {
            uint32_t adj = 0U;
            if (!rd.read_u32(adj) || !rd.at_end()) {
                wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad constraint adjustment");
                return;
            }
            pos.constraint_adj = adj;
            return;
        }
        case XDG_POSITIONER_SET_OFFSET: {
            int32_t ox = 0, oy = 0;
            if (!rd.read_i32(ox) || !rd.read_i32(oy) || !rd.at_end()) {
                wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad positioner offset");
                return;
            }
            pos.off_x = ox;
            pos.off_y = oy;
            return;
        }
        case XDG_POSITIONER_SET_REACTIVE:
            if (!rd.at_end()) wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad set_reactive");
            return;
        case XDG_POSITIONER_SET_PARENT_SIZE: {
            int32_t pw = 0, ph = 0;
            if (!rd.read_i32(pw) || !rd.read_i32(ph) || !rd.at_end()) {
                wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad set_parent_size");
            }
            return;
        }
        case XDG_POSITIONER_SET_PARENT_CONFIGURE: {
            uint32_t ser = 0U;
            if (!rd.read_u32(ser) || !rd.at_end()) {
                wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad set_parent_configure");
            }
            return;
        }
        default:
            wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "unknown xdg_positioner opcode");
            return;
    }
}

void wl_xdg_popup_handle_request(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd) noexcept {
    WlClient& c = g_wl.clients[cidx];
    WlSurface* surf = (obj.slot >= 0 && obj.slot < kWlMaxClientSurfaces && c.surfaces[obj.slot].active)
        ? &c.surfaces[obj.slot]
        : nullptr;

    if (op == XDG_POPUP_DESTROY) {
        if (!rd.at_end()) { wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad popup destroy"); return; }
        if (surf != nullptr && surf->xdg_popup_id == obj.id) {
            surf->xdg_popup_id = 0U;
            surf->xdg.has_popup = false;
        }
        wl_remove_obj(c, obj.id, true);
        return;
    }
    if (op == XDG_POPUP_GRAB) {
        uint32_t seat = 0U, ser = 0U;
        if (!rd.read_u32(seat) || !rd.read_u32(ser) || !rd.at_end() || !wl_is_obj(c, seat, WlObjKind::Seat)) {
            wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad popup grab");
        }
        return;
    }
    if (op == XDG_POPUP_REPOSITION) {
        uint32_t pos_id = 0U, token = 0U;
        if (!rd.read_u32(pos_id) || !rd.read_u32(token) || !rd.at_end()) {
            wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad popup reposition");
            return;
        }
        const WlObject* po = wl_find_obj(c, pos_id);
        if (po == nullptr || po->kind != WlObjKind::XdgPositioner ||
            po->slot < 0 || po->slot >= kWlMaxClientPositioners || !c.positioners[po->slot].active) {
            wl_send_error(c, obj.id, WL_ERR_INVALID_OBJECT, "invalid positioner for reposition");
            return;
        }
        WlMsgBuilder rb{};
        rb.begin(obj.id, XDG_POPUP_EV_REPOSITIONED);
        rb.put_u32(token);
        (void)wl_client_queue_msg(c, rb);
        if (surf != nullptr) {
            wl_xdg_send_popup_configure(c, *surf, &c.positioners[po->slot]);
        }
        return;
    }
    wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "unknown xdg_popup opcode");
}

} // namespace fipsos::wl
