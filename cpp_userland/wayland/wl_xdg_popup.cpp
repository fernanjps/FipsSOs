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

namespace {
// Work in signed 64-bit coordinates through placement and constraint resolution.
// axis=1 for X and 2 for Y, matching the pairs of xdg_positioner flag bits.
int place_axis(int origin, int start, int span, int offset, int anchor, int gravity,
               uint32_t flags, unsigned axis, int limit, int& size) noexcept {
    const int64_t base = static_cast<int64_t>(origin) + start + offset;
    auto position = [&](int a, int g) {
        return base + (a < 0 ? 0 : a > 0 ? span : span / 2)
                    - (g < 0 ? size : g > 0 ? 0 : size / 2);
    };
    auto fits = [&](int64_t x) { return x >= 0 && x + size <= limit; };
    int64_t x = position(anchor, gravity);
    if (!fits(x) && (flags & (axis << 2))) {
        const int64_t flipped = position(-anchor, -gravity);
        if (fits(flipped)) x = flipped;
    }
    if (!fits(x) && (flags & axis)) {
        x = x < 0 ? 0 : ui::max_i(0, limit - size);
    }
    if (!fits(x) && (flags & (axis << 4)) && x < limit && x + size > 0) {
        const int64_t end = x + size;
        if (x < 0) x = 0;
        size = static_cast<int>((end > limit ? limit : end) - x);
    }
    // Keep even oversized menus and clients omitting adjustment hints reachable.
    size = ui::clamp_i(size, 1, ui::min_i(limit, kWlMaxBufferDim));
    if (x < 0) x = 0;
    if (x > limit - size) x = limit - size;
    return static_cast<int>(x) - origin;
}

const WlXdgPosState* positioner(WlClient& c, uint32_t id) noexcept {
    const auto* obj = wl_find_obj(c, id);
    if (!obj || obj->kind != WlObjKind::XdgPositioner ||
        obj->slot < 0 || obj->slot >= kWlMaxClientPositioners) return nullptr;
    const auto& p = c.positioners[obj->slot];
    return p.active && p.width && p.height && p.anchor_w && p.anchor_h ? &p : nullptr;
}
} // namespace

void wl_compute_popup_rect(const WlXdgPosState& p, int& x, int& y, int& w, int& h,
                           int parent_x, int parent_y, int screen_w, int work_h) noexcept {
    // none, top, bottom, left, right, top_left, bottom_left, top_right, bottom_right
    constexpr int dx[] = {0, 0, 0,-1, 1,-1,-1, 1, 1};
    constexpr int dy[] = {0,-1, 1, 0, 0,-1, 1,-1, 1};
    w = p.width;
    h = p.height;
    x = place_axis(parent_x, p.anchor_x, p.anchor_w, p.off_x, dx[p.anchor], dx[p.gravity],
                   p.constraint_adj, 1, screen_w, w);
    y = place_axis(parent_y, p.anchor_y, p.anchor_h, p.off_y, dy[p.anchor], dy[p.gravity],
                   p.constraint_adj, 2, work_h, h);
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
    wl_popup_dismiss(c, s);
    s.close_sent = true;
    WlMsgBuilder b{};
    b.begin(s.xdg_toplevel_id, XDG_TOPLEVEL_EV_CLOSE);
    (void)wl_client_queue_msg(c, b);
    (void)wl_client_flush(c);
}

void wl_popup_create(WlClient& c, WlSurface& s, WlMsgReader& rd) noexcept {
    uint32_t id, parent, pos_id;
    if (!rd.read_u32(id) || !rd.read_u32(parent) || !rd.read_u32(pos_id) || !rd.at_end()) {
        wl_send_error(c, s.xdg_surface_id, WL_ERR_INVALID_METHOD, "malformed get_popup");
        return;
    }
    const auto* po = wl_find_obj(c, parent);
    const auto* pos = positioner(c, pos_id);
    if (s.xdg.has_toplevel || s.xdg.has_popup || !pos || !po || po->kind != WlObjKind::XdgSurface ||
        po->slot < 0 || po->slot >= kWlMaxClientSurfaces) {
        wl_send_error(c, s.xdg_surface_id, WL_ERR_INVALID_OBJECT, "invalid popup role, parent or positioner");
        return;
    }
    auto& ps = c.surfaces[po->slot];
    const bool closing = ps.close_sent || (ps.xdg.has_popup && ps.popup.dismissed);
    if (!ps.active || ps.xdg_surface_id != parent || (!ps.xdg.mapped && !closing) ||
        (!ps.xdg.has_toplevel && !ps.xdg.has_popup)) {
        wl_send_error(c, s.xdg_surface_id, WL_ERR_INVALID_OBJECT, "unmapped popup parent");
        return;
    }
    const int slot = static_cast<int>(&s - c.surfaces);
    const auto* xs = wl_find_obj(c, s.xdg_surface_id);
    if (!xs || !wl_add_obj(c, id, WlObjKind::XdgPopup, xs->version, static_cast<int16_t>(slot))) {
        wl_send_error(c, WL_DISPLAY_ID, WL_ERR_INVALID_OBJECT, "duplicate popup id");
        return;
    }
    s.xdg_popup_id = id;
    s.xdg.has_popup = true;
    s.popup = {};
    if (closing) {
        // A submenu request can cross the parent's popup_done on the wire.
        // Keep only the inert role for the client's subsequent destroy.
        s.popup.dismissed = true;
        s.popup.root = s.popup.parent = -1;
        WlMsgBuilder done{};
        done.begin(id, XDG_POPUP_EV_POPUP_DONE);
        (void)wl_client_queue_msg(c, done);
        return;
    }
    s.popup.parent = po->slot;
    s.popup.root = ps.xdg.has_popup ? ps.popup.root : po->slot;
    s.popup.positioner = *pos; // GTK may destroy the positioner immediately.
    c.popup_order[c.popup_count++] = slot;
    wl_popup_configure(c, s);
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

    if (op >= XDG_POSITIONER_SET_REACTIVE && obj.version < 3) {
        wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "positioner requires v3");
        return;
    }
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
                !rd.at_end() || w <= 0 || h <= 0) {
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
            if (!rd.read_u32(adj) || !rd.at_end() || adj > 63U) {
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
            else pos.reactive = true;
            return;
        case XDG_POSITIONER_SET_PARENT_SIZE: {
            int32_t pw = 0, ph = 0;
            if (!rd.read_i32(pw) || !rd.read_i32(ph) || !rd.at_end() || pw <= 0 || ph <= 0) {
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
    if (obj.slot < 0 || obj.slot >= kWlMaxClientSurfaces || !c.surfaces[obj.slot].active ||
        c.surfaces[obj.slot].xdg_popup_id != obj.id) {
        wl_send_error(c, obj.id, WL_ERR_INVALID_OBJECT, "stale popup");
        return;
    }
    auto& s = c.surfaces[obj.slot];
    if (op == XDG_POPUP_DESTROY && rd.at_end()) {
        wl_popup_dismiss(c, s, false);
        s.xdg_popup_id = 0;
        s.xdg = {};
        s.xdg.has_xdg_surface = true;
        wl_remove_obj(c, obj.id, true);
        return;
    }
    if (op == XDG_POPUP_GRAB) {
        uint32_t seat, serial;
        if (!rd.read_u32(seat) || !rd.read_u32(serial) || !rd.at_end() ||
            !wl_is_obj(c, seat, WlObjKind::Seat) || s.xdg.mapped || s.popup.grabbed) {
            wl_send_error(c, obj.id, 0, "invalid popup grab");
            return;
        }
        if (s.popup.dismissed) return;
        const auto& root = c.surfaces[s.popup.root];
        // GTK can request a sibling before destroying the preceding branch.
        // Authenticate first: a denied grab must never pop a live sibling.
        int keep = 0;
        if (s.popup.parent != s.popup.root) {
            while (keep < c.grab_count && c.grab_stack[keep] != s.popup.parent) ++keep;
            ++keep; // Retain the parent itself. A missing parent fails below.
        }
        if (keep > c.grab_count || c.action_root != s.popup.root || !serial ||
            (serial != c.button_serial && serial != c.key_serial && serial != c.grab_serial) ||
            (c.grab_count && c.surfaces[c.grab_stack[0]].popup.root != s.popup.root) ||
            root.wid != ui::g_ui.z_order[ui::CompositorState::kWinCount - 1]) {
            wl_popup_dismiss(c, s);
            return;
        }
        if (keep < c.grab_count) wl_popup_dismiss(c, c.surfaces[c.grab_stack[keep]]);
        c.action_root = s.popup.root;
        c.grab_serial = serial;
        c.button_serial = c.key_serial = 0;
        c.grab_stack[c.grab_count++] = obj.slot;
        s.popup.grabbed = true;
        return;
    }
    if (op == XDG_POPUP_REPOSITION && obj.version >= 3) {
        uint32_t pos_id, token;
        if (!rd.read_u32(pos_id) || !rd.read_u32(token) || !rd.at_end()) {
            wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad popup reposition");
            return;
        }
        if (s.popup.dismissed) return;
        const auto* pos = positioner(c, pos_id);
        if (!pos) {
            wl_send_error(c, obj.id, WL_ERR_INVALID_OBJECT, "invalid positioner for reposition");
            return;
        }
        s.popup.positioner = *pos;
        s.popup.reposition_token = token;
        s.popup.reposition_pending = true;
        wl_popup_configure(c, s);
        return;
    }
    wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "unknown xdg_popup opcode");
}

} // namespace fipsos::wl
