#include "wl_server.hpp"

namespace fipsos::wl {
namespace {

int work_height() noexcept {
    const auto& ui = ui::g_ui;
    return ui.taskbar_y > 0 ? ui.taskbar_y : ui.screen_h;
}

ui::Rect parent_geometry(const WlClient& c, const WlPopup& p) noexcept {
    const auto& parent = c.surfaces[p.parent];
    if (parent.xdg.has_popup) return parent.popup.bounds;
    const auto& w = ui::g_ui.wins[parent.wid];
    return {w.x + 1, w.y + 34, w.w - 2, w.h - 35};
}

bool same(const ui::Rect& a, const ui::Rect& b) noexcept {
    return a.x == b.x && a.y == b.y && a.w == b.w && a.h == b.h;
}

void damage(const ui::Rect& r) noexcept {
    if (!r.w || !r.h) return;
    ui::g_ui.dirty.add(r, ui::g_ui.screen_w, ui::g_ui.screen_h);
    g_wl.popup_dirty = true;
}

// The same bounds feed clipping, hit-testing and partial repaint. Window
// geometry excludes GTK's transparent margins. Leave room for buffer offsets.
void place(WlClient& c, WlSurface& s, bool redraw) noexcept {
    auto& p = s.popup;
    const auto parent = parent_geometry(c, p);
    auto next = p.current;
    const int sw = ui::g_ui.screen_w, sh = work_height();
    next.w = ui::min_i(sw, s.geometry_w ? ui::min_i(s.geometry_w, kWlMaxBufferDim) : next.w);
    next.h = ui::min_i(sh, s.geometry_h ? ui::min_i(s.geometry_h, kWlMaxBufferDim) : next.h);
    next.x = ui::clamp_i(parent.x + next.x, 0, sw - next.w);
    next.y = ui::clamp_i(parent.y + next.y, 0, sh - next.h);
    if (!same(p.bounds, next)) {
        damage(p.bounds);
        p.bounds = next;
        redraw = true;
    }
    if (redraw) damage(next);
}

bool belongs_to(const WlClient& c, int slot, const WlSurface& ancestor) noexcept {
    for (;;) {
        const auto& s = c.surfaces[slot];
        if (&s == &ancestor) return true;
        if (!s.xdg.has_popup) return false;
        slot = s.popup.parent;
    }
}

} // namespace

void wl_popup_configure(WlClient& c, WlSurface& s, bool reactive) noexcept {
    auto& p = s.popup;
    const auto parent = parent_geometry(c, p);
    ui::Rect r{};
    wl_compute_popup_rect(p.positioner, r.x, r.y, r.w, r.h, parent.x, parent.y,
                          ui::g_ui.screen_w, work_height());
    const auto& last = p.count ? p.pending[p.count - 1].relative : p.acknowledged;
    if (reactive && !p.reposition_pending && same(last, r)) return;
    if (p.count == static_cast<int>(sizeof(p.pending) / sizeof(p.pending[0]))) {
        // Keep the newest positioner and token until an ack frees space.
        // Never send a repositioned event without its configure pair.
        return;
    }
    const auto serial = wl_next_serial();
    p.pending[p.count++] = {serial, r};
    s.xdg.configure_sent = true;
    s.xdg.last_configure_serial = serial;

    WlMsgBuilder b{};
    if (p.reposition_pending) {
        b.begin(s.xdg_popup_id, XDG_POPUP_EV_REPOSITIONED);
        b.put_u32(p.reposition_token);
        (void)wl_client_queue_msg(c, b);
        p.reposition_pending = false;
    }
    b.begin(s.xdg_popup_id, XDG_POPUP_EV_CONFIGURE);
    b.put_i32(r.x);
    b.put_i32(r.y);
    b.put_i32(r.w);
    b.put_i32(r.h);
    (void)wl_client_queue_msg(c, b);
    b.begin(s.xdg_surface_id, XDG_SURFACE_EV_CONFIGURE);
    b.put_u32(serial);
    (void)wl_client_queue_msg(c, b);
}

bool wl_popup_ack(WlClient& c, WlSurface& s, uint32_t serial) noexcept {
    auto& p = s.popup;
    for (int i = 0; i < p.count; ++i) {
        if (p.pending[i].serial != serial) continue;
        p.acknowledged = p.pending[i].relative;
        p.count -= i + 1;
        for (int j = 0; j < p.count; ++j) p.pending[j] = p.pending[j + i + 1];
        s.xdg.configure_acked = true;
        s.xdg.acked_serial = serial;
        if (p.reposition_pending && !p.dismissed) wl_popup_configure(c, s);
        return true;
    }
    return false;
}

void wl_popup_commit(WlClient& c, WlSurface& s) noexcept {
    auto& p = s.popup;
    const bool attached = s.has_pending_buf;
    if (attached) {
        wl_shm_release_buffer(c, s);
        s.cur_buf_idx = s.pending_buf_idx;
        s.pending_buf_idx = -1;
        s.has_pending_buf = false;
        if (s.cur_buf_idx < 0) {
            if (s.xdg.mapped) wl_popup_dismiss(c, s, false);
            return;
        }
        s.pending_release = true;
        if (p.dismissed) return; // A buffer may have crossed popup_done in flight.
        if (!s.xdg.configure_acked) {
            wl_send_error(c, s.xdg_surface_id, 3, "popup buffer before ack_configure");
            return;
        }
        if (!wl_shm_snapshot(c, s, c.buffers[s.cur_buf_idx])) return;
    }
    if (p.dismissed || !s.pixels) return;
    const bool first = !s.xdg.mapped;
    (void)wl_xdg_commit_buffer(s.xdg, true);
    p.current = p.acknowledged;
    place(c, s, attached || s.pending_damage || first);
    if (first && c.output_id) {
        WlMsgBuilder b{};
        b.begin(s.obj_id, WL_SURFACE_EV_ENTER);
        b.put_u32(c.output_id);
        (void)wl_client_queue_msg(c, b);
    }
    if (first && p.grabbed) wl_input_keyboard_focus(c, s.obj_id);
}

// Creation requires a mapped parent, so order is topological even if a lower
// surface slot was reused for a submenu. Remove descendants before their parent.
void wl_popup_dismiss(WlClient& c, WlSurface& s, bool notify) noexcept {
    const bool root = s.xdg.has_toplevel;
    if (!root && (!s.xdg.has_popup || s.popup.dismissed)) return;
    const int root_slot = root ? static_cast<int>(&s - c.surfaces) : s.popup.root;
    bool restore = false;
    for (int i = c.popup_count - 1; i >= 0; --i) {
        const int slot = c.popup_order[i];
        if (!belongs_to(c, slot, s)) continue;
        auto& child = c.surfaces[slot];
        auto& p = child.popup;
        wl_input_leave_tree(c, child);
        restore |= c.kbd_focus_surf == child.obj_id;
        if (p.grabbed) {
            --c.grab_count;
            c.grab_stack[c.grab_count] = -1;
            if (!c.grab_count) {
                c.button_serial = c.key_serial = c.grab_serial = 0;
                c.action_root = -1;
            }
        }
        damage(p.bounds);
        wl_shm_release_buffer(c, child);
        wl_shm_drop_snapshot(child);
        child.cur_buf_idx = -1;
        child.xdg.mapped = false;
        p.dismissed = true;
        p.reposition_pending = false;
        p.grabbed = false;
        p.root = p.parent = -1;
        for (int j = i + 1; j < c.popup_count; ++j) c.popup_order[j - 1] = c.popup_order[j];
        c.popup_order[--c.popup_count] = -1;
        if (notify || &child != &s) {
            WlMsgBuilder b{};
            b.begin(child.xdg_popup_id, XDG_POPUP_EV_POPUP_DONE);
            (void)wl_client_queue_msg(c, b);
        }
    }
    if (root) {
        wl_input_leave_tree(c, s);
        if (c.action_root == root_slot) {
            c.button_serial = c.key_serial = c.grab_serial = 0;
            c.action_root = -1;
        }
        if (restore || c.kbd_focus_surf == s.obj_id) wl_input_keyboard_focus(c, 0);
    } else if (restore) {
        const int target = c.grab_count ? c.grab_stack[c.grab_count - 1] : root_slot;
        wl_input_keyboard_focus(c, c.surfaces[target].obj_id);
    }
}

void wl_popup_refresh() noexcept {
    for (auto& c : g_wl.clients) {
        if (!c.active || c.disconnecting) continue;
        for (int i = 0; i < c.popup_count;) {
            auto& s = c.surfaces[c.popup_order[i]];
            auto& root = c.surfaces[s.popup.root];
            const auto& w = ui::g_ui.wins[root.wid];
            if (!w.open || w.minimized || w.workspace != ui::g_ui.current_ws ||
                root.wid != ui::g_ui.z_order[ui::CompositorState::kWinCount - 1]) {
                wl_popup_dismiss(c, root);
                continue;
            }
            if (s.popup.positioner.reactive) wl_popup_configure(c, s, true);
            if (s.xdg.mapped) place(c, s, false);
            ++i;
        }
    }
}

int wl_popup_hit(const WlClient& c, int root, int mx, int my, int& x, int& y) noexcept {
    for (int i = c.popup_count - 1; i >= 0; --i) {
        const int slot = c.popup_order[i];
        const auto& s = c.surfaces[slot];
        const auto& b = s.popup.bounds;
        if (!s.xdg.mapped || s.popup.root != root || !ui::pt_in_rect(mx, my, b.x, b.y, b.w, b.h)) continue;
        x = mx - b.x + s.geometry_x;
        y = my - b.y + s.geometry_y;
        const int hit = wl_sub_hit(c, slot, x, y);
        if (hit >= 0) return hit;
    }
    return -1;
}

} // namespace fipsos::wl
