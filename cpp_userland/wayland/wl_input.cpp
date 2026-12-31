#include "wl_server.hpp"
#include "wl_keymap.hpp"

namespace fipsos::wl {

namespace {

int32_t create_sealed_xkb_memfd() noexcept {
    const int64_t fd = wl_sys_memfd_create("fipsos-xkb", WL_MFD_CLOEXEC | WL_MFD_ALLOW_SEALING);
    if (fd < 0) return -1;
    if (wl_sys_ftruncate(fd, static_cast<int64_t>(kFipsosXkbKeymapSize)) != 0) {
        fipsos::sys_close(static_cast<uint64_t>(fd));
        return -1;
    }
    size_t written = 0U;
    while (written < kFipsosXkbKeymapSize) {
        const int64_t n = fipsos::sys_write(
            static_cast<uint64_t>(fd),
            kFipsosXkbKeymap + written,
            kFipsosXkbKeymapSize - written
        );
        if (n <= 0) {
            fipsos::sys_close(static_cast<uint64_t>(fd));
            return -1;
        }
        written += static_cast<size_t>(n);
    }
    if (wl_sys_fcntl(fd, WL_F_ADD_SEALS,
                     WL_F_SEAL_SHRINK | WL_F_SEAL_GROW | WL_F_SEAL_WRITE | WL_F_SEAL_SEAL) != 0) {
        fipsos::sys_close(static_cast<uint64_t>(fd));
        return -1;
    }
    return static_cast<int32_t>(fd);
}

// GTK and Gecko can bind the same seat independently. Keep serials and
// frame boundaries identical on every live resource of that device.
void queue_seat_event(WlClient& c, WlMsgBuilder& msg) noexcept {
    const uint32_t target = msg.obj_id;
    const bool pointer = target == c.pointer_id;
    const WlObjKind kind = pointer ? WlObjKind::Pointer : WlObjKind::Keyboard;
    const bool needs_v5 = pointer && msg.opcode >= WL_POINTER_EV_FRAME;
    if (!needs_v5 || c.pointer_ver >= 5U) (void)wl_client_queue_msg(c, msg);
    for (const auto& obj : c.objs) {
        if (!obj.id || obj.id == target || obj.kind != kind || (needs_v5 && obj.version < 5U)) continue;
        msg.obj_id = obj.id;
        (void)wl_client_queue_msg(c, msg);
    }
    msg.obj_id = target;
}

bool select_remaining(WlClient& c, const WlObject& old, uint32_t& id, uint8_t& ver) noexcept {
    for (const auto& obj : c.objs) {
        if (obj.id && obj.id != old.id && obj.kind == old.kind) {
            id = obj.id;
            ver = obj.version;
            return true;
        }
    }
    return false;
}

void send_pointer_frame(WlClient& c) noexcept {
    if (c.pointer_id == 0U) return;
    WlMsgBuilder b{};
    b.begin(c.pointer_id, WL_POINTER_EV_FRAME);
    queue_seat_event(c, b);
}

void send_pointer_leave_current() noexcept {
    if (g_wl.ptr_client < 0 || g_wl.ptr_client >= kWlMaxClients) {
        g_wl.ptr_client = -1;
        g_wl.ptr_surf   = -1;
        return;
    }
    WlClient& c = g_wl.clients[g_wl.ptr_client];
    if (c.active && c.pointer_id != 0U && c.ptr_focus_surf != 0U) {
        WlMsgBuilder b{};
        b.begin(c.pointer_id, WL_POINTER_EV_LEAVE);
        b.put_u32(wl_next_serial());
        b.put_u32(c.ptr_focus_surf);
        queue_seat_event(c, b);
        send_pointer_frame(c);
        (void)wl_client_flush(c);
        c.ptr_focus_surf = 0U;
    }
    g_wl.ptr_client = -1;
    g_wl.ptr_surf   = -1;
}

void ensure_pointer_enter(int cidx, int sidx, int rx, int ry) noexcept {
    WlClient& c = g_wl.clients[cidx];
    WlSurface& s = c.surfaces[sidx];
    if (c.pointer_id == 0U || !s.active) return;
    if (g_wl.ptr_client == cidx && g_wl.ptr_surf == sidx && c.ptr_focus_surf == s.obj_id) return;
    send_pointer_leave_current();
    WlMsgBuilder b{};
    b.begin(c.pointer_id, WL_POINTER_EV_ENTER);
    b.put_u32(wl_next_serial());
    b.put_u32(s.obj_id);
    b.put_fixed_px(rx);
    b.put_fixed_px(ry);
    queue_seat_event(c, b);
    c.ptr_focus_surf = s.obj_id;
    g_wl.ptr_client  = cidx;
    g_wl.ptr_surf    = sidx;
}

void send_keyboard_enter(WlClient& c, uint32_t surf_id, bool offer = true) noexcept {
    if (c.keyboard_id == 0U || surf_id == 0U) return;
    if (c.kbd_focus_surf == surf_id) return;
    const uint32_t ser = wl_next_serial();
    WlMsgBuilder b{};
    b.begin(c.keyboard_id, WL_KEYBOARD_EV_ENTER);
    b.put_u32(ser);
    b.put_u32(surf_id);
    b.put_array(nullptr, 0U);
    queue_seat_event(c, b);

    b.begin(c.keyboard_id, WL_KEYBOARD_EV_MODIFIERS);
    b.put_u32(wl_next_serial());
    b.put_u32(0U);
    b.put_u32(0U);
    b.put_u32(0U);
    b.put_u32(0U);
    queue_seat_event(c, b);
    c.kbd_focus_surf = surf_id;
    if (offer) wl_data_focus(c);
}

} // namespace

void wl_seat_send_announce(WlClient& c, uint32_t seat_id, uint8_t ver) noexcept {
    WlMsgBuilder b{};
    b.begin(seat_id, WL_SEAT_EV_CAPABILITIES);
    b.put_u32(WL_SEAT_CAP_POINTER | WL_SEAT_CAP_KEYBOARD);
    (void)wl_client_queue_msg(c, b);
    if (ver >= 2U) {
        b.begin(seat_id, WL_SEAT_EV_NAME);
        b.put_str("seat0");
        (void)wl_client_queue_msg(c, b);
    }
}

static uint32_t keyboard_target(const WlClient& c, int root) noexcept;

void wl_seat_handle_request(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd) noexcept {
    WlClient& c = g_wl.clients[cidx];
    if (op == WL_SEAT_RELEASE) {
        if (!rd.at_end()) { wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad seat release"); return; }
        wl_remove_obj(c, obj.id, true);
        return;
    }
    uint32_t new_id = 0U;
    if (!rd.read_u32(new_id) || !rd.at_end()) {
        wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "malformed wl_seat request");
        return;
    }
    if (op == WL_SEAT_GET_POINTER) {
        if (!wl_add_obj(c, new_id, WlObjKind::Pointer, obj.version, -1)) {
            wl_send_error(c, WL_DISPLAY_ID, WL_ERR_INVALID_OBJECT, "duplicate pointer id");
            return;
        }
        c.pointer_id  = new_id;
        c.pointer_ver = obj.version;
        return;
    }
    if (op == WL_SEAT_GET_KEYBOARD) {
        if (!wl_add_obj(c, new_id, WlObjKind::Keyboard, obj.version, -1)) {
            wl_send_error(c, WL_DISPLAY_ID, WL_ERR_INVALID_OBJECT, "duplicate keyboard id");
            return;
        }
        c.keyboard_id  = new_id;
        c.keyboard_ver = obj.version;

        const int32_t km_fd = create_sealed_xkb_memfd();
        if (km_fd < 0) {
            wl_send_error(c, WL_DISPLAY_ID, WL_ERR_NO_MEMORY, "cannot create XKB keymap");
            return;
        } else {
            WlMsgBuilder kb{};
            kb.begin(new_id, WL_KEYBOARD_EV_KEYMAP);
            kb.put_u32(WL_KEYBOARD_FMT_XKB_V1);
            kb.put_u32(kFipsosXkbKeymapSize);
            if (!wl_client_queue_msg(c, kb, km_fd)) {
                fipsos::sys_close(static_cast<uint64_t>(km_fd));
                return;
            }
        }
        if (obj.version >= 4U) {
            WlMsgBuilder rb{};
            rb.begin(new_id, WL_KEYBOARD_EV_REPEAT);
            rb.put_i32(25);
            rb.put_i32(600);
            (void)wl_client_queue_msg(c, rb);
        }
        WlMsgBuilder mb{};
        mb.begin(new_id, WL_KEYBOARD_EV_MODIFIERS);
        mb.put_u32(wl_next_serial());
        mb.put_u32(0U);
        mb.put_u32(0U);
        mb.put_u32(0U);
        mb.put_u32(0U);
        (void)wl_client_queue_msg(c, mb);

        const int top_w = ui::g_ui.z_order[ui::CompositorState::kWinCount - 1];
        int fc = -1, fs = -1;
        if (wl_find_wid(top_w, fc, fs) && fc == cidx && ui::g_ui.wins[top_w].open) {
            send_keyboard_enter(c, keyboard_target(c, fs));
        }
        return;
    }
    if (op == WL_SEAT_GET_TOUCH) {
        if (!wl_add_obj(c, new_id, WlObjKind::Touch, obj.version, -1)) {
            wl_send_error(c, WL_DISPLAY_ID, WL_ERR_INVALID_OBJECT, "duplicate touch id");
        }
        return;
    }
    wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "unknown wl_seat opcode");
}

void wl_pointer_handle_request(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd) noexcept {
    WlClient& c = g_wl.clients[cidx];
    if (op == WL_POINTER_SET_CURSOR) {
        uint32_t ser = 0U, surf = 0U;
        int32_t hx = 0, hy = 0;
        if (!rd.read_u32(ser) || !rd.read_u32(surf) || !rd.read_i32(hx) || !rd.read_i32(hy) || !rd.at_end()
            || (surf && !wl_is_obj(c, surf, WlObjKind::Surface))) {
            wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad set_cursor");
        }
        return;
    }
    if (op == WL_POINTER_RELEASE) {
        if (!rd.at_end()) { wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad pointer release"); return; }
        if (c.pointer_id == obj.id && !select_remaining(c, obj, c.pointer_id, c.pointer_ver)) {
            c.pointer_id = 0U;
            c.ptr_focus_surf = 0U;
            if (g_wl.ptr_client == cidx) { g_wl.ptr_client = -1; g_wl.ptr_surf = -1; }
        }
        wl_remove_obj(c, obj.id, true);
        return;
    }
    wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "unknown wl_pointer opcode");
}

void wl_keyboard_handle_request(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd) noexcept {
    WlClient& c = g_wl.clients[cidx];
    if (op == WL_KEYBOARD_RELEASE) {
        if (!rd.at_end()) { wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "bad keyboard release"); return; }
        if (c.keyboard_id == obj.id && !select_remaining(c, obj, c.keyboard_id, c.keyboard_ver)) {
            c.keyboard_id = 0U;
            c.kbd_focus_surf = 0U;
        }
        wl_remove_obj(c, obj.id, true);
        return;
    }
    wl_send_error(c, obj.id, WL_ERR_INVALID_METHOD, "unknown wl_keyboard opcode");
}

void wl_input_on_client_teardown(int cidx) noexcept {
    if (g_wl.ptr_client == cidx) {
        g_wl.ptr_client = -1;
        g_wl.ptr_surf   = -1;
    }
}

void wl_input_keyboard_focus(WlClient& c, uint32_t surface) noexcept {
    if (!c.keyboard_id || c.kbd_focus_surf == surface) return;
    const bool new_client = !c.kbd_focus_surf;
    if (c.kbd_focus_surf) {
        WlMsgBuilder mb{};
        mb.begin(c.keyboard_id, WL_KEYBOARD_EV_MODIFIERS);
        mb.put_u32(wl_next_serial());
        mb.put_u32(0U);
        mb.put_u32(0U);
        mb.put_u32(0U);
        mb.put_u32(0U);
        queue_seat_event(c, mb);
        WlMsgBuilder b{};
        b.begin(c.keyboard_id, WL_KEYBOARD_EV_LEAVE);
        b.put_u32(wl_next_serial());
        b.put_u32(c.kbd_focus_surf);
        queue_seat_event(c, b);
        c.kbd_focus_surf = 0;
    }
    send_keyboard_enter(c, surface, new_client);
}

void wl_input_leave_tree(WlClient& c, const WlSurface& s) noexcept {
    if (g_wl.ptr_client < 0 || &g_wl.clients[g_wl.ptr_client] != &c) return;
    for (uint32_t id = c.ptr_focus_surf; id;) {
        if (id == s.obj_id) {
            send_pointer_leave_current();
            return;
        }
        auto* obj = wl_find_obj(c, id);
        if (!obj || obj->kind != WlObjKind::Surface || obj->slot < 0) break;
        id = c.surfaces[obj->slot].parent_id;
    }
}

static uint32_t keyboard_target(const WlClient& c, int root) noexcept {
    for (int i = c.grab_count - 1; i >= 0; --i) {
        const auto& s = c.surfaces[c.grab_stack[i]];
        if (s.popup.root == root && s.xdg.mapped) return s.obj_id;
    }
    return c.surfaces[root].obj_id;
}

void wl_server_send_focus(int wid, bool focused) noexcept {
    int cidx = -1, sidx = -1;
    if (!wl_find_wid(wid, cidx, sidx)) return;
    WlClient& c = g_wl.clients[cidx];
    WlSurface& s = c.surfaces[sidx];
    if (!c.active || c.disconnecting || !s.active) return;

    int32_t cw = 0, ch = 0;
    if (s.cur_buf_idx >= 0 && s.cur_buf_idx < kWlMaxClientBuffers && c.buffers[s.cur_buf_idx].active) {
        cw = c.buffers[s.cur_buf_idx].width;
        ch = c.buffers[s.cur_buf_idx].height;
    }
    if (s.xdg.maximized) wl_compute_max_client_dims(ui::g_ui.screen_w, ui::g_ui.screen_h, cw, ch);
    else if (s.geometry_w > 0 && s.geometry_h > 0) { cw = s.geometry_w; ch = s.geometry_h; }
    wl_xdg_send_toplevel_configure(c, s, cw, ch, focused, s.xdg.maximized);

    if (focused) wl_input_keyboard_focus(c, keyboard_target(c, sidx));
    else wl_popup_dismiss(c, s);
    (void)wl_client_flush(c);
}

static int hit_window(const WlClient& c, int root, int mx, int my, int& x, int& y,
                      bool wheel = false) noexcept {
    const int hit = wl_popup_hit(c, root, mx, my, x, y);
    if (hit >= 0) return hit;
    const auto& s = c.surfaces[root];
    const auto& w = ui::g_ui.wins[s.wid];
    x = mx - w.x - 1;
    y = my - w.y - 34;
    if (wheel && !c.grab_count) {
        x = ui::clamp_i(x, 0, ui::max_i(0, w.w - 3));
        y = ui::clamp_i(y, 0, ui::max_i(0, w.h - 36));
    } else if (!ui::pt_in_rect(x, y, 0, 0, w.w - 2, w.h - 35)) return -1;
    x += s.geometry_x;
    y += s.geometry_y;
    return wl_sub_hit(c, root, x, y);
}

void wl_server_update_pointer_hover(int mx, int my, bool motion) noexcept {
    if (ui::g_ui.start_open || ui::g_ui.quick_menu_open || ui::g_ui.tray_open ||
        ui::g_ui.dragging_win >= 0 || ui::g_ui.resizing_win >= 0) {
        send_pointer_leave_current();
        return;
    }
    for (int z = ui::CompositorState::kWinCount - 1; z >= 0; --z) {
        const int wid = ui::g_ui.z_order[z];
        const ui::FloatingWindow& w = ui::g_ui.wins[wid];
        if (!w.open || w.minimized || w.workspace != ui::g_ui.current_ws) continue;
        const bool inside = ui::pt_in_rect(mx, my, w.x, w.y, w.w, w.h);
        int cidx, sidx;
        if (!wl_find_wid(wid, cidx, sidx)) {
            if (!inside) continue;
            break;
        }
        WlClient& c = g_wl.clients[cidx];
        int rx, ry;
        sidx = hit_window(c, sidx, mx, my, rx, ry);
        if (sidx < 0 && !inside && !c.grab_count) continue;
        if (sidx < 0 || !c.pointer_id || c.disconnecting) {
            send_pointer_leave_current();
            return;
        }
        const bool entered_now = (g_wl.ptr_client != cidx || g_wl.ptr_surf != sidx || c.ptr_focus_surf != c.surfaces[sidx].obj_id);
        if (!entered_now && !motion) return;
        ensure_pointer_enter(cidx, sidx, rx, ry);
        if (!entered_now) {
            WlMsgBuilder mb{};
            mb.begin(c.pointer_id, WL_POINTER_EV_MOTION);
            mb.put_u32(wl_now_ms());
            mb.put_fixed_px(rx);
            mb.put_fixed_px(ry);
            queue_seat_event(c, mb);
        }
        send_pointer_frame(c);
        (void)wl_client_flush(c);
        return;
    }
    send_pointer_leave_current();
}

void wl_server_send_mouse(int wid, uint16_t kind, int mx, int my, uint8_t /*btns*/) noexcept {
    int cidx = -1, sidx = -1;
    if (!wl_find_wid(wid, cidx, sidx)) return;
    WlClient& c = g_wl.clients[cidx];
    const int root = sidx;
    int rx, ry;
    if (c.grab_count && (kind == 2 || kind == 4 || kind == 6) &&
        wl_popup_hit(c, root, mx, my, rx, ry) < 0) {
        wl_popup_dismiss(c, c.surfaces[c.grab_stack[0]]);
        wl_server_update_pointer_hover(mx, my, false);
        (void)wl_client_flush(c);
        return;
    }
    if (!c.active || c.disconnecting || !c.pointer_id) return;
    sidx = hit_window(c, root, mx, my, rx, ry);
    if (sidx < 0) return;
    if (kind != 1U && (g_wl.ptr_client != cidx || g_wl.ptr_surf != sidx || !c.ptr_focus_surf)) {
        ensure_pointer_enter(cidx, sidx, rx, ry);
        send_pointer_frame(c);
    } else {
        ensure_pointer_enter(cidx, sidx, rx, ry);
    }
    const uint32_t now = wl_now_ms();
    if (kind == 1U) {
        WlMsgBuilder mb{};
        mb.begin(c.pointer_id, WL_POINTER_EV_MOTION);
        mb.put_u32(now);
        mb.put_fixed_px(rx);
        mb.put_fixed_px(ry);
        queue_seat_event(c, mb);
    } else {
        uint32_t btn = WL_BTN_LEFT;
        uint32_t state = 1U;
        if (kind == 2U)      { btn = WL_BTN_LEFT;   state = 1U; }
        else if (kind == 3U) { btn = WL_BTN_LEFT;   state = 0U; }
        else if (kind == 4U) { btn = WL_BTN_RIGHT;  state = 1U; }
        else if (kind == 5U) { btn = WL_BTN_RIGHT;  state = 0U; }
        else if (kind == 6U) { btn = WL_BTN_MIDDLE; state = 1U; }
        else if (kind == 7U) { btn = WL_BTN_MIDDLE; state = 0U; }
        else return;

        WlMsgBuilder bb{};
        bb.begin(c.pointer_id, WL_POINTER_EV_BUTTON);
        const auto serial = wl_next_serial();
        if (state) {
            c.action_root = root;
            c.key_serial = c.grab_serial = 0;
            c.button_serial = serial;
        }
        bb.put_u32(serial);
        bb.put_u32(now);
        bb.put_u32(btn);
        bb.put_u32(state);
        queue_seat_event(c, bb);
    }
    send_pointer_frame(c);
    (void)wl_client_flush(c);
}

void wl_server_send_wheel(int wid, int mx, int my, int32_t steps) noexcept {
    if (steps == 0) return;
    int cidx = -1, sidx = -1;
    if (!wl_find_wid(wid, cidx, sidx)) return;
    WlClient& c = g_wl.clients[cidx];
    if (!c.active || c.disconnecting || c.pointer_id == 0U) return;
    int rx, ry;
    sidx = hit_window(c, sidx, mx, my, rx, ry, true);
    if (sidx < 0) return;
    ensure_pointer_enter(cidx, sidx, rx, ry);

    const uint32_t now = wl_now_ms();
    {
        WlMsgBuilder sb{};
        sb.begin(c.pointer_id, WL_POINTER_EV_AXIS_SOURCE);
        sb.put_u32(WL_POINTER_AXIS_SOURCE_WHEEL);
        queue_seat_event(c, sb);

        WlMsgBuilder db{};
        db.begin(c.pointer_id, WL_POINTER_EV_AXIS_DISCRETE);
        db.put_u32(WL_POINTER_AXIS_VERTICAL);
        db.put_i32(steps);
        queue_seat_event(c, db);
    }
    WlMsgBuilder ab{};
    ab.begin(c.pointer_id, WL_POINTER_EV_AXIS);
    ab.put_u32(now);
    ab.put_u32(WL_POINTER_AXIS_VERTICAL);
    ab.put_fixed_px(steps * 15);
    queue_seat_event(c, ab);

    send_pointer_frame(c);
    (void)wl_client_flush(c);
}

// Run before native titlebar, dock and desktop hit tests. Swallow the matching
// release of an outside press, even though that press already ended the grab.
bool wl_popup_button(uint16_t kind, int mx, int my) noexcept {
    if (kind < 2 || kind > 7) return false;
    const unsigned mask = 1U << (kind / 2);
    if (g_wl.consumed_buttons & mask) {
        g_wl.consumed_buttons &= ~mask;
        if (kind & 1U) return true;
    }
    const int wid = ui::g_ui.z_order[ui::CompositorState::kWinCount - 1];
    int ci, root, x, y;
    if (!wl_find_wid(wid, ci, root)) return false;
    auto& c = g_wl.clients[ci];
    if (!c.grab_count && wl_popup_hit(c, root, mx, my, x, y) < 0) return false;
    const int before = c.grab_count;
    wl_server_send_mouse(wid, kind, mx, my, ui::g_ui.mouse_btns);
    if (before && !c.grab_count && !(kind & 1U)) g_wl.consumed_buttons |= mask;
    return true;
}

static void deliver_key(WlClient& c, int sidx, uint8_t key) noexcept {
    if (!c.keyboard_id || c.disconnecting) return;
    const EvdevKeyMapping km = map_key_to_evdev(key);
    if (km.evdev_code == 0U) return;

    wl_input_keyboard_focus(c, keyboard_target(c, sidx));
    const uint32_t now = wl_now_ms();
    if (km.mods_depressed != 0U) {
        WlMsgBuilder mb{};
        mb.begin(c.keyboard_id, WL_KEYBOARD_EV_MODIFIERS);
        mb.put_u32(wl_next_serial());
        mb.put_u32(km.mods_depressed);
        mb.put_u32(0U);
        mb.put_u32(0U);
        mb.put_u32(0U);
        queue_seat_event(c, mb);
    }
    for (uint32_t st = 1U; ; ) {
        WlMsgBuilder kb{};
        kb.begin(c.keyboard_id, WL_KEYBOARD_EV_KEY);
        const auto serial = wl_next_serial();
        if (st) {
            c.action_root = sidx;
            c.button_serial = c.grab_serial = 0;
            c.key_serial = serial;
        }
        kb.put_u32(serial);
        kb.put_u32(now);
        kb.put_u32(km.evdev_code);
        kb.put_u32(st);
        queue_seat_event(c, kb);
        if (st == 0U) break;
        st = 0U;
    }
    if (km.mods_depressed != 0U) {
        WlMsgBuilder mb{};
        mb.begin(c.keyboard_id, WL_KEYBOARD_EV_MODIFIERS);
        mb.put_u32(wl_next_serial());
        mb.put_u32(0U);
        mb.put_u32(0U);
        mb.put_u32(0U);
        mb.put_u32(0U);
        queue_seat_event(c, mb);
    }
    (void)wl_client_flush(c);
}

bool wl_popup_escape() noexcept {
    const int wid = ui::g_ui.z_order[ui::CompositorState::kWinCount - 1];
    int ci, root;
    if (!wl_find_wid(wid, ci, root)) return false;
    auto& c = g_wl.clients[ci];
    for (int i = 0; i < c.popup_count; ++i) {
        auto& s = c.surfaces[c.popup_order[i]];
        if (s.popup.root != root || (c.grab_count && c.popup_order[i] != c.grab_stack[0])) continue;
        // GTK also tracks menus inside the client. Deliver the actual key to
        // the current focus before popup_done and the keyboard focus change.
        deliver_key(c, root, 0x1b);
        wl_popup_dismiss(c, s);
        wl_server_update_pointer_hover(ui::g_ui.mouse_x, ui::g_ui.mouse_y, false);
        (void)wl_client_flush(c);
        return true;
    }
    return false;
}

void wl_server_send_key(int wid, uint8_t key) noexcept {
    int ci, root;
    if (!wl_find_wid(wid, ci, root)) return;
    if (key == 0x1b && wid == ui::g_ui.z_order[ui::CompositorState::kWinCount - 1] &&
        wl_popup_escape()) return;
    deliver_key(g_wl.clients[ci], root, key);
}

} // namespace fipsos::wl
