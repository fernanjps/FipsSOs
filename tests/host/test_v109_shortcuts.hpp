// Shares the socket pair and live xdg resources of wl_host_popups.
void check_shortcuts() {
    using namespace fipsos;
    auto& state = ui::g_ui;
    constexpr int last = ui::CompositorState::kWinCount - 1;
    auto press = [&](uint32_t key, int target) {
        assert(ui::dispatch_window_shortcut(key));
        assert(state.z_order[last] == target && !state.wins[target].minimized);
        drain();
        for (unsigned p = 0; p < peer.rx_len;) {
            WlMsgHeader h{};
            assert(wl_parse_header(peer.rx_buf + p, peer.rx_len - p, h) == 1);
            assert(h.obj_id != 6 || h.opcode != WL_KEYBOARD_EV_KEY);
            p += h.size;
        }
    };
    assert(!ui::dispatch_window_shortcut('\t') && !ui::dispatch_window_shortcut('f'));
    press(GUI_EV_SUPER_COMBO_BASE | 'f', wid);
    press(GUI_EV_SUPER_COMBO_BASE | 'F', wid);
    assert(ui::launches == 1);
    std::strcpy(client.surfaces[0].app_id, "org.mozilla.Firefox");
    ui::focus_window(1);
    state.wins[1].workspace = 2;
    ui::focus_window(2);
    press(GUI_EV_SUPER_COMBO_BASE | 't', 4);
    press(GUI_EV_SUPER_COMBO_BASE | 'T', 4);
    press(GUI_EV_SUPER_COMBO_BASE | 'f', wid);
    assert(ui::launches == 1 && client.kbd_focus_surf == 10);
    nested_menus();
    wl_server_update_pointer_hover(330, 212);
    assert(client.ptr_focus_surf == 30);
    state.wins[4].minimized = true;
    state.wins[4].w = state.wins[4].h = 400;
    press(GUI_EV_ALT_TAB, 4);
    assert(event(32, XDG_POPUP_EV_POPUP_DONE) < event(22, XDG_POPUP_EV_POPUP_DONE));
    assert(!client.grab_count && !client.popup_count && !client.kbd_focus_surf && !client.ptr_focus_surf);
    destroy_role(30);
    destroy_role(20);
    press(GUI_EV_ALT_TAB, 2);
    press(GUI_EV_ALT_TAB, wid);
    assert(client.kbd_focus_surf == 10 && client.ptr_focus_surf == 10);
    press(GUI_EV_ALT_SHIFT_TAB, 2);
    press(GUI_EV_ALT_SHIFT_TAB, 4);
    press(GUI_EV_ALT_SHIFT_TAB, wid);
    assert(client.kbd_focus_surf == 10 && client.ptr_focus_surf == 10);
    bool seen[ui::CompositorState::kWinCount]{};
    for (int w : state.z_order) { assert(!seen[w]); seen[w] = true; }
    for (int w : {1, 2, 4}) state.wins[w] = {};
    client.surfaces[0].app_id[0] = 0;
}
