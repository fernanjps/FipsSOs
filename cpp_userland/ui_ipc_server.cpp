#include "ui_ipc_server.hpp"
#include "ui_app_manifest.hpp"
#include "ui_ipc_proto.hpp"
#include "ui_wm.hpp"
#include "wayland/wl_server.hpp"

namespace fipsos::ui {

namespace ipc_detail {

uint32_t      g_listener_h = 0U;
ExtClientSlot g_ext[CompositorState::kMaxExtWins]{};

void zero_bytes(void* p, size_t n) noexcept {
    auto* b = reinterpret_cast<uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0;
}

void copy_bytes(void* dst, const void* src, size_t n) noexcept {
    auto* d = reinterpret_cast<uint8_t*>(dst);
    const auto* s = reinterpret_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
}

void log_ipc_tag(const char* msg) noexcept {
    constexpr char prefix[] = "[ui_ipc_server] ";
    char line[sizeof(prefix) + sizeof(g_ui.fmt)]{};
    size_t end = fmt_str_cap(line, sizeof(line), 0, prefix);
    end = fmt_str_cap(line, sizeof(line), end, msg);
    line[end++] = '\n';
    fipsos::sys_write(fipsos::FD_STDOUT, line, end);
}

int ext_idx_from_wid(int wid) noexcept {
    const int idx = wid - CompositorState::kNativeWinCount;
    return (idx >= 0 && idx < CompositorState::kMaxExtWins) ? idx : -1;
}

void release_surface(uint32_t vmo, const uint32_t* surface, uint64_t bytes) noexcept {
    if (surface != nullptr &&
        fipsos::sys_fips_cap(fipsos::wm::CAP_UNMAP_VMO, reinterpret_cast<uint64_t>(surface), bytes) != 0) {
        log_ipc_tag("Error al liberar mapeo VMO");
    }
    if (vmo != 0U) fipsos::sys_fips_cap(fipsos::wm::CAP_CLOSE, vmo);
}

void teardown_slot(int idx, const char* reason) noexcept {
    if (idx < 0 || idx >= CompositorState::kMaxExtWins) return;
    ExtClientSlot& s = g_ext[idx];
    if (!s.active) return;
    const int wid = CompositorState::kNativeWinCount + idx;
    if (g_ui.dragging_win == wid) g_ui.dragging_win = -1;
    if (g_ui.resizing_win == wid) {
        g_ui.resizing_win = -1;
        g_ui.resize_preview_w = 0;
        g_ui.resize_preview_h = 0;
    }
    g_ui.wins[wid].open = false;
    g_ui.wins[wid].minimized = false;
    if (g_ui.ext_owner[idx] == 1U) g_ui.ext_owner[idx] = 0U;

    release_surface(s.vmo_h, s.surface, s.surface_bytes);
    if (s.chan_h != 0U) {
        fipsos::sys_fips_cap(fipsos::wm::CAP_CLOSE, s.chan_h);
    }

    size_t p = 0;
    p = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), p, "Slot wid=");
    p = fmt_u32(g_ui.fmt, p, static_cast<uint32_t>(wid), sizeof(g_ui.fmt));
    p = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), p, " pid=");
    p = fmt_u32(g_ui.fmt, p, static_cast<uint32_t>(s.peer_pid), sizeof(g_ui.fmt));
    p = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), p, " cerrado (");
    p = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), p, reason);
    fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), p, ")");
    log_ipc_tag(g_ui.fmt);

    zero_bytes(&s, sizeof(s));
    if (!g_ui.should_exit) {
        for (int z = CompositorState::kWinCount - 1; z >= 0; --z) {
            const int cand = g_ui.z_order[z];
            if (cand != wid && g_ui.wins[cand].open && !g_ui.wins[cand].minimized &&
                g_ui.wins[cand].workspace == g_ui.current_ws) {
                focus_window(cand);
                break;
            }
        }
    }
}

void try_send_close(int idx) noexcept {
    ExtClientSlot& s = g_ext[idx];
    if (s.close_sent) return;
    const auto wid = static_cast<uint32_t>(CompositorState::kNativeWinCount + idx);
    const fipsos::wm::FipsWmEventPayload ev{FIPS_EV_CLOSE_REQ, 0U, 0, 0, 0U, 0U, 0U, 0U};
    s.close_sent = send_client_pkt(s.chan_h, s.proto_ver, FIPS_WM_OP_EVENT, wid, &ev, sizeof(ev));
}

} // namespace ipc_detail

using namespace ipc_detail;

void ipc_server_init() noexcept {
    zero_bytes(g_ext, sizeof(g_ext));
    const int64_t lh = fipsos::sys_fips_cap(
        fipsos::wm::CAP_SVC_REGISTER,
        reinterpret_cast<uint64_t>(FIPS_WM_SERVICE_NAME),
        str_len(FIPS_WM_SERVICE_NAME)
    );
    if (lh > 0) {
        g_listener_h = static_cast<uint32_t>(lh);
        log_ipc_tag("Servicio IPC 'fipsos.wm.v1' activo (proto v2: resize + clipboard)");
    } else {
        g_listener_h = 0U;
        log_ipc_tag("Error registrando servicio IPC");
    }
}

bool ipc_server_poll() noexcept {
    if (g_listener_h == 0U) return false;
    bool need_full = false;

    for (uint32_t a = 0; a < kMaxClientsPerPoll; ++a) {
        uint64_t peer_pid = 0ULL;
        const int64_t ch = fipsos::sys_fips_cap(
            fipsos::wm::CAP_SVC_ACCEPT, g_listener_h, reinterpret_cast<uint64_t>(&peer_pid)
        );
        if (ch <= 0) break;

        int free_idx = -1;
        for (int i = 0; i < CompositorState::kMaxExtWins; ++i) {
            if (!g_ext[i].active && g_ui.ext_owner[i] == 0U) { free_idx = i; break; }
        }
        if (free_idx < 0) {
            fipsos::sys_fips_cap(fipsos::wm::CAP_CLOSE, static_cast<uint64_t>(ch));
            break;
        }
        zero_bytes(&g_ext[free_idx], sizeof(ExtClientSlot));
        g_ui.ext_owner[free_idx]  = 1U;
        g_ext[free_idx].active    = true;
        g_ext[free_idx].proto_ver = FIPS_WM_PROTO_VERSION;
        g_ext[free_idx].chan_h    = static_cast<uint32_t>(ch);
        g_ext[free_idx].peer_pid  = peer_pid;
    }

    int dirty_wid = -1;
    int dirty_cnt = 0;
    for (int i = 0; i < CompositorState::kMaxExtWins; ++i) {
        if (!g_ext[i].active) continue;
        if (g_ext[i].close_pending) try_send_close(i);
        if (process_slot_messages(i, need_full)) {
            dirty_wid = CompositorState::kNativeWinCount + i;
            dirty_cnt += 1;
        }
        if (g_ext[i].active && g_ext[i].close_pending) {
            g_ext[i].close_ticks += 1U;
            if (g_ext[i].close_ticks > 45U) {
                teardown_slot(i, "close timeout");
                need_full = true;
            }
        }
    }

    if (need_full) {
        compose_all_to_backbuf();
        flip_full();
        return true;
    }
    if (dirty_cnt > 0) {
        if (dirty_cnt == 1 && dirty_wid >= CompositorState::kNativeWinCount &&
            g_ui.wins[dirty_wid].open && !g_ui.wins[dirty_wid].minimized &&
            g_ui.wins[dirty_wid].workspace == g_ui.current_ws &&
            g_ui.dragging_win < 0 && g_ui.resizing_win < 0) {
            const ExtClientSlot& s = g_ext[dirty_wid - CompositorState::kNativeWinCount];
            const Rect r{
                g_ui.wins[dirty_wid].x + 1 + s.dirty_rect.x,
                g_ui.wins[dirty_wid].y + 34 + s.dirty_rect.y,
                s.dirty_rect.w,
                s.dirty_rect.h
            };
            repaint_and_flip(r);
        } else {
            compose_all_to_backbuf();
            flip_full();
        }
        for (int i = 0; i < CompositorState::kMaxExtWins; ++i) g_ext[i].dirty = false;
        return true;
    }
    return false;
}

void ipc_server_shutdown() noexcept {
    uint64_t pids[CompositorState::kMaxExtWins]{};
    int pid_cnt = 0;
    for (int i = 0; i < CompositorState::kMaxExtWins; ++i) {
        if (g_ext[i].active) {
            if (g_ext[i].peer_pid != 0ULL) pids[pid_cnt++] = g_ext[i].peer_pid;
            g_ext[i].close_pending = true;
            try_send_close(i);
        }
    }
    for (int step = 0; step < 20; ++step) {
        bool any = false;
        for (int i = 0; i < CompositorState::kMaxExtWins; ++i) {
            if (g_ext[i].active) {
                any = true;
                bool dummy = false;
                process_slot_messages(i, dummy);
                if (g_ext[i].active) try_send_close(i);
            }
        }
        if (!any) break;
        fipsos::yield_sleep_ms(10);
    }
    for (int i = 0; i < CompositorState::kMaxExtWins; ++i) {
        if (g_ext[i].active) teardown_slot(i, "compositor shutdown");
    }
    if (g_listener_h != 0U) {
        fipsos::sys_fips_cap(fipsos::wm::CAP_CLOSE, g_listener_h);
        g_listener_h = 0U;
    }
    for (int i = 0; i < pid_cnt; ++i) {
        if (fipsos::sys_kill(pids[i], 0ULL) == 0) fipsos::sys_kill(pids[i], 9ULL);
    }
    for (int wait = 0; wait < 12; ++wait) {
        bool alive = false;
        for (int i = 0; i < pid_cnt; ++i) {
            if (fipsos::sys_kill(pids[i], 0ULL) == 0) alive = true;
        }
        if (!alive) break;
        fipsos::yield_sleep_ms(10);
    }
}

void ipc_server_draw_window(int wid, bool focused) noexcept {
    if (wl::wl_server_owns_wid(wid)) { wl::wl_server_draw_window(wid, focused); return; }
    const int idx = ext_idx_from_wid(wid);
    if (idx < 0 || !g_ext[idx].active || !g_ext[idx].has_window || g_ext[idx].surface == nullptr) return;
    const FloatingWindow& w = g_ui.wins[wid];
    const ExtClientSlot& s = g_ext[idx];
    draw_window_chrome(w, focused);

    const int cx0 = w.x + 1;
    const int cy0 = w.y + 34;
    const int x0 = max_i(0, max_i(cx0, g_ui.clip.x));
    const int y0 = max_i(0, max_i(cy0, g_ui.clip.y));
    const int x1 = min_i(g_ui.screen_w, min_i(cx0 + static_cast<int>(s.surf_w), g_ui.clip.x + g_ui.clip.w));
    const int y1 = min_i(g_ui.screen_h, min_i(cy0 + static_cast<int>(s.surf_h), g_ui.clip.y + g_ui.clip.h));
    if (x0 < x1 && y0 < y1) {
        const int fb_stride = g_ui.fb_pitch / 4;
        const int surf_stride = static_cast<int>(s.surf_w);
        for (int py = y0; py < y1; ++py) {
            const uint32_t* src_row = s.surface + (py - cy0) * surf_stride;
            uint32_t* dst_row = g_ui.backbuf + py * fb_stride;
            for (int px = x0; px < x1; ++px) {
                dst_row[px] = src_row[px - cx0] & 0x00FFFFFFU;
            }
        }
    }
    const UiThemePalette& pal = current_theme();
    stroke_round_rect(w.x, w.y, w.w, w.h, 10, focused ? pal.win_border_focused : pal.win_border_unfocused);
    if (!ipc_server_can_resize(wid)) return;

    // Subtle bottom-right resize grip indicator
    const int gx = w.x + w.w - 11;
    const int gy = w.y + w.h - 11;
    const uint32_t grip_col = focused ? pal.accent_bright : pal.text_secondary;
    fill_rect(gx + 5, gy + 1, 2, 2, grip_col);
    fill_rect(gx + 1, gy + 5, 2, 2, grip_col);
    fill_rect(gx + 5, gy + 5, 2, 2, grip_col);

    if (g_ui.resizing_win == wid && g_ui.resize_preview_w > 0 && g_ui.resize_preview_h > 0) {
        stroke_round_rect(w.x, w.y, g_ui.resize_preview_w + 2, g_ui.resize_preview_h + 35, 10, pal.accent_bright);
    }
}

void ipc_server_send_mouse(int wid, uint16_t kind, int screen_mx, int screen_my, uint8_t btns) noexcept {
    if (wl::wl_server_owns_wid(wid)) { wl::wl_server_send_mouse(wid, kind, screen_mx, screen_my, btns); return; }
    const int idx = ext_idx_from_wid(wid);
    if (idx < 0 || !g_ext[idx].has_window || g_ext[idx].close_pending) return;
    const FloatingWindow& w = g_ui.wins[wid];
    const int rx = screen_mx - (w.x + 1);
    const int ry = screen_my - (w.y + 34);
    if (rx < 0 || ry < 0 || rx >= static_cast<int>(g_ext[idx].surf_w) || ry >= static_cast<int>(g_ext[idx].surf_h)) return;
    const fipsos::wm::FipsWmEventPayload ev{
        kind, 0U, static_cast<int16_t>(rx), static_cast<int16_t>(ry), btns, 0U, 0U, 0U
    };
    (void)send_client_pkt(g_ext[idx].chan_h, g_ext[idx].proto_ver, FIPS_WM_OP_EVENT,
                          static_cast<uint32_t>(wid), &ev, sizeof(ev));
}

void ipc_server_send_key(int wid, uint8_t key) noexcept {
    if (wl::wl_server_owns_wid(wid)) { wl::wl_server_send_key(wid, key); return; }
    const int idx = ext_idx_from_wid(wid);
    if (idx < 0 || !g_ext[idx].has_window || g_ext[idx].close_pending) return;
    const fipsos::wm::FipsWmEventPayload ev{
        FIPS_EV_KEY_DOWN, static_cast<uint16_t>(key), 0, 0, 0U, 0U, 0U, static_cast<uint32_t>(key)
    };
    (void)send_client_pkt(g_ext[idx].chan_h, g_ext[idx].proto_ver, FIPS_WM_OP_EVENT,
                          static_cast<uint32_t>(wid), &ev, sizeof(ev));
}

void ipc_server_send_focus(int wid, bool focused) noexcept {
    if (wl::wl_server_owns_wid(wid)) { wl::wl_server_send_focus(wid, focused); return; }
    const int idx = ext_idx_from_wid(wid);
    if (idx < 0 || !g_ext[idx].has_window || g_ext[idx].close_pending) return;
    const fipsos::wm::FipsWmEventPayload ev{
        focused ? FIPS_EV_FOCUS_IN : FIPS_EV_FOCUS_OUT, 0U, 0, 0, 0U, 0U, 0U, 0U
    };
    (void)send_client_pkt(g_ext[idx].chan_h, g_ext[idx].proto_ver, FIPS_WM_OP_EVENT,
                          static_cast<uint32_t>(wid), &ev, sizeof(ev));
}

bool ipc_server_can_resize(int wid) noexcept {
    if (wl::wl_server_owns_wid(wid)) return wl::wl_server_can_resize(wid);
    const int idx = ext_idx_from_wid(wid);
    return idx >= 0 && g_ext[idx].has_window && !g_ext[idx].close_pending &&
        g_ext[idx].proto_ver == FIPS_WM_PROTO_VERSION;
}

void ipc_server_send_configure(int wid, uint16_t new_w, uint16_t new_h) noexcept {
    if (wl::wl_server_owns_wid(wid)) { wl::wl_server_send_configure(wid, new_w, new_h); return; }
    if (!ipc_server_can_resize(wid)) return;
    const int idx = ext_idx_from_wid(wid);
    const uint16_t cw = static_cast<uint16_t>(clamp_i(new_w, FIPS_WM_MIN_W, FIPS_WM_MAX_W));
    const uint16_t ch = static_cast<uint16_t>(clamp_i(new_h, FIPS_WM_MIN_H, FIPS_WM_MAX_H));
    g_ext[idx].config_seq += 1U;
    const fipsos::wm::FipsWmEventPayload ev{
        FIPS_EV_CONFIGURE, 0U, static_cast<int16_t>(cw), static_cast<int16_t>(ch), 0U, 0U, 0U, g_ext[idx].config_seq
    };
    (void)send_client_pkt(g_ext[idx].chan_h, g_ext[idx].proto_ver, FIPS_WM_OP_EVENT,
                          static_cast<uint32_t>(wid), &ev, sizeof(ev));
}

void ipc_server_request_close(int wid, bool force_repeat) noexcept {
    if (wl::wl_server_owns_wid(wid)) {
        int ci, si;
        if (!force_repeat && wl::wl_find_wid(wid, ci, si) && wl::g_wl.clients[ci].surfaces[si].close_sent) return;
        wl::wl_server_request_close(wid);
        return;
    }
    const int idx = ext_idx_from_wid(wid);
    if (idx < 0 || !g_ext[idx].active) return;
    if (g_ext[idx].close_pending) {
        if (!force_repeat) return;
        teardown_slot(idx, "forzado por doble clic");
        compose_all_to_backbuf();
        flip_full();
        return;
    }
    g_ext[idx].close_pending = true;
    g_ext[idx].close_ticks   = 0U;
    try_send_close(idx);
}

bool ipc_server_is_calc(int wid) noexcept {
    const int idx = ext_idx_from_wid(wid);
    if (idx < 0 || !g_ext[idx].active) return false;
    return g_ext[idx].title[0] == 'C' && g_ext[idx].title[1] == 'a' && g_ext[idx].title[2] == 'l';
}

bool ipc_server_is_editor(int wid) noexcept {
    const int idx = ext_idx_from_wid(wid);
    if (idx < 0 || !g_ext[idx].active) return false;
    return g_ext[idx].title[0] == 'E' && g_ext[idx].title[1] == 'd' && g_ext[idx].title[2] == 'i';
}

void ipc_server_kill_top_external() noexcept {
    for (int z = CompositorState::kWinCount - 1; z >= 0; --z) {
        const int wid = g_ui.z_order[z];
        if (wl::wl_server_owns_wid(wid)) {
            wl::wl_server_kill_wid(wid);
            return;
        }
        const int idx = ext_idx_from_wid(wid);
        if (idx >= 0 && g_ext[idx].active && g_ext[idx].peer_pid != 0ULL) {
            fipsos::sys_kill(g_ext[idx].peer_pid, 9ULL);
            size_t p = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), 0, "SIGKILL enviado a pid=");
            fmt_u32(g_ui.fmt, p, static_cast<uint32_t>(g_ext[idx].peer_pid), sizeof(g_ui.fmt));
            log_ipc_tag(g_ui.fmt);
            return;
        }
    }
}

void ipc_server_resize_top_external(int dw, int dh) noexcept {
    for (int z = CompositorState::kWinCount - 1; z >= 0; --z) {
        const int wid = g_ui.z_order[z];
        const int idx = ext_idx_from_wid(wid);
        if (ipc_server_can_resize(wid)) {
            const int cur_w = wl::wl_server_owns_wid(wid) ? (g_ui.wins[wid].w - 2) : static_cast<int>(g_ext[idx].surf_w);
            const int cur_h = wl::wl_server_owns_wid(wid) ? (g_ui.wins[wid].h - 35) : static_cast<int>(g_ext[idx].surf_h);
            const int nw = clamp_i(cur_w + dw, FIPS_WM_MIN_W, FIPS_WM_MAX_W);
            const int nh = clamp_i(cur_h + dh, FIPS_WM_MIN_H, FIPS_WM_MAX_H);
            ipc_server_send_configure(wid, static_cast<uint16_t>(nw), static_cast<uint16_t>(nh));
            return;
        }
    }
}

void ipc_server_spawn_editor(const char* file_path, bool create_new) noexcept {
    const char* argv_buf[4]{};
    argv_buf[0] = "/bin/fips_editor.elf";
    if (create_new && file_path != nullptr && file_path[0] != '\0') {
        argv_buf[1] = "--new";
        argv_buf[2] = file_path;
        argv_buf[3] = nullptr;
    } else if (file_path != nullptr && file_path[0] != '\0') {
        argv_buf[1] = file_path;
        argv_buf[2] = nullptr;
    } else {
        argv_buf[1] = nullptr;
    }
    uint64_t sflags = 0;
    if (!app_manifest_spawn_flags_for_path("/bin/fips_editor.elf", sflags)) {
        set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "Editor sin perfil de capacidades valido");
        return;
    }
    const int64_t cpid = fipsos::sys_fips_spawn(
        "/bin/fips_editor.elf", argv_buf, nullptr, sflags
    );
    if (cpid > 0) {
        g_ui.app_launches += 1U;
        set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "IPC Spawn: Editor FipSOs");
    }
}

} // namespace fipsos::ui
