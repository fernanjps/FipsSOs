#include "ui_ipc_server.hpp"
#include "ui_wm.hpp"
#include "fipsos_wm.hpp"

namespace fipsos::ui {

namespace {

constexpr uint32_t kMaxClientsPerPoll = 4U;
constexpr uint32_t kMaxMsgsPerClient  = 16U;

struct ExtClientSlot {
    bool      active;
    bool      hello_ok;
    bool      has_window;
    bool      dirty;
    bool      close_pending;
    uint32_t  close_ticks;
    uint32_t  chan_h;
    uint32_t  vmo_h;
    uint64_t  peer_pid;
    const uint32_t* surface;
    uint64_t  surface_bytes;
    uint16_t  surf_w;
    uint16_t  surf_h;
    uint32_t  accent_rgb;
    char      title[48];
    Rect      dirty_rect;
};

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

bool send_client_pkt(uint32_t ch, uint16_t type, uint32_t win_id, const void* payload, uint32_t psz) noexcept {
    if (ch == 0U || psz > 128U) return false;
    uint8_t buf[sizeof(fipsos::wm::FipsWmHeader) + 128]{};
    const fipsos::wm::FipsWmHeader hdr{
        FIPS_WM_PROTO_MAGIC, FIPS_WM_PROTO_VERSION, type, win_id, psz
    };
    copy_bytes(buf, &hdr, sizeof(hdr));
    if (payload != nullptr && psz > 0U) {
        copy_bytes(buf + sizeof(hdr), payload, psz);
    }
    fipsos::wm::FipsChanMsg msg{};
    msg.data_ptr = reinterpret_cast<uint64_t>(buf);
    msg.data_len = static_cast<uint32_t>(sizeof(hdr)) + psz;
    msg.atten_rights = 0xFFFFFFFFU;
    return fipsos::sys_fips_cap(fipsos::wm::CAP_CHAN_MSG_SEND, ch, reinterpret_cast<uint64_t>(&msg)) == 0;
}

void send_error_pkt(uint32_t ch, uint32_t wid, int32_t err, uint32_t bad_op) noexcept {
    const fipsos::wm::FipsWmErrorPayload ep{err, bad_op};
    (void)send_client_pkt(ch, FIPS_WM_OP_ERROR, wid, &ep, sizeof(ep));
}

void teardown_slot(int idx, const char* reason) noexcept {
    if (idx < 0 || idx >= CompositorState::kMaxExtWins) return;
    ExtClientSlot& s = g_ext[idx];
    if (!s.active) return;
    const int wid = CompositorState::kNativeWinCount + idx;
    if (g_ui.dragging_win == wid) g_ui.dragging_win = -1;
    g_ui.wins[wid].open = false;
    g_ui.wins[wid].minimized = false;

    if (s.surface != nullptr && s.surface_bytes > 0ULL) {
        fipsos::sys_fips_cap(
            fipsos::wm::CAP_UNMAP_VMO,
            reinterpret_cast<uint64_t>(s.surface),
            s.surface_bytes
        );
    }
    if (s.vmo_h != 0U) {
        fipsos::sys_fips_cap(fipsos::wm::CAP_CLOSE, s.vmo_h);
    }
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

void sanitize_title(char* dst, size_t cap, const char* src) noexcept {
    if (cap == 0) return;
    size_t out = 0;
    for (size_t i = 0; i < cap - 1 && src[i] != '\0'; ++i) {
        const uint8_t ch = static_cast<uint8_t>(src[i]);
        dst[out++] = (ch >= 0x20U && ch <= 0x7EU) ? static_cast<char>(ch) : ' ';
    }
    if (out == 0) {
        set_cstr(dst, cap, "App Externa");
    } else {
        dst[out] = '\0';
    }
}

void handle_create_window(int idx, const uint8_t* payload, uint32_t psz, const uint32_t* handles, uint32_t hcnt) noexcept {
    ExtClientSlot& s = g_ext[idx];
    const int wid = CompositorState::kNativeWinCount + idx;
    auto reject = [&](int32_t code) {
        for (uint32_t i = 0; i < hcnt; ++i) {
            if (handles[i] != 0U) fipsos::sys_fips_cap(fipsos::wm::CAP_CLOSE, handles[i]);
        }
        send_error_pkt(s.chan_h, 0U, code, FIPS_WM_OP_CREATE_WINDOW);
        teardown_slot(idx, "CREATE_WINDOW invalido");
    };

    if (s.has_window || psz != sizeof(fipsos::wm::FipsWmCreatePayload) || hcnt != 1U || handles[0] == 0U) {
        reject(-22);
        return;
    }
    fipsos::wm::FipsWmCreatePayload req{};
    copy_bytes(&req, payload, sizeof(req));
    if (req.w < FIPS_WM_MIN_W || req.w > FIPS_WM_MAX_W ||
        req.h < FIPS_WM_MIN_H || req.h > FIPS_WM_MAX_H) {
        reject(-22);
        return;
    }

    const uint64_t req_bytes = static_cast<uint64_t>(req.w) * static_cast<uint64_t>(req.h) * 4ULL;
    const uint64_t map_bytes = (req_bytes + 4095ULL) & ~4095ULL;
    uint64_t vmo_real_bytes = 0ULL;
    if (fipsos::sys_fips_cap(fipsos::wm::CAP_VMO_INFO, handles[0], reinterpret_cast<uint64_t>(&vmo_real_bytes)) != 0 ||
        map_bytes > vmo_real_bytes) {
        reject(-22);
        return;
    }
    const int64_t mapped = fipsos::sys_fips_cap(
        fipsos::wm::CAP_MAP_VMO, handles[0], fipsos::wm::PROT_READ, 0ULL, map_bytes
    );
    if (mapped <= 0) {
        reject(-12);
        return;
    }

    s.has_window    = true;
    s.vmo_h         = handles[0];
    s.surface       = reinterpret_cast<const uint32_t*>(mapped);
    s.surface_bytes = map_bytes;
    s.surf_w        = req.w;
    s.surf_h        = req.h;
    s.accent_rgb    = (req.accent_rgb != 0U) ? (req.accent_rgb & 0x00FFFFFFU) : 0xF59E0BU;
    sanitize_title(s.title, sizeof(s.title), req.title);
    s.dirty       = true;
    s.dirty_rect  = Rect{0, 0, req.w, req.h};

    const int win_w = static_cast<int>(req.w) + 2;
    const int win_h = static_cast<int>(req.h) + 35;
    int wx = (idx == 0) ? 180 : ((idx == 1) ? 504 : (192 + idx * 32));
    int wy = (idx == 0) ? 84  : ((idx == 1) ? 116 : (88 + idx * 24));
    wx = clamp_i(wx, 12, max_i(12, g_ui.screen_w - win_w - 12));
    wy = clamp_i(wy, 12, max_i(12, g_ui.taskbar_y - win_h - 8));

    g_ui.wins[wid] = FloatingWindow{
        wid, wx, wy, win_w, win_h, true, false, s.accent_rgb, s.title, g_ui.current_ws
    };
    g_ui.start_open = false;
    g_ui.quick_menu_open = false;
    g_ui.tray_open = false;

    const fipsos::wm::FipsWmCreatedPayload ack{
        static_cast<uint32_t>(wid), req.w, req.h, static_cast<uint32_t>(req.w) * 4U, 0, 0U
    };
    if (!send_client_pkt(s.chan_h, FIPS_WM_OP_WINDOW_CREATED, static_cast<uint32_t>(wid), &ack, sizeof(ack))) {
        teardown_slot(idx, "fallo al confirmar ventana");
        return;
    }
    focus_window(wid);

    size_t p = 0;
    p = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), p, "Ventana externa wid=");
    p = fmt_u32(g_ui.fmt, p, static_cast<uint32_t>(wid), sizeof(g_ui.fmt));
    p = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), p, " pid=");
    p = fmt_u32(g_ui.fmt, p, static_cast<uint32_t>(s.peer_pid), sizeof(g_ui.fmt));
    p = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), p, " (");
    p = fmt_u32(g_ui.fmt, p, req.w, sizeof(g_ui.fmt));
    p = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), p, "x");
    p = fmt_u32(g_ui.fmt, p, req.h, sizeof(g_ui.fmt));
    fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), p, ")");
    log_ipc_tag(g_ui.fmt);
}

int clipped_end(int32_t origin, int32_t extent, int limit) noexcept {
    const int64_t end = static_cast<int64_t>(origin) + extent;
    return end <= 0 ? 0 : (end >= limit ? limit : static_cast<int>(end));
}

bool process_slot_messages(int idx, bool& need_full_compose) noexcept {
    ExtClientSlot& s = g_ext[idx];
    bool any_dirty = false;
    for (uint32_t m = 0; m < kMaxMsgsPerClient && s.active; ++m) {
        uint8_t buf[512]{};
        fipsos::wm::FipsChanMsg msg{};
        msg.data_ptr = reinterpret_cast<uint64_t>(buf);
        msg.data_cap = sizeof(buf);
        const int64_t rc = fipsos::sys_fips_cap(
            fipsos::wm::CAP_CHAN_MSG_RECV, s.chan_h, reinterpret_cast<uint64_t>(&msg)
        );
        if (rc == -11) break; // -EAGAIN
        if (rc < 0) {
            teardown_slot(idx, "EPIPE");
            need_full_compose = true;
            return true;
        }
        auto close_extras = [&](uint32_t start) {
            for (uint32_t k = start; k < msg.handle_count && k < 4U; ++k) {
                if (msg.handles[k] != 0U) fipsos::sys_fips_cap(fipsos::wm::CAP_CLOSE, msg.handles[k]);
            }
        };
        if (msg.data_len < sizeof(fipsos::wm::FipsWmHeader)) {
            close_extras(0U);
            send_error_pkt(s.chan_h, 0U, -22, 0U);
            teardown_slot(idx, "cabecera corta");
            need_full_compose = true;
            return true;
        }
        fipsos::wm::FipsWmHeader hdr{};
        copy_bytes(&hdr, buf, sizeof(hdr));
        const auto wid = static_cast<uint32_t>(CompositorState::kNativeWinCount + idx);
        const bool hello = hdr.type == FIPS_WM_OP_HELLO && !s.hello_ok && hdr.win_id == 0 &&
            hdr.payload_sz == sizeof(fipsos::wm::FipsWmHelloPayload) && msg.handle_count == 0;
        const bool create = hdr.type == FIPS_WM_OP_CREATE_WINDOW && s.hello_ok && !s.has_window &&
            hdr.win_id == 0 && hdr.payload_sz == sizeof(fipsos::wm::FipsWmCreatePayload) && msg.handle_count == 1;
        const bool window_op = s.has_window && hdr.win_id == wid && msg.handle_count == 0 &&
            ((hdr.type == FIPS_WM_OP_COMMIT_FRAME && hdr.payload_sz == sizeof(fipsos::wm::FipsWmCommitPayload)) ||
             (hdr.type == FIPS_WM_OP_DESTROY_WINDOW && hdr.payload_sz == 0));
        if (hdr.magic != FIPS_WM_PROTO_MAGIC || hdr.version != FIPS_WM_PROTO_VERSION ||
            hdr.payload_sz != msg.data_len - sizeof(hdr) || !(hello || create || window_op)) {
            close_extras(0U);
            send_error_pkt(s.chan_h, hdr.win_id, -22, hdr.type);
            teardown_slot(idx, "cabecera o secuencia invalida");
            need_full_compose = true;
            return true;
        }
        const uint8_t* pay = buf + sizeof(hdr);
        if (hdr.type == FIPS_WM_OP_HELLO) {
            fipsos::wm::FipsWmHelloPayload hp{};
            copy_bytes(&hp, pay, sizeof(hp));
            if (hp.flags != 0 || hp.client_pid != s.peer_pid) {
                send_error_pkt(s.chan_h, 0, -22, hdr.type);
                teardown_slot(idx, "HELLO invalido");
                need_full_compose = true;
                return true;
            }
            s.hello_ok = true;
        } else if (hdr.type == FIPS_WM_OP_CREATE_WINDOW) {
            handle_create_window(idx, pay, hdr.payload_sz, msg.handles, msg.handle_count);
            need_full_compose = true;
            any_dirty = true;
        } else if (hdr.type == FIPS_WM_OP_COMMIT_FRAME) {
            fipsos::wm::FipsWmCommitPayload cp{};
            copy_bytes(&cp, pay, sizeof(cp));
            const int sw = static_cast<int>(s.surf_w);
            const int sh = static_cast<int>(s.surf_h);
            if (cp.dw <= 0 || cp.dh <= 0) {
                s.dirty_rect = Rect{0, 0, sw, sh};
            } else {
                const int x0 = clamp_i(cp.dx, 0, sw);
                const int y0 = clamp_i(cp.dy, 0, sh);
                const int x1 = clipped_end(cp.dx, cp.dw, sw);
                const int y1 = clipped_end(cp.dy, cp.dh, sh);
                s.dirty_rect = (x0 < x1 && y0 < y1) ? Rect{x0, y0, x1 - x0, y1 - y0} : Rect{0, 0, sw, sh};
            }
            s.dirty = true;
            any_dirty = true;
        } else if (hdr.type == FIPS_WM_OP_DESTROY_WINDOW) {
            close_extras(0U);
            teardown_slot(idx, "DESTROY_WINDOW");
            need_full_compose = true;
            return true;
        } else {
            close_extras(0U);
            send_error_pkt(s.chan_h, hdr.win_id, -22, hdr.type);
            teardown_slot(idx, "opcode desconocido");
            need_full_compose = true;
            return true;
        }
    }
    return any_dirty;
}

} // namespace

void ipc_server_init() noexcept {
    zero_bytes(g_ext, sizeof(g_ext));
    const int64_t lh = fipsos::sys_fips_cap(
        fipsos::wm::CAP_SVC_REGISTER,
        reinterpret_cast<uint64_t>(FIPS_WM_SERVICE_NAME),
        str_len(FIPS_WM_SERVICE_NAME)
    );
    if (lh > 0) {
        g_listener_h = static_cast<uint32_t>(lh);
        log_ipc_tag("Servicio IPC 'fipsos.wm.v1' activo");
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
            if (!g_ext[i].active) {
                free_idx = i;
                break;
            }
        }
        if (free_idx < 0) {
            fipsos::sys_fips_cap(fipsos::wm::CAP_CLOSE, static_cast<uint64_t>(ch));
            break;
        }
        zero_bytes(&g_ext[free_idx], sizeof(ExtClientSlot));
        g_ext[free_idx].active   = true;
        g_ext[free_idx].chan_h   = static_cast<uint32_t>(ch);
        g_ext[free_idx].peer_pid = peer_pid;
    }

    int dirty_wid = -1;
    int dirty_cnt = 0;
    for (int i = 0; i < CompositorState::kMaxExtWins; ++i) {
        if (!g_ext[i].active) continue;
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
            g_ui.wins[dirty_wid].workspace == g_ui.current_ws && g_ui.dragging_win < 0) {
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
            const fipsos::wm::FipsWmEventPayload ev{FIPS_EV_CLOSE_REQ, 0U, 0, 0, 0U, 0U, 0U, 0U};
            (void)send_client_pkt(
                g_ext[i].chan_h, FIPS_WM_OP_EVENT, static_cast<uint32_t>(CompositorState::kNativeWinCount + i),
                &ev, sizeof(ev)
            );
        }
    }
    for (int step = 0; step < 20; ++step) {
        bool any = false;
        for (int i = 0; i < CompositorState::kMaxExtWins; ++i) {
            if (g_ext[i].active) {
                any = true;
                bool dummy = false;
                process_slot_messages(i, dummy);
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
        if (fipsos::sys_kill(pids[i], 0ULL) == 0) {
            fipsos::sys_kill(pids[i], 9ULL);
        }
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
}

void ipc_server_send_mouse(int wid, uint16_t kind, int screen_mx, int screen_my, uint8_t btns) noexcept {
    const int idx = ext_idx_from_wid(wid);
    if (idx < 0 || !g_ext[idx].active || !g_ext[idx].has_window) return;
    const FloatingWindow& w = g_ui.wins[wid];
    const int rx = screen_mx - (w.x + 1);
    const int ry = screen_my - (w.y + 34);
    if (rx < 0 || ry < 0 || rx >= static_cast<int>(g_ext[idx].surf_w) || ry >= static_cast<int>(g_ext[idx].surf_h)) {
        return;
    }
    const fipsos::wm::FipsWmEventPayload ev{
        kind, 0U, static_cast<int16_t>(rx), static_cast<int16_t>(ry), btns, 0U, 0U, 0U
    };
    (void)send_client_pkt(g_ext[idx].chan_h, FIPS_WM_OP_EVENT, static_cast<uint32_t>(wid), &ev, sizeof(ev));
}

void ipc_server_send_key(int wid, uint8_t key) noexcept {
    const int idx = ext_idx_from_wid(wid);
    if (idx < 0 || !g_ext[idx].active || !g_ext[idx].has_window) return;
    const fipsos::wm::FipsWmEventPayload ev{
        FIPS_EV_KEY_DOWN, static_cast<uint16_t>(key), 0, 0, 0U, 0U, 0U, static_cast<uint32_t>(key)
    };
    (void)send_client_pkt(g_ext[idx].chan_h, FIPS_WM_OP_EVENT, static_cast<uint32_t>(wid), &ev, sizeof(ev));
}

void ipc_server_send_focus(int wid, bool focused) noexcept {
    const int idx = ext_idx_from_wid(wid);
    if (idx < 0 || !g_ext[idx].active || !g_ext[idx].has_window) return;
    const fipsos::wm::FipsWmEventPayload ev{
        focused ? FIPS_EV_FOCUS_IN : FIPS_EV_FOCUS_OUT, 0U, 0, 0, 0U, 0U, 0U, 0U
    };
    (void)send_client_pkt(g_ext[idx].chan_h, FIPS_WM_OP_EVENT, static_cast<uint32_t>(wid), &ev, sizeof(ev));
}

void ipc_server_request_close(int wid) noexcept {
    const int idx = ext_idx_from_wid(wid);
    if (idx < 0 || !g_ext[idx].active) return;
    if (g_ext[idx].close_pending) {
        teardown_slot(idx, "forzado por doble clic");
        compose_all_to_backbuf();
        flip_full();
        return;
    }
    g_ext[idx].close_pending = true;
    g_ext[idx].close_ticks   = 0U;
    const fipsos::wm::FipsWmEventPayload ev{FIPS_EV_CLOSE_REQ, 0U, 0, 0, 0U, 0U, 0U, 0U};
    if (!send_client_pkt(g_ext[idx].chan_h, FIPS_WM_OP_EVENT, static_cast<uint32_t>(wid), &ev, sizeof(ev))) {
        teardown_slot(idx, "EPIPE al cerrar");
        compose_all_to_backbuf();
        flip_full();
    }
}

bool ipc_server_is_calc(int wid) noexcept {
    const int idx = ext_idx_from_wid(wid);
    if (idx < 0 || !g_ext[idx].active) return false;
    return g_ext[idx].title[0] == 'C' && g_ext[idx].title[1] == 'a' && g_ext[idx].title[2] == 'l';
}

void ipc_server_kill_top_external() noexcept {
    for (int z = CompositorState::kWinCount - 1; z >= 0; --z) {
        const int wid = g_ui.z_order[z];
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

} // namespace fipsos::ui
