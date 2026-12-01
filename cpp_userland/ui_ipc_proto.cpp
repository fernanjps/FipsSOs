#include "ui_ipc_proto.hpp"
#include "ui_wm.hpp"
#include "ui_clipboard.hpp"

namespace fipsos::ui::ipc_detail {

namespace {

uint8_t g_ipc_tx[kMaxIpcMsgBytes]{};
uint8_t g_ipc_rx[kMaxIpcMsgBytes]{};
uint8_t g_clip_tx[sizeof(fipsos::wm::FipsWmClipHeader) + FIPS_WM_CLIP_MAX]{};

void sanitize_title(char* dst, size_t cap, const char* src) noexcept {
    if (cap == 0) return;
    size_t out = 0;
    for (size_t i = 0; i < cap - 1 && src[i] != '\0'; ++i) {
        const uint8_t ch = static_cast<uint8_t>(src[i]);
        dst[out++] = (ch >= 0x20U && ch <= 0x7EU) ? static_cast<char>(ch) : ' ';
    }
    if (out == 0) set_cstr(dst, cap, "App Externa");
    else dst[out] = '\0';
}

int clipped_end(int32_t origin, int32_t extent, int limit) noexcept {
    const int64_t end = static_cast<int64_t>(origin) + extent;
    return end <= 0 ? 0 : (end >= limit ? limit : static_cast<int>(end));
}

void handle_create_window(int idx, const uint8_t* payload, uint32_t psz,
                          const uint32_t* handles, uint32_t hcnt) noexcept {
    ExtClientSlot& s = g_ext[idx];
    const int wid = CompositorState::kNativeWinCount + idx;
    auto reject = [&](int32_t code) {
        for (uint32_t i = 0; i < hcnt; ++i) {
            if (handles[i] != 0U) fipsos::sys_fips_cap(fipsos::wm::CAP_CLOSE, handles[i]);
        }
        send_error_pkt(s.chan_h, s.proto_ver, 0U, code, FIPS_WM_OP_CREATE_WINDOW);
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
    if (!send_client_pkt(s.chan_h, s.proto_ver, FIPS_WM_OP_WINDOW_CREATED,
                         static_cast<uint32_t>(wid), &ack, sizeof(ack))) {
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

void handle_attach_buffer(int idx, const uint8_t* payload, uint32_t psz,
                          const uint32_t* handles, uint32_t hcnt) noexcept {
    ExtClientSlot& s = g_ext[idx];
    const uint32_t wid = static_cast<uint32_t>(CompositorState::kNativeWinCount + idx);
    auto fail_resize = [&](int16_t status) {
        for (uint32_t i = 0; i < hcnt; ++i) {
            if (handles[i] != 0U) fipsos::sys_fips_cap(fipsos::wm::CAP_CLOSE, handles[i]);
        }
        const fipsos::wm::FipsWmAckResizePayload ack{wid, s.surf_w, s.surf_h, static_cast<uint32_t>(s.surf_w) * 4U, status, 0U};
        (void)send_client_pkt(s.chan_h, s.proto_ver, FIPS_WM_OP_ACK_RESIZE, wid, &ack, sizeof(ack));
    };

    if (!s.has_window || psz != sizeof(fipsos::wm::FipsWmAttachPayload) || hcnt != 1U || handles[0] == 0U) {
        fail_resize(-22);
        return;
    }
    fipsos::wm::FipsWmAttachPayload req{};
    copy_bytes(&req, payload, sizeof(req));
    if (req.w < FIPS_WM_MIN_W || req.w > FIPS_WM_MAX_W ||
        req.h < FIPS_WM_MIN_H || req.h > FIPS_WM_MAX_H) {
        fail_resize(-22);
        return;
    }

    const uint64_t req_bytes = static_cast<uint64_t>(req.w) * static_cast<uint64_t>(req.h) * 4ULL;
    const uint64_t map_bytes = (req_bytes + 4095ULL) & ~4095ULL;
    uint64_t vmo_real_bytes = 0ULL;
    if (fipsos::sys_fips_cap(fipsos::wm::CAP_VMO_INFO, handles[0], reinterpret_cast<uint64_t>(&vmo_real_bytes)) != 0 ||
        map_bytes > vmo_real_bytes) {
        fail_resize(-22);
        return;
    }
    const int64_t mapped = fipsos::sys_fips_cap(
        fipsos::wm::CAP_MAP_VMO, handles[0], fipsos::wm::PROT_READ, 0ULL, map_bytes
    );
    if (mapped <= 0) {
        fail_resize(-12);
        return;
    }

    // Deterministically unmap and close old VMO before installing the new one
    if (s.surface != nullptr && s.surface_bytes > 0ULL) {
        fipsos::sys_fips_cap(fipsos::wm::CAP_UNMAP_VMO, reinterpret_cast<uint64_t>(s.surface), s.surface_bytes);
    }
    if (s.vmo_h != 0U) {
        fipsos::sys_fips_cap(fipsos::wm::CAP_CLOSE, s.vmo_h);
    }

    s.vmo_h         = handles[0];
    s.surface       = reinterpret_cast<const uint32_t*>(mapped);
    s.surface_bytes = map_bytes;
    s.surf_w        = req.w;
    s.surf_h        = req.h;
    s.dirty         = true;
    s.dirty_rect    = Rect{0, 0, req.w, req.h};

    FloatingWindow& fw = g_ui.wins[wid];
    fw.w = static_cast<int>(req.w) + 2;
    fw.h = static_cast<int>(req.h) + 35;
    fw.x = clamp_i(fw.x, 8, max_i(8, g_ui.screen_w - fw.w - 8));
    fw.y = clamp_i(fw.y, 8, max_i(8, g_ui.taskbar_y - fw.h - 6));

    const fipsos::wm::FipsWmAckResizePayload ack{
        wid, req.w, req.h, static_cast<uint32_t>(req.w) * 4U, 0, 0U
    };
    if (!send_client_pkt(s.chan_h, s.proto_ver, FIPS_WM_OP_ACK_RESIZE, wid, &ack, sizeof(ack))) {
        teardown_slot(idx, "fallo al confirmar resize");
        return;
    }

    size_t p = 0;
    p = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), p, "Resize wid=");
    p = fmt_u32(g_ui.fmt, p, wid, sizeof(g_ui.fmt));
    p = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), p, " -> ");
    p = fmt_u32(g_ui.fmt, p, req.w, sizeof(g_ui.fmt));
    p = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), p, "x");
    p = fmt_u32(g_ui.fmt, p, req.h, sizeof(g_ui.fmt));
    fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), p, " OK");
    log_ipc_tag(g_ui.fmt);
}

void handle_clipboard_set(int idx, const uint8_t* payload, uint32_t psz) noexcept {
    const ExtClientSlot& s = g_ext[idx];
    const uint32_t wid = static_cast<uint32_t>(CompositorState::kNativeWinCount + idx);
    if (psz < sizeof(fipsos::wm::FipsWmClipHeader)) {
        send_error_pkt(s.chan_h, s.proto_ver, wid, -22, FIPS_WM_OP_CLIPBOARD_SET);
        return;
    }
    fipsos::wm::FipsWmClipHeader ch{};
    copy_bytes(&ch, payload, sizeof(ch));
    if (ch.len > FIPS_WM_CLIP_MAX || ch.len != psz - sizeof(ch)) {
        send_error_pkt(s.chan_h, s.proto_ver, wid, -22, FIPS_WM_OP_CLIPBOARD_SET);
        return;
    }
    clipboard_set(reinterpret_cast<const char*>(payload + sizeof(ch)), ch.len);
    size_t p = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), 0, "Clipboard SET wid=");
    p = fmt_u32(g_ui.fmt, p, wid, sizeof(g_ui.fmt));
    p = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), p, " bytes=");
    fmt_u32(g_ui.fmt, p, ch.len, sizeof(g_ui.fmt));
    log_ipc_tag(g_ui.fmt);
}

void handle_clipboard_get(int idx) noexcept {
    const ExtClientSlot& s = g_ext[idx];
    const uint32_t wid = static_cast<uint32_t>(CompositorState::kNativeWinCount + idx);
    const char* txt = clipboard_get();
    uint32_t len = static_cast<uint32_t>(clipboard_len());
    if (len > FIPS_WM_CLIP_MAX) len = FIPS_WM_CLIP_MAX;
    const fipsos::wm::FipsWmClipHeader ch{len, clipboard_seq()};
    copy_bytes(g_clip_tx, &ch, sizeof(ch));
    if (len > 0U) {
        copy_bytes(g_clip_tx + sizeof(ch), txt, len);
    }
    (void)send_client_pkt(s.chan_h, s.proto_ver, FIPS_WM_OP_CLIPBOARD_DATA, wid,
                          g_clip_tx, static_cast<uint32_t>(sizeof(ch)) + len);
    size_t p = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), 0, "Clipboard GET wid=");
    p = fmt_u32(g_ui.fmt, p, wid, sizeof(g_ui.fmt));
    p = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), p, " bytes=");
    fmt_u32(g_ui.fmt, p, len, sizeof(g_ui.fmt));
    log_ipc_tag(g_ui.fmt);
}

} // namespace

bool send_client_pkt(uint32_t ch, uint16_t ver, uint16_t type, uint32_t win_id,
                     const void* payload, uint32_t psz) noexcept {
    if (ch == 0U || psz > kMaxIpcMsgBytes - sizeof(fipsos::wm::FipsWmHeader)) return false;
    const uint16_t wire_ver = (ver == FIPS_WM_PROTO_VERSION_V1) ? FIPS_WM_PROTO_VERSION_V1 : FIPS_WM_PROTO_VERSION;
    const fipsos::wm::FipsWmHeader hdr{FIPS_WM_PROTO_MAGIC, wire_ver, type, win_id, psz};
    copy_bytes(g_ipc_tx, &hdr, sizeof(hdr));
    if (payload != nullptr && psz > 0U) {
        copy_bytes(g_ipc_tx + sizeof(hdr), payload, psz);
    }
    fipsos::wm::FipsChanMsg msg{};
    msg.data_ptr = reinterpret_cast<uint64_t>(g_ipc_tx);
    msg.data_len = static_cast<uint32_t>(sizeof(hdr)) + psz;
    msg.atten_rights = 0xFFFFFFFFU;
    return fipsos::sys_fips_cap(fipsos::wm::CAP_CHAN_MSG_SEND, ch, reinterpret_cast<uint64_t>(&msg)) == 0;
}

void send_error_pkt(uint32_t ch, uint16_t ver, uint32_t wid, int32_t err, uint32_t bad_op) noexcept {
    const fipsos::wm::FipsWmErrorPayload ep{err, bad_op};
    (void)send_client_pkt(ch, ver, FIPS_WM_OP_ERROR, wid, &ep, sizeof(ep));
}

bool process_slot_messages(int idx, bool& need_full_compose) noexcept {
    ExtClientSlot& s = g_ext[idx];
    bool any_dirty = false;
    for (uint32_t m = 0; m < kMaxMsgsPerClient && s.active; ++m) {
        fipsos::wm::FipsChanMsg msg{};
        msg.data_ptr = reinterpret_cast<uint64_t>(g_ipc_rx);
        msg.data_cap = sizeof(g_ipc_rx);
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
            send_error_pkt(s.chan_h, s.proto_ver, 0U, -22, 0U);
            teardown_slot(idx, "cabecera corta");
            need_full_compose = true;
            return true;
        }
        fipsos::wm::FipsWmHeader hdr{};
        copy_bytes(&hdr, g_ipc_rx, sizeof(hdr));
        const auto wid = static_cast<uint32_t>(CompositorState::kNativeWinCount + idx);
        const bool ver_ok = (hdr.version == FIPS_WM_PROTO_VERSION_V1 || hdr.version == FIPS_WM_PROTO_VERSION);
        const bool hello = hdr.type == FIPS_WM_OP_HELLO && !s.hello_ok && hdr.win_id == 0 &&
            hdr.payload_sz == sizeof(fipsos::wm::FipsWmHelloPayload) && msg.handle_count == 0;
        const bool create = hdr.type == FIPS_WM_OP_CREATE_WINDOW && s.hello_ok && !s.has_window &&
            hdr.win_id == 0 && hdr.payload_sz == sizeof(fipsos::wm::FipsWmCreatePayload) && msg.handle_count == 1;
        const bool attach = hdr.type == FIPS_WM_OP_ATTACH_BUFFER && s.has_window && hdr.win_id == wid &&
            hdr.payload_sz == sizeof(fipsos::wm::FipsWmAttachPayload) && msg.handle_count == 1;
        const bool window_op = s.has_window && hdr.win_id == wid && msg.handle_count == 0 &&
            ((hdr.type == FIPS_WM_OP_COMMIT_FRAME && hdr.payload_sz == sizeof(fipsos::wm::FipsWmCommitPayload)) ||
             (hdr.type == FIPS_WM_OP_DESTROY_WINDOW && hdr.payload_sz == 0) ||
             (hdr.type == FIPS_WM_OP_CLIPBOARD_SET && hdr.payload_sz >= sizeof(fipsos::wm::FipsWmClipHeader)) ||
             (hdr.type == FIPS_WM_OP_CLIPBOARD_GET && hdr.payload_sz == 0));
        if (hdr.magic != FIPS_WM_PROTO_MAGIC || !ver_ok ||
            hdr.payload_sz != msg.data_len - sizeof(hdr) || !(hello || create || attach || window_op)) {
            close_extras(0U);
            send_error_pkt(s.chan_h, s.proto_ver, hdr.win_id, -22, hdr.type);
            teardown_slot(idx, "cabecera o secuencia invalida");
            need_full_compose = true;
            return true;
        }
        const uint8_t* pay = g_ipc_rx + sizeof(hdr);
        if (hdr.type == FIPS_WM_OP_HELLO) {
            fipsos::wm::FipsWmHelloPayload hp{};
            copy_bytes(&hp, pay, sizeof(hp));
            if (hp.flags != 0 || hp.client_pid != s.peer_pid) {
                send_error_pkt(s.chan_h, hdr.version, 0, -22, hdr.type);
                teardown_slot(idx, "HELLO invalido");
                need_full_compose = true;
                return true;
            }
            s.proto_ver = hdr.version;
            s.hello_ok = true;
        } else if (hdr.type == FIPS_WM_OP_CREATE_WINDOW) {
            handle_create_window(idx, pay, hdr.payload_sz, msg.handles, msg.handle_count);
            need_full_compose = true;
            any_dirty = true;
        } else if (hdr.type == FIPS_WM_OP_ATTACH_BUFFER) {
            handle_attach_buffer(idx, pay, hdr.payload_sz, msg.handles, msg.handle_count);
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
        } else if (hdr.type == FIPS_WM_OP_CLIPBOARD_SET) {
            handle_clipboard_set(idx, pay, hdr.payload_sz);
        } else if (hdr.type == FIPS_WM_OP_CLIPBOARD_GET) {
            handle_clipboard_get(idx);
        } else if (hdr.type == FIPS_WM_OP_DESTROY_WINDOW) {
            close_extras(0U);
            teardown_slot(idx, "DESTROY_WINDOW");
            need_full_compose = true;
            return true;
        } else {
            close_extras(0U);
            send_error_pkt(s.chan_h, s.proto_ver, hdr.win_id, -22, hdr.type);
            teardown_slot(idx, "opcode desconocido");
            need_full_compose = true;
            return true;
        }
    }
    return any_dirty;
}

} // namespace fipsos::ui::ipc_detail
