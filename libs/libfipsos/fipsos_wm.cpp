#include "fipsos_wm.hpp"

namespace fipsos::wm {

namespace {

inline int64_t sys3(uint64_t num, uint64_t a0, uint64_t a1, uint64_t a2) noexcept {
    int64_t ret;
    asm volatile(
        "syscall"
        : "=a"(ret)
        : "a"(num), "D"(a0), "S"(a1), "d"(a2)
        : "rcx", "r11", "memory"
    );
    return ret;
}

inline int64_t cap_call(uint64_t cmd, uint64_t a1 = 0, uint64_t a2 = 0, uint64_t a3 = 0, uint64_t a4 = 0) noexcept {
    int64_t ret;
    register uint64_t r10 asm("r10") = a3;
    register uint64_t r8  asm("r8")  = a4;
    asm volatile(
        "syscall"
        : "=a"(ret)
        : "a"(SYS_FIPS_CAP), "D"(cmd), "S"(a1), "d"(a2), "r"(r10), "r"(r8)
        : "rcx", "r11", "memory"
    );
    return ret;
}

inline size_t cstr_len(const char* s) noexcept {
    if (s == nullptr) return 0;
    size_t n = 0;
    while (s[n] != '\0') ++n;
    return n;
}

inline void zero_mem(void* dst, size_t n) noexcept {
    auto* p = reinterpret_cast<uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = 0;
}

inline void copy_mem(void* dst, const void* src, size_t n) noexcept {
    auto* d = reinterpret_cast<uint8_t*>(dst);
    const auto* s = reinterpret_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
}

constexpr size_t   kMaxClientWindows = 4;
constexpr uint32_t kRpcPollMs = 5;
struct Timespec { int64_t sec; int64_t nsec; };
FipsWindow g_win_pool[kMaxClientWindows]{};
FipsWindow* g_active_win = nullptr;
uint8_t    g_tx_buf[FIPS_WM_MSG_MAX]{};
uint8_t    g_rx_buf[FIPS_WM_MSG_MAX]{};

FipsWindow* alloc_win_slot() noexcept {
    for (size_t i = 0; i < kMaxClientWindows; ++i) {
        if (g_win_pool[i].in_use == 0U) {
            zero_mem(&g_win_pool[i], sizeof(FipsWindow));
            g_win_pool[i].in_use = 1U;
            return &g_win_pool[i];
        }
    }
    return nullptr;
}

void ev_ring_push(FipsWindow* win, const FipsEvent& ev) noexcept {
    // Reserve one entry for CLOSE_REQ even when an RPC drains a burst of input.
    const uint32_t limit = FIPS_WM_EV_RING_CAP - (ev.kind == FIPS_EV_CLOSE_REQ ? 0U : 1U);
    if (win->ev_count >= limit) return;
    win->ev_ring[win->ev_tail] = ev;
    win->ev_tail = static_cast<uint8_t>((win->ev_tail + 1U) % FIPS_WM_EV_RING_CAP);
    win->ev_count = static_cast<uint8_t>(win->ev_count + 1U);
}

bool ev_ring_pop(FipsWindow* win, FipsEvent* out_ev) noexcept {
    if (win->ev_count == 0U) return false;
    *out_ev = win->ev_ring[win->ev_head];
    win->ev_head = static_cast<uint8_t>((win->ev_head + 1U) % FIPS_WM_EV_RING_CAP);
    win->ev_count = static_cast<uint8_t>(win->ev_count - 1U);
    return true;
}

bool parse_event_payload(const uint8_t* pay, uint32_t psz, FipsEvent& out_ev) noexcept {
    if (psz != sizeof(FipsWmEventPayload)) return false;
    FipsWmEventPayload ep{};
    copy_mem(&ep, pay, sizeof(ep));
    if (ep.kind < FIPS_EV_MOUSE_MOVE || ep.kind > FIPS_EV_CONFIGURE || ep.pad != 0U) return false;
    out_ev.kind    = ep.kind;
    out_ev.code    = ep.code;
    out_ev.x       = ep.x;
    out_ev.y       = ep.y;
    out_ev.buttons = ep.buttons;
    out_ev.mods    = ep.mods;
    out_ev.data    = ep.data;
    return true;
}

int send_pkt(uint32_t ch, uint16_t type, uint32_t win_id, const void* payload, uint32_t payload_sz,
             const uint32_t* handles = nullptr, uint32_t handle_cnt = 0) noexcept {
    if (ch == 0U) return -32;
    if (payload_sz > sizeof(g_tx_buf) - sizeof(FipsWmHeader) || handle_cnt > 4U ||
        (payload_sz > 0U && payload == nullptr) || (handle_cnt > 0U && handles == nullptr)) return -22;
    const FipsWmHeader hdr{FIPS_WM_PROTO_MAGIC, FIPS_WM_PROTO_VERSION, type, win_id, payload_sz};
    copy_mem(g_tx_buf, &hdr, sizeof(hdr));
    if (payload != nullptr && payload_sz > 0U) {
        copy_mem(g_tx_buf + sizeof(hdr), payload, payload_sz);
    }
    FipsChanMsg msg{};
    msg.data_ptr = reinterpret_cast<uint64_t>(g_tx_buf);
    msg.data_len = static_cast<uint32_t>(sizeof(hdr)) + payload_sz;
    msg.data_cap = 0U;
    msg.handle_count = handle_cnt;
    msg.atten_rights = 0xFFFFFFFFU;
    for (uint32_t i = 0; i < handle_cnt; ++i) {
        msg.handles[i] = handles[i];
    }
    return static_cast<int>(cap_call(CAP_CHAN_MSG_SEND, ch, reinterpret_cast<uint64_t>(&msg)));
}

int recv_pkt(uint32_t ch, FipsWmHeader& out_hdr, uint8_t* out_payload, uint32_t cap) noexcept {
    if (ch == 0U) return -32;
    FipsChanMsg msg{};
    msg.data_ptr = reinterpret_cast<uint64_t>(g_rx_buf);
    msg.data_cap = sizeof(g_rx_buf);
    const int64_t rc = cap_call(CAP_CHAN_MSG_RECV, ch, reinterpret_cast<uint64_t>(&msg));
    if (rc < 0) return static_cast<int>(rc);
    for (uint32_t i = 0; i < msg.handle_count && i < 4U; ++i) {
        if (msg.handles[i] != 0U) cap_call(CAP_CLOSE, msg.handles[i]);
    }
    if (msg.handle_count != 0U || msg.data_len < sizeof(FipsWmHeader) || msg.data_len > sizeof(g_rx_buf)) return -71;
    copy_mem(&out_hdr, g_rx_buf, sizeof(FipsWmHeader));
    if (out_hdr.magic != FIPS_WM_PROTO_MAGIC || out_hdr.version != FIPS_WM_PROTO_VERSION) return -71;
    if (out_hdr.payload_sz != msg.data_len - sizeof(FipsWmHeader) || out_hdr.payload_sz > cap) return -71;
    if (out_hdr.payload_sz > 0U && out_payload != nullptr) {
        copy_mem(out_payload, g_rx_buf + sizeof(FipsWmHeader), out_hdr.payload_sz);
    }
    return 0;
}

uint64_t monotonic_ms() noexcept {
    Timespec now{};
    if (sys3(SYS_CLOCK_GETTIME, 1, reinterpret_cast<uint64_t>(&now), 0) != 0) return 0;
    return static_cast<uint64_t>(now.sec) * 1000U + static_cast<uint64_t>(now.nsec) / 1000000U;
}

int wait_reply(FipsWindow* win, uint16_t opcode, FipsWmHeader& hdr, uint8_t* payload,
               uint32_t payload_cap, uint32_t timeout_ms) noexcept {
    const uint64_t deadline = monotonic_ms() + timeout_ms;
    for (uint32_t poll = 0; poll < timeout_ms / kRpcPollMs && monotonic_ms() < deadline; ++poll) {
        const int rc = recv_pkt(win->chan_handle, hdr, payload, payload_cap);
        if (rc == -11) {
            const Timespec delay{0, kRpcPollMs * 1000000};
            sys3(SYS_NANOSLEEP, reinterpret_cast<uint64_t>(&delay), 0, 0);
            continue;
        }
        if (rc < 0) return rc;
        if (hdr.win_id != win->win_id) return -71;
        if (hdr.type == opcode) return 0;
        FipsEvent ev{};
        if (hdr.type != FIPS_WM_OP_EVENT || !parse_event_payload(payload, hdr.payload_sz, ev)) return -71;
        ev_ring_push(win, ev);
    }
    return -110;
}

void release_surface(uint64_t vmo, uint64_t mapped, uint64_t bytes) noexcept {
    if (mapped != 0) cap_call(CAP_UNMAP_VMO, mapped, bytes);
    if (vmo != 0) cap_call(CAP_CLOSE, vmo);
}

void disconnect_window(FipsWindow* win) noexcept {
    if (win->chan_handle != 0) cap_call(CAP_CLOSE, win->chan_handle);
    release_surface(win->vmo_handle, reinterpret_cast<uint64_t>(win->fb_ptr), win->fb_bytes);
    win->chan_handle = 0;
    win->vmo_handle = 0;
    win->fb_ptr = nullptr;
    win->fb_bytes = 0;
    if (g_active_win == win) {
        g_active_win = nullptr;
        for (auto& candidate : g_win_pool) {
            if (candidate.in_use != 0U && candidate.chan_handle != 0U) {
                g_active_win = &candidate;
                break;
            }
        }
    }
}

bool alloc_surface_vmo(uint16_t w, uint16_t h, int64_t& out_vmo, int64_t& out_mapped,
                       int64_t& out_ro_vmo, uint64_t& out_aligned) noexcept {
    const uint64_t raw_bytes = static_cast<uint64_t>(w) * static_cast<uint64_t>(h) * 4ULL;
    const uint64_t aligned   = (raw_bytes + 4095ULL) & ~4095ULL;
    const uint32_t rw_rights = RIGHT_READ | RIGHT_WRITE | RIGHT_MAP | RIGHT_TRANSFER | RIGHT_DUPLICATE;
    const int64_t vmo = cap_call(CAP_CREATE_PAGED_VMO, aligned, rw_rights);
    if (vmo <= 0) return false;
    const int64_t mapped = cap_call(CAP_MAP_VMO, static_cast<uint64_t>(vmo), PROT_READ | PROT_WRITE, 0ULL, aligned);
    if (mapped <= 0) {
        cap_call(CAP_CLOSE, static_cast<uint64_t>(vmo));
        return false;
    }
    const uint32_t ro_rights = RIGHT_READ | RIGHT_MAP | RIGHT_TRANSFER;
    const int64_t ro_vmo = cap_call(CAP_DUPLICATE, static_cast<uint64_t>(vmo), ro_rights);
    if (ro_vmo <= 0) {
        release_surface(vmo, mapped, aligned);
        return false;
    }
    out_vmo     = vmo;
    out_mapped  = mapped;
    out_ro_vmo  = ro_vmo;
    out_aligned = aligned;
    return true;
}

} // namespace

int64_t get_pid() noexcept { return fips_get_pid(); }

int64_t cap_raw(uint64_t cmd, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4) noexcept {
    return cap_call(cmd, a1, a2, a3, a4);
}

void sleep_ms(uint32_t ms) noexcept { fips_sleep_ms(ms); }
void yield_cpu() noexcept           { fips_yield_cpu(); }
void log_str(const char* s) noexcept { fips_log_str(s); }
void log_u64(uint64_t v) noexcept    { fips_log_u64(v); }
void log_i64(int64_t v) noexcept     { fips_log_i64(v); }

} // namespace fipsos::wm

extern "C" {

int64_t fips_get_pid(void) {
    return fipsos::wm::sys3(fipsos::wm::SYS_GETPID, 0, 0, 0);
}

__attribute__((weak)) void fips_sleep_ms(uint32_t ms) {
    fipsos::wm::Timespec ts{ms / 1000U, static_cast<int64_t>(ms % 1000U) * 1000000};
    while (fipsos::wm::sys3(fipsos::wm::SYS_NANOSLEEP, reinterpret_cast<uint64_t>(&ts),
                            reinterpret_cast<uint64_t>(&ts), 0) == -4) {}
}

void fips_yield_cpu(void) {
    fipsos::wm::sys3(fipsos::wm::SYS_SCHED_YIELD, 0, 0, 0);
}

void fips_log_str(const char* s) {
    const size_t n = fipsos::wm::cstr_len(s);
    if (n > 0) fipsos::wm::sys3(fipsos::wm::SYS_WRITE, 1ULL, reinterpret_cast<uint64_t>(s), n);
}

void fips_log_u64(uint64_t v) {
    char tmp[24];
    size_t n = 0;
    if (v == 0ULL) {
        tmp[n++] = '0';
    } else {
        while (v > 0ULL && n < sizeof(tmp)) {
            tmp[n++] = static_cast<char>('0' + (v % 10ULL));
            v /= 10ULL;
        }
    }
    char out[24];
    for (size_t i = 0; i < n; ++i) out[i] = tmp[n - 1 - i];
    fipsos::wm::sys3(fipsos::wm::SYS_WRITE, 1ULL, reinterpret_cast<uint64_t>(out), n);
}

void fips_log_i64(int64_t v) {
    if (v < 0) {
        fips_log_str("-");
        fips_log_u64(0ULL - static_cast<uint64_t>(v));
    } else {
        fips_log_u64(static_cast<uint64_t>(v));
    }
}

FipsWindow* fips_win_create(uint16_t width, uint16_t height, const char* title, uint32_t accent_rgb) {
    using namespace fipsos::wm;
    if (width < FIPS_WM_MIN_W || width > FIPS_WM_MAX_W ||
        height < FIPS_WM_MIN_H || height > FIPS_WM_MAX_H) {
        return nullptr;
    }

    FipsWindow* win = alloc_win_slot();
    if (win == nullptr) return nullptr;

    const size_t svc_len = cstr_len(FIPS_WM_SERVICE_NAME);
    int64_t ch = -2;
    for (int retry = 0; retry < 40; ++retry) {
        ch = cap_call(CAP_SVC_CONNECT, reinterpret_cast<uint64_t>(FIPS_WM_SERVICE_NAME), svc_len);
        if (ch > 0) break;
        fips_sleep_ms(10);
    }
    if (ch <= 0) {
        win->in_use = 0U;
        return nullptr;
    }

    int64_t vmo = 0, mapped = 0, ro_vmo = 0;
    uint64_t aligned_bytes = 0ULL;
    if (!alloc_surface_vmo(width, height, vmo, mapped, ro_vmo, aligned_bytes)) {
        cap_call(CAP_CLOSE, static_cast<uint64_t>(ch));
        win->in_use = 0U;
        return nullptr;
    }

    const FipsWmHelloPayload hello{static_cast<uint32_t>(fips_get_pid()), 0U};
    if (send_pkt(static_cast<uint32_t>(ch), FIPS_WM_OP_HELLO, 0U, &hello, sizeof(hello)) < 0) {
        cap_call(CAP_CLOSE, static_cast<uint64_t>(ro_vmo));
        release_surface(vmo, mapped, aligned_bytes);
        cap_call(CAP_CLOSE, static_cast<uint64_t>(ch));
        win->in_use = 0U;
        return nullptr;
    }

    FipsWmCreatePayload req{};
    req.w = width;
    req.h = height;
    req.accent_rgb = accent_rgb;
    if (title != nullptr) {
        for (size_t i = 0; i + 1 < sizeof(req.title) && title[i] != '\0'; ++i) {
            req.title[i] = title[i];
        }
    }
    const uint32_t xfer = static_cast<uint32_t>(ro_vmo);
    if (send_pkt(static_cast<uint32_t>(ch), FIPS_WM_OP_CREATE_WINDOW, 0U, &req, sizeof(req), &xfer, 1U) < 0) {
        cap_call(CAP_CLOSE, static_cast<uint64_t>(ro_vmo));
        release_surface(vmo, mapped, aligned_bytes);
        cap_call(CAP_CLOSE, static_cast<uint64_t>(ch));
        win->in_use = 0U;
        return nullptr;
    }

    bool created = false;
    uint32_t assigned_id = 0U;
    uint8_t rbuf[128]{};
    FipsWmHeader rhdr{};
    for (int wait = 0; wait < 600; ++wait) {
        const int r = recv_pkt(static_cast<uint32_t>(ch), rhdr, rbuf, sizeof(rbuf));
        if (r == 0) {
            if (rhdr.type == FIPS_WM_OP_WINDOW_CREATED && rhdr.payload_sz == sizeof(FipsWmCreatedPayload)) {
                FipsWmCreatedPayload cp{};
                copy_mem(&cp, rbuf, sizeof(cp));
                if (cp.status == 0 && cp.win_id > 0U && cp.win_id == rhdr.win_id &&
                    cp.w == width && cp.h == height && cp.stride_bytes == width * 4U && cp.pad == 0) {
                    created = true;
                    assigned_id = cp.win_id;
                }
                break;
            }
            if (rhdr.type == FIPS_WM_OP_ERROR) break;
            continue;
        }
        if (r != -11) break;
        fips_sleep_ms(5);
    }

    if (!created) {
        release_surface(vmo, mapped, aligned_bytes);
        cap_call(CAP_CLOSE, static_cast<uint64_t>(ch));
        win->in_use = 0U;
        return nullptr;
    }

    win->win_id      = assigned_id;
    win->chan_handle = static_cast<uint32_t>(ch);
    win->vmo_handle  = static_cast<uint32_t>(vmo);
    win->fb_ptr      = reinterpret_cast<uint32_t*>(mapped);
    win->fb_bytes    = aligned_bytes;
    win->width       = width;
    win->height      = height;
    win->stride_px   = width;
    win->commit_seq  = 0U;
    win->resize_seq  = 0U;
    win->clip_seq    = 0U;
    g_active_win     = win;
    return win;
}

uint32_t* fips_win_framebuffer(FipsWindow* win, uint32_t* out_stride_px) {
    if (win == nullptr || win->in_use == 0U) return nullptr;
    if (out_stride_px != nullptr) *out_stride_px = win->stride_px;
    return win->fb_ptr;
}

int fips_win_commit(FipsWindow* win, int32_t dx, int32_t dy, int32_t dw, int32_t dh) {
    using namespace fipsos::wm;
    if (win == nullptr || win->in_use == 0U) return -22;
    asm volatile("" ::: "memory");
    win->commit_seq += 1U;
    const FipsWmCommitPayload cp{dx, dy, dw, dh, win->commit_seq};
    return send_pkt(win->chan_handle, FIPS_WM_OP_COMMIT_FRAME, win->win_id, &cp, sizeof(cp));
}

int fips_win_poll_event(FipsWindow* win, FipsEvent* out_ev) {
    using namespace fipsos::wm;
    if (win == nullptr || win->in_use == 0U || out_ev == nullptr) return -22;
    if (ev_ring_pop(win, out_ev)) return 1;
    FipsWmHeader hdr{};
    uint8_t buf[128]{};
    const int rc = recv_pkt(win->chan_handle, hdr, buf, sizeof(buf));
    if (rc == -11) return 0;
    if (rc < 0) return -1;
    if (hdr.type == FIPS_WM_OP_EVENT && hdr.win_id == win->win_id) {
        return parse_event_payload(buf, hdr.payload_sz, *out_ev) ? 1 : -1;
    }
    return 0;
}

int fips_win_resize(FipsWindow* win, uint16_t new_w, uint16_t new_h) {
    using namespace fipsos::wm;
    if (win == nullptr || win->in_use == 0U) return -22;
    if (win->chan_handle == 0U) return -32;
    if (new_w < FIPS_WM_MIN_W || new_w > FIPS_WM_MAX_W ||
        new_h < FIPS_WM_MIN_H || new_h > FIPS_WM_MAX_H) {
        return -22;
    }
    if (new_w == win->width && new_h == win->height) return 0;

    int64_t new_vmo = 0, new_mapped = 0, new_ro = 0;
    uint64_t new_aligned = 0ULL;
    if (!alloc_surface_vmo(new_w, new_h, new_vmo, new_mapped, new_ro, new_aligned)) {
        return -12;
    }

    win->resize_seq += 1U;
    const FipsWmAttachPayload req{new_w, new_h, win->resize_seq};
    const uint32_t xfer = static_cast<uint32_t>(new_ro);
    const int sent = send_pkt(win->chan_handle, FIPS_WM_OP_ATTACH_BUFFER, win->win_id, &req, sizeof(req), &xfer, 1U);
    if (sent < 0) {
        cap_call(CAP_CLOSE, static_cast<uint64_t>(new_ro));
        release_surface(new_vmo, new_mapped, new_aligned);
        if (sent == -32) disconnect_window(win);
        return sent;
    }

    FipsWmHeader rhdr{};
    uint8_t rbuf[sizeof(FipsWmAckResizePayload)]{};
    static_assert(sizeof(rbuf) >= sizeof(FipsWmEventPayload));
    const int reply = wait_reply(win, FIPS_WM_OP_ACK_RESIZE, rhdr, rbuf, sizeof(rbuf), 3000);
    FipsWmAckResizePayload ack{};
    if (reply == 0 && rhdr.payload_sz == sizeof(ack)) copy_mem(&ack, rbuf, sizeof(ack));
    const uint16_t w = ack.status == 0 ? new_w : win->width;
    const uint16_t h = ack.status == 0 ? new_h : win->height;
    const bool valid_ack = reply == 0 && ack.win_id == win->win_id && ack.pad == 0 && ack.status <= 0 &&
        ack.w == w && ack.h == h && ack.stride_bytes == w * 4U;
    if (!valid_ack || ack.status < 0) {
        release_surface(new_vmo, new_mapped, new_aligned);
        if (valid_ack) return ack.status;
        // The peer may have installed the new surface. Closing releases its slot and any late reply.
        disconnect_window(win);
        return reply < 0 ? reply : -71;
    }
    release_surface(win->vmo_handle, reinterpret_cast<uint64_t>(win->fb_ptr), win->fb_bytes);
    win->vmo_handle = static_cast<uint32_t>(new_vmo);
    win->fb_ptr     = reinterpret_cast<uint32_t*>(new_mapped);
    win->fb_bytes   = new_aligned;
    win->width      = new_w;
    win->height     = new_h;
    win->stride_px  = new_w;
    return 0;
}

int fips_clipboard_set(FipsWindow* win, const char* text, uint32_t len) {
    using namespace fipsos::wm;
    if (win == nullptr || win->in_use == 0U) return -22;
    if (text == nullptr && len > 0U) return -22;
    if (len > FIPS_WM_CLIP_MAX) len = FIPS_WM_CLIP_MAX;
    if (!valid_clip_text(text, len)) return -22;

    static uint8_t clip_pay[sizeof(FipsWmClipHeader) + FIPS_WM_CLIP_MAX];
    win->clip_seq += 1U;
    const FipsWmClipHeader ch{len, win->clip_seq};
    copy_mem(clip_pay, &ch, sizeof(ch));
    if (len > 0U) {
        copy_mem(clip_pay + sizeof(ch), text, len);
    }
    const int sent = send_pkt(win->chan_handle, FIPS_WM_OP_CLIPBOARD_SET, win->win_id,
                              clip_pay, static_cast<uint32_t>(sizeof(ch)) + len);
    if (sent == -32) disconnect_window(win);
    return sent;
}

int fips_clipboard_get(FipsWindow* win, char* out_buf, uint32_t cap) {
    using namespace fipsos::wm;
    if (win == nullptr || win->in_use == 0U || (out_buf == nullptr && cap > 0U)) return -22;
    if (cap != 0U) out_buf[0] = '\0';
    const int sent = send_pkt(win->chan_handle, FIPS_WM_OP_CLIPBOARD_GET, win->win_id, nullptr, 0U);
    if (sent < 0) {
        if (sent == -32) disconnect_window(win);
        return sent;
    }

    static uint8_t clip_rx[sizeof(FipsWmClipHeader) + FIPS_WM_CLIP_MAX];
    FipsWmHeader rhdr{};
    const int reply = wait_reply(win, FIPS_WM_OP_CLIPBOARD_DATA, rhdr, clip_rx, sizeof(clip_rx), 2000);
    if (reply < 0 || rhdr.payload_sz < sizeof(FipsWmClipHeader)) {
        disconnect_window(win);
        return reply < 0 ? reply : -71;
    }
    FipsWmClipHeader ch{};
    copy_mem(&ch, clip_rx, sizeof(ch));
    const char* text = reinterpret_cast<const char*>(clip_rx + sizeof(ch));
    if (ch.len > FIPS_WM_CLIP_MAX || ch.len != rhdr.payload_sz - sizeof(ch) || !valid_clip_text(text, ch.len)) {
        disconnect_window(win);
        return -71;
    }
    if (cap == 0U) return static_cast<int>(ch.len);
    const uint32_t copy_n = (ch.len < cap - 1U) ? ch.len : (cap - 1U);
    copy_mem(out_buf, text, copy_n);
    out_buf[copy_n] = '\0';
    return static_cast<int>(copy_n);
}

int fips_clipboard_set_default(const char* text, uint32_t len) {
    using namespace fipsos::wm;
    return fips_clipboard_set(g_active_win, text, len);
}

int fips_clipboard_get_default(char* out_buf, uint32_t cap) {
    using namespace fipsos::wm;
    return fips_clipboard_get(g_active_win, out_buf, cap);
}

void fips_win_destroy(FipsWindow* win) {
    using namespace fipsos::wm;
    if (win == nullptr || win->in_use == 0U) return;
    if (win->chan_handle != 0U) {
        send_pkt(win->chan_handle, FIPS_WM_OP_DESTROY_WINDOW, win->win_id, nullptr, 0U);
    }
    disconnect_window(win);
    zero_mem(win, sizeof(FipsWindow));
}

} // extern "C"
