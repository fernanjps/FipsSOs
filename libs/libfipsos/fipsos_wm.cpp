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

constexpr size_t kMaxClientWindows = 4;
FipsWindow g_win_pool[kMaxClientWindows]{};

FipsWindow* alloc_win_slot() noexcept {
    for (size_t i = 0; i < kMaxClientWindows; ++i) {
        if (!g_win_pool[i].in_use) {
            zero_mem(&g_win_pool[i], sizeof(FipsWindow));
            g_win_pool[i].in_use = true;
            return &g_win_pool[i];
        }
    }
    return nullptr;
}

int send_pkt(uint32_t ch, uint16_t type, uint32_t win_id, const void* payload, uint32_t payload_sz,
             const uint32_t* handles = nullptr, uint32_t handle_cnt = 0) noexcept {
    if (payload_sz > 256 || handle_cnt > 4) return -22;
    uint8_t buf[sizeof(FipsWmHeader) + 256]{};
    FipsWmHeader hdr{FIPS_WM_PROTO_MAGIC, FIPS_WM_PROTO_VERSION, type, win_id, payload_sz};
    copy_mem(buf, &hdr, sizeof(hdr));
    if (payload != nullptr && payload_sz > 0) {
        copy_mem(buf + sizeof(hdr), payload, payload_sz);
    }
    FipsChanMsg msg{};
    msg.data_ptr = reinterpret_cast<uint64_t>(buf);
    msg.data_len = static_cast<uint32_t>(sizeof(hdr)) + payload_sz;
    msg.data_cap = 0;
    msg.handle_count = handle_cnt;
    msg.atten_rights = 0xFFFFFFFFU;
    for (uint32_t i = 0; i < handle_cnt; ++i) {
        msg.handles[i] = handles[i];
    }
    return static_cast<int>(cap_call(CAP_CHAN_MSG_SEND, ch, reinterpret_cast<uint64_t>(&msg)));
}

int recv_pkt(uint32_t ch, FipsWmHeader& out_hdr, uint8_t* out_payload, uint32_t cap) noexcept {
    uint8_t buf[512]{};
    FipsChanMsg msg{};
    msg.data_ptr = reinterpret_cast<uint64_t>(buf);
    msg.data_cap = sizeof(buf);
    const int64_t rc = cap_call(CAP_CHAN_MSG_RECV, ch, reinterpret_cast<uint64_t>(&msg));
    if (rc < 0) return static_cast<int>(rc);
    for (uint32_t i = 0; i < msg.handle_count && i < 4; ++i) {
        if (msg.handles[i] != 0U) cap_call(CAP_CLOSE, msg.handles[i]);
    }
    if (msg.data_len < sizeof(FipsWmHeader)) return -22;
    copy_mem(&out_hdr, buf, sizeof(FipsWmHeader));
    if (out_hdr.magic != FIPS_WM_PROTO_MAGIC || out_hdr.version != FIPS_WM_PROTO_VERSION) return -22;
    if (sizeof(FipsWmHeader) + out_hdr.payload_sz > msg.data_len || out_hdr.payload_sz > cap) return -22;
    if (out_hdr.payload_sz > 0) {
        copy_mem(out_payload, buf + sizeof(FipsWmHeader), out_hdr.payload_sz);
    }
    return 0;
}

} // namespace

int64_t get_pid() noexcept {
    return sys3(SYS_GETPID, 0, 0, 0);
}

int64_t cap_raw(uint64_t cmd, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4) noexcept {
    return cap_call(cmd, a1, a2, a3, a4);
}

void sleep_ms(uint32_t ms) noexcept {
    // Cooperative sleep: yield to other Ring 3 tasks (e.g. the compositor) on this core until a
    // CLOCK_MONOTONIC deadline; Ring 0 `nanosleep` would otherwise starve them.
    struct Timespec { int64_t sec; int64_t nsec; };
    Timespec t0{0, 0};
    sys3(SYS_CLOCK_GETTIME, 1ULL, reinterpret_cast<uint64_t>(&t0), 0);
    const int64_t deadline = t0.sec * 1000LL + t0.nsec / 1000000LL + static_cast<int64_t>(ms);
    for (;;) {
        sys3(SYS_SCHED_YIELD, 0, 0, 0);
        Timespec now{0, 0};
        sys3(SYS_CLOCK_GETTIME, 1ULL, reinterpret_cast<uint64_t>(&now), 0);
        if (now.sec * 1000LL + now.nsec / 1000000LL >= deadline) break;
    }
}

void yield_cpu() noexcept {
    sys3(SYS_SCHED_YIELD, 0, 0, 0);
}

void log_str(const char* s) noexcept {
    const size_t n = cstr_len(s);
    if (n > 0) sys3(SYS_WRITE, 1ULL, reinterpret_cast<uint64_t>(s), n);
}

void log_u64(uint64_t v) noexcept {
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
    sys3(SYS_WRITE, 1ULL, reinterpret_cast<uint64_t>(out), n);
}

void log_i64(int64_t v) noexcept {
    if (v < 0) {
        log_str("-");
        log_u64(static_cast<uint64_t>(-v));
    } else {
        log_u64(static_cast<uint64_t>(v));
    }
}

} // namespace fipsos::wm

FipsWindow* fips_win_create(
    uint16_t width,
    uint16_t height,
    const char* title,
    uint32_t accent_rgb
) noexcept {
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
        sleep_ms(10);
    }
    if (ch <= 0) {
        win->in_use = false;
        return nullptr;
    }

    const uint64_t raw_bytes = static_cast<uint64_t>(width) * static_cast<uint64_t>(height) * 4ULL;
    const uint64_t aligned_bytes = (raw_bytes + 4095ULL) & ~4095ULL;
    const uint32_t vmo_rights = RIGHT_READ | RIGHT_WRITE | RIGHT_MAP | RIGHT_TRANSFER | RIGHT_DUPLICATE;
    const int64_t vmo = cap_call(CAP_CREATE_PAGED_VMO, aligned_bytes, vmo_rights);
    if (vmo <= 0) {
        cap_call(CAP_CLOSE, static_cast<uint64_t>(ch));
        win->in_use = false;
        return nullptr;
    }

    const int64_t mapped = cap_call(
        CAP_MAP_VMO,
        static_cast<uint64_t>(vmo),
        PROT_READ | PROT_WRITE,
        0ULL,
        aligned_bytes
    );
    if (mapped <= 0) {
        cap_call(CAP_CLOSE, static_cast<uint64_t>(vmo));
        cap_call(CAP_CLOSE, static_cast<uint64_t>(ch));
        win->in_use = false;
        return nullptr;
    }

    const uint32_t ro_rights = RIGHT_READ | RIGHT_MAP | RIGHT_TRANSFER;
    const int64_t ro_vmo = cap_call(CAP_DUPLICATE, static_cast<uint64_t>(vmo), ro_rights);
    if (ro_vmo <= 0) {
        cap_call(CAP_UNMAP_VMO, static_cast<uint64_t>(mapped), aligned_bytes);
        cap_call(CAP_CLOSE, static_cast<uint64_t>(vmo));
        cap_call(CAP_CLOSE, static_cast<uint64_t>(ch));
        win->in_use = false;
        return nullptr;
    }

    const FipsWmHelloPayload hello{static_cast<uint32_t>(get_pid()), 0U};
    if (send_pkt(static_cast<uint32_t>(ch), FIPS_WM_OP_HELLO, 0U, &hello, sizeof(hello)) < 0) {
        cap_call(CAP_CLOSE, static_cast<uint64_t>(ro_vmo));
        cap_call(CAP_UNMAP_VMO, static_cast<uint64_t>(mapped), aligned_bytes);
        cap_call(CAP_CLOSE, static_cast<uint64_t>(vmo));
        cap_call(CAP_CLOSE, static_cast<uint64_t>(ch));
        win->in_use = false;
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
        cap_call(CAP_UNMAP_VMO, static_cast<uint64_t>(mapped), aligned_bytes);
        cap_call(CAP_CLOSE, static_cast<uint64_t>(vmo));
        cap_call(CAP_CLOSE, static_cast<uint64_t>(ch));
        win->in_use = false;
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
                if (cp.status == 0 && cp.win_id > 0U) {
                    created = true;
                    assigned_id = cp.win_id;
                }
                break;
            }
            if (rhdr.type == FIPS_WM_OP_ERROR) {
                break;
            }
            continue;
        }
        if (r != -11) break;
        sleep_ms(5);
    }

    if (!created) {
        cap_call(CAP_UNMAP_VMO, static_cast<uint64_t>(mapped), aligned_bytes);
        cap_call(CAP_CLOSE, static_cast<uint64_t>(vmo));
        cap_call(CAP_CLOSE, static_cast<uint64_t>(ch));
        win->in_use = false;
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
    return win;
}

uint32_t* fips_win_framebuffer(FipsWindow* win, uint32_t* out_stride_px) noexcept {
    if (win == nullptr || !win->in_use) return nullptr;
    if (out_stride_px != nullptr) *out_stride_px = win->stride_px;
    return win->fb_ptr;
}

int fips_win_commit(FipsWindow* win, int32_t dx, int32_t dy, int32_t dw, int32_t dh) noexcept {
    using namespace fipsos::wm;
    if (win == nullptr || !win->in_use) return -22;
    asm volatile("" ::: "memory");
    win->commit_seq += 1U;
    const FipsWmCommitPayload cp{dx, dy, dw, dh, win->commit_seq};
    return send_pkt(win->chan_handle, FIPS_WM_OP_COMMIT_FRAME, win->win_id, &cp, sizeof(cp));
}

int fips_win_poll_event(FipsWindow* win, FipsEvent* out_ev) noexcept {
    using namespace fipsos::wm;
    if (win == nullptr || !win->in_use || out_ev == nullptr) return -22;
    FipsWmHeader hdr{};
    uint8_t buf[128]{};
    const int rc = recv_pkt(win->chan_handle, hdr, buf, sizeof(buf));
    if (rc == -11) return 0;
    if (rc < 0) return -1;
    if (hdr.type == FIPS_WM_OP_EVENT && hdr.payload_sz == sizeof(FipsWmEventPayload)) {
        FipsWmEventPayload ep{};
        copy_mem(&ep, buf, sizeof(ep));
        out_ev->kind    = ep.kind;
        out_ev->code    = ep.code;
        out_ev->x       = ep.x;
        out_ev->y       = ep.y;
        out_ev->buttons = ep.buttons;
        out_ev->mods    = ep.mods;
        out_ev->data    = ep.data;
        return 1;
    }
    return 0;
}

void fips_win_destroy(FipsWindow* win) noexcept {
    using namespace fipsos::wm;
    if (win == nullptr || !win->in_use) return;
    if (win->chan_handle != 0U) {
        send_pkt(win->chan_handle, FIPS_WM_OP_DESTROY_WINDOW, win->win_id, nullptr, 0U);
    }
    if (win->fb_ptr != nullptr && win->fb_bytes > 0ULL) {
        cap_call(CAP_UNMAP_VMO, reinterpret_cast<uint64_t>(win->fb_ptr), win->fb_bytes);
    }
    if (win->vmo_handle != 0U) {
        cap_call(CAP_CLOSE, win->vmo_handle);
    }
    if (win->chan_handle != 0U) {
        cap_call(CAP_CLOSE, win->chan_handle);
    }
    zero_mem(win, sizeof(FipsWindow));
}
