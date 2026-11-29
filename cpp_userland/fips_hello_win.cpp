#include "fipsos_wm.hpp"

namespace {

constexpr int kW = 300;
constexpr int kH = 220;

bool str_eq_c(const char* a, const char* b) noexcept {
    if (a == nullptr || b == nullptr) return false;
    while (*a != '\0' && *b != '\0') {
        if (*a++ != *b++) return false;
    }
    return *a == *b;
}

void copy_bytes(void* dst, const void* src, size_t n) noexcept {
    auto* d = reinterpret_cast<uint8_t*>(dst);
    const auto* s = reinterpret_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
}

uint32_t pack_rgb(int r, int g, int b) noexcept {
    const uint32_t ur = static_cast<uint32_t>(r < 0 ? 0 : (r > 255 ? 255 : r));
    const uint32_t ug = static_cast<uint32_t>(g < 0 ? 0 : (g > 255 ? 255 : g));
    const uint32_t ub = static_cast<uint32_t>(b < 0 ? 0 : (b > 255 ? 255 : b));
    return (ur << 16) | (ug << 8) | ub;
}

void draw_anim_frame(uint32_t* fb, uint32_t stride, uint32_t tick, int cx, int cy) noexcept {
    const int phase = static_cast<int>(tick * 3U);
    for (int y = 0; y < kH; ++y) {
        uint32_t* row = fb + y * stride;
        const int base_r = 22 + ((y * 36) / kH);
        const int base_g = 16 + ((y * 28) / kH);
        const int base_b = 40 + ((y * 54) / kH);
        for (int x = 0; x < kW; ++x) {
            const int dx = x - cx;
            const int dy = y - cy;
            const int d2 = dx * dx + dy * dy;
            if (d2 <= 625) {
                const int shade = 255 - (d2 * 165) / 625;
                row[x] = pack_rgb(shade / 4 + 20, (shade * 3) / 4 + 40, shade);
            } else if (d2 <= 900) {
                row[x] = 0xF59E0BU;
            } else {
                const int wave = ((x + y + phase) & 31);
                const int boost = (wave < 16) ? wave : (31 - wave);
                row[x] = pack_rgb(base_r + boost, base_g + boost / 2, base_b + boost * 2);
            }
        }
    }
    const int bar_w = static_cast<int>((tick * 7U) % static_cast<uint32_t>(kW - 56)) + 16;
    for (int y = kH - 22; y < kH - 12; ++y) {
        uint32_t* row = fb + y * stride;
        for (int x = 20; x < 20 + bar_w && x < kW - 20; ++x) {
            row[x] = 0xFBBF24U;
        }
    }
}

int run_bad_proto_probe() noexcept {
    using namespace fipsos::wm;
    const size_t slen = 12; // "fipsos.wm.v1"
    const int64_t ch = cap_raw(CAP_SVC_CONNECT, reinterpret_cast<uint64_t>(FIPS_WM_SERVICE_NAME), slen);
    if (ch <= 0) return 1;
    struct { FipsWmHeader header; FipsWmHelloPayload payload; } hello{
        {FIPS_WM_PROTO_MAGIC, FIPS_WM_PROTO_VERSION, FIPS_WM_OP_HELLO, 0, sizeof(FipsWmHelloPayload)},
        {static_cast<uint32_t>(get_pid()), 0}
    };
    FipsChanMsg greeting{};
    greeting.data_ptr = reinterpret_cast<uint64_t>(&hello);
    greeting.data_len = sizeof(hello);
    if (cap_raw(CAP_CHAN_MSG_SEND, ch, reinterpret_cast<uint64_t>(&greeting)) < 0) {
        cap_raw(CAP_CLOSE, ch);
        return 1;
    }
    const int64_t vmo = cap_raw(CAP_CREATE_PAGED_VMO, 4096ULL, RIGHT_READ | RIGHT_MAP | RIGHT_TRANSFER);
    if (vmo <= 0) {
        cap_raw(CAP_CLOSE, static_cast<uint64_t>(ch));
        return 2;
    }

    FipsWmCreatePayload bad{};
    bad.w = 4096U; // Invalid dimensions exceeding VMO size & FIPS_WM_MAX_W
    bad.h = 4096U;
    bad.accent_rgb = 0xFF0000U;
    bad.title[0] = 'B'; bad.title[1] = 'A'; bad.title[2] = 'D'; bad.title[3] = '\0';

    uint8_t pkt[sizeof(FipsWmHeader) + sizeof(FipsWmCreatePayload)]{};
    const FipsWmHeader hdr{FIPS_WM_PROTO_MAGIC, FIPS_WM_PROTO_VERSION, FIPS_WM_OP_CREATE_WINDOW, 0U, sizeof(bad)};
    copy_bytes(pkt, &hdr, sizeof(hdr));
    copy_bytes(pkt + sizeof(hdr), &bad, sizeof(bad));

    FipsChanMsg msg{};
    msg.data_ptr = reinterpret_cast<uint64_t>(pkt);
    msg.data_len = sizeof(pkt);
    msg.handles[0] = static_cast<uint32_t>(vmo);
    msg.handle_count = 1U;
    msg.atten_rights = 0xFFFFFFFFU;
    (void)cap_raw(CAP_CHAN_MSG_SEND, static_cast<uint64_t>(ch), reinterpret_cast<uint64_t>(&msg));

    bool got_error = false;
    uint8_t rbuf[128]{};
    for (int wait = 0; wait < 50; ++wait) {
        FipsChanMsg rmsg{};
        rmsg.data_ptr = reinterpret_cast<uint64_t>(rbuf);
        rmsg.data_cap = sizeof(rbuf);
        const int64_t r = cap_raw(CAP_CHAN_MSG_RECV, static_cast<uint64_t>(ch), reinterpret_cast<uint64_t>(&rmsg));
        if (r == 0 && rmsg.data_len >= sizeof(FipsWmHeader)) {
            FipsWmHeader rh{};
            copy_bytes(&rh, rbuf, sizeof(rh));
            if (rh.type == FIPS_WM_OP_ERROR) got_error = true;
            break;
        }
        if (r < 0 && r != -11) break;
        sleep_ms(5);
    }
    cap_raw(CAP_CLOSE, static_cast<uint64_t>(ch));
    log_str(got_error ? "[fips_hello_win.elf] BAD_PROTO rechazado de forma segura OK\n"
                      : "[fips_hello_win.elf] BAD_PROTO fallo\n");
    return got_error ? 0 : 3;
}

} // namespace

extern "C" int hello_main(int argc, char** argv) noexcept {
    if (argc > 1 && str_eq_c(argv[1], "--bad-proto")) {
        return run_bad_proto_probe();
    }

    const int64_t pid = fipsos::wm::get_pid();
    FipsWindow* win = fips_win_create(kW, kH, "Hola IPC (VMO)", 0x38BDF8U);
    if (win == nullptr) {
        fipsos::wm::log_str("[fips_hello_win.elf] Error conectando con servidor de ventanas\n");
        return 1;
    }

    uint32_t stride = 0U;
    uint32_t* fb = fips_win_framebuffer(win, &stride);
    int cx = 80;
    int cy = 80;
    int vx = 4;
    int vy = 3;
    uint32_t tick = 0U;

    draw_anim_frame(fb, stride, tick, cx, cy);
    fips_win_commit(win, 0, 0, kW, kH);

    fipsos::wm::log_str("[fips_hello_win.elf] PID=");
    fipsos::wm::log_i64(pid);
    fipsos::wm::log_str(" animando en VMO compartido\n");

    bool running = true;
    while (running) {
        FipsEvent ev{};
        while (true) {
            const int rc = fips_win_poll_event(win, &ev);
            if (rc < 0) {
                running = false;
                break;
            }
            if (rc == 0) break;
            if (ev.kind == FIPS_EV_CLOSE_REQ ||
                (ev.kind == FIPS_EV_KEY_DOWN && (ev.code == 0x1BU || ev.code == 'q' || ev.code == 'Q'))) {
                running = false;
                break;
            }
            if (ev.kind == FIPS_EV_MOUSE_DOWN && ev.x >= 28 && ev.x < kW - 28 && ev.y >= 28 && ev.y < kH - 28) {
                cx = ev.x;
                cy = ev.y;
            }
        }
        if (!running) break;

        cx += vx;
        cy += vy;
        if (cx < 32 || cx > kW - 32) { vx = -vx; cx += vx; }
        if (cy < 32 || cy > kH - 42) { vy = -vy; cy += vy; }
        tick += 1U;

        draw_anim_frame(fb, stride, tick, cx, cy);
        if (fips_win_commit(win, 0, 0, kW, kH) < 0) break;
        fipsos::wm::sleep_ms(33);
    }

    fips_win_destroy(win);
    fipsos::wm::log_str("[fips_hello_win.elf] Cerrado limpiamente\n");
    return 0;
}

extern "C" [[noreturn]] __attribute__((naked, section(".text._start"))) void _start() noexcept {
    asm volatile(
        "movq (%%rsp), %%rdi\n\t"
        "leaq 8(%%rsp), %%rsi\n\t"
        "andq $-16, %%rsp\n\t"
        "call hello_main\n\t"
        "movl %%eax, %%edi\n\t"
        "movl $60, %%eax\n\t"
        "syscall\n\t"
        ::: "memory"
    );
}
