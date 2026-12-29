#include "fipsos_wm.hpp"
#include "fips_png.h"
#include "fips_surface.h"

namespace {

constexpr int kW = 320;
constexpr int kH = 220;

// Real 8x8 RGBA PNG (amber/cyan SDK badge, compressed with zlib + CRC32)
alignas(4) constexpr uint8_t kSdkBadgePng[] = {
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
    0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x08,
    0x08, 0x06, 0x00, 0x00, 0x00, 0xC4, 0x0F, 0xBE,
    0x8B, 0x00, 0x00, 0x00, 0x1C, 0x49, 0x44, 0x41,
    0x54, 0x78, 0x9C, 0x63, 0xF8, 0x3A, 0x8F, 0xFB,
    0x3F, 0x3E, 0xCC, 0x40, 0xB4, 0x02, 0x8B, 0xBD,
    0x3F, 0x50, 0xF0, 0x40, 0x28, 0x20, 0xDB, 0x17,
    0x00, 0xC5, 0x68, 0xAC, 0x31, 0xF1, 0x87, 0x39,
    0x94, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E,
    0x44, 0xAE, 0x42, 0x60, 0x82,
};

bool str_eq_c(const char* a, const char* b) noexcept {
    if (a == nullptr || b == nullptr) return false;
    while (*a != '\0' && *b != '\0') {
        if (*a++ != *b++) return false;
    }
    return *a == *b;
}

} // namespace

extern "C" int demo_main(int argc, char** argv) noexcept {
    bool auto_exit = false;
    for (int i = 1; i < argc; ++i) {
        if (str_eq_c(argv[i], "--auto-exit")) auto_exit = true;
    }

    FipsWindow* win = fips_win_create(kW, kH, "FipSOs v10.14.0 SDK Demo", 0x38BDF8U);
    for (int retry = 0; win == nullptr && auto_exit && retry < 40; ++retry) {
        fipsos::wm::sleep_ms(100);
        win = fips_win_create(kW, kH, "FipSOs v10.14.0 SDK Demo", 0x38BDF8U);
    }
    if (win == nullptr) {
        fipsos::wm::log_str("[fips_sdk_demo.elf] Error conectando con servidor de ventanas\n");
        return 1;
    }

    uint32_t stride = 0U;
    uint32_t* fb = fips_win_framebuffer(win, &stride);
    if (fb == nullptr || stride < kW) {
        fips_win_destroy(win);
        fipsos::wm::log_str("[fips_sdk_demo.elf] Superficie IPC invalida\n");
        return 1;
    }
    fips_surface_t surf{fb, static_cast<uint32_t>(kW), static_cast<uint32_t>(kH), stride};
    fips_surface_clear(&surf, 0xFF0E1017U);

    // Card with 2.5D drop shadow + rounded surface + rim bevel
    fips_surface_drop_shadow(&surf, 20, 20, kW - 40, kH - 40, 12, 6, 3, 180U);
    fips_surface_rounded_rect(&surf, 20, 20, kW - 40, kH - 40, 12, 0xFF1B2030U);
    fips_surface_bevel_rim(&surf, 20, 20, kW - 40, kH - 40, 12, 0x45FFFFFFU, 0x70000000U);

    uint32_t icon_px[64]{};
    uint8_t scratch[2048]{};
    fips_img_info_t info{};
    if (fips_png_decode(kSdkBadgePng, sizeof(kSdkBadgePng), icon_px, 64U, scratch, sizeof(scratch), &info) != 0) {
        fips_win_destroy(win);
        fipsos::wm::log_str("[fips_sdk_demo.elf] PNG invalido\n");
        return 1;
    }
    fips_surface_t icon{icon_px, info.width, info.height, info.width};
    fips_surface_scale_bilinear(&surf, &icon, 40, 76, 64, 64);

    // Minimal geometric bars representing SDK modules (libfips_c, libfips_net, libfips_gfx)
    fips_surface_rounded_rect(&surf, 124, 78, 152, 14, 4, 0xFFF59E0BU);
    fips_surface_rounded_rect(&surf, 124, 102, 128, 14, 4, 0xFF38BDF8U);
    fips_surface_rounded_rect(&surf, 124, 126, 104, 14, 4, 0xFF22C55EU);

    if (fips_win_commit(win, 0, 0, kW, kH) < 0) {
        fips_win_destroy(win);
        fipsos::wm::log_str("[fips_sdk_demo.elf] Error enviando cuadro al servidor de ventanas\n");
        return 1;
    }
    fipsos::wm::log_str("[fips_sdk_demo.elf] SDK_DEMO_RENDER_OK (png=8x8 scaled=64x64)\n");

    int ticks = 0;
    bool running = true;
    while (running) {
        FipsEvent ev{};
        while (true) {
            const int rc = fips_win_poll_event(win, &ev);
            if (rc < 0) {
                fips_win_destroy(win);
                fipsos::wm::log_str("[fips_sdk_demo.elf] Canal de ventanas desconectado\n");
                return 1;
            }
            if (rc == 0) break;
            if (ev.kind == FIPS_EV_CLOSE_REQ ||
                (ev.kind == FIPS_EV_KEY_DOWN && (ev.code == 0x1BU || ev.code == 'q' || ev.code == 'Q'))) {
                running = false;
                break;
            }
        }
        if (!running) break;
        if (auto_exit && ++ticks >= 8) break;
        fipsos::wm::sleep_ms(30);
    }

    fips_win_destroy(win);
    fipsos::wm::log_str("[fips_sdk_demo.elf] SDK_DEMO_CLOSED_OK\n");
    return 0;
}

extern "C" [[noreturn]] __attribute__((naked, section(".text._start"))) void _start() noexcept {
    asm volatile(
        "movq (%%rsp), %%rdi\n\t"
        "leaq 8(%%rsp), %%rsi\n\t"
        "andq $-16, %%rsp\n\t"
        "call demo_main\n\t"
        "movl %%eax, %%edi\n\t"
        "movl $60, %%eax\n\t"
        "syscall\n\t"
        ::: "memory"
    );
}
