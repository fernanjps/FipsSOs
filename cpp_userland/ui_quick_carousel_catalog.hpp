#pragma once

#include <stdint.h>

namespace fipsos::ui::carousel {

struct CarouselItem {
    const char* id;
    const char* title;
    const char* desc;
    const char* exec_path;
    int         wid;
    int         kind;
    uint32_t    accent_rgb;
};

inline constexpr int kCatalogCount = 16;
inline constexpr CarouselItem kCatalog[kCatalogCount] = {
    {"files",     "Archivos",     "Explorador VFS / ext2", "",                          2, 1, 0xFBBF24U},
    {"terminal",  "Terminal",     "PTY /dev/ptmx POSIX",   "",                          4, 0, 0xF59E0BU},
    {"monitor",   "Monitor HW",   "SMP | PageCache | perf","",                          0, 2, 0x34D399U},
    {"docker",    "Docker",       "Contenedores & Red",    "",                          3, 3, 0x38BDF8U},
    {"editor",    "Editor",       "Codigo C / Lua / Txt",  "",                          5, 4, 0x8B5CF6U},
    {"sphere3d",  "Esfera 3D",    "Z-Buffer SSE2 Phong",   "",                          1, 5, 0xA855F7U},
    {"security",  "Seguridad",    "IA Guard & Procesos",   "",                          6, 6, 0xF43F5EU},
    {"settings",  "Ajustes",      "Temas y Preferencias",  "",                          7, 7, 0xF59E0BU},
    {"browser",   "Navegador",    "Web Nativo HTTP/TLS",   "/bin/fips_browser.elf",    -1, 10, 0x38BDF8U},
    {"player",    "Reproductor",  "WAV/PCM + Mixer HDA",   "/bin/fips_player.elf",     -1, 11, 0xF59E0BU},
    {"imgview",   "Visor Imagen", "PNG / BMP + Zoom",      "/bin/fips_imgview.elf",    -1, 12, 0x38BDF8U},
    {"emu",       "Emulador GB",  "Game Boy DMG-01 + JS0", "/bin/fips_emu.elf",        -1, 13, 0x22C55EU},
    {"calc",      "Calculadora",  "IPC LibFipSOs FP64",    "/bin/fips_calc.elf",       -1, 8, 0xF59E0BU},
    {"sdk_demo",  "SDK Demo",     "PNG + Relieve libgfx",  "/bin/fips_sdk_demo.elf",   -1, 9, 0x38BDF8U},
    {"hello_win", "Hola Ventana", "Cliente IPC Nativo",    "/bin/fips_hello_win.elf",  -1, 9, 0x34D399U},
    {"installer", "Instalar OS",  "Instalador GPT+Limine", "/bin/fips_installer_ui.elf",-1, 7, 0xF59E0BU},
};

inline void card_slot_rect(int cx, int cy, int cw, int offset, int& rx, int& ry, int& rw, int& rh, int& ic_sz) noexcept {
    const int center_x = cx + cw / 2;
    const int base_y   = cy + 38;
    if (offset == 0) {
        rw = 164; rh = 114; ic_sz = 42;
        rx = center_x - rw / 2;
        ry = base_y;
    } else if (offset == -1 || offset == 1) {
        rw = 128; rh = 92; ic_sz = 32;
        rx = center_x + (offset < 0 ? -224 : 96);
        ry = base_y + 11;
    } else {
        rw = 102; rh = 76; ic_sz = 26;
        rx = center_x + (offset < 0 ? -342 : 240);
        ry = base_y + 19;
    }
}

} // namespace fipsos::ui::carousel
