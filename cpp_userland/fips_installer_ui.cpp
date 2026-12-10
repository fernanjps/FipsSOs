#include "fipsos_wm.hpp"
#include "ui_font_aa.hpp"

extern "C" {
#include "fips_str.h"
#include "fips_surface.h"
#include "fips_sys.h"
}

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {

constexpr int kWinW = 640;
constexpr int kWinH = 460;
constexpr int kMaxDisks = 4;

struct DiskEntry {
    char     dev[48];
    char     bus[12];
    char     model[32];
    uint64_t size_mib;
    bool     eligible;
};

struct InstallerUiState {
    DiskEntry disks[kMaxDisks];
    int       disk_count;
    int       selected;
    bool      confirmed;
    bool      running_job;
    int       stage;
    int       pct;
    char      boot_mode[16];
    char      logs[3][84];
    bool      dirty;
};

void draw_glyph(fips_surface_t* s, int gx, int gy, uint32_t cp, uint32_t rgb, int clip_y0, int clip_y1) noexcept {
    const size_t idx = fipsos::ui::font_aa::sans_glyph_index(cp);
    const auto& g = fipsos::ui::font_aa::kSansGlyphs[idx];
    for (int r = 0; r < 16; ++r) {
        const int py = gy + r;
        if (py < clip_y0 || py >= clip_y1 || py >= static_cast<int>(s->height)) continue;
        const uint64_t row = g.rows[r];
        if (row == 0ULL) continue;
        uint32_t* dst = s->pixels + static_cast<size_t>(py) * s->stride;
        for (int c = 0; c < static_cast<int>(g.w); ++c) {
            const uint32_t a15 = static_cast<uint32_t>((row >> (c * 4)) & 0xFULL);
            if (a15 == 0U) continue;
            const int px = gx + g.xoff + c;
            if (px < 0 || px >= static_cast<int>(s->width)) continue;
            const uint32_t alpha = (a15 * 255U) / 15U;
            dst[px] = fips_blend_pixel(dst[px], (alpha << 24) | (rgb & 0xFFFFFFU));
        }
    }
}

void draw_text(fips_surface_t* s, const char* txt, int x, int y, uint32_t rgb, int max_x,
               int clip_y0 = 0, int clip_y1 = kWinH) noexcept {
    if (!txt) return;
    int cx = x;
    const char* p = txt;
    while (*p) {
        const uint32_t cp = fipsos::ui::font_aa::decode_utf8(p);
        if (cp == 0U) break;
        const size_t idx = fipsos::ui::font_aa::sans_glyph_index(cp);
        const int adv = static_cast<int>(fipsos::ui::font_aa::kSansGlyphs[idx].adv);
        if (cx + adv > max_x) break;
        draw_glyph(s, cx, y, cp, rgb, clip_y0, clip_y1);
        cx += adv;
    }
}

void push_log(InstallerUiState& st, const char* line) noexcept {
    if (!line || !line[0]) return;
    fips_strlcpy(st.logs[0], st.logs[1], sizeof(st.logs[0]));
    fips_strlcpy(st.logs[1], st.logs[2], sizeof(st.logs[1]));
    fips_strlcpy(st.logs[2], line, sizeof(st.logs[2]));
    st.dirty = true;
}

void load_boot_mode(InstallerUiState& st) noexcept {
    fips_strlcpy(st.boot_mode, "LIVE", sizeof(st.boot_mode));
    char buf[512]{};
    size_t len = 0U;
    if (fips_read_file("/sys/fipsos/hwmon", reinterpret_cast<uint8_t*>(buf), sizeof(buf) - 1U, &len) == 0) {
        buf[len] = '\0';
        const char* p = strstr(buf, "BOOT_MODE=");
        if (p) {
            p += 10;
            size_t i = 0U;
            while (p[i] && p[i] != ')' && p[i] != '\n' && p[i] != ' ' && i + 1U < sizeof(st.boot_mode)) {
                st.boot_mode[i] = p[i];
                ++i;
            }
            st.boot_mode[i] = '\0';
        }
    }
}

void load_disks(InstallerUiState& st) noexcept {
    st.disk_count = 0;
    char buf[1024]{};
    size_t len = 0U;
    if (fips_read_file("/sys/fipsos/disks", reinterpret_cast<uint8_t*>(buf), sizeof(buf) - 1U, &len) != 0) {
        push_log(st, "No se pudo leer /sys/fipsos/disks");
        return;
    }
    buf[len] = '\0';
    char* line = buf;
    while (*line && st.disk_count < kMaxDisks) {
        char* eol = strchr(line, '\n');
        if (eol) *eol = '\0';
        DiskEntry d{};
        char* tok = line;
        while (*tok) {
            while (*tok == ' ' || *tok == '\t') ++tok;
            if (!*tok) break;
            char* end = tok;
            while (*end && *end != ' ' && *end != '\t') ++end;
            char saved = *end;
            *end = '\0';
            if (strncmp(tok, "DEV=", 4) == 0) fips_strlcpy(d.dev, tok + 4, sizeof(d.dev));
            else if (strncmp(tok, "BUS=", 4) == 0) fips_strlcpy(d.bus, tok + 4, sizeof(d.bus));
            else if (strncmp(tok, "MODEL=", 6) == 0) fips_strlcpy(d.model, tok + 6, sizeof(d.model));
            else if (strncmp(tok, "SIZE_MIB=", 9) == 0) d.size_mib = strtoull(tok + 9, nullptr, 10);
            *end = saved;
            tok = saved ? end + 1 : end;
        }
        if (d.dev[0] != '\0') {
            d.eligible = d.size_mib >= 64ULL;
            st.disks[st.disk_count++] = d;
        }
        if (!eol) break;
        line = eol + 1;
    }
    if (st.selected >= st.disk_count) st.selected = 0;
    st.dirty = true;
}

void render_ui(fips_surface_t* s, const InstallerUiState& st) noexcept {
    fips_surface_clear(s, 0xFF0F172AU);
    fips_surface_fill_rect(s, 0, 0, kWinW, 46, 0xFF1E293BU);
    draw_text(s, "Instalador de Disco Real FipSOs v9.4", 16, 14, 0xF8FAFCU, 460);

    const uint32_t badge_bg = (strcmp(st.boot_mode, "INSTALLED") == 0) ? 0xFF166534U : 0xFF92400EU;
    fips_surface_rounded_rect(s, 476, 10, 148, 26, 6, badge_bg);
    char badge[32]{};
    snprintf(badge, sizeof(badge), "MODO: %s", st.boot_mode);
    draw_text(s, badge, 488, 15, 0xFFFFFFU, 620);

    draw_text(s, "Discos detectados (/sys/fipsos/disks):", 16, 54, 0x94A3B8U, kWinW - 16);
    fips_surface_rounded_rect(s, 16, 74, kWinW - 32, 86, 8, 0xFF1E293BU);
    if (st.disk_count == 0) {
        draw_text(s, "Ningun disco de bloque detectado.", 28, 106, 0xF87171U, kWinW - 28);
    } else {
        for (int i = 0; i < st.disk_count && i < 3; ++i) {
            const int ry = 80 + i * 26;
            const bool sel = (i == st.selected);
            if (sel) fips_surface_rounded_rect(s, 22, ry, kWinW - 44, 24, 5, 0xFF334155U);
            char row[96]{};
            snprintf(row, sizeof(row), "%s %-13s | %-4s | %llu MiB | %s",
                     sel ? ">" : " ", st.disks[i].dev, st.disks[i].bus,
                     static_cast<unsigned long long>(st.disks[i].size_mib),
                     st.disks[i].eligible ? "LISTO" : "<64 MiB");
            draw_text(s, row, 28, ry + 4, st.disks[i].eligible ? 0xF8FAFCU : 0xF87171U, kWinW - 28);
        }
    }

    fips_surface_rounded_rect(s, 16, 168, kWinW - 32, 70, 8, 0xFF172554U);
    draw_text(s, "Plan GPT + Limine Hibrido UEFI/BIOS:", 28, 174, 0x93C5FDU, kWinW - 28);
    draw_text(s, "1. ESP FAT32 (48 MiB): BOOTX64.EFI + Limine + fipsos.elf + initramfs", 28, 194, 0xE2E8F0U, kWinW - 28);
    draw_text(s, "2. Sistema ext2 (resto): /home/user, /etc, /apps, /roms, /var", 28, 214, 0xE2E8F0U, kWinW - 28);

    fips_surface_rounded_rect(s, 16, 248, 20, 20, 4, st.confirmed ? 0xFFF59E0BU : 0xFF334155U);
    if (st.confirmed) draw_text(s, "X", 21, 250, 0x0F172AU, 36);
    draw_text(s, "Confirmo formatear el disco seleccionado (accion irreversible)", 44, 250, 0xFBBF24U, kWinW - 16);

    const bool has_elig = st.disk_count > 0 && st.selected >= 0 && st.selected < st.disk_count && st.disks[st.selected].eligible;
    fips_surface_rounded_rect(s, 16, 278, 108, 32, 6, 0xFF334155U);
    draw_text(s, "Refrescar", 32, 286, 0xF8FAFCU, 120);

    fips_surface_rounded_rect(s, 134, 278, 170, 32, 6, has_elig ? 0xFF0284C7U : 0xFF1E293BU);
    draw_text(s, "Simular (--dry-run)", 148, 286, has_elig ? 0xFFFFFFU : 0x64748BU, 300);

    const bool can_inst = has_elig && st.confirmed && !st.running_job;
    fips_surface_rounded_rect(s, 314, 278, 160, 32, 6, can_inst ? 0xFFD97706U : 0xFF1E293BU);
    draw_text(s, "Instalar ahora", 340, 286, can_inst ? 0x0F172AU : 0x64748BU, 470);

    static const char* kStages[5] = {"1.GPT", "2.FAT32", "3.Limine", "4.ext2", "5.Sync"};
    for (int i = 0; i < 5; ++i) {
        const int sx = 16 + i * 122;
        const uint32_t bg = (st.stage > i + 1) ? 0xFF16A34AU : ((st.stage == i + 1) ? 0xFFF59E0BU : 0xFF1E293BU);
        const uint32_t fg = (st.stage == i + 1) ? 0x0F172AU : 0xE2E8F0U;
        fips_surface_rounded_rect(s, sx, 322, 114, 22, 5, bg);
        draw_text(s, kStages[i], sx + 12, 325, fg, sx + 110);
    }

    fips_surface_rounded_rect(s, 16, 352, kWinW - 32, 14, 6, 0xFF1E293BU);
    const int fill_w = ((kWinW - 32) * (st.pct < 0 ? 0 : (st.pct > 100 ? 100 : st.pct))) / 100;
    if (fill_w > 0) fips_surface_rounded_rect(s, 16, 352, fill_w, 14, 6, 0xFF22C55EU);

    fips_surface_rounded_rect(s, 16, 374, kWinW - 32, 72, 8, 0xFF020617U);
    for (int i = 0; i < 3; ++i) {
        draw_text(s, st.logs[i], 24, 380 + i * 21, 0xCBD5E1U, kWinW - 24);
    }
}

void parse_installer_line(InstallerUiState& st, const char* line) noexcept {
    if (strncmp(line, "STAGE ", 6) == 0) {
        int stage = 0;
        int pct = 0;
        if (sscanf(line + 6, "%d %d", &stage, &pct) == 2) {
            st.stage = stage;
            st.pct = pct;
        }
    }
    push_log(st, line);
}

bool run_installer_job(InstallerUiState& st, fips_surface_t* surf, FipsWindow* win,
                       bool dry_run, bool* saw_dry_run_ok) noexcept {
    if (st.disk_count == 0 || st.selected < 0 || st.selected >= st.disk_count) return false;
    const char* target = st.disks[st.selected].dev;

    int pipefd[2]{-1, -1};
    if (pipe(pipefd) != 0) return false;

    st.running_job = true;
    st.stage = 0;
    st.pct = 0;
    push_log(st, dry_run ? "Ejecutando simulacion --dry-run..." : "Iniciando instalacion en disco...");
    render_ui(surf, st);
    (void)fips_win_commit(win, 0, 0, kWinW, kWinH);

    pid_t pid = fork();
    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);
        char* const dry_argv[] = {
            const_cast<char*>("/bin/fips_install.elf"),
            const_cast<char*>("--target"),
            const_cast<char*>(target),
            const_cast<char*>("--dry-run"),
            nullptr
        };
        char* const real_argv[] = {
            const_cast<char*>("/bin/fips_install.elf"),
            const_cast<char*>("--target"),
            const_cast<char*>(target),
            const_cast<char*>("--yes"),
            nullptr
        };
        char* const envp[] = {nullptr};
        execve("/bin/fips_install.elf", dry_run ? dry_argv : real_argv, envp);
        _exit(127);
    }

    close(pipefd[1]);
    if (pid < 0) {
        close(pipefd[0]);
        st.running_job = false;
        return false;
    }

    char acc[512]{};
    size_t acc_len = 0U;
    char tmp[128];
    for (;;) {
        ssize_t n = read(pipefd[0], tmp, sizeof(tmp));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        for (ssize_t i = 0; i < n; ++i) {
            char c = tmp[i];
            if (c == '\n' || acc_len + 1U >= sizeof(acc)) {
                acc[acc_len] = '\0';
                if (strstr(acc, "DRY_RUN_OK") != nullptr && saw_dry_run_ok) {
                    *saw_dry_run_ok = true;
                }
                parse_installer_line(st, acc);
                acc_len = 0U;
                render_ui(surf, st);
                (void)fips_win_commit(win, 0, 0, kWinW, kWinH);
            } else if (c != '\r') {
                acc[acc_len++] = c;
            }
        }
    }
    if (acc_len > 0U) {
        acc[acc_len] = '\0';
        if (strstr(acc, "DRY_RUN_OK") != nullptr && saw_dry_run_ok) {
            *saw_dry_run_ok = true;
        }
        parse_installer_line(st, acc);
    }
    close(pipefd[0]);

    int status = 0;
    (void)waitpid(pid, &status, 0);
    st.running_job = false;
    st.dirty = true;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

} // namespace

int main(int argc, char** argv) {
    bool auto_test = false;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--auto-test") == 0) auto_test = true;
    }

    InstallerUiState st{};
    st.dirty = true;
    load_boot_mode(st);
    load_disks(st);
    push_log(st, "Listo. Selecciona disco destino y confirma antes de instalar.");

    FipsWindow* win = fips_win_create(kWinW, kWinH, "Instalador FipSOs v9.4", 0xF59E0BU);
    for (int r = 0; !win && auto_test && r < 40; ++r) {
        fips_sleep_ms(100);
        win = fips_win_create(kWinW, kWinH, "Instalador FipSOs v9.4", 0xF59E0BU);
    }
    if (!win) return 1;

    uint32_t stride = 0U;
    uint32_t* fb = fips_win_framebuffer(win, &stride);
    if (!fb || stride < static_cast<uint32_t>(kWinW)) {
        fips_win_destroy(win);
        return 1;
    }
    fips_surface_t surf{fb, static_cast<uint32_t>(kWinW), static_cast<uint32_t>(kWinH), stride};

    if (auto_test) {
        printf("[fips_installer_ui] DISKS_LISTED count=%d mode=%s\n", st.disk_count, st.boot_mode);
        fflush(stdout);
        bool dry_ok = false;
        bool job_ok = (st.disk_count > 0 && st.disks[0].eligible) &&
                      run_installer_job(st, &surf, win, true, &dry_ok);
        render_ui(&surf, st);
        (void)fips_win_commit(win, 0, 0, kWinW, kWinH);
        if (job_ok && dry_ok) {
            printf("[fips_installer_ui] DRY_RUN_OK target=%s\n", st.disks[0].dev);
            printf("[fips_installer_ui] INSTALLER_UI_AUTOTEST_PASS\n");
            fflush(stdout);
        }
        fips_sleep_ms(120);
        fips_win_destroy(win);
        return (job_ok && dry_ok) ? 0 : 1;
    }

    bool running = true;
    while (running) {
        FipsEvent ev{};
        while (true) {
            const int rc = fips_win_poll_event(win, &ev);
            if (rc < 0) { running = false; break; }
            if (rc == 0) break;
            if (ev.kind == FIPS_EV_CLOSE_REQ) { running = false; break; }
            if (ev.kind == FIPS_EV_KEY_DOWN) {
                if (ev.code == 0x1BU || ev.code == 'q' || ev.code == 'Q') { running = false; break; }
            } else if (ev.kind == FIPS_EV_MOUSE_DOWN && (ev.buttons & 1U) != 0U) {
                if (ev.y >= 80 && ev.y < 158) {
                    int idx = (ev.y - 80) / 26;
                    if (idx >= 0 && idx < st.disk_count) { st.selected = idx; st.dirty = true; }
                } else if (ev.x >= 16 && ev.x < 40 && ev.y >= 248 && ev.y < 268) {
                    st.confirmed = !st.confirmed;
                    st.dirty = true;
                } else if (ev.y >= 278 && ev.y < 310) {
                    if (ev.x >= 16 && ev.x < 124) {
                        load_boot_mode(st);
                        load_disks(st);
                    } else if (ev.x >= 134 && ev.x < 304) {
                        bool dry_ok = false;
                        (void)run_installer_job(st, &surf, win, true, &dry_ok);
                    } else if (ev.x >= 314 && ev.x < 474 && st.confirmed) {
                        (void)run_installer_job(st, &surf, win, false, nullptr);
                    }
                }
            }
        }
        if (!running) break;
        if (st.dirty) {
            render_ui(&surf, st);
            (void)fips_win_commit(win, 0, 0, kWinW, kWinH);
            st.dirty = false;
        }
        fips_sleep_ms(20);
    }

    fips_win_destroy(win);
    return 0;
}
