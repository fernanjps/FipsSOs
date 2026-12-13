#include "ui_apps.hpp"
#include "ui_appcenter_pkg.hpp"
#include "ui_settings.hpp"
#include "ui_live_monitor.hpp"
#include "ui_wm.hpp"

namespace fipsos::ui {

namespace {

bool str_starts_with(const char* s, const char* prefix) noexcept {
    while (*prefix != '\0') {
        if (*s != *prefix) return false;
        ++s;
        ++prefix;
    }
    return true;
}

bool match_hwmon_line(const char* s) noexcept {
    return str_starts_with(s, "Topology:") ||
           str_starts_with(s, "Gobernador") ||
           str_starts_with(s, "Memoria Fisica:") ||
           str_starts_with(s, "[NIC]") ||
           str_starts_with(s, "[SATA]") ||
           str_starts_with(s, "[NVMe]") ||
           str_starts_with(s, "[USB]") ||
           str_starts_with(s, "Recuperacion");
}

} // namespace

void push_spark_sample(uint8_t v) noexcept {
    g_ui.sparkline[g_ui.spark_head % 24U] = v;
    g_ui.spark_head += 1U;
}

void refresh_hwmon_file() noexcept {
    const int64_t fd = fipsos::sys_openat(fipsos::AT_FDCWD, "/sys/fipsos/hwmon", fipsos::O_RDONLY, 0);
    if (fd < 0) return;

    char buf[1536];
    const int64_t nread = fipsos::sys_read(static_cast<uint64_t>(fd), buf, sizeof(buf) - 1);
    fipsos::sys_close(static_cast<uint64_t>(fd));
    if (nread <= 0) return;

    const size_t total = static_cast<size_t>(nread);
    buf[total] = '\0';
    g_ui.hwmon_line_count = 0;

    size_t pos = 0;
    while (pos < total && g_ui.hwmon_line_count < CompositorState::kMaxHwmonLines) {
        size_t end = pos;
        while (end < total && buf[end] != '\n') ++end;

        size_t s = pos;
        while (s < end && (buf[s] == ' ' || buf[s] == '-' || buf[s] == '\t')) ++s;

        char tmp[128];
        const size_t l = (end - s < sizeof(tmp) - 1) ? (end - s) : (sizeof(tmp) - 1);
        for (size_t i = 0; i < l; ++i) tmp[i] = buf[s + i];
        tmp[l] = '\0';

        if (match_hwmon_line(tmp)) {
            const int idx = g_ui.hwmon_line_count++;
            set_cstr(g_ui.hwmon_lines[idx], sizeof(g_ui.hwmon_lines[idx]), tmp);
        }
        pos = end + 1;
    }
}

void refresh_kernel_telemetry() noexcept {
    if (g_ui.ctl_fd >= 0) {
        fipsos::sys_ioctl(
            static_cast<uint64_t>(g_ui.ctl_fd),
            fipsos::VFS_IOCTL_SYS_TELEMETRY,
            reinterpret_cast<uint64_t>(&g_ui.sys_tel)
        );
        fipsos::sys_ioctl(
            static_cast<uint64_t>(g_ui.ctl_fd),
            fipsos::VFS_IOCTL_BG_HTTPD_INFO,
            reinterpret_cast<uint64_t>(&g_ui.bg_httpd)
        );
        fipsos::sys_ioctl(
            static_cast<uint64_t>(g_ui.ctl_fd),
            fipsos::FIPSOS_IOCTL_LIVE_KERNEL_TELEMETRY,
            reinterpret_cast<uint64_t>(&g_ui.live_tel)
        );
        refresh_live_containers();
    }
}

void action_ping_gateway(bool log_status) noexcept {
    if (g_ui.net_fd >= 0) {
        const int64_t raw = fipsos::sys_ioctl(
            static_cast<uint64_t>(g_ui.net_fd),
            fipsos::NET_IOCTL_PING_GATEWAY,
            log_status ? 1ULL : 0ULL
        );
        if (raw >= 0) {
            const fipsos::NetPingTelemetry nt = fipsos::unpack_net_telemetry(static_cast<uint64_t>(raw));
            g_ui.last_rtt_us = nt.rtt_us;
            push_spark_sample(static_cast<uint8_t>(clamp_i(14 + static_cast<int>((nt.rtt_us / 20U) & 27U), 8, 42)));
            if (log_status) {
                set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "Ping ARP+ICMP 10.0.2.2 OK");
            }
        }
    }
    refresh_kernel_telemetry();
}

void action_run_npu() noexcept {
    if (g_ui.accel_fd >= 0 && g_ui.model_fd >= 0) {
        const int64_t score = fipsos::sys_ioctl(
            static_cast<uint64_t>(g_ui.accel_fd),
            fipsos::ACCEL_IOCTL_RUN_INFERENCE,
            static_cast<uint64_t>(g_ui.model_fd)
        );
        if (score >= 0) {
            g_ui.npu_energy_milli = static_cast<uint32_t>(score);
            g_ui.npu_runs += 1U;
            push_spark_sample(static_cast<uint8_t>(clamp_i(16 + static_cast<int>((score / 220) % 26), 10, 42)));
            set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "Inferencia C11 NPU FP32 completada");
        }
    }
    refresh_kernel_telemetry();
}

void action_save_disk() noexcept {
    if (g_ui.ctl_fd >= 0) {
        const int64_t bytes = fipsos::sys_ioctl(
            static_cast<uint64_t>(g_ui.ctl_fd),
            fipsos::DISK_IOCTL_SAVE_NOTE,
            0ULL
        );
        if (bytes > 0) {
            push_spark_sample(36);
            set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "SATA DiskFS: /disk/persistent_note.txt OK");
        }
    }
    refresh_kernel_telemetry();
}

void action_spawn_bg_task() noexcept {
    refresh_kernel_telemetry();
    if (g_ui.bg_httpd.active != 0ULL) {
        set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "Servidor Web :8080 ya activo");
        return;
    }
    const char* const argv[] = { "/bin/httpd", "serve", "8080", "--bg", nullptr };
    const int64_t rc = exec_child_capturing("/bin/httpd", argv, "/tmp/httpd_bg.log", false, true);
    push_spark_sample(36);
    if (rc == 0) {
        set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "Servidor Web HTTP :8080 activo en BG");
    } else {
        set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "Error iniciando httpd :8080");
    }
    refresh_hwmon_file();
    refresh_kernel_telemetry();
}

void action_kill_task() noexcept {
    if (g_ui.bg_httpd.active != 0ULL && g_ui.bg_httpd.pid != 0ULL) {
        if (fipsos::sys_kill(g_ui.bg_httpd.pid, 9ULL) == 0) {
            set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "Servidor Web :8080 detenido");
        } else {
            set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "Error deteniendo Web :8080");
        }
        push_spark_sample(20);
    } else if (g_ui.ctl_fd >= 0) {
        const uint64_t cmd = (g_ui.sys_tel.bg_task_state == 1) ? 2ULL : 3ULL;
        fipsos::sys_ioctl(static_cast<uint64_t>(g_ui.ctl_fd), fipsos::VFS_IOCTL_TASK_CONTROL, cmd);
        set_cstr(g_ui.last_action, sizeof(g_ui.last_action),
                 (cmd == 2ULL) ? "bg_downloader terminado" : "simd-worker terminado");
        push_spark_sample(20);
    }
    refresh_hwmon_file();
    refresh_kernel_telemetry();
}

void action_refresh_net() noexcept {
    action_ping_gateway(false);
    refresh_hwmon_file();
    push_spark_sample(28);
    set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "Hwmon + Red eth0 actualizados");
}

void action_appcenter_cycle() noexcept {
    AppCenterPkgState& st = appcenter_pkg_state();
    if (!st.loaded) appcenter_refresh_catalog();
    if (st.count > 0) g_ui.appcenter_selected = (g_ui.appcenter_selected + 1) % st.count;
    size_t cp = 0;
    cp = fmt_str_cap(g_ui.appcenter_console, sizeof(g_ui.appcenter_console), cp, "Seleccionado: ");
    if (st.count > 0) fmt_str_cap(g_ui.appcenter_console, sizeof(g_ui.appcenter_console), cp, st.items[g_ui.appcenter_selected].name);
    refresh_kernel_telemetry();
}

void action_appcenter_install() noexcept {
    AppCenterPkgState& st = appcenter_pkg_state();
    if (!st.loaded) appcenter_refresh_catalog();
    const int idx = g_ui.appcenter_selected;
    if (idx < 0 || idx >= st.count) return;
    char name[sizeof(st.items[idx].name)];
    set_cstr(name, sizeof(name), st.items[idx].name);
    const int64_t rc = appcenter_run_pkg("install", name);
    size_t cp = 0;
    if (rc == 0) {
        g_ui.appcenter_installed[idx % 3] = true;
        cp = fmt_str_cap(g_ui.appcenter_console, sizeof(g_ui.appcenter_console), cp, "[HTTPS+SHA256 OK] ");
        fmt_str_cap(g_ui.appcenter_console, sizeof(g_ui.appcenter_console), cp, name);
    } else {
        cp = fmt_str_cap(g_ui.appcenter_console, sizeof(g_ui.appcenter_console), cp, "[pkg error] ");
        fmt_str_cap(g_ui.appcenter_console, sizeof(g_ui.appcenter_console), cp, name);
    }
    refresh_kernel_telemetry();
}

void action_appcenter_update() noexcept {
    const int64_t rc = appcenter_run_pkg("update", nullptr);
    set_cstr(g_ui.appcenter_console, sizeof(g_ui.appcenter_console),
             (rc == 0) ? "[HTTPS] Indice actualizado OK" : "[HTTPS] Error actualizando indice");
    refresh_kernel_telemetry();
}

void action_appcenter_verify() noexcept {
    AppCenterPkgState& st = appcenter_pkg_state();
    if (!st.loaded) appcenter_refresh_catalog();
    const int idx = g_ui.appcenter_selected;
    if (idx < 0 || idx >= st.count) return;
    const int64_t rc = appcenter_run_pkg("verify", st.items[idx].name);
    set_cstr(g_ui.appcenter_console, sizeof(g_ui.appcenter_console),
             (rc == 0) ? "[SHA256] VERIFY_OK" : "[SHA256] VERIFY_FAIL");
    refresh_kernel_telemetry();
}

void action_appcenter_launch() noexcept {
    AppCenterPkgState& st = appcenter_pkg_state();
    if (!st.loaded) appcenter_refresh_catalog();
    const int idx = g_ui.appcenter_selected;
    if (idx < 0 || idx >= st.count) return;
    const AppCenterPkgItem& app = st.items[idx];
    set_cstr(g_ui.appcenter_last_exec, sizeof(g_ui.appcenter_last_exec), app.name);
    action_launch_elf(app.bin_path, app.name);
    size_t cp = 0;
    cp = fmt_str_cap(g_ui.appcenter_console, sizeof(g_ui.appcenter_console), cp, "[Ejecutado] ");
    fmt_str_cap(g_ui.appcenter_console, sizeof(g_ui.appcenter_console), cp, app.name);
}

void action_launch_elf(const char* elf_path, const char* label) noexcept {
    g_ui.start_open = false;
    compose_all_to_backbuf();
    flip_full();

    const int64_t rc = exec_child_capturing(elf_path, nullptr, nullptr, false, true);
    g_ui.app_launches += 1U;
    push_spark_sample(38);
    refresh_kernel_telemetry();

    size_t p = 0;
    p = fmt_str(g_ui.fmt, p, label);
    p = fmt_str(g_ui.fmt, p, " -> exit(");
    p = fmt_u32(g_ui.fmt, p, (rc >= 0) ? static_cast<uint32_t>(rc) : 99U);
    p = fmt_str(g_ui.fmt, p, ") OK");
    set_cstr(g_ui.last_action, sizeof(g_ui.last_action), g_ui.fmt);

    compose_all_to_backbuf();
    flip_full();
}

void draw_win_appcenter(const FloatingWindow& w, bool focused) noexcept {
    AppCenterPkgState& st = appcenter_pkg_state();
    if (!st.loaded) appcenter_refresh_catalog();

    draw_window_chrome(w, focused);
    const int cx     = w.x + 14;
    const int cy     = w.y + 40;
    const int box_w  = w.w - 28;
    const int clip_r = cx + box_w - 8;

    fill_round_rect(cx, cy, box_w, 24, 5, 0x1D1628);
    stroke_round_rect(cx, cy, box_w, 24, 5, 0x4E3B68);
    size_t rp = 0;
    rp = fmt_str(g_ui.fmt, rp, "Repo HTTPS + SHA-256: ");
    fmt_str(g_ui.fmt, rp, st.repo_url);
    draw_text(g_ui.fmt, cx + 8, cy + 8, 0xFCD34D, clip_r);

    const int show_n = (st.count < 3) ? st.count : 3;
    for (int i = 0; i < show_n; ++i) {
        const int card_y = cy + 28 + i * 42;
        const bool is_sel = (i == g_ui.appcenter_selected);
        fill_round_rect(cx, card_y, box_w, 38, 6, is_sel ? 0x2C1F3E : 0x15101F);
        stroke_round_rect(cx, card_y, box_w, 38, 6, is_sel ? 0xFBBF24 : 0x3A2C4D);
        if (is_sel) fill_round_rect(cx + 6, card_y + 11, 5, 16, 2, 0xFBBF24);

        const int badge_x = cx + box_w - 110;
        const int text_r  = badge_x - 8;
        draw_text(st.items[i].name, cx + 16, card_y + 6, is_sel ? 0xFBBF24 : 0xF8FAFC, text_r);
        draw_text(st.items[i].desc, cx + 16, card_y + 22, 0xB4A9C8, text_r);

        const bool inst = st.items[i].installed;
        fill_round_rect(badge_x, card_y + 8, 100, 22, 5, inst ? 0x143328 : 0x362314);
        stroke_round_rect(badge_x, card_y + 8, 100, 22, 5, inst ? 0x34D399 : 0xF59E0B);
        draw_text_centered(inst ? "INSTALADO" : "DISPONIBLE", badge_x, card_y + 8, 100, 22, inst ? 0x34D399 : 0xFBBF24);
    }

    const int inf_y = cy + 158;
    fill_round_rect(cx, inf_y, w.w - 28, 38, 6, 0x1D1628);
    stroke_round_rect(cx, inf_y, w.w - 28, 38, 6, 0x3A2C4D);
    size_t p = 0;
    p = fmt_str(g_ui.fmt, p, "Apps: ");
    p = fmt_str(g_ui.fmt, p, st.apps_root);
    p = fmt_str(g_ui.fmt, p, " | \xC3\x9A" "ltima: ");
    p = fmt_str(g_ui.fmt, p, g_ui.appcenter_last_exec);
    draw_text(g_ui.fmt, cx + 8, inf_y + 6, 0xF1F5F9, clip_r);

    p = 0;
    p = fmt_str(g_ui.fmt, p, "CR3: ");
    p = fmt_hex_u64(g_ui.fmt, p, g_ui.sys_tel.active_cr3);
    p = fmt_str(g_ui.fmt, p, " | Contenedores: ");
    p = fmt_u32(g_ui.fmt, p, g_ui.live_ctr_count);
    draw_text(g_ui.fmt, cx + 8, inf_y + 22, 0xE9D5FF, clip_r);

    const int con_y = inf_y + 42;
    fill_round_rect(cx, con_y, w.w - 28, 34, 6, 0x130E1C);
    stroke_round_rect(cx, con_y, w.w - 28, 34, 6, 0x3A2C4D);
    draw_text("Consola:", cx + 8, con_y + 12, 0xFBBF24, clip_r);
    draw_mono_text(g_ui.appcenter_console, cx + 70, con_y + 12, 0xF8FAFC, clip_r);

    const int by = w.y + w.h - 36;
    const int avail = box_w - 18;
    constexpr int kWeights[4] = {28, 24, 24, 24};
    int bx = cx;
    for (int i = 0; i < 4; ++i) {
        const int bw = (i == 3) ? (cx + box_w - bx) : (avail * kWeights[i] / 100);
        if (i == 0)      draw_button(bx, by, bw, 26, "Instalar HTTPS", 0x251C36, 0x8B5CF6, 0xF8FAFC);
        else if (i == 1) draw_button(bx, by, bw, 26, "Lanzar App",     0x192B25, 0x34D399, 0xECFDF5);
        else if (i == 2) draw_button(bx, by, bw, 26, "Verificar",      0x2A1D3D, 0xA855F7, 0xF5F3FF);
        else             draw_button(bx, by, bw, 26, "Actualizar",     0x332416, 0xF59E0B, 0xFEF3C7);
        bx += bw + 6;
    }
}

bool apps_handle_window_click(int wid, const FloatingWindow& w, int mx, int my) noexcept {
    const int by = w.y + w.h - 36;
    if (wid == 3) {
        AppCenterPkgState& st = appcenter_pkg_state();
        if (!st.loaded) appcenter_refresh_catalog();
        const int cx = w.x + 14;
        const int cy = w.y + 40;
        const int box_w = w.w - 28;
        const int show_n = (st.count < 3) ? st.count : 3;
        for (int i = 0; i < show_n; ++i) {
            if (pt_in_rect(mx, my, cx, cy + 28 + i * 42, box_w, 38)) {
                g_ui.appcenter_selected = i;
                return true;
            }
        }
        const int avail = box_w - 18;
        constexpr int kWeights[4] = {28, 24, 24, 24};
        int bx = cx;
        for (int i = 0; i < 4; ++i) {
            const int bw = (i == 3) ? (cx + box_w - bx) : (avail * kWeights[i] / 100);
            if (pt_in_rect(mx, my, bx, by, bw, 26)) {
                if (i == 0) action_appcenter_install();
                else if (i == 1) action_appcenter_launch();
                else if (i == 2) action_appcenter_verify();
                else action_appcenter_update();
                return true;
            }
            bx += bw + 6;
        }
    }
    return false;
}

void load_desktop_config() noexcept {
    load_ui_preferences();
}

void save_desktop_config() noexcept {
    save_ui_preferences();
}

void toggle_desktop_theme() noexcept {
    g_ui.theme_id = (g_ui.theme_id + 1U) % 3U;
    init_wallpaper_luts();
    save_ui_preferences();
    const char* tname = (g_ui.theme_id == 1U) ? "Tema: Grafito"
                      : (g_ui.theme_id == 2U) ? "Tema: Claro" : "Tema: Atardecer";
    set_cstr(g_ui.last_action, sizeof(g_ui.last_action), tname);
}

} // namespace fipsos::ui
