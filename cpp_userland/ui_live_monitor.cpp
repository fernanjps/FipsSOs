#include "ui_live_monitor.hpp"
#include "ui_apps.hpp"
#include "ui_wm.hpp"

namespace fipsos::ui {

namespace {

uint32_t g_live_launch_seq = 0U;

size_t fmt_u64_cap(char* buf, size_t cap, size_t pos, uint64_t val) noexcept {
    if (cap == 0) return pos;
    char tmp[24];
    size_t n = 0;
    if (val == 0ULL) {
        tmp[n++] = '0';
    } else {
        while (val > 0ULL && n < sizeof(tmp)) {
            tmp[n++] = static_cast<char>('0' + (val % 10ULL));
            val /= 10ULL;
        }
    }
    while (n > 0 && pos + 1 < cap) {
        buf[pos++] = tmp[--n];
    }
    if (pos < cap) buf[pos] = '\0';
    return pos;
}

const char* proc_state_label(uint32_t st) noexcept {
    switch (st) {
        case 1U: return "RDY";
        case 2U: return "RUN";
        case 3U: return "BLK";
        case 4U: return "ZMB";
        case 5U: return "EXT";
        default: return "---";
    }
}

uint32_t proc_state_color(uint32_t st) noexcept {
    switch (st) {
        case 2U: return 0x34D399;
        case 1U: return 0xF59E0B;
        case 3U: return 0xFBBF24;
        case 4U: return 0xF87171;
        case 5U: return 0xA89FBD;
        default: return 0x7C7294;
    }
}

void draw_fixed_proc_name(const char* raw, int x, int y, uint32_t fg, int max_x) noexcept {
    char clean[14];
    int n = 0;
    while (n < 13 && raw[n] != '\0') {
        clean[n] = raw[n];
        ++n;
    }
    if (n == 0) {
        set_cstr(clean, sizeof(clean), "(kernel)");
    } else {
        clean[n] = '\0';
    }
    draw_mono_text(clean, x, y, fg, max_x);
}

} // namespace

void refresh_live_containers() noexcept {
    if (g_ui.ctl_fd < 0) return;
    fipsos::ContainerInfo list[8]{};
    fipsos::ContainerCtlReq req{};
    req.op = 4U; // CTR_OP_LIST
    req.data_ptr = reinterpret_cast<uint64_t>(list);
    const int64_t cnt = fipsos::sys_ioctl(
        static_cast<uint64_t>(g_ui.ctl_fd),
        fipsos::FIPSOS_IOCTL_CONTAINER_CTL,
        reinterpret_cast<uint64_t>(&req)
    );
    if (cnt >= 0) {
        g_ui.live_ctr_count = static_cast<uint32_t>(cnt);
    }
}

void refresh_live_kernel_telemetry() noexcept {
    if (g_ui.ctl_fd < 0) return;
    fipsos::sys_ioctl(
        static_cast<uint64_t>(g_ui.ctl_fd),
        fipsos::FIPSOS_IOCTL_LIVE_KERNEL_TELEMETRY,
        reinterpret_cast<uint64_t>(&g_ui.live_tel)
    );
    g_ui.perf_snap = {};
    fipsos::sys_ioctl(
        static_cast<uint64_t>(g_ui.ctl_fd),
        fipsos::FIPSOS_IOCTL_PERF_SNAPSHOT,
        reinterpret_cast<uint64_t>(&g_ui.perf_snap)
    );
    refresh_live_containers();
}

void live_monitor_run_ram_probe(uint64_t num_pages) noexcept {
    if (g_ui.ctl_fd < 0) return;
    fipsos::RamProbeRequest req{};
    req.num_pages = (num_pages == 0ULL) ? 256ULL : num_pages;

    const int64_t rc = fipsos::sys_ioctl(
        static_cast<uint64_t>(g_ui.ctl_fd),
        fipsos::FIPSOS_IOCTL_RAM_RW_PROBE,
        reinterpret_cast<uint64_t>(&req)
    );
    refresh_live_kernel_telemetry();
    refresh_kernel_telemetry();

    if (rc >= 0) {
        g_ui.live_probe_tsc = req.tsc_cycles;
        push_spark_sample(34U);
        size_t p = 0;
        p = fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), p, "RAM R/W OK: ");
        p = fmt_u32(g_ui.last_action, p, req.pages_ok, sizeof(g_ui.last_action));
        p = fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), p, "p @ ");
        p = fmt_u32(g_ui.last_action, p, req.mbps, sizeof(g_ui.last_action));
        fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), p, " MiB/s");
    } else {
        set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "Error ejecutando prueba RAM R/W");
    }
}

void live_monitor_launch_container() noexcept {
    const uint32_t seq = ++g_ui.live_ctr_seq;
    char cname[24];
    size_t np = fmt_str_cap(cname, sizeof(cname), 0, "gui-box-");
    fmt_u32(cname, np, seq, sizeof(cname));

    const char* argv[10] = {
        "/bin/docker", "run", "--name", cname, "--mem", "16",
        "--hostname", "gui-ctr", "fipsos/base:6.4", "/bin/dyn_hello.elf"
    };
    const char* run_argv[11] = {
        argv[0], argv[1], argv[2], argv[3], argv[4], argv[5],
        argv[6], argv[7], argv[8], argv[9], nullptr
    };
    const int64_t rc = exec_child_capturing("/bin/docker", run_argv, "/tmp/gui_ctr.log", false, true);
    g_ui.app_launches += 1U;
    push_spark_sample(42U);
    refresh_kernel_telemetry();
    refresh_live_kernel_telemetry();

    char raw[128]{};
    read_sys_str("/tmp/gui_ctr.log", raw, sizeof(raw));
    for (size_t i = 0; raw[i] != '\0'; ++i) {
        if (raw[i] == '\n' || raw[i] == '\r') raw[i] = ' ';
    }

    size_t p = 0;
    p = fmt_str_cap(g_ui.live_ctr_status, sizeof(g_ui.live_ctr_status), p, cname);
    p = fmt_str_cap(g_ui.live_ctr_status, sizeof(g_ui.live_ctr_status), p, " rc=");
    p = fmt_u32(g_ui.live_ctr_status, p, (rc >= 0) ? static_cast<uint32_t>(rc) : 99U, sizeof(g_ui.live_ctr_status));
    if (raw[0] != '\0') {
        p = fmt_str_cap(g_ui.live_ctr_status, sizeof(g_ui.live_ctr_status), p, " ");
        fmt_str_cap(g_ui.live_ctr_status, sizeof(g_ui.live_ctr_status), p, raw);
    }
    set_cstr(g_ui.last_action, sizeof(g_ui.last_action), g_ui.live_ctr_status);
    set_cstr(g_ui.appcenter_console, sizeof(g_ui.appcenter_console), g_ui.live_ctr_status);

    fipsos::print_literal("[ui_live_monitor] ctr=");
    fipsos::sys_write(fipsos::FD_STDOUT, g_ui.live_ctr_status, str_len(g_ui.live_ctr_status));
    fipsos::print_literal("\n");
}

void live_monitor_launch_process() noexcept {
    const uint32_t seq = g_live_launch_seq++;
    const char* prog = ((seq & 1U) == 0U) ? "/bin/npu_infer.elf" : "/bin/c_std_app.elf";
    const char* label = ((seq & 1U) == 0U) ? "npu_infer" : "c_std_app";

    const int64_t rc = exec_child_capturing(prog, nullptr, nullptr, false, true);
    g_ui.app_launches += 1U;
    push_spark_sample(38U);
    refresh_kernel_telemetry();
    refresh_live_kernel_telemetry();

    size_t p = 0;
    p = fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), p, label);
    p = fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), p, " #");
    p = fmt_u32(g_ui.last_action, p, seq + 1U, sizeof(g_ui.last_action));
    p = fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), p, " rc=");
    p = fmt_u32(g_ui.last_action, p, (rc >= 0) ? static_cast<uint32_t>(rc) : 99U, sizeof(g_ui.last_action));
    p = fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), p, " F:");
    fmt_u64_cap(g_ui.last_action, sizeof(g_ui.last_action), p, g_ui.live_tel.free_frames);
}

void draw_win_live_monitor(const FloatingWindow& w, bool focused) noexcept {
    draw_window_chrome(w, focused);
    const UiThemePalette& pal = current_theme();
    const uint32_t track_bg = pal.is_light ? 0xDDD4EAU : 0x2B213BU;
    const uint32_t ok_col   = pal.is_light ? 0x059669U : 0x34D399U;
    const int cx = w.x + 14;
    const int cy = w.y + 42;
    const int box_w = w.w - 28;
    const int clip_r = cx + box_w - 8;
    const fipsos::FipsosLiveTelemetry& lt = g_ui.live_tel;

    // 1. Nucleos SMP en Vivo
    fill_round_rect(cx, cy, box_w, 94, 7, pal.card_bg);
    stroke_round_rect(cx, cy, box_w, 94, 7, pal.card_border);
    {
        size_t p = 0;
        p = fmt_str(g_ui.fmt, p, "N\xC3\xBA" "cleos SMP en Vivo (Online=");
        p = fmt_u32(g_ui.fmt, p, lt.online_cores);
        p = fmt_str(g_ui.fmt, p, " | IRQ0=");
        p = fmt_u64_cap(g_ui.fmt, sizeof(g_ui.fmt), p, lt.irq0_ticks);
        p = fmt_str(g_ui.fmt, p, "t)");
        draw_text(g_ui.fmt, cx + 10, cy + 7, pal.accent_bright, clip_r);
    }

    const int shown_cores = min_i(4, max_i(2, static_cast<int>(lt.online_cores)));
    const int core_step = (shown_cores <= 2) ? 28 : 17;
    for (int ci = 0; ci < shown_cores; ++ci) {
        const fipsos::LiveCoreTelemetry& c = lt.cores[ci];
        const int ry = cy + 28 + ci * core_step;
        const uint64_t tot = c.active_ticks + c.idle_ticks;
        uint32_t util = (tot > 0ULL) ? static_cast<uint32_t>((c.active_ticks * 100ULL) / tot) : 0U;
        if (util > 100U) util = 100U;

        size_t p = 0;
        p = fmt_str(g_ui.fmt, p, "Core");
        p = fmt_u32(g_ui.fmt, p, static_cast<uint32_t>(ci));
        p = fmt_str(g_ui.fmt, p, (c.online != 0U) ? " [ON] APIC:" : " [--] APIC:");
        p = fmt_u32(g_ui.fmt, p, c.apic_id);
        draw_mono_text(g_ui.fmt, cx + 10, ry + 2, (c.online != 0U) ? ok_col : pal.text_secondary, cx + 168);

        const int bx = cx + 172;
        const int bw = 144;
        const uint32_t bar_col = (util >= 85U) ? 0xF43F5E : (util >= 60U) ? 0xF59E0B : 0x10B981;
        fill_round_rect(bx, ry + 1, bw, 10, 3, track_bg);
        const int fw = (c.online != 0U) ? max_i(4, static_cast<int>((static_cast<uint32_t>(bw) * util) / 100U)) : 0;
        if (fw > 0) fill_round_rect(bx, ry + 1, min_i(bw, fw), 10, 3, bar_col);

        p = 0;
        p = fmt_u32(g_ui.fmt, p, util);
        p = fmt_str(g_ui.fmt, p, "% Act:");
        p = fmt_u64_cap(g_ui.fmt, sizeof(g_ui.fmt), p, c.active_ticks);
        p = fmt_str(g_ui.fmt, p, " Idl:");
        p = fmt_u64_cap(g_ui.fmt, sizeof(g_ui.fmt), p, c.idle_ticks);
        p = fmt_str(g_ui.fmt, p, " Irq:");
        p = fmt_u64_cap(g_ui.fmt, sizeof(g_ui.fmt), p, c.irq_count);
        draw_mono_text(g_ui.fmt, cx + 326, ry + 2, pal.text_primary, clip_r);
    }

    // 2. Memoria RAM Fisica HHDM & Kernel Heap
    const int m_y = cy + 98;
    fill_round_rect(cx, m_y, box_w, 92, 7, pal.card_bg);
    stroke_round_rect(cx, m_y, box_w, 92, 7, pal.card_border);
    draw_text("RAM F\xC3\xAD" "sica HHDM & Heap del Kernel (Cero Cache):", cx + 10, m_y + 7, pal.accent_bright, clip_r);

    const uint64_t total_fr = (lt.total_frames > 0ULL) ? lt.total_frames : 1ULL;
    const uint64_t used_mib = (lt.used_frames * 4ULL) / 1024ULL;
    const uint64_t tot_mib  = (total_fr * 4ULL) / 1024ULL;
    {
        size_t p = 0;
        p = fmt_str(g_ui.fmt, p, "RAM: ");
        p = fmt_u64_cap(g_ui.fmt, sizeof(g_ui.fmt), p, used_mib);
        p = fmt_str(g_ui.fmt, p, "/");
        p = fmt_u64_cap(g_ui.fmt, sizeof(g_ui.fmt), p, tot_mib);
        p = fmt_str(g_ui.fmt, p, "M (");
        p = fmt_u64_cap(g_ui.fmt, sizeof(g_ui.fmt), p, lt.used_frames);
        p = fmt_str(g_ui.fmt, p, "/");
        p = fmt_u64_cap(g_ui.fmt, sizeof(g_ui.fmt), p, lt.total_frames);
        p = fmt_str(g_ui.fmt, p, " fr) Libres:");
        p = fmt_u64_cap(g_ui.fmt, sizeof(g_ui.fmt), p, lt.free_frames);
        draw_mono_text(g_ui.fmt, cx + 10, m_y + 24, pal.text_primary, clip_r);
    }
    const int rbar_w = box_w - 20;
    const int rfill_w = max_i(6, static_cast<int>((static_cast<uint64_t>(rbar_w) * lt.used_frames) / total_fr));
    fill_round_rect(cx + 10, m_y + 41, rbar_w, 10, 3, track_bg);
    fill_round_rect(cx + 10, m_y + 41, min_i(rbar_w, rfill_w), 10, 3, 0xF59E0B);

    {
        const uint64_t heap_used_kib = lt.heap_used_bytes / 1024ULL;
        const uint64_t heap_tot_kib  = (lt.heap_total_bytes >= 1024ULL) ? (lt.heap_total_bytes / 1024ULL) : 1ULL;
        const uint32_t heap_pct      = static_cast<uint32_t>((heap_used_kib * 100ULL) / heap_tot_kib);
        size_t p = 0;
        p = fmt_str(g_ui.fmt, p, "Heap Ring0: ");
        p = fmt_u64_cap(g_ui.fmt, sizeof(g_ui.fmt), p, heap_used_kib);
        p = fmt_str(g_ui.fmt, p, "/");
        p = fmt_u64_cap(g_ui.fmt, sizeof(g_ui.fmt), p, heap_tot_kib);
        p = fmt_str(g_ui.fmt, p, " KiB (");
        p = fmt_u32(g_ui.fmt, p, heap_pct);
        p = fmt_str(g_ui.fmt, p, "%) | Perfil: ");
        p = fmt_str(g_ui.fmt, p, g_ui.bat_profile);
        draw_text(g_ui.fmt, cx + 10, m_y + 57, pal.text_primary, clip_r);
    }
    {
        size_t p = 0;
        if (lt.last_ram_rw_pages_ok > 0U || lt.last_ram_rw_mbps > 0U) {
            p = fmt_str(g_ui.fmt, p, "Prueba RAM R/W: OK ");
            p = fmt_u32(g_ui.fmt, p, lt.last_ram_rw_pages_ok);
            p = fmt_str(g_ui.fmt, p, " pags 4K @ ");
            p = fmt_u32(g_ui.fmt, p, lt.last_ram_rw_mbps);
            p = fmt_str(g_ui.fmt, p, " MiB/s (dealloc_frame verificado)");
            draw_text(g_ui.fmt, cx + 10, m_y + 74, ok_col, clip_r);
        } else {
            draw_text("Prueba RAM R/W: Pulsa 'Probar RAM R/W' para verificar R/W HHDM real", cx + 10, m_y + 74, pal.text_secondary, clip_r);
        }
    }

    // 3. Procesos Activos, CR3 y Paginas
    const int p_y = cy + 194;
    fill_round_rect(cx, p_y, box_w, 138, 7, pal.card_bg);
    stroke_round_rect(cx, p_y, box_w, 138, 7, pal.card_border);
    {
        size_t p = 0;
        p = fmt_str(g_ui.fmt, p, "Procesos & CR3 en Vivo (Activos=");
        p = fmt_u32(g_ui.fmt, p, lt.active_procs);
        p = fmt_str(g_ui.fmt, p, " | Contenedores=");
        p = fmt_u32(g_ui.fmt, p, g_ui.live_ctr_count);
        p = fmt_str(g_ui.fmt, p, " | Lanz=");
        p = fmt_u32(g_ui.fmt, p, g_ui.app_launches);
        p = fmt_str(g_ui.fmt, p, ")");
        draw_text(g_ui.fmt, cx + 10, p_y + 7, pal.accent_bright, clip_r);
    }
    draw_mono_text("PID  TID  Nombre         CR3 Phys       Pag4K   Ticks   Est Slot", cx + 10, p_y + 24, pal.text_secondary, clip_r);

    int drawn_rows = 0;
    for (int i = 0; i < 8 && drawn_rows < 5; ++i) {
        const fipsos::LiveProcTelemetry& pr = lt.procs[i];
        if (pr.state == 0U && pr.pid == 0ULL) continue;
        const int ry = p_y + 40 + drawn_rows * 16;

        size_t p = 0;
        p = fmt_u64_cap(g_ui.fmt, sizeof(g_ui.fmt), p, pr.pid);
        draw_mono_text(g_ui.fmt, cx + 10, ry, pal.text_primary, cx + 48);

        p = 0;
        p = fmt_u64_cap(g_ui.fmt, sizeof(g_ui.fmt), p, pr.tid);
        draw_mono_text(g_ui.fmt, cx + 50, ry, pal.text_secondary, cx + 88);

        draw_fixed_proc_name(pr.name, cx + 90, ry, pal.text_primary, cx + 206);

        p = 0;
        p = fmt_hex_u64(g_ui.fmt, p, pr.cr3_phys);
        draw_mono_text(g_ui.fmt, cx + 210, ry, pal.accent_bright, cx + 324);

        p = 0;
        p = fmt_u32(g_ui.fmt, p, pr.user_pages);
        draw_mono_text(g_ui.fmt, cx + 330, ry, pal.text_primary, cx + 388);

        p = 0;
        p = fmt_u32(g_ui.fmt, p, pr.ticks);
        draw_mono_text(g_ui.fmt, cx + 394, ry, pal.text_primary, cx + 452);

        draw_mono_text(proc_state_label(pr.state), cx + 458, ry, proc_state_color(pr.state), cx + 492);

        p = 0;
        p = fmt_str(g_ui.fmt, p, "#");
        p = fmt_u32(g_ui.fmt, p, pr.slot_id);
        draw_mono_text(g_ui.fmt, cx + 498, ry, pal.text_secondary, clip_r);

        ++drawn_rows;
    }

    if (g_ui.live_ctr_status[0] != '\0') {
        draw_text(g_ui.live_ctr_status, cx + 10, p_y + 121, ok_col, clip_r);
    } else {
        size_t p = 0;
        p = fmt_str(g_ui.fmt, p, "Contenedores: ");
        p = fmt_u32(g_ui.fmt, p, g_ui.live_ctr_count);
        p = fmt_str(g_ui.fmt, p, " | Pulsa 'Lanzar Contenedor' (/bin/dyn_hello.elf ELF64)");
        draw_text(g_ui.fmt, cx + 10, p_y + 121, pal.text_secondary, clip_r);
    }

    // 3b. Resumen perf en vivo
    const int pf_y = p_y + 142;
    fill_round_rect(cx, pf_y, box_w, 22, 5, pal.card_bg);
    stroke_round_rect(cx, pf_y, box_w, 22, 5, pal.card_border);
    {
        size_t p = 0;
        p = fmt_str(g_ui.fmt, p, "Perf: Sys=");
        p = fmt_u64_cap(g_ui.fmt, sizeof(g_ui.fmt), p, g_ui.perf_snap.syscalls);
        p = fmt_str(g_ui.fmt, p, " PF=");
        p = fmt_u64_cap(g_ui.fmt, sizeof(g_ui.fmt), p, g_ui.perf_snap.page_faults);
        p = fmt_str(g_ui.fmt, p, " CoW=");
        p = fmt_u64_cap(g_ui.fmt, sizeof(g_ui.fmt), p, g_ui.perf_snap.cow_faults);
        p = fmt_str(g_ui.fmt, p, " Irq=");
        p = fmt_u64_cap(g_ui.fmt, sizeof(g_ui.fmt), p, g_ui.perf_snap.irq_total);
        p = fmt_str(g_ui.fmt, p, " PC=");
        p = fmt_u64_cap(g_ui.fmt, sizeof(g_ui.fmt), p, g_ui.perf_snap.page_cache_hits);
        p = fmt_str(g_ui.fmt, p, "/");
        p = fmt_u64_cap(g_ui.fmt, sizeof(g_ui.fmt), p, g_ui.perf_snap.page_cache_misses);
        draw_mono_text(g_ui.fmt, cx + 10, pf_y + 7, pal.accent_bright, clip_r);
    }

    // 4. Botonera inferior con holgura generosa (5 botones sobre ancho interior 656 px)
    const int by = w.y + w.h - 36;
    const char* prof_lbl = (g_ui.bat_profile[0] == 'p' && g_ui.bat_profile[1] == 'o') ? "Perf: powersave"
                         : (g_ui.bat_profile[0] == 'p' && g_ui.bat_profile[1] == 'e') ? "Perf: perf"
                         : "Perf: balanced";
    draw_button(w.x + 14,  by, 128, 26, "Probar RAM R/W",    0x251C36, 0x6E5690, 0xF8FAFC);
    draw_button(w.x + 148, by, 122, 26, "Lanzar Proceso",    0x192B25, 0x34D399, 0xECFDF5);
    draw_button(w.x + 276, by, 142, 26, "Lanzar Contenedor", 0x2A1D3D, 0xA855F7, 0xF5F3FF);
    draw_button(w.x + 424, by, 134, 26, prof_lbl,            0x332416, 0xF59E0B, 0xFEF3C7);
    draw_button(w.x + 564, by, 106, 26, "Refrescar",         0x251C36, 0xD97706, 0xFDE68A);
}

bool live_monitor_handle_click(const FloatingWindow& w, int mx, int my) noexcept {
    const int by = w.y + w.h - 36;
    if (pt_in_rect(mx, my, w.x + 14,  by, 128, 26)) { live_monitor_run_ram_probe(256ULL); return true; }
    if (pt_in_rect(mx, my, w.x + 148, by, 122, 26)) { live_monitor_launch_process();      return true; }
    if (pt_in_rect(mx, my, w.x + 276, by, 142, 26)) { live_monitor_launch_container();    return true; }
    if (pt_in_rect(mx, my, w.x + 424, by, 134, 26)) {
        cycle_power_profile();
        refresh_live_kernel_telemetry();
        return true;
    }
    if (pt_in_rect(mx, my, w.x + 564, by, 106, 26)) {
        refresh_live_kernel_telemetry();
        refresh_kernel_telemetry();
        read_bat0_telemetry(false);
        return true;
    }
    return false;
}

} // namespace fipsos::ui
