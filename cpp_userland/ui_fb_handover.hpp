#pragma once

#include "fipsos_abi.hpp"
#include "fipsos_fb_abi.hpp"
#include "ui_renderer.hpp"
#include "ui_wm.hpp"

namespace fipsos::ui {

/// Suspends the desktop compositor while a fullscreen `/dev/fb0` Linux client runs,
/// then drains stale input, resyncs mouse state, and forces a full backbuffer blit.
inline bool fb_handover_run(const char* title, const char* exec_path, uint64_t spawn_flags) noexcept {
    char log[160]{};
    size_t lp = fmt_str_cap(log, sizeof(log), 0, "[ui_fb_handover] Pausing compositor for ");
    lp = fmt_str_cap(log, sizeof(log), lp, exec_path ? exec_path : "");
    lp = fmt_str_cap(log, sizeof(log), lp, "\n");
    fipsos::sys_write(fipsos::FD_STDOUT, log, lp);

    const uint64_t child_flags = spawn_flags & ~fipsos::SPAWN_AUTO_REAP;
    const int64_t pid = fipsos::sys_fips_spawn(exec_path, nullptr, nullptr, child_flags);
    if (pid <= 0) {
        set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "No se pudo iniciar la aplicacion FB");
        compose_all_to_backbuf();
        flip_full();
        return false;
    }

    constexpr int64_t kInterrupted = -4;
    int32_t wstatus = 0;
    int64_t waited = 0;
    do {
        waited = fipsos::sys_wait4(pid, &wstatus, 0, nullptr);
    } while (waited == kInterrupted);

    if (g_ui.fb_fd >= 0) {
        // Cover the PS/2, USB and GUI queues while bounding the drain under continuous input.
        constexpr int kMaxPendingKeys = 1024;
        for (int i = 0; i < kMaxPendingKeys; ++i) {
            if (fipsos::sys_ioctl(static_cast<uint64_t>(g_ui.fb_fd), fipsos::FB_IOCTL_POLL_KEY, 0ULL) <= 0) {
                break;
            }
        }
    }
    g_ui.dragging_win = -1;
    g_ui.resizing_win = -1;
    g_ui.resize_preview_w = 0;
    g_ui.resize_preview_h = 0;
    if (g_ui.mouse_fd >= 0) {
        const int64_t mraw = fipsos::sys_ioctl(
            static_cast<uint64_t>(g_ui.mouse_fd),
            fipsos::MOUSE_IOCTL_POLL_STATE,
            0ULL
        );
        if (mraw >= 0) {
            const fipsos::MousePacketState ms = fipsos::unpack_mouse_state(static_cast<uint64_t>(mraw));
            g_ui.mouse_x    = ms.x;
            g_ui.mouse_y    = ms.y;
            g_ui.mouse_btns = ms.buttons;
            g_ui.prev_btns  = ms.buttons;
            g_ui.mouse_seq  = ms.event_seq;
        }
    }

    g_ui.app_launches += 1U;
    const bool exited_cleanly = waited == pid && wstatus == 0;
    const char* action = exited_cleanly ? "Retorno FB: " : "Error en aplicacion FB: ";
    size_t ap = fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), 0, action);
    fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), ap, title ? title : "Linux FB");
    compose_all_to_backbuf();
    flip_full();

    static constexpr char kRestored[] = "[ui_fb_handover] Restored compositor\n";
    fipsos::sys_write(fipsos::FD_STDOUT, kRestored, sizeof(kRestored) - 1U);
    return exited_cleanly;
}

} // namespace fipsos::ui
