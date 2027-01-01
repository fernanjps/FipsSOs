// FipSOs v10.19.1 ASan/UBSan Host Unit Tests (tests/host/test_v1019_host.cpp):
//   Verifies exact volume shortcut sequence (`Super+F1` mute, `Super+F2` -5%, `Super+F3` +5%),
//   strict monotonicity (`Super+F2` never raises volume), clamping at [0, 100], immediate
//   `last_action` & Split Dock dirty-rect invalidation (including 800x600 and open tray popup).

#include "cpp_userland/ui_audio_ctl.hpp"
#include "cpp_userland/ui_wm.hpp"
#include "cpp_userland/wayland/wl_server.hpp"
#include <cassert>
#include <climits>
#include <cstdio>
#include <cstring>

namespace fipsos::ui {
CompositorState g_ui{};
namespace audio_io {
enum class Fault { None, Open, Get, BadVolume, BadMute, Set, BadResult };
static Fault fault;
static int opened, closed, writes;
static int live_volume = -1;
int64_t sys_open(const char* path, uint64_t mode) noexcept {
    assert(!std::strcmp(path, "/dev/audio") && (mode == O_RDWR || mode == O_RDONLY));
    assert(opened == closed);
    if (fault == Fault::Open) return -24;
    ++opened;
    return 0; // fd 0 is valid
}
int64_t sys_ioctl(uint64_t fd, uint64_t req, uint64_t arg) noexcept {
    assert(!fd && opened == closed + 1);
    if (req == FIPSOS_IOCTL_AUDIO_GET_VOL) {
        if (fault == Fault::Get) return -5;
        auto* state = reinterpret_cast<uint8_t*>(arg);
        state[0] = fault == Fault::BadVolume ? 101 : (live_volume < 0 ? g_ui.audio_volume : live_volume);
        state[1] = fault == Fault::BadMute ? 2 : g_ui.audio_muted;
        return 0;
    }
    ++writes;
    assert(req == FIPSOS_IOCTL_AUDIO_SET_VOL || req == FIPSOS_IOCTL_AUDIO_SET_MUTE);
    assert(arg <= (req == FIPSOS_IOCTL_AUDIO_SET_VOL ? 100U : 1U));
    if (fault == Fault::Set) return -5;
    return fault == Fault::BadResult ? 255 : static_cast<int64_t>(arg);
}
int64_t sys_close(uint64_t fd) noexcept {
    assert(!fd && opened == closed + 1);
    ++closed;
    return 0;
}
}
bool quick_carousel_is_open() noexcept { return false; }
void quick_carousel_close() noexcept {}
bool pty_term_is_active() noexcept { return false; }
void pty_term_send_key(uint8_t) noexcept {}
void pty_term_shutdown() noexcept {}
void compose_all_to_backbuf() noexcept {}
void open_window_instant(int wid) noexcept { focus_window(wid); }
int64_t spawn_firefox() noexcept { return -1; }
void ipc_server_send_focus(int wid, bool on) noexcept { wl::wl_server_send_focus(wid, on); }
void ipc_server_send_key(int wid, uint8_t key) noexcept { wl::wl_server_send_key(wid, key); }
void ipc_server_request_close(int wid, bool) noexcept { wl::wl_server_request_close(wid); }
} // namespace fipsos::ui

using namespace fipsos;
using namespace fipsos::ui;

static void init_ui(int sw, int sh) {
    std::memset(&g_ui, 0, sizeof(g_ui));
    std::memset(&wl::g_wl, 0, sizeof(wl::g_wl));
    wl::g_wl.listen_fd = -1;
    wl::g_wl.ptr_client = -1;
    wl::g_wl.ptr_surf = -1;
    for (auto& c : wl::g_wl.clients) c.fd = -1;
    g_ui.screen_w = sw;
    g_ui.screen_h = sh;
    g_ui.taskbar_h = 64;
    g_ui.taskbar_y = sh - 64;
    g_ui.audio_present = true;
    g_ui.audio_volume = 100U;
    g_ui.audio_muted = false;
    g_ui.dirty.reset_all();
}

int main() {
    // 1. Exact sequence: 100% -> Super+F2 -> 95% -> Super+F2 -> 90% -> Super+F3 -> 95% -> Super+F1 -> MUTE.
    init_ui(1280, 800);
    assert(dispatch_window_shortcut(GUI_EV_VOL_DOWN));
    assert(g_ui.audio_volume == 95U && !g_ui.audio_muted);
    assert(std::strcmp(g_ui.last_action, "Audio: VOL 95%") == 0);
    assert(g_ui.dirty.count == 1 && g_ui.dirty.rects[0].x == 0 && g_ui.dirty.rects[0].w == 1280 &&
           g_ui.dirty.rects[0].y == g_ui.taskbar_y && g_ui.dirty.rects[0].h == g_ui.taskbar_h);

    g_ui.dirty.reset_all();
    assert(dispatch_window_shortcut(GUI_EV_VOL_DOWN));
    assert(g_ui.audio_volume == 90U && !g_ui.audio_muted);
    assert(std::strcmp(g_ui.last_action, "Audio: VOL 90%") == 0);

    g_ui.dirty.reset_all();
    assert(dispatch_window_shortcut(GUI_EV_VOL_UP));
    assert(g_ui.audio_volume == 95U && !g_ui.audio_muted);
    assert(std::strcmp(g_ui.last_action, "Audio: VOL 95%") == 0);

    g_ui.dirty.reset_all();
    assert(dispatch_window_shortcut(GUI_EV_VOL_MUTE));
    assert(g_ui.audio_volume == 95U && g_ui.audio_muted);
    assert(std::strcmp(g_ui.last_action, "Audio: MUTE") == 0);

    g_ui.dirty.reset_all();
    assert(dispatch_window_shortcut(GUI_EV_VOL_MUTE));
    assert(g_ui.audio_volume == 95U && !g_ui.audio_muted);
    assert(std::strcmp(g_ui.last_action, "Audio: VOL 95%") == 0);

    // 2. Strict monotonicity across every starting volume 0..=100: Super+F2 NEVER raises volume.
    for (int v = 0; v <= 100; ++v) {
        g_ui.audio_volume = static_cast<uint8_t>(v);
        assert(dispatch_window_shortcut(GUI_EV_VOL_DOWN));
        const uint8_t exp_down = static_cast<uint8_t>(v >= 5 ? v - 5 : 0);
        assert(g_ui.audio_volume == exp_down && g_ui.audio_volume <= static_cast<uint8_t>(v));

        g_ui.audio_volume = static_cast<uint8_t>(v);
        assert(dispatch_window_shortcut(GUI_EV_VOL_UP));
        const uint8_t exp_up = static_cast<uint8_t>(v <= 95 ? v + 5 : 100);
        assert(g_ui.audio_volume == exp_up && g_ui.audio_volume >= static_cast<uint8_t>(v));
    }

    // 3. Narrow resolution (800x600) covers entire taskbar; open tray triggers full redraw.
    init_ui(800, 600);
    assert(dispatch_window_shortcut(GUI_EV_VOL_DOWN));
    assert(g_ui.dirty.count == 1 && g_ui.dirty.rects[0].x == 0 && g_ui.dirty.rects[0].w == 800);

    g_ui.dirty.reset_all();
    g_ui.tray_open = true;
    assert(dispatch_window_shortcut(GUI_EV_VOL_UP));
    assert(g_ui.dirty.full_redraw);

    using namespace audio_io;
    init_ui(800, 600);
    live_volume = 37;
    assert(audio_ctl_step_volume(-5) && g_ui.audio_volume == 32);
    live_volume = -1;
    const Fault faults[] = {Fault::Open, Fault::Get, Fault::BadVolume, Fault::BadMute, Fault::Set, Fault::BadResult};
    for (Fault f : faults) {
        fault = f;
        const int before = writes;
        for (int i = 0; i < 1024; ++i) {
            assert(!audio_ctl_step_volume(i % 2 ? INT_MIN : INT_MAX));
            assert(!audio_ctl_toggle_mute());
            assert(g_ui.audio_volume == 32 && !g_ui.audio_muted && opened == closed);
        }
        assert(writes - before == ((f == Fault::Set || f == Fault::BadResult) ? 2048 : 0));
    }
    fault = Fault::None;
    assert(audio_ctl_step_volume(INT_MAX) && g_ui.audio_volume == 100);
    assert(audio_ctl_step_volume(INT_MIN) && !g_ui.audio_volume);
    assert(audio_ctl_toggle_mute() && g_ui.audio_muted && opened == closed);

    std::puts("[PASS] v10.19.1 host C++ ASan/UBSan: Super+F1/F2/F3 volume sequence, monotonicity & Split Dock dirty-rect");
    return 0;
}
