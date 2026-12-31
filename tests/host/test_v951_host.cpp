#include <cassert>
#include <cstdio>
#include <cstring>

#include "fipsos_fb_abi.hpp"
#include "ui_app_manifest.hpp"
#include "ui_clipboard.hpp"
#include "ui_explorer.hpp"
#include "ui_ipc_server.hpp"
#include "ui_launcher_search.hpp"
#include "ui_live_monitor.hpp"
#include "ui_split_dock.hpp"
#include "ui_theme.hpp"
#include "ui_wm.hpp"

static_assert(fipsos::FB_IOCTL_GET_INFO == 0xC0104600);
static_assert(fipsos::FBIOGET_VSCREENINFO == 0x4600);
static_assert(fipsos::FBIOGET_FSCREENINFO == 0x4602);
static_assert(sizeof(fipsos::linux_fb_var_screeninfo) == 160);
static_assert(offsetof(fipsos::linux_fb_var_screeninfo, bits_per_pixel) == 24);
static_assert(offsetof(fipsos::linux_fb_var_screeninfo, red) == 32);
static_assert(offsetof(fipsos::linux_fb_var_screeninfo, colorspace) == 140);
static_assert(offsetof(fipsos::linux_fb_var_screeninfo, reserved) == 144);
static_assert(sizeof(fipsos::linux_fb_fix_screeninfo) == 80);
static_assert(offsetof(fipsos::linux_fb_fix_screeninfo, smem_start) == 16);
static_assert(offsetof(fipsos::linux_fb_fix_screeninfo, smem_len) == 24);
static_assert(offsetof(fipsos::linux_fb_fix_screeninfo, line_length) == 48);
static_assert(offsetof(fipsos::linux_fb_fix_screeninfo, mmio_start) == 56);
static_assert(offsetof(fipsos::linux_fb_fix_screeninfo, capabilities) == 72);

namespace fipsos::ui {

CompositorState g_ui{};
static int opened_window = -1;
static const char* opened_path = nullptr;
static char recent_path[72];

static const StartAppEntry test_apps[] = {
    {"Terminal", "shell", "", 4, 0, 0, false, true},
    {"Editor", "programar", "", 5, 0, 0, false, true},
    {"Browser", "http networking", "/bin/fips_browser.elf", 6, 0, 0, false, true},
    {"Audio", "sonido", "/bin/fips_player.elf", 7, 0, 0, false, true},
    {"Herramienta", "", "", 8, 0, 0, false, true},
    {"Herramienta", "", "", 9, 0, 0, false, true},
    {"Herramienta", "", "", 10, 0, 0, false, true},
    {"Herramienta", "", "", 11, 0, 0, false, true},
    {"Herramienta", "", "", 12, 0, 0, false, true},
    {"Herramienta", "", "", 13, 0, 0, false, true},
    {"Herramienta", "", "", 14, 0, 0, false, true},
    {"Explorador", "", "", 2, 0, 0, false, true},
};

int app_manifest_count() noexcept { return sizeof(test_apps) / sizeof(test_apps[0]); }

const StartAppEntry& app_manifest_get(int idx) noexcept {
    assert(idx >= 0 && idx < app_manifest_count());
    return test_apps[idx];
}

bool app_manifest_spawn_flags_for_path(const char*, uint64_t&) noexcept { return false; }
void compose_all_to_backbuf() noexcept {}
void repaint_and_flip(const Rect&) noexcept {}
void open_window_instant(int wid) noexcept { opened_window = wid; }
void refresh_live_containers() noexcept {}
void open_explorer_at(const char* path) noexcept { opened_path = path; }

bool explorer_open_associated(const char* path, const char*) noexcept {
    set_cstr(recent_path, sizeof(recent_path), path);
    return true;
}

void ipc_server_spawn_editor(const char* path, bool) noexcept {
    set_cstr(recent_path, sizeof(recent_path), path);
}

static void open_launcher() {
    opened_window = -1;
    opened_path = nullptr;
    recent_path[0] = '\0';
    g_ui.start_open = true;
    launcher_reset_on_open();
}

static void type_query(const char* query) {
    for (; *query != '\0'; ++query) {
        assert(launcher_handle_key(static_cast<uint8_t>(*query)));
    }
}

static void test_launcher() {
    g_ui.screen_w = 1024;
    g_ui.taskbar_y = 720;
    g_ui.fb_fd = -1;
    g_ui.recent_count = 1;
    g_ui.recents[0] = {"Notas", "/usr/share/examples/plan.txt", false};

    open_launcher();
    type_query("EdI");
    assert(launcher_handle_key('\n') && opened_window == 5);

    open_launcher();
    type_query("NeTw");
    assert(launcher_handle_key('\n') && opened_window == 6);

    open_launcher();
    type_query("FIPS_PLAYER");
    assert(launcher_handle_key('\n') && opened_window == 7);

    open_launcher();
    type_query("explorador");
    assert(launcher_handle_key('\n') && opened_path != nullptr);
    assert(std::strcmp(opened_path, "/home/user") == 0);

    open_launcher();
    assert(launcher_handle_key('\t') && launcher_handle_key('\t'));
    type_query("Dev");
    assert(launcher_handle_key('\n') && opened_window == 5);

    open_launcher();
    assert(launcher_handle_key('\t'));
    type_query("PLAN");
    assert(launcher_handle_key('\n') && g_ui.start_open);
    assert(opened_window == -1 && recent_path[0] == '\0');

    open_launcher();
    type_query("PLANx");
    assert(launcher_handle_key(0x7FU));
    assert(launcher_handle_key('\n'));
    assert(std::strcmp(recent_path, g_ui.recents[0].path) == 0);

    open_launcher();
    assert(launcher_handle_arrow('B') && launcher_handle_arrow('A'));
    assert(launcher_handle_key('\n') && opened_window == 4);

    open_launcher();
    for (int i = 0; i < 10; ++i) {
        assert(launcher_handle_arrow('C'));
    }
    assert(launcher_handle_key('\n') && opened_window == 14);
}

static void test_theme_and_formatting() {
    g_ui.theme_id = 0;
    const UnifiedThemeTokens sunset = unified_theme();
    assert(!sunset.is_light && sunset.accent == current_theme().accent);
    assert(sunset.border_focus == sunset.accent);
    g_ui.theme_id = 1;
    const UnifiedThemeTokens graphite = unified_theme();
    assert(!graphite.is_light && graphite.accent != sunset.accent);
    g_ui.theme_id = 2;
    const UnifiedThemeTokens light = unified_theme();
    assert(light.is_light && light.bg_panel != graphite.bg_panel);
    assert(light.text_primary != light.bg_panel);

    char out[24];
    const struct {
        uint32_t size;
        const char* label;
    } cases[] = {{0, "0 B"}, {1023, "1023 B"}, {1024, "1 KB"}, {1536, "2 KB"},
                 {1048576, "1.0 MB"}, {1572864, "1.5 MB"}, {UINT32_MAX, "4095.9 MB"}};
    for (const auto& entry : cases) {
        fmt_human_size(entry.size, out, sizeof(out));
        assert(std::strcmp(out, entry.label) == 0);
    }
    char tiny[] = {'x', 'y', 'z'};
    fmt_human_size(UINT32_MAX, tiny, 0);
    assert(tiny[0] == 'x');
    fmt_human_size(UINT32_MAX, tiny, 1);
    assert(tiny[0] == '\0' && tiny[1] == 'y');
    fmt_human_size(UINT32_MAX, tiny, 2);
    assert(tiny[0] == '4' && tiny[1] == '\0' && tiny[2] == 'z');
}

} // namespace fipsos::ui

static void test_clipboard() {
    static_assert(UI_CLIPBOARD_MAX == 64 * 1024 + 1);
    char source[UI_CLIPBOARD_CAP + 2];
    for (size_t i = 0; i < sizeof(source); ++i) {
        source[i] = static_cast<char>('a' + i % 26);
    }
    const uint32_t before = clipboard_seq();
    constexpr size_t lengths[] = {1, FIPS_WM_CLIP_MAX, UI_CLIPBOARD_CAP, sizeof(source)};
    for (size_t len : lengths) {
        clipboard_set(source, len);
        const size_t expected = len > UI_CLIPBOARD_CAP ? UI_CLIPBOARD_CAP : len;
        size_t reported = 0;
        const char* data = clipboard_get_logged(&reported);
        assert(reported == expected && clipboard_len() == expected);
        assert(std::memcmp(data, source, expected) == 0 && data[expected] == '\0');
    }
    source[UI_CLIPBOARD_CAP - 1] = '\0';
    clipboard_set_cstr(source);
    assert(clipboard_len() == UI_CLIPBOARD_CAP - 1);
    clipboard_set(nullptr, 0);
    assert(clipboard_len() == 0 && clipboard_get()[0] == '\0' && clipboard_seq() == before + 6);
}

int main() {
    fipsos::ui::test_launcher();
    fipsos::ui::test_theme_and_formatting();
    test_clipboard();
    std::puts("[v951_host] Launcher, desktop theme, file sizes and 16 KiB clipboard OK");
}
