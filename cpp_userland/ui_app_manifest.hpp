#pragma once
#include "ui_renderer.hpp"

namespace fipsos::ui {

constexpr int kMaxStartApps = 24;

struct StartAppEntry {
    char     title[24];
    char     keywords[64];
    char     exec_path[64]; // empty => built-in native window (`wid >= 0`)
    int      wid;           // >= 0 for native window, -1 for external manifest app
    int      kind;          // icon kind (0..9)
    uint64_t cap_mask;      // capability bitmask (CAP_*)
    bool     has_cap_mask;  // true if explicit profile specified in apps.conf
    bool     profile_valid;
};

inline bool within_package_root(const char* path, const char* prefix) noexcept {
    while (*prefix) if (*prefix++ != *path++) return false;
    const char* start = path;
    for (;;) {
        if (*path == '\\' || *path == ':') return false;
        if (*path == '/' || !*path) {
            if (path == start || (start[0] == '.' &&
                (path - start == 1 || (path - start == 2 && start[1] == '.')))) return false;
            if (!*path) return true;
            start = path + 1;
        }
        ++path;
    }
}

inline bool is_pkg_app_path(const char* path) noexcept {
    return within_package_root(path, "/mnt/usb0/fips_apps/") ||
           within_package_root(path, "/tmp/fips_apps/");
}
void app_manifest_load() noexcept;
void app_manifest_reload() noexcept;
int  app_manifest_count() noexcept;
const StartAppEntry& app_manifest_get(int idx) noexcept;
bool app_manifest_spawn_flags_for_path(const char* exec_path, uint64_t& flags) noexcept;

} // namespace fipsos::ui
