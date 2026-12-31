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

void app_manifest_load() noexcept;
void app_manifest_reload() noexcept;
int  app_manifest_count() noexcept;
const StartAppEntry& app_manifest_get(int idx) noexcept;
bool app_manifest_spawn_flags_for_path(const char* exec_path, uint64_t& flags) noexcept;

} // namespace fipsos::ui
