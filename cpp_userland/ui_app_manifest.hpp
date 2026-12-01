#pragma once
#include "ui_renderer.hpp"

namespace fipsos::ui {

constexpr int kMaxStartApps = 15;

struct StartAppEntry {
    char title[24];
    char keywords[64];
    char exec_path[64]; // empty => built-in native window (`wid >= 0`)
    int  wid;           // >= 0 for native window, -1 for external manifest app
    int  kind;          // icon kind (0..9)
};

void app_manifest_load() noexcept;
int  app_manifest_count() noexcept;
const StartAppEntry& app_manifest_get(int idx) noexcept;

} // namespace fipsos::ui
