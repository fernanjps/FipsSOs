#pragma once
#include "ui_renderer.hpp"

namespace fipsos::ui {

void apply_dock_size_metrics() noexcept;
void draw_desktop_shortcuts() noexcept;
void draw_taskbar() noexcept;
void open_explorer_at(const char* preferred_dir) noexcept;

void split_dock_sigil_bounds(int& cx, int& cy, int& half_w, int& half_h) noexcept;
void split_dock_chevron_bounds(int& bx, int& by, int& bw, int& bh) noexcept;
void split_dock_right_chevron_bounds(int& bx, int& by, int& bw, int& bh) noexcept;
void split_dock_slot0_bounds(int& bx, int& by, int& bw, int& bh) noexcept;
void split_dock_volume_bounds(int& bx, int& by, int& bw, int& bh) noexcept;
bool split_dock_handle_left_click(int mx, int my) noexcept;
bool split_dock_handle_right_click(int mx, int my) noexcept;
bool split_dock_handle_wheel(int mx, int my, int32_t wheel_delta) noexcept;
bool split_dock_handle_desktop_click(int mx, int my) noexcept;
void split_dock_update_hover(int mx, int my) noexcept;

} // namespace fipsos::ui
