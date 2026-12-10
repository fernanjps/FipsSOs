#pragma once
#include "ui_renderer.hpp"

namespace fipsos::ui {

int explorer_sidebar_count() noexcept;
const char* explorer_sidebar_path(int idx) noexcept;
const char* explorer_sidebar_label(int idx) noexcept;

void explorer_sidebar_draw(const FloatingWindow& w, int cx, int cy, int cw, int ph) noexcept;
bool explorer_sidebar_handle_click(const FloatingWindow& w, int mx, int my) noexcept;
bool explorer_open_associated(const char* full_path, const char* name) noexcept;

} // namespace fipsos::ui
