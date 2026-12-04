#pragma once
#include "ui_renderer.hpp"

namespace fipsos::ui {

bool login_should_enable(int argc, const char* const* argv) noexcept;
bool run_login_screen() noexcept;

} // namespace fipsos::ui
