//! Clean Black Boot Splash Screen with FipSOs Emblem & Stage Progress Bar (`ostd::fb_console::splash`).

use core::sync::atomic::{AtomicBool, Ordering};

use super::{FramebufferConsole, FB_CONSOLE, MOUSE_OVERLAY};

pub(crate) static SPLASH_ACTIVE: AtomicBool = AtomicBool::new(false);

const COLOR_SPLASH_BG: u32 = 0x0000_0000;
const COLOR_LOGO_BG: u32 = 0x001B_1726;
const COLOR_LOGO_ACCENT: u32 = 0x00F5_9E0B;
const COLOR_LOGO_ACCENT2: u32 = 0x00FB_923C;
const COLOR_TITLE: u32 = 0x00F3_F4F6;
const COLOR_SUBTITLE: u32 = 0x009C_A3AF;
const COLOR_BAR_TRACK: u32 = 0x001F_2433;
const COLOR_BAR_BORDER: u32 = 0x002B_3145;

#[inline]
pub fn is_splash_active() -> bool {
    SPLASH_ACTIVE.load(Ordering::Acquire)
}

impl FramebufferConsole {
    pub(crate) fn render_boot_splash(&self, percent: u8, stage: &str, full_clear: bool) {
        if self.fb_addr == 0 || self.width < 320 || self.height < 200 {
            return;
        }
        let cx = self.width / 2;
        let cy = self.height / 2;

        if full_clear {
            self.fill_rect(0, 0, self.width, self.height, COLOR_SPLASH_BG);

            // Centered FipSOs geometric emblem (72x72 badge with amber 'F')
            let badge_w = 72usize;
            let badge_h = 72usize;
            let bx = cx.saturating_sub(badge_w / 2);
            let by = cy.saturating_sub(110);
            self.fill_rect(bx, by, badge_w, badge_h, COLOR_LOGO_BG);
            self.fill_rect(bx, by, badge_w, 2, COLOR_LOGO_ACCENT);
            self.fill_rect(bx, by + badge_h - 2, badge_w, 2, COLOR_LOGO_ACCENT2);
            self.fill_rect(bx, by, 2, badge_h, COLOR_LOGO_ACCENT);
            self.fill_rect(bx + badge_w - 2, by, 2, badge_h, COLOR_LOGO_ACCENT2);
            // Stylized 'F' inside badge
            self.fill_rect(bx + 20, by + 14, 34, 10, COLOR_LOGO_ACCENT);
            self.fill_rect(bx + 20, by + 14, 11, 44, COLOR_LOGO_ACCENT);
            self.fill_rect(bx + 20, by + 32, 26, 9, COLOR_LOGO_ACCENT2);

            let title = "FipSOs v10.17.0";
            let title_scale = if self.width >= 800 { 3 } else { 2 };
            let title_w = title.len() * 8 * title_scale;
            self.draw_str_at(
                title,
                cx.saturating_sub(title_w / 2),
                by + badge_h + 20,
                COLOR_TITLE,
                title_scale,
            );
        }

        // Progress bar geometry
        let bar_w = (self.width / 3).clamp(240, 440);
        let bar_h = 12usize;
        let bar_x = cx.saturating_sub(bar_w / 2);
        let bar_y = cy + 36;

        self.fill_rect(bar_x, bar_y, bar_w, bar_h, COLOR_BAR_BORDER);
        self.fill_rect(bar_x + 1, bar_y + 1, bar_w - 2, bar_h - 2, COLOR_BAR_TRACK);
        let pct = percent.min(100) as usize;
        let fill_w = ((bar_w - 2) * pct) / 100;
        if fill_w > 0 {
            self.fill_rect(bar_x + 1, bar_y + 1, fill_w, bar_h - 2, COLOR_LOGO_ACCENT);
        }

        // Stage text line (cleared before redrawing)
        let text_y = bar_y + bar_h + 16;
        let clear_w = (self.width * 2) / 3;
        self.fill_rect(cx.saturating_sub(clear_w / 2), text_y, clear_w, 16, COLOR_SPLASH_BG);
        let stage_w = stage.len() * 8;
        self.draw_str_at(stage, cx.saturating_sub(stage_w / 2), text_y, COLOR_SUBTITLE, 1);
    }
}

/// Enables the black boot splash and paints the initial frame.
pub fn begin_boot_splash(percent: u8, stage: &str) {
    let guard = FB_CONSOLE.lock();
    let mut overlay = MOUSE_OVERLAY.lock();
    SPLASH_ACTIVE.store(true, Ordering::Release);
    overlay.has_prev = false;
    guard.render_boot_splash(percent, stage, true);
}

/// Advances the animated boot splash progress bar when `quiet` boot splash is active.
pub fn update_boot_splash(percent: u8, stage: &str) {
    let guard = FB_CONSOLE.lock();
    if SPLASH_ACTIVE.load(Ordering::Acquire) {
        guard.render_boot_splash(percent, stage, false);
    }
}

/// Hands a clean framebuffer back to the console before the initial process runs.
pub fn finish_boot_splash() {
    let mut guard = FB_CONSOLE.lock();
    let _overlay = MOUSE_OVERLAY.lock();
    if SPLASH_ACTIVE.swap(false, Ordering::AcqRel) {
        guard.reset_console_surface();
    }
}
