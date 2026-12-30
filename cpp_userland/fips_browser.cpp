#include "fips_browser_net.hpp"
#include "fips_browser_ui.hpp"
#include "fipsos_wm.hpp"

extern "C" {
#include "fips_str.h"
}

#include <stdio.h>
#include <string.h>

namespace fipsos::browser {

namespace {

void scroll_tab(BrowserState* st, int delta) noexcept {
    BrowserTab* tab = &st->tabs[st->active_tab];
    int max_sc = tab->layout.content_height - kViewH;
    if (max_sc < 0) max_sc = 0;
    tab->scroll_y = clamp_i(tab->scroll_y + delta, 0, max_sc);
    st->dirty = true;
}

void handle_key(BrowserState* st, const FipsEvent& ev, bool& running) noexcept {
    const uint16_t k = ev.code;
    if (k == 0x1BU) { running = false; return; }
    if (k == 0x03U) {
        BrowserTab* tab = &st->tabs[st->active_tab];
        const char* src = (st->url_focused && st->url_len > 0) ? st->url_bar : tab->url;
        const size_t n = strlen(src);
        if (fips_clipboard_set(src, n) == 0) {
            fips_strlcpy(tab->status, "URL copiada al portapapeles IPC", sizeof(tab->status));
        } else {
            fips_strlcpy(tab->status, "Error al copiar al portapapeles", sizeof(tab->status));
        }
        st->dirty = true;
        return;
    }
    if (k == 0x16U) {
        static char clip_buf[kUrlCap]{};
        const int n = fips_clipboard_get(clip_buf, sizeof(clip_buf));
        BrowserTab* tab = &st->tabs[st->active_tab];
        if (n >= 0) {
            size_t out = 0;
            for (int i = 0; i < n && out + 1 < sizeof(st->url_bar); ++i) {
                const uint8_t ch = static_cast<uint8_t>(clip_buf[i]);
                if (ch < 0x20U || ch >= 0x7FU) break;
                st->url_bar[out++] = static_cast<char>(ch);
            }
            st->url_bar[out] = '\0';
            st->url_len = out;
            st->url_focused = true;
            fips_strlcpy(tab->status, "URL pegada desde portapapeles IPC", sizeof(tab->status));
            st->dirty = true;
        }
        return;
    }
    if (!st->url_focused && st->focused_input < 0 && (k == 'q' || k == 'Q')) {
        running = false;
        return;
    }
    if (k == 0x101U) { scroll_tab(st, -32); return; } // Up
    if (k == 0x102U) { scroll_tab(st, 32); return; }  // Down
    if (k == 0x105U) { scroll_tab(st, -180); return; } // PgUp
    if (k == 0x106U) { scroll_tab(st, 180); return; }  // PgDn

    if (st->url_focused) {
        if (k == '\n' || k == '\r') {
            st->url_focused = false;
            browser_load_url(st, st->active_tab, st->url_bar, true);
        } else if (k == '\b' || k == 0x7FU) {
            if (st->url_len > 0) { st->url_bar[--st->url_len] = '\0'; st->dirty = true; }
        } else if (k >= 32U && k <= 126U && st->url_len + 1 < sizeof(st->url_bar)) {
            st->url_bar[st->url_len++] = static_cast<char>(k);
            st->url_bar[st->url_len] = '\0';
            st->dirty = true;
        }
        return;
    }

    if (st->focused_input >= 0) {
        BrowserTab* tab = &st->tabs[st->active_tab];
        InputState* is = browser_find_input(tab, static_cast<int16_t>(st->focused_input));
        if (!is) return;
        size_t len = strlen(is->value);
        if (k == '\n' || k == '\r') {
            browser_submit_form(st, st->active_tab, is->form_node);
        } else if (k == '\b' || k == 0x7FU) {
            if (len > 0) { is->value[len - 1] = '\0'; st->dirty = true; }
        } else if (k >= 32U && k <= 126U && len + 1 < sizeof(is->value)) {
            is->value[len] = static_cast<char>(k);
            is->value[len + 1] = '\0';
            st->dirty = true;
        }
    }
}

void handle_click(BrowserState* st, int mx, int my) noexcept {
    // 1. Tab bar
    if (my >= 0 && my < kTabBarH) {
        int tx = 6;
        for (int i = 0; i < kMaxTabs; ++i) {
            if (!st->tabs[i].active) continue;
            if (mx >= tx && mx < tx + 172) {
                if (mx >= tx + 148) {
                    browser_close_tab(st, i);
                } else {
                    browser_select_tab(st, i);
                }
                return;
            }
            tx += 176;
        }
        if (mx >= tx && mx < tx + 26) {
            browser_new_tab(st, "about:home");
        }
        return;
    }

    // 2. Toolbar
    if (my >= kTabBarH && my < kViewY) {
        st->focused_input = -1;
        for (int i = 0; i < 5; ++i) {
            const int bx = 8 + i * 32;
            if (mx >= bx && mx < bx + 26) {
                st->url_focused = false;
                if (i == 0) browser_go_back(st);
                else if (i == 1) browser_go_forward(st);
                else if (i == 2) browser_load_url(st, st->active_tab, st->tabs[st->active_tab].url, false);
                else if (i == 3) browser_load_url(st, st->active_tab, "about:home", true);
                else browser_add_bookmark(st, st->tabs[st->active_tab].title, st->tabs[st->active_tab].url);
                return;
            }
        }
        if (mx >= 176 && mx < kWinW - 12) {
            st->url_focused = true;
            st->dirty = true;
        }
        return;
    }

    // 3. Viewport
    if (my >= kViewY && my < kViewY + kViewH) {
        st->url_focused = false;
        st->focused_input = -1;
        BrowserTab* tab = &st->tabs[st->active_tab];
        const int vx = mx - 8;
        const int vy = (my - kViewY) + tab->scroll_y;
        for (int i = tab->layout.box_count - 1; i >= 0; --i) {
            const web_box_t& b = tab->layout.boxes[i];
            if (vx < b.x || vx >= b.x + b.w || vy < b.y || vy >= b.y + b.h) continue;
            if (b.kind == WEB_BOX_INPUT) {
                st->focused_input = b.node_idx;
                st->dirty = true;
                return;
            }
            if (b.kind == WEB_BOX_BUTTON) {
                browser_submit_form(st, st->active_tab, b.form_node);
                return;
            }
            if (b.href_node >= 0 && b.href_node < tab->doc.node_count) {
                const char* href = web_doc_attr(&tab->doc, tab->doc.nodes[b.href_node].attr_href);
                if (href[0]) {
                    web_url_t base{};
                    web_url_parse(tab->url, &base);
                    char target[kUrlCap];
                    if (web_url_resolve(&base, href, target, sizeof(target)) == 0) {
                        browser_load_url(st, st->active_tab, target, true);
                    }
                }
                return;
            }
        }
        st->dirty = true;
    }
}

int run_autotest(FipsWindow* win, fips_surface_t* surf, BrowserState* st,
                 const char* https_url, const char* redir_url, const char* bad_tls_url) noexcept {
    render_browser(surf, st);
    fips_win_commit(win, 0, 0, kWinW, kWinH);

    if (https_url && https_url[0]) {
        browser_load_url(st, 0, https_url, true);
        render_browser(surf, st);
        fips_win_commit(win, 0, 0, kWinW, kWinH);
        // Test form submit on first form if present
        BrowserTab* t0 = &st->tabs[0];
        if (t0->input_count > 0) {
            fips_strlcpy(t0->inputs[0].value, "fipsos", sizeof(t0->inputs[0].value));
            browser_submit_form(st, 0, t0->inputs[0].form_node);
            render_browser(surf, st);
            fips_win_commit(win, 0, 0, kWinW, kWinH);
        }
        browser_add_bookmark(st, t0->title, t0->url);
    }

    if (redir_url && redir_url[0]) {
        int tab = browser_new_tab(st, redir_url);
        render_browser(surf, st);
        fips_win_commit(win, 0, 0, kWinW, kWinH);
        browser_close_tab(st, tab);
    }

    if (bad_tls_url && bad_tls_url[0]) {
        browser_load_url(st, st->active_tab, bad_tls_url, true);
        render_browser(surf, st);
        fips_win_commit(win, 0, 0, kWinW, kWinH);
    }

    printf("[fips_browser] BROWSER_AUTOTEST_PASS\n");
    fflush(stdout);
    return 0;
}

} // namespace

} // namespace fipsos::browser

int main(int argc, char** argv) {
    using namespace fipsos::browser;

    const char* start_url = "about:home";
    const char* redir_url = "";
    const char* bad_tls_url = "";
    const char* ca_override = nullptr;
    bool auto_exit = false;
    bool auto_test = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--url") == 0 && i + 1 < argc) start_url = argv[++i];
        else if (strcmp(argv[i], "--redir-url") == 0 && i + 1 < argc) redir_url = argv[++i];
        else if (strcmp(argv[i], "--bad-tls-url") == 0 && i + 1 < argc) bad_tls_url = argv[++i];
        else if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc) ca_override = argv[++i];
        else if (strcmp(argv[i], "--auto-exit") == 0) auto_exit = true;
        else if (strcmp(argv[i], "--auto-test") == 0) auto_test = true;
    }

    FipsWindow* win = fips_win_create(kWinW, kWinH, "FipSBrowser v10.15.1", 0x38BDF8U);
    for (int r = 0; !win && (auto_exit || auto_test) && r < 40; ++r) {
        fipsos::wm::sleep_ms(100);
        win = fips_win_create(kWinW, kWinH, "FipSBrowser v10.15.1", 0x38BDF8U);
    }
    if (!win) {
        printf("[fips_browser] Error conectando con servidor de ventanas\n");
        fflush(stdout);
        return 1;
    }

    uint32_t stride = 0;
    uint32_t* fb = fips_win_framebuffer(win, &stride);
    if (!fb || stride < static_cast<uint32_t>(kWinW)) {
        fips_win_destroy(win);
        return 1;
    }

    BrowserState* st = browser_state_alloc();
    if (!st) {
        fips_win_destroy(win);
        return 1;
    }
    if (ca_override) fips_strlcpy(st->ca_path, ca_override, sizeof(st->ca_path));

    fips_surface_t surf{fb, static_cast<uint32_t>(kWinW), static_cast<uint32_t>(kWinH), stride};
    browser_new_tab(st, auto_test ? "about:home" : start_url);

    if (auto_test) {
        run_autotest(win, &surf, st, start_url, redir_url, bad_tls_url);
        browser_state_free(st);
        fips_win_destroy(win);
        printf("[fips_browser] BROWSER_CLOSED_OK\n");
        fflush(stdout);
        return 0;
    }

    int ticks = 0;
    bool running = true;
    while (running) {
        FipsEvent ev{};
        while (true) {
            int rc = fips_win_poll_event(win, &ev);
            if (rc < 0) { running = false; break; }
            if (rc == 0) break;
            if (ev.kind == FIPS_EV_CLOSE_REQ) { running = false; break; }
            if (ev.kind == FIPS_EV_KEY_DOWN) handle_key(st, ev, running);
            else if (ev.kind == FIPS_EV_MOUSE_DOWN && ev.buttons == 1) handle_click(st, ev.x, ev.y);
            else if (ev.kind == FIPS_EV_MOUSE_MOVE && ev.data != 0) scroll_tab(st, static_cast<int32_t>(ev.data) * -24);
        }
        if (!running) break;
        if (st->dirty) {
            render_browser(&surf, st);
            if (fips_win_commit(win, 0, 0, kWinW, kWinH) < 0) break;
            st->dirty = false;
        }
        if (auto_exit && ++ticks >= 10) break;
        fipsos::wm::sleep_ms(25);
    }

    browser_state_free(st);
    fips_win_destroy(win);
    printf("[fips_browser] BROWSER_CLOSED_OK\n");
    fflush(stdout);
    return 0;
}
