#pragma once

#include <stddef.h>
#include <stdint.h>

extern "C" {
#include "web_url.h"
#include "web_html.h"
#include "web_css.h"
#include "web_layout.h"
}

namespace fipsos::browser {

constexpr int kWinW        = 860;
constexpr int kWinH        = 580;
constexpr int kTabBarH     = 30;
constexpr int kToolBarH    = 36;
constexpr int kStatusBarH  = 22;
constexpr int kViewY       = kTabBarH + kToolBarH;
constexpr int kViewH       = kWinH - kViewY - kStatusBarH;
constexpr int kMaxTabs     = 4;
constexpr int kMaxHistory  = 16;
constexpr int kMaxImages   = 8;
constexpr int kMaxInputs   = 16;
constexpr int kMaxBookmarks = 16;
constexpr int kUrlCap      = 512;

struct CachedImage {
    bool     loaded;
    int16_t  node_idx;
    uint32_t width;
    uint32_t height;
    uint32_t* pixels;
};

struct InputState {
    int16_t node_idx;
    int16_t form_node;
    char    name[48];
    char    value[128];
};

struct BookmarkEntry {
    char title[48];
    char url[kUrlCap];
};

struct BrowserTab {
    bool         active;
    char         url[kUrlCap];
    char         title[128];
    char         status[160];
    char         history[kMaxHistory][kUrlCap];
    int          hist_count;
    int          hist_pos;
    int32_t      scroll_y;
    web_doc_t    doc;
    web_sheet_t  sheet;
    web_layout_t layout;
    CachedImage  images[kMaxImages];
    InputState   inputs[kMaxInputs];
    int          input_count;
};

struct BrowserState {
    BrowserTab    tabs[kMaxTabs];
    int           active_tab;
    char          url_bar[kUrlCap];
    size_t        url_len;
    bool          url_focused;
    int           focused_input;
    char          ca_path[256];
    BookmarkEntry bookmarks[kMaxBookmarks];
    int           bookmark_count;
    bool          dirty;
};

BrowserState* browser_state_alloc() noexcept;
void browser_state_free(BrowserState* st) noexcept;

void browser_escape_html(const char* src, char* out, size_t cap) noexcept;
bool browser_write_download(const web_url_t& url, const uint8_t* data, size_t len,
                            char* path, size_t cap) noexcept;
void browser_load_bookmarks(BrowserState* st) noexcept;
bool browser_add_bookmark(BrowserState* st, const char* title, const char* url) noexcept;

bool browser_load_url(BrowserState* st, int tab_idx, const char* url, bool push_hist) noexcept;
void browser_reload_layout(BrowserTab* tab) noexcept;
bool browser_submit_form(BrowserState* st, int tab_idx, int16_t form_node) noexcept;

int  browser_new_tab(BrowserState* st, const char* url) noexcept;
void browser_select_tab(BrowserState* st, int tab_idx) noexcept;
void browser_close_tab(BrowserState* st, int tab_idx) noexcept;
void browser_go_back(BrowserState* st) noexcept;
void browser_go_forward(BrowserState* st) noexcept;

const CachedImage* browser_find_image(const BrowserTab* tab, int16_t node_idx) noexcept;
InputState* browser_find_input(BrowserTab* tab, int16_t node_idx) noexcept;

} // namespace fipsos::browser
