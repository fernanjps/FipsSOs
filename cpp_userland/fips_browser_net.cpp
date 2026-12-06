#include "fips_browser_net.hpp"

extern "C" {
#include "fips_http.h"
#include "fips_png.h"
#include "fips_str.h"
#include "fips_sys.h"
}

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>

namespace fipsos::browser {

namespace {

constexpr const char* kBookmarksPath = "/mnt/fat0/bookmarks.cfg";
constexpr size_t kMaxHtmlBytes = 64U * 1024U;
constexpr size_t kMaxImgBytes  = 128U * 1024U;

void log_kv(const char* key, const char* val) noexcept {
    printf("[fips_browser] %s=%s\n", key, val ? val : "");
    fflush(stdout);
}

void clear_tab_images(BrowserTab* tab) noexcept {
    for (int i = 0; i < kMaxImages; ++i) {
        if (tab->images[i].pixels) {
            free(tab->images[i].pixels);
            tab->images[i].pixels = nullptr;
        }
        tab->images[i].loaded = false;
        tab->images[i].node_idx = -1;
        tab->images[i].width = 0;
        tab->images[i].height = 0;
    }
}

void sync_inputs_from_doc(BrowserTab* tab) noexcept {
    tab->input_count = 0;
    for (int i = 0; i < tab->doc.node_count && tab->input_count < kMaxInputs; ++i) {
        const web_node_t& n = tab->doc.nodes[i];
        if (n.tag != WEB_TAG_INPUT) continue;
        const char* tp = web_doc_attr(&tab->doc, n.attr_type);
        if (tp[0] && strcasecmp(tp, "submit") == 0) continue;
        int16_t fn = -1;
        for (int16_t p = n.parent; p >= 0; p = tab->doc.nodes[p].parent) {
            if (tab->doc.nodes[p].tag == WEB_TAG_FORM) { fn = p; break; }
        }
        InputState& is = tab->inputs[tab->input_count++];
        is.node_idx = static_cast<int16_t>(i);
        is.form_node = fn;
        fips_strlcpy(is.name, web_doc_attr(&tab->doc, n.attr_name), sizeof(is.name));
        fips_strlcpy(is.value, web_doc_attr(&tab->doc, n.attr_value), sizeof(is.value));
    }
}

void render_html_into_tab(BrowserTab* tab, const char* html, size_t len, const char* fallback_title) noexcept {
    web_html_parse(html, len, &tab->doc);
    web_css_parse_sheet(tab->doc.style_pool, tab->doc.style_len, &tab->sheet);
    if (tab->doc.title[0] != '\0') {
        fips_strlcpy(tab->title, tab->doc.title, sizeof(tab->title));
    } else {
        fips_strlcpy(tab->title, fallback_title, sizeof(tab->title));
    }
    sync_inputs_from_doc(tab);
    browser_reload_layout(tab);
}

void load_about_home(BrowserState* st, BrowserTab* tab) noexcept {
    char html[4096];
    size_t pos = 0;
    auto append = [&](const char* s) {
        size_t sl = strlen(s);
        if (pos + sl < sizeof(html)) { memcpy(html + pos, s, sl); pos += sl; html[pos] = '\0'; }
    };
    append("<html><head><title>Inicio - FipSBrowser</title><style>"
           "body{background-color:#F8FAFC;color:#0F172A;}"
           ".card{background-color:#FFFFFF;border:1px solid #CBD5E1;padding:10px;margin:6px;}"
           "h1{color:#1E3A8A;}"
           "</style></head><body>"
           "<h1>FipSBrowser v9.0</h1>"
           "<p>Navegador Web Ligero Nativo de FipSOs (HTTP/1.1 + TLS 1.3 + DNS + HTML/CSS).</p>"
           "<div class=\"card\"><h3>Accesos Directos</h3><ul>"
           "<li><a href=\"http://127.0.0.1:8080/\">Panel Web Local (127.0.0.1:8080)</a></li>"
           "<li><a href=\"about:guide\">Guia Rapida de FipSBrowser</a></li>"
           "</ul></div><div class=\"card\"><h3>Marcadores</h3><ul>");
    if (st->bookmark_count == 0) {
        append("<li>Sin marcadores guardados (pulsa * para guardar).</li>");
    } else {
        for (int i = 0; i < st->bookmark_count; ++i) {
            append("<li><a href=\"");
            append(st->bookmarks[i].url);
            append("\">");
            append(st->bookmarks[i].title[0] ? st->bookmarks[i].title : st->bookmarks[i].url);
            append("</a></li>");
        }
    }
    append("</ul></div></body></html>");
    render_html_into_tab(tab, html, pos, "Inicio - FipSBrowser");
    fips_strlcpy(st->status, "Listo (about:home)", sizeof(st->status));
}

void load_about_guide(BrowserState* st, BrowserTab* tab) noexcept {
    static constexpr const char kGuide[] =
        "<html><head><title>Guia FipSBrowser</title></head><body>"
        "<h1>Guia de FipSBrowser v9.0</h1>"
        "<p>Atajos: Enter en barra de direcciones navega, Up/Down/PgUp/PgDn desplazan, Esc/Q sale.</p>"
        "<p>Motor: libfips_web (URL, HTML, CSS, Layout) + libfips_net (DNS UDP + HTTP 3xx + TLS 1.3).</p>"
        "<p><a href=\"about:home\">Volver a Inicio</a></p>"
        "</body></html>";
    render_html_into_tab(tab, kGuide, sizeof(kGuide) - 1, "Guia FipSBrowser");
    fips_strlcpy(st->status, "Listo (about:guide)", sizeof(st->status));
}

void load_error_page(BrowserState* st, BrowserTab* tab, const char* title, const char* detail, bool is_tls) noexcept {
    char html[1024];
    snprintf(html, sizeof(html),
             "<html><head><title>%s</title><style>"
             "body{background-color:#FEF2F2;color:#7F1D1D;}"
             ".err{background-color:#FFFFFF;border:1px solid #FCA5A5;padding:10px;}"
             "</style></head><body><div class=\"err\">"
             "<h1>%s</h1><p>%s</p>"
             "<p><a href=\"about:home\">Volver a Inicio</a></p>"
             "</div></body></html>", title, title, detail);
    render_html_into_tab(tab, html, strlen(html), title);
    fips_strlcpy(st->status, title, sizeof(st->status));
    if (is_tls) log_kv("tls_error", detail);
}

void fetch_tab_images(BrowserState* st, BrowserTab* tab, const web_url_t* base_url) noexcept {
    int img_slot = 0;
    uint8_t* img_buf = static_cast<uint8_t*>(malloc(kMaxImgBytes));
    uint8_t* scratch = static_cast<uint8_t*>(malloc(65536));
    if (!img_buf || !scratch) {
        free(img_buf);
        free(scratch);
        return;
    }

    for (int i = 0; i < tab->doc.node_count && img_slot < kMaxImages; ++i) {
        const web_node_t& n = tab->doc.nodes[i];
        if (n.tag != WEB_TAG_IMG || n.attr_src < 0) continue;
        char img_url[kUrlCap];
        if (web_url_resolve(base_url, web_doc_attr(&tab->doc, n.attr_src), img_url, sizeof(img_url)) != 0) continue;

        fips_http_req_t req{};
        req.method = "GET";
        req.url = img_url;
        req.ca_path = st->ca_path[0] ? st->ca_path : "/mnt/fat0/ca.pem";
        req.timeout_ms = 4000;

        fips_http_resp_t resp{};
        resp.body = img_buf;
        resp.body_cap = kMaxImgBytes;
        if (fips_http_request(&req, &resp) != FIPS_HTTP_OK || resp.status_code != 200 || resp.body_len < 8) {
            continue;
        }

        uint32_t* pixels = static_cast<uint32_t*>(calloc(128 * 128, sizeof(uint32_t)));
        if (!pixels) continue;
        fips_img_info_t info{};
        int dec = -1;
        if (img_buf[0] == 0x89 && img_buf[1] == 'P' && img_buf[2] == 'N' && img_buf[3] == 'G') {
            dec = fips_png_decode(img_buf, resp.body_len, pixels, 128U * 128U, scratch, 65536U, &info);
        } else if (img_buf[0] == 'B' && img_buf[1] == 'M') {
            dec = fips_bmp_decode(img_buf, resp.body_len, pixels, 128U * 128U, &info);
        }
        if (dec == 0 && info.width > 0 && info.height > 0) {
            CachedImage& ci = tab->images[img_slot++];
            ci.loaded = true;
            ci.node_idx = static_cast<int16_t>(i);
            ci.width = info.width;
            ci.height = info.height;
            ci.pixels = pixels;
            char msg[96];
            snprintf(msg, sizeof(msg), "%ux%u", info.width, info.height);
            log_kv("img_ok", msg);
        } else {
            free(pixels);
        }
    }

    free(img_buf);
    free(scratch);
}

void save_download(BrowserState* st, BrowserTab* tab, const char* url, const uint8_t* data, size_t len) noexcept {
    const char* leaf = strrchr(url, '/');
    leaf = (leaf && leaf[1]) ? (leaf + 1) : "download.bin";
    char path[256];
    mkdir("/mnt/fat0/downloads", 0755);
    snprintf(path, sizeof(path), "/mnt/fat0/downloads/%s", leaf);
    if (fips_write_file(path, data, len) != 0) {
        snprintf(path, sizeof(path), "/tmp/%s", leaf);
        fips_write_file(path, data, len);
    }
    log_kv("download", path);
    char html[512];
    snprintf(html, sizeof(html),
             "<html><head><title>Descarga Completa</title></head><body>"
             "<h2>Archivo descargado</h2><p>Guardado en: %s (%zu bytes)</p>"
             "<p><a href=\"about:home\">Volver a Inicio</a></p></body></html>", path, len);
    render_html_into_tab(tab, html, strlen(html), "Descarga Completa");
    snprintf(st->status, sizeof(st->status), "Descargado: %.120s", path);
}

} // namespace

BrowserState* browser_state_alloc() noexcept {
    auto* st = static_cast<BrowserState*>(calloc(1, sizeof(BrowserState)));
    if (!st) return nullptr;
    fips_strlcpy(st->ca_path, "/mnt/fat0/ca.pem", sizeof(st->ca_path));
    st->focused_input = -1;
    browser_load_bookmarks(st);
    return st;
}

void browser_state_free(BrowserState* st) noexcept {
    if (!st) return;
    for (int i = 0; i < kMaxTabs; ++i) clear_tab_images(&st->tabs[i]);
    free(st);
}

void browser_load_bookmarks(BrowserState* st) noexcept {
    st->bookmark_count = 0;
    uint8_t buf[2048];
    size_t len = 0;
    if (fips_read_file(kBookmarksPath, buf, sizeof(buf) - 1, &len) != 0) return;
    buf[len] = '\0';
    char* p = reinterpret_cast<char*>(buf);
    while (*p && st->bookmark_count < kMaxBookmarks) {
        char* eol = strchr(p, '\n');
        if (eol) *eol = '\0';
        char* sep = strchr(p, '|');
        if (sep && sep[1] != '\0') {
            *sep = '\0';
            BookmarkEntry& b = st->bookmarks[st->bookmark_count++];
            fips_strlcpy(b.title, p, sizeof(b.title));
            fips_strlcpy(b.url, sep + 1, sizeof(b.url));
        }
        if (!eol) break;
        p = eol + 1;
    }
}

bool browser_add_bookmark(BrowserState* st, const char* title, const char* url) noexcept {
    if (!st || !url || !url[0]) return false;
    for (int i = 0; i < st->bookmark_count; ++i) {
        if (strcmp(st->bookmarks[i].url, url) == 0) return true;
    }
    if (st->bookmark_count >= kMaxBookmarks) return false;
    BookmarkEntry& b = st->bookmarks[st->bookmark_count++];
    fips_strlcpy(b.title, (title && title[0]) ? title : url, sizeof(b.title));
    fips_strlcpy(b.url, url, sizeof(b.url));

    char out[2048];
    size_t pos = 0;
    for (int i = 0; i < st->bookmark_count; ++i) {
        int n = snprintf(out + pos, sizeof(out) - pos, "%s|%s\n",
                         st->bookmarks[i].title, st->bookmarks[i].url);
        if (n > 0 && pos + static_cast<size_t>(n) < sizeof(out)) pos += static_cast<size_t>(n);
    }
    (void)fips_write_file(kBookmarksPath, reinterpret_cast<const uint8_t*>(out), pos);
    log_kv("bookmark", url);
    snprintf(st->status, sizeof(st->status), "Marcador guardado: %s", b.title);
    st->dirty = true;
    return true;
}

void browser_reload_layout(BrowserTab* tab) noexcept {
    web_layout_build(&tab->doc, &tab->sheet, kWinW - 16, &tab->layout);
}

bool browser_load_url(BrowserState* st, int tab_idx, const char* url, bool push_hist) noexcept {
    if (!st || tab_idx < 0 || tab_idx >= kMaxTabs || !url || !url[0]) return false;
    BrowserTab* tab = &st->tabs[tab_idx];
    tab->active = true;
    tab->scroll_y = 0;
    clear_tab_images(tab);
    st->focused_input = -1;

    web_url_t parsed{};
    if (web_url_parse(url, &parsed) != 0) {
        load_error_page(st, tab, "URL invalida", url, false);
        st->dirty = true;
        return false;
    }

    fips_strlcpy(tab->url, url, sizeof(tab->url));
    if (tab_idx == st->active_tab) {
        fips_strlcpy(st->url_bar, url, sizeof(st->url_bar));
        st->url_len = strlen(st->url_bar);
    }
    log_kv("load", url);

    if (parsed.is_about) {
        if (strcmp(parsed.path, "guide") == 0) load_about_guide(st, tab);
        else load_about_home(st, tab);
    } else if (parsed.is_file) {
        uint8_t* fbuf = static_cast<uint8_t*>(malloc(kMaxHtmlBytes));
        size_t flen = 0;
        if (fbuf && fips_read_file(parsed.path, fbuf, kMaxHtmlBytes - 1, &flen) == 0) {
            fbuf[flen] = '\0';
            render_html_into_tab(tab, reinterpret_cast<const char*>(fbuf), flen, parsed.path);
            snprintf(st->status, sizeof(st->status), "Archivo local: %.120s", parsed.path);
        } else {
            load_error_page(st, tab, "Archivo no encontrado", parsed.path, false);
        }
        free(fbuf);
    } else {
        uint8_t* hbuf = static_cast<uint8_t*>(malloc(kMaxHtmlBytes));
        if (!hbuf) return false;
        fips_http_req_t req{};
        req.method = "GET";
        req.url = url;
        req.ca_path = st->ca_path[0] ? st->ca_path : "/mnt/fat0/ca.pem";
        req.timeout_ms = 5000;
        req.user_agent = "FipSBrowser/9.0";

        fips_http_resp_t resp{};
        resp.body = hbuf;
        resp.body_cap = kMaxHtmlBytes - 1;
        int rc = fips_http_request(&req, &resp);
        if (rc == FIPS_HTTP_ERR_TLS_CERT) {
            load_error_page(st, tab, "Error de Certificado TLS",
                            "La autoridad certificadora (CA) o el SAN del servidor no es confiable.", true);
        } else if (rc != FIPS_HTTP_OK) {
            char msg[96];
            snprintf(msg, sizeof(msg), "Error de red HTTP (%d)", rc);
            load_error_page(st, tab, "Error de Conexion", msg, false);
        } else {
            if (resp.redirects > 0 && resp.final_url[0]) {
                log_kv("redirect", resp.final_url);
                fips_strlcpy(tab->url, resp.final_url, sizeof(tab->url));
                if (tab_idx == st->active_tab) {
                    fips_strlcpy(st->url_bar, resp.final_url, sizeof(st->url_bar));
                    st->url_len = strlen(st->url_bar);
                }
                web_url_parse(tab->url, &parsed);
            }
            if (strncasecmp(resp.content_type, "application/octet-stream", 24) == 0) {
                save_download(st, tab, tab->url, hbuf, resp.body_len);
            } else {
                hbuf[resp.body_len] = '\0';
                render_html_into_tab(tab, reinterpret_cast<const char*>(hbuf), resp.body_len, tab->url);
                fetch_tab_images(st, tab, &parsed);
                snprintf(st->status, sizeof(st->status), "HTTP %d (%zu bytes)", resp.status_code, resp.body_len);
            }
        }
        free(hbuf);
    }

    log_kv("title", tab->title);
    if (push_hist) {
        if (tab->hist_count == 0 || tab->hist_pos < 0) {
            fips_strlcpy(tab->history[0], tab->url, sizeof(tab->history[0]));
            tab->hist_count = 1;
            tab->hist_pos = 0;
        } else if (strcmp(tab->history[tab->hist_pos], tab->url) != 0) {
            if (tab->hist_pos + 1 < kMaxHistory) {
                tab->hist_pos++;
                fips_strlcpy(tab->history[tab->hist_pos], tab->url, sizeof(tab->history[0]));
                tab->hist_count = tab->hist_pos + 1;
            }
        }
    }
    st->dirty = true;
    return true;
}

bool browser_submit_form(BrowserState* st, int tab_idx, int16_t form_node) noexcept {
    if (!st || tab_idx < 0 || tab_idx >= kMaxTabs) return false;
    BrowserTab* tab = &st->tabs[tab_idx];
    const char* action = (form_node >= 0 && form_node < tab->doc.node_count)
                             ? web_doc_attr(&tab->doc, tab->doc.nodes[form_node].attr_action)
                             : "";
    web_url_t base{};
    web_url_parse(tab->url, &base);
    char target[kUrlCap];
    if (web_url_resolve(&base, action[0] ? action : tab->url, target, sizeof(target)) != 0) return false;

    char query[256] = "";
    size_t qpos = 0;
    for (int i = 0; i < tab->input_count; ++i) {
        if (tab->inputs[i].form_node != form_node || !tab->inputs[i].name[0]) continue;
        char kenc[64], venc[160];
        web_url_encode(tab->inputs[i].name, kenc, sizeof(kenc));
        web_url_encode(tab->inputs[i].value, venc, sizeof(venc));
        int n = snprintf(query + qpos, sizeof(query) - qpos, "%s%s=%s", qpos ? "&" : "", kenc, venc);
        if (n > 0 && qpos + static_cast<size_t>(n) < sizeof(query)) qpos += static_cast<size_t>(n);
    }
    if (qpos > 0) {
        fips_strlcat(target, strchr(target, '?') ? "&" : "?", sizeof(target));
        fips_strlcat(target, query, sizeof(target));
    }
    log_kv("form_submit", target);
    return browser_load_url(st, tab_idx, target, true);
}

int browser_new_tab(BrowserState* st, const char* url) noexcept {
    for (int i = 0; i < kMaxTabs; ++i) {
        if (!st->tabs[i].active) {
            memset(&st->tabs[i], 0, sizeof(st->tabs[i]));
            st->tabs[i].active = true;
            st->tabs[i].hist_pos = -1;
            st->active_tab = i;
            char msg[32];
            snprintf(msg, sizeof(msg), "open:%d", i);
            log_kv("tab", msg);
            browser_load_url(st, i, url ? url : "about:home", true);
            return i;
        }
    }
    return -1;
}

void browser_close_tab(BrowserState* st, int tab_idx) noexcept {
    int count = 0;
    for (int i = 0; i < kMaxTabs; ++i) if (st->tabs[i].active) count++;
    if (count <= 1 || tab_idx < 0 || tab_idx >= kMaxTabs || !st->tabs[tab_idx].active) return;
    clear_tab_images(&st->tabs[tab_idx]);
    st->tabs[tab_idx].active = false;
    char msg[32];
    snprintf(msg, sizeof(msg), "close:%d", tab_idx);
    log_kv("tab", msg);
    if (st->active_tab == tab_idx) {
        for (int i = 0; i < kMaxTabs; ++i) {
            if (st->tabs[i].active) {
                st->active_tab = i;
                fips_strlcpy(st->url_bar, st->tabs[i].url, sizeof(st->url_bar));
                st->url_len = strlen(st->url_bar);
                break;
            }
        }
    }
    st->dirty = true;
}

void browser_go_back(BrowserState* st) noexcept {
    BrowserTab* tab = &st->tabs[st->active_tab];
    if (tab->hist_pos > 0) {
        tab->hist_pos--;
        browser_load_url(st, st->active_tab, tab->history[tab->hist_pos], false);
    }
}

void browser_go_forward(BrowserState* st) noexcept {
    BrowserTab* tab = &st->tabs[st->active_tab];
    if (tab->hist_pos + 1 < tab->hist_count) {
        tab->hist_pos++;
        browser_load_url(st, st->active_tab, tab->history[tab->hist_pos], false);
    }
}

const CachedImage* browser_find_image(const BrowserTab* tab, int16_t node_idx) noexcept {
    for (int i = 0; i < kMaxImages; ++i) {
        if (tab->images[i].loaded && tab->images[i].node_idx == node_idx) return &tab->images[i];
    }
    return nullptr;
}

InputState* browser_find_input(BrowserTab* tab, int16_t node_idx) noexcept {
    for (int i = 0; i < tab->input_count; ++i) {
        if (tab->inputs[i].node_idx == node_idx) return &tab->inputs[i];
    }
    return nullptr;
}

} // namespace fipsos::browser
