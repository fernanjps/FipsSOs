#include "fips_browser_net.hpp"

extern "C" {
#include "fips_dns.h"
#include "fips_http.h"
#include "fips_png.h"
#include "fips_str.h"
#include "fips_sys.h"
}

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

namespace fipsos::browser {

namespace {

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

void push_history(BrowserTab* tab) noexcept {
    if (tab->hist_pos >= 0 && strcmp(tab->history[tab->hist_pos], tab->url) == 0) return;
    if (tab->hist_pos == kMaxHistory - 1) {
        memmove(tab->history, tab->history + 1, sizeof(tab->history) - sizeof(tab->history[0]));
        --tab->hist_pos;
    }
    fips_strlcpy(tab->history[++tab->hist_pos], tab->url, sizeof(tab->history[0]));
    tab->hist_count = tab->hist_pos + 1;
}

void sync_inputs_from_doc(BrowserTab* tab) noexcept {
    tab->input_count = 0;
    for (int i = 0; i < tab->doc.node_count && tab->input_count < kMaxInputs; ++i) {
        const web_node_t& n = tab->doc.nodes[i];
        if (n.tag != WEB_TAG_INPUT) continue;
        const char* tp = web_doc_attr(&tab->doc, n.attr_type);
        if (tp[0] && strcasecmp(tp, "submit") == 0) continue;
        int16_t fn = -1;
        for (int16_t p = n.parent; p >= 0 && p < i; p = tab->doc.nodes[p].parent) {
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

struct NetStatusInfo {
    char state[24];
    char nic[24];
    char link[12];
    char ip[32];
    char gw[32];
    char dns[32];
    char tx[24];
    char rx[24];
};

void extract_kv_token(const char* text, const char* key, char* out, size_t cap) noexcept {
    const char* p = strstr(text, key);
    if (!p) return;
    p += strlen(key);
    size_t i = 0;
    while (p[i] && p[i] != '\n' && p[i] != '\r' && p[i] != ' ' && i + 1 < cap) {
        out[i] = p[i];
        ++i;
    }
    if (i > 0) out[i] = '\0';
}

void read_net_status(NetStatusInfo* out) noexcept {
    fips_strlcpy(out->state, "FALLBACK", sizeof(out->state));
    fips_strlcpy(out->nic, "eth0", sizeof(out->nic));
    fips_strlcpy(out->link, "DOWN", sizeof(out->link));
    fips_strlcpy(out->ip, "10.0.2.15", sizeof(out->ip));
    fips_strlcpy(out->gw, "10.0.2.2", sizeof(out->gw));
    fips_strlcpy(out->dns, "10.0.2.3", sizeof(out->dns));
    fips_strlcpy(out->tx, "0", sizeof(out->tx));
    fips_strlcpy(out->rx, "0", sizeof(out->rx));

    uint8_t nbuf[1024];
    size_t nlen = 0;
    if (fips_read_file("/sys/fipsos/net", nbuf, sizeof(nbuf) - 1, &nlen) == 0) {
        nbuf[nlen] = '\0';
        const char* txt = reinterpret_cast<const char*>(nbuf);
        extract_kv_token(txt, "STATE=", out->state, sizeof(out->state));
        extract_kv_token(txt, "NIC=", out->nic, sizeof(out->nic));
        extract_kv_token(txt, "LINK=", out->link, sizeof(out->link));
        extract_kv_token(txt, "IP=", out->ip, sizeof(out->ip));
        extract_kv_token(txt, "GW=", out->gw, sizeof(out->gw));
        extract_kv_token(txt, "DNS=", out->dns, sizeof(out->dns));
        extract_kv_token(txt, "TX=", out->tx, sizeof(out->tx));
        extract_kv_token(txt, "RX=", out->rx, sizeof(out->rx));
    } else if (fips_dns_get_nameserver(out->dns, sizeof(out->dns)) != 0) {
        fips_strlcpy(out->dns, "10.0.2.3", sizeof(out->dns));
    }
}

bool normalize_user_url(const char* raw, char* out, size_t cap) noexcept {
    if (!raw || !out || cap == 0) return false;
    while (*raw == ' ' || *raw == '\t') ++raw;
    size_t len = strlen(raw);
    while (len > 0 && (raw[len - 1] == ' ' || raw[len - 1] == '\t')) --len;
    if (len == 0 || len >= cap) return false;
    if (strncasecmp(raw, "http://", 7) == 0 || strncasecmp(raw, "https://", 8) == 0 ||
        strncasecmp(raw, "file://", 7) == 0 || strncasecmp(raw, "about:", 6) == 0) {
        memcpy(out, raw, len);
        out[len] = '\0';
        return true;
    }
    bool has_slash = memchr(raw, '/', len) != nullptr;
    int n = snprintf(out, cap, "https://%.*s%s", static_cast<int>(len), raw, has_slash ? "" : "/");
    if (n <= 0 || static_cast<size_t>(n) >= cap) return false;
    log_kv("autocomplete", out);
    return true;
}

void load_about_home(BrowserState* st, BrowserTab* tab) noexcept {
    NetStatusInfo net{};
    read_net_status(&net);
    const char* ca_sys = (access("/etc/ssl/certs/ca-bundle.pem", R_OK) == 0) ? "OK" : "AUSENTE";
    const char* ca_usr = (access("/mnt/fat0/ca.pem", R_OK) == 0) ? "OK" : "No";

    char html[4096];
    fips_buf_t buf;
    fips_buf_init(&buf, html, sizeof(html));
    auto append = [&](const char* s) { fips_buf_append_cstr(&buf, s); };
    append("<html><head><title>Inicio - FipSBrowser</title><style>"
           "body{background-color:#F8FAFC;color:#0F172A;}"
           ".card{background-color:#FFFFFF;border:1px solid #CBD5E1;padding:10px;margin:6px;}"
           "h1{color:#1E3A8A;}"
           "</style></head><body>"
           "<h1>FipSBrowser v10.13.0</h1>"
           "<p>Navegador Web Nativo de FipSOs (TLS 1.3 AES-GCM/ECDSA + gzip + DNS CNAME + HTML/CSS).</p>"
           "<div class=\"card\"><h3>Estado de Conectividad</h3><p>NIC: ");
    append(net.nic);
    append(" (");
    append(net.link);
    append(") | Estado: ");
    append(net.state);
    append(" | TX: ");
    append(net.tx);
    append(" RX: ");
    append(net.rx);
    append("</p><p>IP: ");
    append(net.ip);
    append(" | GW: ");
    append(net.gw);
    append(" | DNS: ");
    append(net.dns);
    append("</p><p>Root CA (/etc/ssl/certs/ca-bundle.pem): ");
    append(ca_sys);
    append(" | CA Disco (/mnt/fat0/ca.pem): ");
    append(ca_usr);
    append("</p></div><div class=\"card\"><h3>Accesos Directos</h3><ul>"
           "<li><a href=\"http://127.0.0.1:8080/\">Panel Web Local (127.0.0.1:8080)</a></li>"
           "<li><a href=\"https://10.0.2.2:8443/\">Prueba HTTPS Host (10.0.2.2:8443)</a></li>"
           "<li><a href=\"about:guide\">Guia Rapida de FipSBrowser</a></li>"
           "</ul></div><div class=\"card\"><h3>Marcadores</h3><ul>");
    if (st->bookmark_count == 0) {
        append("<li>Sin marcadores guardados (pulsa * para guardar).</li>");
    } else {
        for (int i = 0; i < st->bookmark_count; ++i) {
            const BookmarkEntry& b = st->bookmarks[i];
            char url[sizeof(b.url) * 6], title[sizeof(b.title) * 6];
            browser_escape_html(b.url, url, sizeof(url));
            browser_escape_html(b.title, title, sizeof(title));
            if (buf.len + strlen(url) + strlen(title) + 48 >= sizeof(html)) break;
            append("<li><a href=\"");
            append(url);
            append("\">");
            append(title);
            append("</a></li>");
        }
    }
    append("</ul></div></body></html>");
    render_html_into_tab(tab, html, buf.len, "Inicio - FipSBrowser");
    fips_strlcpy(tab->status, "Listo (about:home)", sizeof(tab->status));
}

void load_about_guide(BrowserTab* tab) noexcept {
    static constexpr const char kGuide[] =
        "<html><head><title>Guia FipSBrowser</title></head><body>"
        "<h1>Guia de FipSBrowser v10.13.0</h1>"
        "<p>Atajos: Enter en barra de direcciones navega, Up/Down/PgUp/PgDn desplazan, Esc/Q sale.</p>"
        "<p>Motor: libfips_web (URL, HTML, CSS, Layout) + libfips_net (DNS UDP + HTTP 3xx + TLS 1.3).</p>"
        "<p><a href=\"about:home\">Volver a Inicio</a></p>"
        "</body></html>";
    render_html_into_tab(tab, kGuide, sizeof(kGuide) - 1, "Guia FipSBrowser");
    fips_strlcpy(tab->status, "Listo (about:guide)", sizeof(tab->status));
}

void load_error_page(BrowserTab* tab, const char* title, const char* detail, bool is_tls = false) noexcept {
    char html[1024], escaped[640];
    browser_escape_html(detail, escaped, sizeof(escaped));
    snprintf(html, sizeof(html),
             "<html><head><title>%s</title><style>"
             "body{background-color:#FEF2F2;color:#7F1D1D;}"
             ".err{background-color:#FFFFFF;border:1px solid #FCA5A5;padding:10px;}"
             "</style></head><body><div class=\"err\">"
             "<h1>%s</h1><p>%s</p>"
             "<p><a href=\"about:home\">Volver a Inicio</a></p>"
             "</div></body></html>", title, title, escaped);
    render_html_into_tab(tab, html, strlen(html), title);
    fips_strlcpy(tab->status, title, sizeof(tab->status));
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
        req.ca_path = st->ca_path[0] ? st->ca_path : nullptr;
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

void save_download(BrowserTab* tab, const web_url_t& url,
                   const uint8_t* data, size_t len) noexcept {
    char path[256];
    if (!browser_write_download(url, data, len, path, sizeof(path))) {
        load_error_page(tab, "Error de descarga", "No se pudo guardar el archivo.");
        return;
    }
    log_kv("download", path);
    char html[512];
    snprintf(html, sizeof(html),
             "<html><head><title>Descarga Completa</title></head><body>"
             "<h2>Archivo descargado</h2><p>Guardado en: %s (%zu bytes)</p>"
             "<p><a href=\"about:home\">Volver a Inicio</a></p></body></html>", path, len);
    render_html_into_tab(tab, html, strlen(html), "Descarga Completa");
    snprintf(tab->status, sizeof(tab->status), "Descargado: %.120s", path);
}

} // namespace

BrowserState* browser_state_alloc() noexcept {
    auto* st = static_cast<BrowserState*>(calloc(1, sizeof(BrowserState)));
    if (!st) return nullptr;
    st->ca_path[0] = '\0';
    st->focused_input = -1;
    browser_load_bookmarks(st);
    return st;
}

void browser_state_free(BrowserState* st) noexcept {
    if (!st) return;
    for (int i = 0; i < kMaxTabs; ++i) clear_tab_images(&st->tabs[i]);
    free(st);
}

void browser_reload_layout(BrowserTab* tab) noexcept {
    web_layout_build(&tab->doc, &tab->sheet, kWinW - 16, &tab->layout);
}

bool browser_load_url(BrowserState* st, int tab_idx, const char* url, bool push_hist) noexcept {
    if (!st || tab_idx < 0 || tab_idx >= kMaxTabs || !url) return false;
    BrowserTab* tab = &st->tabs[tab_idx];
    if (!tab->active) return false;
    tab->scroll_y = 0;
    clear_tab_images(tab);
    char requested[kUrlCap];
    if (!normalize_user_url(url, requested, sizeof(requested))) {
        load_error_page(tab, "URL invalida", url);
        if (push_hist) push_history(tab);
        st->dirty = true;
        return false;
    }
    url = requested;
    fips_strlcpy(tab->url, url, sizeof(tab->url));
    if (tab_idx == st->active_tab) browser_select_tab(st, tab_idx);
    log_kv("load", url);

    web_url_t parsed{};
    if (web_url_parse(url, &parsed) != 0) {
        load_error_page(tab, "URL invalida", url);
        if (push_hist) push_history(tab);
        st->dirty = true;
        return false;
    }

    if (parsed.is_about) {
        if (strcmp(parsed.path, "guide") == 0) load_about_guide(tab);
        else load_about_home(st, tab);
    } else if (parsed.is_file) {
        uint8_t* fbuf = static_cast<uint8_t*>(malloc(kMaxHtmlBytes));
        size_t flen = 0;
        if (fbuf && fips_read_file(parsed.path, fbuf, kMaxHtmlBytes - 1, &flen) == 0) {
            fbuf[flen] = '\0';
            render_html_into_tab(tab, reinterpret_cast<const char*>(fbuf), flen, parsed.path);
            snprintf(tab->status, sizeof(tab->status), "Archivo local: %.120s", parsed.path);
        } else {
            load_error_page(tab, "Archivo no encontrado", parsed.path);
        }
        free(fbuf);
    } else {
        uint8_t* hbuf = static_cast<uint8_t*>(malloc(kMaxHtmlBytes));
        if (!hbuf) {
            load_error_page(tab, "Memoria insuficiente", "No se pudo reservar el buffer de pagina.");
            if (push_hist) push_history(tab);
            st->dirty = true;
            return false;
        }
        fips_http_req_t req{};
        req.method = "GET";
        req.url = url;
        req.ca_path = st->ca_path[0] ? st->ca_path : nullptr;
        req.timeout_ms = 5000;
        req.user_agent = "FipSBrowser/9.4";
        char final_url[1024];
        req.final_url_buf = final_url;
        req.final_url_cap = sizeof(final_url);

        fips_http_resp_t resp{};
        resp.body = hbuf;
        resp.body_cap = kMaxHtmlBytes - 1;
        int rc = fips_http_request(&req, &resp);
        if (rc == FIPS_HTTP_ERR_TLS_CERT) {
            char msg[192];
            snprintf(msg, sizeof(msg),
                     "Certificado TLS no confiable o SAN/cadena invalida (codigo HTTP=%d, TLS=%d).",
                     rc, resp.tls_err);
            load_error_page(tab, "Error de Certificado TLS", msg, true);
        } else if (rc == FIPS_HTTP_ERR_NET_ROUTE) {
            char msg[192];
            snprintf(msg, sizeof(msg),
                     "Fallo de ARP / Gateway o interfaz sin enlace (codigo=%d).", rc);
            load_error_page(tab, "Error de ARP / Gateway", msg);
        } else if (rc == FIPS_HTTP_ERR_DNS_TIMEOUT) {
            char msg[192];
            snprintf(msg, sizeof(msg),
                     "Timeout consultando servidor DNS UDP/53 (codigo=%d).", rc);
            load_error_page(tab, "Error de DNS (Timeout)", msg);
        } else if (rc == FIPS_HTTP_ERR_DNS_NXDOMAIN) {
            char msg[192];
            snprintf(msg, sizeof(msg),
                     "El dominio no existe (DNS NXDOMAIN, codigo=%d).", rc);
            load_error_page(tab, "Error de DNS (NXDOMAIN)", msg);
        } else if (rc == FIPS_HTTP_ERR_CONNECT) {
            char msg[192];
            snprintf(msg, sizeof(msg),
                     "Fallo estableciendo conexion TCP hacia el servidor (codigo=%d).", rc);
            load_error_page(tab, "Error de Conexion TCP", msg);
        } else if (rc == FIPS_HTTP_ERR_TLS_IO) {
            char msg[192];
            snprintf(msg, sizeof(msg),
                     "Fallo durante el handshake o lectura TLS 1.3 (codigo=%d, TLS=%d).",
                     rc, resp.tls_err);
            load_error_page(tab, "Error de Handshake TLS", msg, true);
        } else if (rc != FIPS_HTTP_OK) {
            char msg[128];
            snprintf(msg, sizeof(msg), "Error de protocolo/respuesta HTTP (codigo=%d)", rc);
            load_error_page(tab, "Error de Conexion", msg);
        } else if (strlen(final_url) >= sizeof(tab->url) || web_url_parse(final_url, &parsed) != 0) {
            load_error_page(tab, "URL final invalida", final_url);
        } else {
            if (resp.redirects > 0) {
                log_kv("redirect", final_url);
                fips_strlcpy(tab->url, final_url, sizeof(tab->url));
                if (tab_idx == st->active_tab) browser_select_tab(st, tab_idx);
            }
            if (strncasecmp(resp.content_type, "application/octet-stream", 24) == 0) {
                save_download(tab, parsed, hbuf, resp.body_len);
            } else {
                hbuf[resp.body_len] = '\0';
                render_html_into_tab(tab, reinterpret_cast<const char*>(hbuf), resp.body_len, tab->url);
                fetch_tab_images(st, tab, &parsed);
                snprintf(tab->status, sizeof(tab->status), "HTTP %d (%zu bytes)", resp.status_code, resp.body_len);
            }
        }
        free(hbuf);
    }

    log_kv("title", tab->title);
    if (push_hist) push_history(tab);
    st->dirty = true;
    return true;
}

bool browser_submit_form(BrowserState* st, int tab_idx, int16_t form_node) noexcept {
    if (!st || tab_idx < 0 || tab_idx >= kMaxTabs) return false;
    BrowserTab* tab = &st->tabs[tab_idx];
    if (!tab->active || form_node < 0 || form_node >= tab->doc.node_count ||
        tab->doc.nodes[form_node].tag != WEB_TAG_FORM) return false;
    const char* action = web_doc_attr(&tab->doc, tab->doc.nodes[form_node].attr_action);
    web_url_t base{};
    if (web_url_parse(tab->url, &base) != 0) return false;
    char target[kUrlCap];
    if (web_url_resolve(&base, action[0] ? action : tab->url, target, sizeof(target)) != 0) return false;

    char query[256] = "";
    size_t qpos = 0;
    for (int i = 0; i < tab->input_count; ++i) {
        if (tab->inputs[i].form_node != form_node || !tab->inputs[i].name[0]) continue;
        char kenc[sizeof(tab->inputs[i].name) * 3 + 1], venc[sizeof(tab->inputs[i].value) * 3 + 1];
        web_url_encode(tab->inputs[i].name, kenc, sizeof(kenc));
        web_url_encode(tab->inputs[i].value, venc, sizeof(venc));
        int n = snprintf(query + qpos, sizeof(query) - qpos, "%s%s=%s", qpos ? "&" : "", kenc, venc);
        if (n < 0 || static_cast<size_t>(n) >= sizeof(query) - qpos) return false;
        qpos += static_cast<size_t>(n);
    }
    if (qpos > 0) {
        char* fragment = strchr(target, '#');
        if (fragment) *fragment = '\0';
        if (fips_strlcat(target, strchr(target, '?') ? "&" : "?", sizeof(target)) >= sizeof(target) ||
            fips_strlcat(target, query, sizeof(target)) >= sizeof(target)) return false;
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
            const char* initial_url = url && strlen(url) < kUrlCap ? url : "about:home";
            browser_load_url(st, i, initial_url, true);
            return i;
        }
    }
    return -1;
}

void browser_select_tab(BrowserState* st, int tab_idx) noexcept {
    st->active_tab = tab_idx;
    st->focused_input = -1;
    st->url_focused = false;
    fips_strlcpy(st->url_bar, st->tabs[tab_idx].url, sizeof(st->url_bar));
    st->url_len = strlen(st->url_bar);
    st->dirty = true;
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
                browser_select_tab(st, i);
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
