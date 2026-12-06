#include "fips_dns.h"
#include "fips_http.h"
#include "fips_png.h"
#include "fips_str.h"
#include "web_css.h"
#include "web_html.h"
#include "web_layout.h"
#include "web_url.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int check_url_and_dns(void) {
    web_url_t u;
    if (web_url_parse("https://10.0.2.2:8443/dir/sub/page.html?x=1#top", &u) != 0) return -1;
    if (!u.is_https || u.port != 8443 || strcmp(u.host, "10.0.2.2") != 0 ||
        strcmp(u.path, "/dir/sub/page.html") != 0 || strcmp(u.query, "x=1") != 0) return -1;

    char res[512];
    if (web_url_resolve(&u, "../other.html?q=ok", res, sizeof(res)) != 0) return -1;
    if (strcmp(res, "https://10.0.2.2:8443/dir/other.html?q=ok") != 0) return -1;
    if (web_url_resolve(&u, "/root.html", res, sizeof(res)) != 0) return -1;
    if (strcmp(res, "https://10.0.2.2:8443/root.html") != 0) return -1;

    if (web_url_parse("about:home", &u) != 0 || !u.is_about || strcmp(u.path, "home") != 0) return -1;
    if (web_url_parse("file:///etc/motd.txt", &u) != 0 || !u.is_file || strcmp(u.path, "/etc/motd.txt") != 0) return -1;

    char ip[32];
    if (fips_dns_get_nameserver(ip, sizeof(ip)) != 0 || !ip[0]) return -1;
    if (fips_dns_resolve("10.0.2.2", ip, sizeof(ip), 500) != 0 || strcmp(ip, "10.0.2.2") != 0) return -1;
    if (fips_dns_resolve("localhost", ip, sizeof(ip), 500) != 0 || strcmp(ip, "127.0.0.1") != 0) return -1;

    printf("V90_URL_DNS_OK\n");
    return 0;
}

static int check_http_redirect(int http_port) {
    char url[128];
    snprintf(url, sizeof(url), "http://10.0.2.2:%d/go", http_port);
    uint8_t *buf = calloc(1, 16384);
    if (!buf) return -1;

    fips_http_req_t req = {0};
    req.method = "GET";
    req.url = url;
    req.timeout_ms = 4000;

    fips_http_resp_t resp = {0};
    resp.body = buf;
    resp.body_cap = 16383;
    int rc = fips_http_request(&req, &resp);
    int ok = (rc == FIPS_HTTP_OK && resp.status_code == 200 && resp.redirects == 1 &&
              strstr(resp.final_url, "/page2.html") != NULL &&
              strstr((char *)buf, "Pagina 2") != NULL);
    free(buf);
    if (!ok) {
        printf("[v90_web_probe] redirect fail rc=%d status=%d redir=%d url=%s\n",
               rc, resp.status_code, resp.redirects, resp.final_url);
        return -1;
    }
    printf("V90_REDIRECT_OK\n");
    return 0;
}

static int check_html_css_layout(const char *html, size_t len) {
    web_doc_t *doc = calloc(1, sizeof(web_doc_t));
    web_sheet_t *sheet = calloc(1, sizeof(web_sheet_t));
    web_layout_t *layout = calloc(1, sizeof(web_layout_t));
    if (!doc || !sheet || !layout) {
        free(doc); free(sheet); free(layout);
        return -1;
    }

    web_html_parse(html, len, doc);
    web_css_parse_sheet(doc->style_pool, doc->style_len, sheet);
    web_layout_build(doc, sheet, 820, layout);

    int has_link = 0, has_img = 0, has_input = 0, has_btn = 0, script_leaked = 0;
    for (int i = 0; i < layout->box_count; i++) {
        const web_box_t *b = &layout->boxes[i];
        if (b->href_node >= 0) has_link = 1;
        if (b->kind == WEB_BOX_IMG) has_img = 1;
        if (b->kind == WEB_BOX_INPUT) has_input = 1;
        if (b->kind == WEB_BOX_BUTTON) has_btn = 1;
        if (b->kind == WEB_BOX_TEXT && strstr(web_layout_text(layout, b->text_off), "EVIL_SCRIPT") != NULL) {
            script_leaked = 1;
        }
    }

    int ok = (doc->title[0] != '\0' && sheet->rule_count >= 1 && layout->content_height > 40 &&
              has_link && has_img && has_input && has_btn && !script_leaked);
    free(doc);
    free(sheet);
    free(layout);
    if (!ok) {
        printf("[v90_web_probe] layout fail link=%d img=%d input=%d btn=%d script=%d\n",
               has_link, has_img, has_input, has_btn, script_leaked);
        return -1;
    }
    printf("V90_HTML_CSS_LAYOUT_OK\n");
    return 0;
}

static int check_https_and_tls(int https_port, int bad_port, const char *ca_path) {
    char url[128];
    uint8_t *buf = calloc(1, 32768);
    uint32_t *px = calloc(64 * 64, sizeof(uint32_t));
    uint8_t *scratch = calloc(1, 16384);
    if (!buf || !px || !scratch) {
        free(buf); free(px); free(scratch);
        return -1;
    }

    snprintf(url, sizeof(url), "https://10.0.2.2:%d/", https_port);
    fips_http_req_t req = {0};
    req.method = "GET";
    req.url = url;
    req.ca_path = ca_path;
    req.timeout_ms = 5000;
    fips_http_resp_t resp = {0};
    resp.body = buf;
    resp.body_cap = 32767;
    if (fips_http_request(&req, &resp) != FIPS_HTTP_OK || resp.status_code != 200) {
        free(buf); free(px); free(scratch);
        return -1;
    }
    if (check_html_css_layout((const char *)buf, resp.body_len) != 0) {
        free(buf); free(px); free(scratch);
        return -1;
    }

    snprintf(url, sizeof(url), "https://10.0.2.2:%d/logo.png", https_port);
    req.url = url;
    resp.body_len = 0;
    if (fips_http_request(&req, &resp) != FIPS_HTTP_OK || resp.status_code != 200) {
        free(buf); free(px); free(scratch);
        return -1;
    }
    fips_img_info_t info = {0};
    if (fips_png_decode(buf, resp.body_len, px, 64U * 64U, scratch, 16384U, &info) != 0 ||
        info.width != 16U || info.height != 16U) {
        free(buf); free(px); free(scratch);
        return -1;
    }

    snprintf(url, sizeof(url), "https://10.0.2.2:%d/", bad_port);
    req.url = url;
    req.insecure = 0;
    int bad_rc = fips_http_request(&req, &resp);
    free(buf); free(px); free(scratch);
    if (bad_rc != FIPS_HTTP_ERR_TLS_CERT) {
        printf("[v90_web_probe] expected TLS cert error, got %d\n", bad_rc);
        return -1;
    }

    printf("V90_HTTPS_TLS_OK\n");
    return 0;
}

int main(int argc, char **argv) {
    int https_port = 0;
    int http_port = 0;
    int bad_port = 0;
    const char *ca_path = "/mnt/fat0/ca.pem";

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) https_port = atoi(argv[++i]);
        else if (strcmp(argv[i], "--http-port") == 0 && i + 1 < argc) http_port = atoi(argv[++i]);
        else if (strcmp(argv[i], "--bad-port") == 0 && i + 1 < argc) bad_port = atoi(argv[++i]);
        else if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc) ca_path = argv[++i];
    }

    if (https_port <= 0 || http_port <= 0 || bad_port <= 0) {
        printf("Usage: v90_web_probe.elf --port P --http-port HP --bad-port BP --ca PATH\n");
        return 1;
    }

    if (check_url_and_dns() != 0) return 1;
    if (check_http_redirect(http_port) != 0) return 1;
    if (check_https_and_tls(https_port, bad_port, ca_path) != 0) return 1;

    printf("V90_WEB_PROBE_ALL_PASS\n");
    return 0;
}
