#include "fips_dns.h"
#include "fips_http.h"
#include "fips_sys.h"
#include "tls13_client.h"
#include "web_css.h"
#include "web_html.h"
#include "web_layout.h"
#include "web_url.h"

#include <arpa/inet.h>
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

static unsigned dns_jumps;
static size_t dns_cut = SIZE_MAX;
static int dns_wrong_id, dns_wrong_source, dns_truncated, dns_bad_count, dns_cycle, dns_pending;
static int dns_wrong_question;
static uint8_t dns_packet[512];
static size_t dns_len;
static struct sockaddr_in dns_server;
static int fail_calloc;

void *__real_calloc(size_t count, size_t len);
void *__wrap_calloc(size_t count, size_t len) {
    if (fail_calloc) {
        fail_calloc = 0;
        errno = ENOMEM;
        return NULL;
    }
    return __real_calloc(count, len);
}

int __real_fips_read_file(const char *path, uint8_t *buf, size_t cap, size_t *len);
int __wrap_fips_read_file(const char *path, uint8_t *buf, size_t cap, size_t *len) {
    static const char conf[] = "nameserver 127.0.0.1\n";
    if (strcmp(path, "/etc/resolv.conf") != 0) return __real_fips_read_file(path, buf, cap, len);
    assert(cap >= sizeof(conf) - 1);
    memcpy(buf, conf, sizeof(conf) - 1);
    *len = sizeof(conf) - 1;
    return 0;
}

static void dns_pointer(size_t *off, size_t target) {
    assert(*off + 2 <= sizeof(dns_packet) && target < 16384);
    dns_packet[(*off)++] = (uint8_t)(0xc0 | (target >> 8));
    dns_packet[(*off)++] = (uint8_t)target;
}

ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
                      const struct sockaddr *addr, socklen_t addrlen) {
    (void)fd;
    (void)flags;
    assert(len >= 17 && len < 320 && addrlen == sizeof(dns_server));
    memcpy(&dns_server, addr, sizeof(dns_server));
    memcpy(dns_packet, buf, len);
    if (dns_wrong_question) dns_packet[13] = 'z';
    dns_packet[1] ^= (uint8_t)dns_wrong_id;
    dns_packet[2] = dns_truncated ? 0x83 : 0x81;
    dns_packet[3] = 0x80;
    dns_packet[7] = (uint8_t)(1 + (dns_jumps > 1) + dns_bad_count);

    size_t off = len, target = 12;
    if (dns_jumps > 1) {
        static const uint8_t rr[] = {0, 16, 0, 1, 0, 0, 0, 0, 0, 0};
        dns_pointer(&off, 12);
        memcpy(dns_packet + off, rr, sizeof(rr));
        dns_packet[off + 9] = (uint8_t)((dns_jumps - 1) * 2);
        off += sizeof(rr);
        for (unsigned j = 1; j < dns_jumps; j++) {
            size_t here = off;
            dns_pointer(&off, target);
            target = here;
        }
    }
    dns_pointer(&off, dns_cycle ? off : target);
    static const uint8_t answer[] = {0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 192, 0, 2, 1};
    memcpy(dns_packet + off, answer, sizeof(answer));
    dns_len = off + sizeof(answer);
    dns_pending = 1;
    return (ssize_t)len;
}

ssize_t __wrap_recvfrom(int fd, void *buf, size_t len, int flags,
                        struct sockaddr *addr, socklen_t *addrlen) {
    (void)fd;
    (void)flags;
    if (!dns_pending) {
        errno = EAGAIN;
        return -1;
    }
    dns_pending = 0;
    assert(*addrlen >= sizeof(dns_server));
    struct sockaddr_in from = dns_server;
    if (dns_wrong_source) from.sin_port = htons(5353);
    memcpy(addr, &from, sizeof(from));
    *addrlen = sizeof(from);
    size_t count = dns_cut < dns_len ? dns_cut : dns_len;
    assert(count <= len);
    memcpy(buf, dns_packet, count);
    return (ssize_t)count;
}

ssize_t __wrap___recvfrom_chk(int fd, void *buf, size_t len, size_t buf_size, int flags,
                              struct sockaddr *addr, socklen_t *addrlen) {
    assert(len <= buf_size);
    return __wrap_recvfrom(fd, buf, len, flags, addr, addrlen);
}

static unsigned descriptor_count(void) {
    DIR *dir = opendir("/proc/self/fd");
    assert(dir);
    unsigned count = 0;
    while (readdir(dir)) count++;
    assert(closedir(dir) == 0);
    return count;
}

static void expect_dns(int success) {
    char ip[16] = "unchanged";
    assert((fips_dns_resolve("fixture.test", ip, sizeof(ip), 1) == 0) == success);
    assert(strcmp(ip, success ? "192.0.2.1" : "unchanged") == 0);
}

static void test_dns(void) {
    char ip[16];
    unsigned initial = descriptor_count();
    assert(fips_dns_resolve("255.255.255.255", ip, sizeof(ip), 0) == 0);
    assert(strcmp(ip, "255.255.255.255") == 0);
    assert(fips_dns_resolve("LOCALHOST", ip, sizeof(ip), 0) == 0);
    assert(strcmp(ip, "127.0.0.1") == 0);
    assert(fips_dns_resolve("127.0.0.1", ip, sizeof(ip) - 1, 0) < 0);

    dns_jumps = 16;
    expect_dns(1);
    dns_jumps = 17;
    expect_dns(0);
    dns_jumps = 1;
    dns_cycle = 1;
    expect_dns(0);
    dns_cycle = 0;
    dns_wrong_id = 1;
    expect_dns(0);
    dns_wrong_id = 0;
    dns_wrong_question = 1;
    expect_dns(0);
    dns_wrong_question = 0;
    dns_wrong_source = 1;
    expect_dns(0);
    dns_wrong_source = 0;
    dns_truncated = 1;
    expect_dns(0);
    dns_truncated = 0;
    dns_bad_count = 1;
    expect_dns(0);
    dns_bad_count = 0;
    expect_dns(1);
    for (dns_cut = 0; dns_cut < dns_len; dns_cut++) expect_dns(0);
    dns_cut = SIZE_MAX;
    assert(descriptor_count() == initial);
    puts("[PASS] DNS literals, compression, truncated replies, transaction ID, source and socket cleanup");
}

static void test_urls(void) {
    web_url_t base;
    char out[512];
    assert(web_url_parse("https://localhost:65535/a/b/c?old=1#old", &base) == 0);
    assert(base.port == UINT16_MAX);
    static const struct { const char *relative, *absolute; } cases[] = {
        {".././d?x=/../#section", "https://localhost:65535/a/d?x=/../#section"},
        {"#next?inside", "https://localhost:65535/a/b/c?old=1#next?inside"},
        {"new#frag?q", "https://localhost:65535/a/b/new#frag?q"},
        {"?new=2#frag", "https://localhost:65535/a/b/c?new=2#frag"},
        {"?", "https://localhost:65535/a/b/c"},
        {"./", "https://localhost:65535/a/b/"},
        {"../../../../x", "https://localhost:65535/x"},
        {"//other:80/x/../a//b", "https://other:80/a//b"},
        {"http://other:80/a/..", "http://other/"},
        {"", "https://localhost:65535/a/b/c?old=1#old"}
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        assert(web_url_resolve(&base, cases[i].relative, out, sizeof(out)) == 0);
        assert(strcmp(out, cases[i].absolute) == 0);
    }
    char long_name[140];
    memset(long_name, 'x', sizeof(long_name) - 1);
    long_name[sizeof(long_name) - 1] = '\0';
    assert(web_url_resolve(&base, long_name, out, sizeof(out)) == 0);
    assert(strcmp(strrchr(out, '/') + 1, long_name) == 0);
    static const char *bad[] = {"http://host:0", "http://host:65536", "http://host:-1",
                                "http://host:", "http://host:18446744073709551616", "ftp://host/"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        web_url_t parsed;
        assert(web_url_parse(bad[i], &parsed) < 0);
        assert(web_url_resolve(&base, bad[i], out, sizeof(out)) < 0);
    }
    assert(web_url_resolve(&base, "http://other/", out, 5) < 0);
    memset(out, 'x', sizeof(out));
    assert(web_url_encode("/", out, 0) == 0 && out[0] == 'x');
    assert(web_url_encode("/", out, 1) == 0 && out[0] == '\0' && out[1] == 'x');
    assert(web_url_encode("a/", out, 4) == 1 && strcmp(out, "a") == 0);
    assert(web_url_encode("a/", out, 5) == 4 && strcmp(out, "a%2F") == 0 && out[5] == 'x');
    assert(web_url_encode(" ~\xc3\xa9", out, 9) == 8 && strcmp(out, "+~%C3%A9") == 0);
    puts("[PASS] URL normalization, query and fragment, ports and encoding boundaries");
}

static void test_web(void) {
    web_doc_t *doc = malloc(sizeof(*doc));
    web_layout_t *layout = malloc(sizeof(*layout));
    web_sheet_t *sheet = malloc(sizeof(*sheet));
    char *input = malloc(WEB_STYLE_POOL + WEB_MAX_NODES * 6);
    assert(doc && layout && sheet && input);

    const char unclosed[] = {'<', '!', '-', '-', 'x'};
    assert(web_html_parse(unclosed, sizeof(unclosed), doc) == 0 && doc->node_count == 1);
    const char script[] = {'<', 's', 'c', 'r', 'i', 'p', 't', '>', '<'};
    assert(web_html_parse(script, sizeof(script), doc) == 0 && doc->node_count == 1);
    const char css_comment[] = {'/', '*', 'x'};
    assert(web_css_parse_sheet(css_comment, sizeof(css_comment), sheet) == 0 && sheet->rule_count == 0);
    const char html[] = "<title>A &amp; B</title><body><a href=\"/?a=1&amp;b=2\" title='>'>"
        "&lt;&gt;&quot;&apos;&#39;&#65;&nbsp;&broken;<div><span>open";
    assert(web_html_parse(html, sizeof(html) - 1, doc) == 0);
    assert(strcmp(doc->title, "A & B") == 0);
    int link = doc->nodes[doc->nodes[0].last_child].first_child;
    assert(strcmp(web_doc_attr(doc, doc->nodes[link].attr_href), "/?a=1&b=2") == 0);
    assert(strcmp(web_doc_text(doc, doc->nodes[doc->nodes[link].first_child].text_off),
                  "<>\"''A &broken;") == 0);

    memcpy(input, "<style>", 7);
    memset(input + 7, 'x', WEB_STYLE_POOL);
    assert(web_html_parse(input, WEB_STYLE_POOL + 7, doc) == 0);
    assert(doc->style_len == WEB_STYLE_POOL - 1 && doc->style_pool[doc->style_len] == '\0');

    const char scratch[] = "body{} p{color:;background:#ff} h1{color:#abc;} a{color:#123456";
    assert(web_css_parse_sheet(scratch, sizeof(scratch) - 1, sheet) == 0 && sheet->rule_count == 1);
    assert(sheet->rules[0].style.color == 0xffaabbcc);
    web_style_t style = {.color = 0xff123456, .has_bg = 1, .display = WEB_DISP_BLOCK, .padding = {4,4,4,4}};
    web_css_parse_inline("color:#;background:n;display:in; padding:3px bogus; font-size:9223372036854775807em", &style);
    assert(style.color == 0xff123456 && style.has_bg && style.display == WEB_DISP_BLOCK);
    assert(style.padding[0] == 4 && style.font_size == 400);

    for (size_t i = 0; i < WEB_MAX_NODES + 1U; i++) memcpy(input + i * 5, "<div>", 5);
    assert(web_html_parse(input, (WEB_MAX_NODES + 1U) * 5, doc) == 0);
    assert(doc->node_count == WEB_MAX_NODES && doc->nodes[WEB_MAX_NODES - 1].parent == WEB_MAX_NODES - 2);
    assert(web_layout_build(doc, NULL, 32, layout) == 0 && layout->content_height > 0);

    for (size_t i = 0; i < WEB_MAX_NODES + 1U; i++) memcpy(input + i * 5, "a<hr>", 5);
    assert(web_html_parse(input, (WEB_MAX_NODES + 1U) * 5, doc) == 0 && doc->node_count == WEB_MAX_NODES);
    memset(input, 'a', 512);
    assert(web_html_parse(input, 512, doc) == 0);
    assert(web_layout_build(doc, NULL, 5000, layout) == 0);
    size_t rendered = 0;
    for (int i = 0; i < layout->box_count; i++) {
        rendered += strlen(web_layout_text(layout, layout->boxes[i].text_off));
    }
    assert(rendered == 512);

    memset(input, 'b', WEB_MAX_BOXES + 50);
    assert(web_html_parse(input, WEB_MAX_BOXES + 50, doc) == 0);
    assert(web_layout_build(doc, NULL, 1, layout) == 0 && layout->box_count == WEB_MAX_BOXES);
    static const char controls[] = "<body><img src='x'><input><button>Presentar</button><hr><p>muy largo</p>";
    assert(web_html_parse(controls, sizeof(controls) - 1, doc) == 0);
    for (int width = 1; width <= 32; width++) {
        assert(web_layout_build(doc, NULL, width, layout) == 0 && layout->box_count > 5);
        for (int i = 0; i < layout->box_count; i++) {
            const web_box_t *b = &layout->boxes[i];
            assert(b->x >= 0 && b->w > 0 && b->x + b->w <= width);
        }
    }
    assert(web_layout_build(doc, NULL, 0, layout) < 0);
    free(input);
    free(sheet);
    free(layout);
    free(doc);
    puts("[PASS] HTML and CSS bounded spans, entities, depth, 1024 nodes/boxes and 1–32 px layout");
}

static int run_http(const char *base, const char *path, const char *ca, int hops,
                    fips_http_resp_t *resp) {
    char url[256];
    int n = snprintf(url, sizeof(url), "%s%s", base, path);
    assert(n > 0 && (size_t)n < sizeof(url));
    fips_http_req_t request = {.url = url, .ca_path = ca, .max_redirects = hops, .timeout_ms = 1000};
    return fips_http_request(&request, resp);
}

static int reject_body(const uint8_t *bytes, size_t len, void *ctx) {
    (void)bytes;
    assert(len > 0);
    (*(int *)ctx)++;
    return -1;
}

static void test_http(const char *ca, const char *http, const char *https) {
    uint8_t body[32];
    fips_http_resp_t resp = {.body = body, .body_cap = sizeof(body)};
    unsigned initial = descriptor_count();

    assert(run_http(http, "/dir/start?old=1", ca, 0, &resp) == FIPS_HTTP_OK);
    assert(resp.redirects == 5 && resp.status_code == 200);
    assert(strcmp((char *)body, "redirects complete") == 0);
    assert(strstr(resp.final_url, "/end?done=1") && !strchr(resp.final_url, '#'));
    assert(run_http(http, "/unbounded/0", ca, 20, &resp) == FIPS_HTTP_ERR_PROTO && resp.redirects == 5);
    assert(run_http(http, "/dir/start", ca, 2, &resp) == FIPS_HTTP_ERR_PROTO && resp.redirects == 2);
    assert(run_http(http, "/dir/start", ca, -1, &resp) == FIPS_HTTP_ERR_PROTO && resp.redirects == 0);
    assert(run_http(http, "/loop/a", ca, 0, &resp) == FIPS_HTTP_ERR_PROTO && resp.redirects == 1);
    assert(run_http(http, "/fragment?x=1", ca, 0, &resp) == FIPS_HTTP_ERR_PROTO && resp.redirects == 0);

    assert(run_http(https, "/tls-good", ca, 0, &resp) == FIPS_HTTP_OK);
    assert(resp.redirects == 1 && resp.tls_err == 0);
    assert(run_http(https, "/tls-ca", ca, 0, &resp) == FIPS_HTTP_ERR_TLS_CERT);
    assert(resp.tls_err == FIPS_TLS_ERR_CERT || resp.tls_err == FIPS_TLS_ERR_VERIFY);
    assert(run_http(https, "/tls-san", ca, 0, &resp) == FIPS_HTTP_ERR_TLS_CERT);
    assert(resp.tls_err == FIPS_TLS_ERR_CERT || resp.tls_err == FIPS_TLS_ERR_VERIFY);
    assert(run_http(https, "/tls-downgrade", ca, 0, &resp) == FIPS_HTTP_ERR_PROTO);
    assert(run_http(http, "/short", ca, 0, &resp) == FIPS_HTTP_ERR_PROTO);
    assert(run_http(http, "/over", ca, 0, &resp) == FIPS_HTTP_ERR_OVERFLOW);
    char url[256];
    int n = snprintf(url, sizeof(url), "%s/end?done=1", http);
    assert(n > 0 && (size_t)n < sizeof(url));
    fips_http_req_t req = {.url = url, .timeout_ms = 1000};
    int calls = 0;
    assert(fips_http_stream(&req, reject_body, &calls, NULL, NULL) == FIPS_HTTP_ERR_PROTO && calls == 1);
    fail_calloc = 1;
    assert(fips_http_stream(&req, NULL, NULL, NULL, NULL) == FIPS_HTTP_ERR_TLS_IO && fail_calloc == 0);
    assert(run_http(http, "/stall", ca, 0, &resp) == FIPS_HTTP_ERR_PROTO);

    char external_url[256], external_type[64];
    int external_hops = -1;
    req.final_url_buf = external_url;
    req.final_url_cap = sizeof(external_url);
    req.content_type_buf = external_type;
    req.content_type_cap = sizeof(external_type);
    req.out_redirects = &external_hops;
    req.extra_headers = "Authorization: Bearer fixture\r\n";
    for (int cross_origin = 0; cross_origin <= 1; cross_origin++) {
        n = snprintf(url, sizeof(url), "%s/%s", http, cross_origin ? "auth-cross" : "auth-same");
        assert(n > 0 && (size_t)n < sizeof(url));
        assert(fips_http_request(&req, &resp) == FIPS_HTTP_OK);
        assert(resp.redirects == 1 && external_hops == resp.redirects);
        assert(strcmp(resp.final_url, external_url) == 0);
        assert(strcmp(resp.content_type, external_type) == 0 && strcmp(external_type, "text/plain") == 0);
        assert(strcmp((char *)body, cross_origin ? "no auth" : "auth") == 0);
    }
    assert(descriptor_count() == initial);
    puts("[PASS] HTTP redirects, TLS CA/SAN, receive timeout, metadata, header scope and descriptor cleanup");
}

int main(int argc, char **argv) {
    assert(argc == 4);
    test_dns();
    test_urls();
    test_web();
    test_http(argv[1], argv[2], argv[3]);
    puts("[PASS] FipSOs v9.0.1 web host ASan/UBSan");
    return 0;
}
