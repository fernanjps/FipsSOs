#include "web_html.h"
#include "fips_str.h"

#include <ctype.h>
#include <string.h>
#include <strings.h>

typedef struct {
    const char *name;
    web_tag_t tag;
    int is_void;
} tag_map_t;

static const tag_map_t kTags[] = {
    {"html", WEB_TAG_HTML, 0}, {"head", WEB_TAG_HEAD, 0}, {"title", WEB_TAG_TITLE, 0},
    {"style", WEB_TAG_STYLE, 0}, {"body", WEB_TAG_BODY, 0}, {"h1", WEB_TAG_H1, 0},
    {"h2", WEB_TAG_H2, 0}, {"h3", WEB_TAG_H3, 0}, {"h4", WEB_TAG_H4, 0},
    {"h5", WEB_TAG_H5, 0}, {"h6", WEB_TAG_H6, 0}, {"p", WEB_TAG_P, 0},
    {"br", WEB_TAG_BR, 1}, {"hr", WEB_TAG_HR, 1}, {"div", WEB_TAG_DIV, 0},
    {"span", WEB_TAG_SPAN, 0}, {"a", WEB_TAG_A, 0}, {"img", WEB_TAG_IMG, 1},
    {"ul", WEB_TAG_UL, 0}, {"ol", WEB_TAG_OL, 0}, {"li", WEB_TAG_LI, 0},
    {"pre", WEB_TAG_PRE, 0}, {"code", WEB_TAG_CODE, 0}, {"b", WEB_TAG_B, 0},
    {"strong", WEB_TAG_STRONG, 0}, {"i", WEB_TAG_I, 0}, {"em", WEB_TAG_EM, 0},
    {"blockquote", WEB_TAG_BLOCKQUOTE, 0}, {"table", WEB_TAG_TABLE, 0},
    {"tr", WEB_TAG_TR, 0}, {"td", WEB_TAG_TD, 0}, {"th", WEB_TAG_TH, 0},
    {"form", WEB_TAG_FORM, 0}, {"input", WEB_TAG_INPUT, 1}, {"button", WEB_TAG_BUTTON, 0}
};

static web_tag_t lookup_tag(const char *name, int *is_void) {
    *is_void = 0;
    for (size_t i = 0; i < sizeof(kTags) / sizeof(kTags[0]); i++) {
        if (strcasecmp(name, kTags[i].name) == 0) {
            *is_void = kTags[i].is_void;
            return kTags[i].tag;
        }
    }
    return WEB_TAG_UNKNOWN;
}

const char *web_html_tag_name(web_tag_t tag) {
    for (size_t i = 0; i < sizeof(kTags) / sizeof(kTags[0]); i++) {
        if (kTags[i].tag == tag) return kTags[i].name;
    }
    return "";
}

const char *web_doc_text(const web_doc_t *doc, int32_t off) {
    if (!doc || off < 0 || (size_t)off >= doc->text_len) return "";
    return doc->text_pool + off;
}

const char *web_doc_attr(const web_doc_t *doc, int32_t off) {
    if (!doc || off < 0 || (size_t)off >= doc->attr_len) return "";
    return doc->attr_pool + off;
}

static size_t decode_entities(const char *src, size_t len, char *dst, size_t cap) {
    size_t i = 0, o = 0;
    while (i < len && o + 1 < cap) {
        if (src[i] == '&') {
            if (i + 5 <= len && strncmp(src + i, "&amp;", 5) == 0) { dst[o++] = '&'; i += 5; continue; }
            if (i + 4 <= len && strncmp(src + i, "&lt;", 4) == 0) { dst[o++] = '<'; i += 4; continue; }
            if (i + 4 <= len && strncmp(src + i, "&gt;", 4) == 0) { dst[o++] = '>'; i += 4; continue; }
            if (i + 6 <= len && strncmp(src + i, "&quot;", 6) == 0) { dst[o++] = '"'; i += 6; continue; }
            if (i + 5 <= len && strncmp(src + i, "&#39;", 5) == 0) { dst[o++] = '\''; i += 5; continue; }
            if (i + 6 <= len && strncmp(src + i, "&apos;", 6) == 0) { dst[o++] = '\''; i += 6; continue; }
            if (i + 6 <= len && strncmp(src + i, "&nbsp;", 6) == 0) { dst[o++] = ' '; i += 6; continue; }
            if (i + 3 < len && src[i + 1] == '#') {
                size_t j = i + 2;
                unsigned val = 0;
                while (j < len && j < i + 7 && isdigit((unsigned char)src[j])) {
                    val = val * 10u + (unsigned)(src[j] - '0');
                    j++;
                }
                if (j < len && src[j] == ';' && val >= 32u && val < 127u) {
                    dst[o++] = (char)val;
                    i = j + 1;
                    continue;
                }
            }
        }
        dst[o++] = src[i++];
    }
    dst[o] = '\0';
    return o;
}

static int32_t alloc_pool_decoded(char *pool, size_t *pool_len, size_t pool_cap,
                                  const char *src, size_t len) {
    if (*pool_len + 1 >= pool_cap) return -1;
    size_t avail = pool_cap - *pool_len;
    size_t written = decode_entities(src, len, pool + *pool_len, avail);
    int32_t off = (int32_t)*pool_len;
    *pool_len += written + 1;
    return off;
}

static int16_t add_node(web_doc_t *doc, web_tag_t tag, int16_t parent) {
    if (doc->node_count >= WEB_MAX_NODES) return -1;
    int16_t idx = (int16_t)doc->node_count++;
    web_node_t *n = &doc->nodes[idx];
    n->tag = tag;
    n->parent = parent;
    n->first_child = -1;
    n->last_child = -1;
    n->next_sibling = -1;
    n->text_off = -1;
    n->attr_id = -1; n->attr_class = -1; n->attr_style = -1;
    n->attr_href = -1; n->attr_src = -1; n->attr_alt = -1;
    n->attr_action = -1; n->attr_method = -1; n->attr_type = -1;
    n->attr_name = -1; n->attr_value = -1; n->attr_placeholder = -1;
    if (parent >= 0) {
        web_node_t *p = &doc->nodes[parent];
        if (p->first_child < 0) {
            p->first_child = idx;
            p->last_child = idx;
        } else {
            doc->nodes[p->last_child].next_sibling = idx;
            p->last_child = idx;
        }
    }
    return idx;
}

static void store_attr(web_doc_t *doc, web_node_t *n, const char *name, const char *val, size_t vlen) {
    int32_t *slot = NULL;
    if (strcasecmp(name, "id") == 0) slot = &n->attr_id;
    else if (strcasecmp(name, "class") == 0) slot = &n->attr_class;
    else if (strcasecmp(name, "style") == 0) slot = &n->attr_style;
    else if (strcasecmp(name, "href") == 0) slot = &n->attr_href;
    else if (strcasecmp(name, "src") == 0) slot = &n->attr_src;
    else if (strcasecmp(name, "alt") == 0) slot = &n->attr_alt;
    else if (strcasecmp(name, "action") == 0) slot = &n->attr_action;
    else if (strcasecmp(name, "method") == 0) slot = &n->attr_method;
    else if (strcasecmp(name, "type") == 0) slot = &n->attr_type;
    else if (strcasecmp(name, "name") == 0) slot = &n->attr_name;
    else if (strcasecmp(name, "value") == 0) slot = &n->attr_value;
    else if (strcasecmp(name, "placeholder") == 0) slot = &n->attr_placeholder;
    if (slot) {
        *slot = alloc_pool_decoded(doc->attr_pool, &doc->attr_len, WEB_ATTR_POOL, val, vlen);
    }
}

static void parse_attrs(web_doc_t *doc, web_node_t *n, const char *p, const char *end) {
    while (p < end) {
        while (p < end && isspace((unsigned char)*p)) p++;
        if (p >= end || *p == '/') break;
        const char *ns = p;
        while (p < end && !isspace((unsigned char)*p) && *p != '=' && *p != '/') p++;
        size_t nlen = (size_t)(p - ns);
        char aname[32];
        if (nlen == 0 || nlen >= sizeof(aname)) {
            while (p < end && !isspace((unsigned char)*p)) p++;
            continue;
        }
        memcpy(aname, ns, nlen);
        aname[nlen] = '\0';

        while (p < end && isspace((unsigned char)*p)) p++;
        const char *vs = "";
        size_t vlen = 0;
        if (p < end && *p == '=') {
            p++;
            while (p < end && isspace((unsigned char)*p)) p++;
            if (p < end && (*p == '"' || *p == '\'')) {
                char q = *p++;
                vs = p;
                while (p < end && *p != q) p++;
                vlen = (size_t)(p - vs);
                if (p < end && *p == q) p++;
            } else {
                vs = p;
                while (p < end && !isspace((unsigned char)*p) && *p != '>') p++;
                vlen = (size_t)(p - vs);
            }
        }
        store_attr(doc, n, aname, vs, vlen);
    }
}

static const char *find_ci_substr(const char *hay, const char *end, const char *needle) {
    size_t nlen = strlen(needle);
    for (const char *p = hay; (size_t)(end - p) >= nlen; p++) {
        if (strncasecmp(p, needle, nlen) == 0) return p;
    }
    return NULL;
}

int web_html_parse(const char *html, size_t len, web_doc_t *doc) {
    if (!html || !doc) return -1;
    memset(doc, 0, sizeof(*doc));
    int16_t cur = add_node(doc, WEB_TAG_ROOT, -1);

    const char *p = html;
    const char *end = html + len;
    while (p < end) {
        if (doc->node_count >= WEB_MAX_NODES) break;
        if (*p == '<') {
            if ((size_t)(end - p) >= 4 && strncmp(p, "<!--", 4) == 0) {
                const char *ce = find_ci_substr(p + 4, end, "-->");
                p = ce ? (ce + 3) : end;
                continue;
            }
            if ((size_t)(end - p) >= 2 && p[1] == '!') {
                const char *gt = memchr(p, '>', (size_t)(end - p));
                p = gt ? (gt + 1) : end;
                continue;
            }
            const char *gt = p + 1;
            char quote = '\0';
            while (gt < end) {
                if (quote) {
                    if (*gt == quote) quote = '\0';
                } else if (*gt == '"' || *gt == '\'') {
                    quote = *gt;
                } else if (*gt == '>') {
                    break;
                }
                gt++;
            }
            if (gt == end) break;

            const char *in = p + 1;
            int is_close = 0;
            if (in < gt && *in == '/') { is_close = 1; in++; }
            while (in < gt && isspace((unsigned char)*in)) in++;
            const char *ts = in;
            while (in < gt && !isspace((unsigned char)*in) && *in != '/') in++;
            char tname[24];
            size_t tlen = (size_t)(in - ts);
            if (tlen >= sizeof(tname)) tlen = sizeof(tname) - 1;
            memcpy(tname, ts, tlen);
            tname[tlen] = '\0';

            if (is_close) {
                int dummy = 0;
                web_tag_t ctag = lookup_tag(tname, &dummy);
                if (ctag != WEB_TAG_UNKNOWN) {
                    int16_t walk = cur;
                    while (walk > 0) {
                        if (doc->nodes[walk].tag == ctag) {
                            cur = doc->nodes[walk].parent;
                            break;
                        }
                        walk = doc->nodes[walk].parent;
                    }
                }
                p = gt + 1;
                continue;
            }

            if (strcasecmp(tname, "script") == 0) {
                const char *se = find_ci_substr(gt + 1, end, "</script>");
                p = se ? (se + 9) : end;
                continue;
            }
            if (strcasecmp(tname, "style") == 0) {
                const char *se = find_ci_substr(gt + 1, end, "</style>");
                const char *body_end = se ? se : end;
                size_t slen = (size_t)(body_end - (gt + 1));
                if (slen > 0 && doc->style_len + 1 < WEB_STYLE_POOL) {
                    size_t copy = slen < (WEB_STYLE_POOL - doc->style_len - 2) ? slen : (WEB_STYLE_POOL - doc->style_len - 2);
                    memcpy(doc->style_pool + doc->style_len, gt + 1, copy);
                    doc->style_len += copy;
                    doc->style_pool[doc->style_len++] = '\n';
                    doc->style_pool[doc->style_len] = '\0';
                }
                p = se ? (se + 8) : end;
                continue;
            }

            int is_void = 0;
            web_tag_t tag = lookup_tag(tname, &is_void);
            int self_close = (gt > ts && gt[-1] == '/');
            int16_t nid = add_node(doc, tag, cur);
            if (nid >= 0) {
                parse_attrs(doc, &doc->nodes[nid], in, gt);
                if (!is_void && !self_close) cur = nid;
            }
            p = gt + 1;
        } else {
            const char *lt = memchr(p, '<', (size_t)(end - p));
            const char *tend = lt ? lt : end;
            size_t tlen = (size_t)(tend - p);
            if (tlen > 0) {
                if (cur > 0 && doc->nodes[cur].tag == WEB_TAG_TITLE && doc->title[0] == '\0') {
                    decode_entities(p, tlen, doc->title, sizeof(doc->title));
                } else {
                    int32_t toff = alloc_pool_decoded(doc->text_pool, &doc->text_len, WEB_TEXT_POOL, p, tlen);
                    if (toff >= 0) {
                        int16_t tn = add_node(doc, WEB_TAG_TEXT, cur);
                        if (tn >= 0) doc->nodes[tn].text_off = toff;
                    }
                }
            }
            p = tend;
        }
    }
    return 0;
}
