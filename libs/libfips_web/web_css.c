#include "web_css.h"
#include "fips_str.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

enum {
    CSS_SET_COLOR      = (1u << 0),
    CSS_SET_BG         = (1u << 1),
    CSS_SET_BORDER     = (1u << 2),
    CSS_SET_FONTSIZE   = (1u << 3),
    CSS_SET_MARGIN     = (1u << 4),
    CSS_SET_PADDING    = (1u << 5),
    CSS_SET_DISPLAY    = (1u << 6),
    CSS_SET_ALIGN      = (1u << 7),
    CSS_SET_BOLD       = (1u << 8),
    CSS_SET_UNDERLINE  = (1u << 9)
};

static const char *trim_span(const char *s, size_t *len) {
    while (*len > 0 && isspace((unsigned char)*s)) { s++; (*len)--; }
    while (*len > 0 && isspace((unsigned char)s[*len - 1])) { (*len)--; }
    return s;
}

static int parse_color(const char *v, size_t len, uint32_t *out) {
    v = trim_span(v, &len);
    if (len == 0) return -1;
    if (v[0] == '#') {
        if (len == 4) {
            uint32_t x = 0;
            if (fips_parse_hex_u32(v + 1, 3, &x) != 0) return -1;
            uint32_t r = ((x >> 8) & 0xFu) * 17u;
            uint32_t g = ((x >> 4) & 0xFu) * 17u;
            uint32_t b = (x & 0xFu) * 17u;
            *out = 0xFF000000u | (r << 16) | (g << 8) | b;
            return 0;
        }
        if (len == 7) {
            uint32_t x = 0;
            if (fips_parse_hex_u32(v + 1, 6, &x) != 0) return -1;
            *out = 0xFF000000u | x;
            return 0;
        }
        return -1;
    }
    struct { const char *name; uint32_t argb; } kColors[] = {
        {"black", 0xFF111827u}, {"white", 0xFFFFFFFFu}, {"red", 0xFFEF4444u},
        {"green", 0xFF22C55Eu}, {"blue", 0xFF3B82F6u}, {"yellow", 0xFFFACC15u},
        {"cyan", 0xFF06B6D4u}, {"magenta", 0xFFEC4899u}, {"gray", 0xFF6B7280u},
        {"grey", 0xFF6B7280u}, {"silver", 0xFFD1D5DBu}, {"navy", 0xFF1E3A8Au},
        {"orange", 0xFFF97316u}, {"purple", 0xFFA855F7u}, {"teal", 0xFF14B8A6u}
    };
    for (size_t i = 0; i < sizeof(kColors) / sizeof(kColors[0]); i++) {
        if (strlen(kColors[i].name) == len && strncasecmp(v, kColors[i].name, len) == 0) {
            *out = kColors[i].argb;
            return 0;
        }
    }
    return -1;
}

static int parse_px(const char *v, size_t len, int16_t *out) {
    v = trim_span(v, &len);
    if (len == 0) return -1;
    int em = len >= 2 && strncasecmp(v + len - 2, "em", 2) == 0;
    if (em || (len >= 2 && strncasecmp(v + len - 2, "px", 2) == 0)) len -= 2;
    int64_t val = 0;
    if (fips_parse_i64(v, len, &val) != 0) return -1;
    if (em) {
        if (val < -17) val = -17;
        if (val > 34) val = 34;
        val *= 12;
    }
    if (val < -200) val = -200;
    if (val > 400) val = 400;
    *out = (int16_t)val;
    return 0;
}

static int parse_box4(const char *v, size_t len, int16_t box[4]) {
    v = trim_span(v, &len);
    int16_t vals[4] = {0, 0, 0, 0};
    int cnt = 0;
    size_t i = 0;
    while (i < len) {
        while (i < len && isspace((unsigned char)v[i])) i++;
        size_t s = i;
        while (i < len && !isspace((unsigned char)v[i])) i++;
        if (i == s) break;
        if (cnt == 4 || parse_px(v + s, i - s, &vals[cnt]) != 0) return -1;
        cnt++;
    }
    if (cnt == 1) {
        box[0] = box[1] = box[2] = box[3] = vals[0];
    } else if (cnt == 2) {
        box[0] = box[2] = vals[0]; box[1] = box[3] = vals[1];
    } else if (cnt == 3) {
        box[0] = vals[0]; box[1] = box[3] = vals[1]; box[2] = vals[2];
    } else if (cnt == 4) {
        for (int k = 0; k < 4; k++) box[k] = vals[k];
    }
    return cnt == 0 ? -1 : 0;
}

static int value_is(const char *val, size_t len, const char *keyword) {
    return len == strlen(keyword) && strncasecmp(val, keyword, len) == 0;
}

static void apply_decl(const char *name, size_t nlen, const char *val, size_t vlen,
                       web_style_t *st, uint32_t *mask) {
    name = trim_span(name, &nlen);
    val = trim_span(val, &vlen);
    if (nlen == 0 || vlen == 0) return;

    if (nlen == 5 && strncasecmp(name, "color", 5) == 0) {
        if (parse_color(val, vlen, &st->color) == 0) *mask |= CSS_SET_COLOR;
    } else if ((nlen == 16 && strncasecmp(name, "background-color", 16) == 0) ||
               (nlen == 10 && strncasecmp(name, "background", 10) == 0)) {
        if (value_is(val, vlen, "none") || value_is(val, vlen, "transparent")) {
            st->has_bg = 0;
            *mask |= CSS_SET_BG;
        } else if (parse_color(val, vlen, &st->bg_color) == 0) {
            st->has_bg = 1;
            *mask |= CSS_SET_BG;
        }
    } else if (nlen == 9 && strncasecmp(name, "font-size", 9) == 0) {
        if (parse_px(val, vlen, &st->font_size) == 0) *mask |= CSS_SET_FONTSIZE;
    } else if (nlen == 6 && strncasecmp(name, "margin", 6) == 0) {
        if (parse_box4(val, vlen, st->margin) == 0) *mask |= CSS_SET_MARGIN;
    } else if (nlen == 10 && strncasecmp(name, "margin-top", 10) == 0) {
        if (parse_px(val, vlen, &st->margin[0]) == 0) *mask |= CSS_SET_MARGIN;
    } else if (nlen == 13 && strncasecmp(name, "margin-bottom", 13) == 0) {
        if (parse_px(val, vlen, &st->margin[2]) == 0) *mask |= CSS_SET_MARGIN;
    } else if (nlen == 11 && strncasecmp(name, "margin-left", 11) == 0) {
        if (parse_px(val, vlen, &st->margin[3]) == 0) *mask |= CSS_SET_MARGIN;
    } else if (nlen == 7 && strncasecmp(name, "padding", 7) == 0) {
        if (parse_box4(val, vlen, st->padding) == 0) *mask |= CSS_SET_PADDING;
    } else if (nlen == 11 && strncasecmp(name, "padding-top", 11) == 0) {
        if (parse_px(val, vlen, &st->padding[0]) == 0) *mask |= CSS_SET_PADDING;
    } else if (nlen == 14 && strncasecmp(name, "padding-bottom", 14) == 0) {
        if (parse_px(val, vlen, &st->padding[2]) == 0) *mask |= CSS_SET_PADDING;
    } else if (nlen == 12 && strncasecmp(name, "padding-left", 12) == 0) {
        if (parse_px(val, vlen, &st->padding[3]) == 0) *mask |= CSS_SET_PADDING;
    } else if (nlen == 6 && strncasecmp(name, "border", 6) == 0) {
        st->border_w = 1;
        st->border_color = 0xFF94A3B8u;
        const char *sp = NULL;
        for (size_t k = vlen; k > 0; k--) {
            if (val[k - 1] == ' ') { sp = val + (k - 1); break; }
        }
        if (sp && parse_color(sp + 1, (size_t)((val + vlen) - (sp + 1)), &st->border_color) != 0) {
            /* keep default border color */
        }
        if (value_is(val, vlen, "none") || val[0] == '0') st->border_w = 0;
        *mask |= CSS_SET_BORDER;
    } else if (nlen == 7 && strncasecmp(name, "display", 7) == 0) {
        if (value_is(val, vlen, "block")) st->display = WEB_DISP_BLOCK;
        else if (value_is(val, vlen, "inline")) st->display = WEB_DISP_INLINE;
        else if (value_is(val, vlen, "none")) st->display = WEB_DISP_NONE;
        else return;
        *mask |= CSS_SET_DISPLAY;
    } else if (nlen == 10 && strncasecmp(name, "text-align", 10) == 0) {
        if (value_is(val, vlen, "center")) st->text_align = WEB_ALIGN_CENTER;
        else if (value_is(val, vlen, "right")) st->text_align = WEB_ALIGN_RIGHT;
        else if (value_is(val, vlen, "left")) st->text_align = WEB_ALIGN_LEFT;
        else return;
        *mask |= CSS_SET_ALIGN;
    } else if (nlen == 11 && strncasecmp(name, "font-weight", 11) == 0) {
        st->bold = (value_is(val, vlen, "bold") || (vlen == 3 && val[0] >= '6')) ? 1 : 0;
        *mask |= CSS_SET_BOLD;
    } else if (nlen == 15 && strncasecmp(name, "text-decoration", 15) == 0) {
        st->underline = (value_is(val, vlen, "underline")) ? 1 : 0;
        *mask |= CSS_SET_UNDERLINE;
    }
}

static void parse_decls(const char *s, size_t len, web_style_t *st, uint32_t *mask) {
    const char *p = s;
    const char *end = s + len;
    while (p < end) {
        const char *semi = memchr(p, ';', (size_t)(end - p));
        const char *dend = semi ? semi : end;
        const char *colon = memchr(p, ':', (size_t)(dend - p));
        if (colon) {
            apply_decl(p, (size_t)(colon - p), colon + 1, (size_t)(dend - (colon + 1)), st, mask);
        }
        p = semi ? (semi + 1) : end;
    }
}

void web_css_parse_inline(const char *style_str, web_style_t *st) {
    if (!style_str || !st) return;
    uint32_t mask = 0;
    parse_decls(style_str, strlen(style_str), st, &mask);
}

int web_css_parse_sheet(const char *css, size_t len, web_sheet_t *sheet) {
    if (!sheet) return -1;
    memset(sheet, 0, sizeof(*sheet));
    if (!css || len == 0) return 0;

    const char *p = css;
    const char *end = css + len;
    while (p < end && sheet->rule_count < WEB_MAX_CSS_RULES) {
        while (p < end && isspace((unsigned char)*p)) p++;
        if (end - p >= 2 && p[0] == '/' && p[1] == '*') {
            p += 2;
            while (end - p >= 2 && (p[0] != '*' || p[1] != '/')) p++;
            if (end - p < 2) break;
            p += 2;
            continue;
        }
        const char *lb = memchr(p, '{', (size_t)(end - p));
        if (!lb) break;
        const char *rb = memchr(lb + 1, '}', (size_t)(end - (lb + 1)));
        if (!rb) break;

        web_style_t rule_st = {0};
        uint32_t mask = 0;
        parse_decls(lb + 1, (size_t)(rb - (lb + 1)), &rule_st, &mask);

        const char *sp = mask ? p : lb;
        while (sp < lb && sheet->rule_count < WEB_MAX_CSS_RULES) {
            const char *comma = memchr(sp, ',', (size_t)(lb - sp));
            const char *send = comma ? comma : lb;
            size_t slen = (size_t)(send - sp);
            const char *s = trim_span(sp, &slen);
            if (slen > 0 && slen < sizeof(sheet->rules[0].selector)) {
                web_css_rule_t *r = &sheet->rules[sheet->rule_count++];
                memcpy(r->selector, s, slen);
                r->selector[slen] = '\0';
                r->style = rule_st;
                r->set_mask = mask;
            }
            sp = comma ? (comma + 1) : lb;
        }
        p = rb + 1;
    }
    return 0;
}

static int selector_matches(const char *sel, const web_doc_t *doc, const web_node_t *n) {
    if (sel[0] == '#') {
        const char *id = web_doc_attr(doc, n->attr_id);
        return id[0] && strcmp(id, sel + 1) == 0;
    }
    if (sel[0] == '.') {
        const char *cls = web_doc_attr(doc, n->attr_class);
        if (!cls[0]) return 0;
        size_t slen = strlen(sel + 1);
        const char *p = cls;
        while (*p) {
            while (*p == ' ') p++;
            const char *e = p;
            while (*e && *e != ' ') e++;
            if ((size_t)(e - p) == slen && strncmp(p, sel + 1, slen) == 0) return 1;
            p = e;
        }
        return 0;
    }
    const char *tname = web_html_tag_name(n->tag);
    return tname[0] && strcasecmp(sel, tname) == 0;
}

static void apply_rule(const web_css_rule_t *r, web_style_t *st) {
    uint32_t m = r->set_mask;
    if (m & CSS_SET_COLOR) st->color = r->style.color;
    if (m & CSS_SET_BG) { st->has_bg = r->style.has_bg; st->bg_color = r->style.bg_color; }
    if (m & CSS_SET_BORDER) { st->border_w = r->style.border_w; st->border_color = r->style.border_color; }
    if (m & CSS_SET_FONTSIZE) st->font_size = r->style.font_size;
    if (m & CSS_SET_MARGIN) memcpy(st->margin, r->style.margin, sizeof(st->margin));
    if (m & CSS_SET_PADDING) memcpy(st->padding, r->style.padding, sizeof(st->padding));
    if (m & CSS_SET_DISPLAY) st->display = r->style.display;
    if (m & CSS_SET_ALIGN) st->text_align = r->style.text_align;
    if (m & CSS_SET_BOLD) st->bold = r->style.bold;
    if (m & CSS_SET_UNDERLINE) st->underline = r->style.underline;
}

void web_css_compute_style(const web_doc_t *doc, const web_sheet_t *sheet,
                           int node_idx, const web_style_t *parent_st, web_style_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->color = parent_st ? parent_st->color : 0xFF1E293Bu;
    out->font_size = parent_st ? parent_st->font_size : 12;
    out->text_align = parent_st ? parent_st->text_align : WEB_ALIGN_LEFT;
    out->bold = parent_st ? parent_st->bold : 0;
    out->italic = parent_st ? parent_st->italic : 0;
    out->underline = parent_st ? parent_st->underline : 0;

    if (!doc || node_idx < 0 || node_idx >= doc->node_count) return;
    const web_node_t *n = &doc->nodes[node_idx];

    switch (n->tag) {
    case WEB_TAG_BODY: out->display = WEB_DISP_BLOCK; out->padding[0] = out->padding[2] = 8; out->padding[1] = out->padding[3] = 12; break;
    case WEB_TAG_H1: out->display = WEB_DISP_BLOCK; out->font_size = 20; out->bold = 1; out->margin[0] = 6; out->margin[2] = 6; break;
    case WEB_TAG_H2: out->display = WEB_DISP_BLOCK; out->font_size = 17; out->bold = 1; out->margin[0] = 5; out->margin[2] = 5; break;
    case WEB_TAG_H3: out->display = WEB_DISP_BLOCK; out->font_size = 15; out->bold = 1; out->margin[0] = 4; out->margin[2] = 4; break;
    case WEB_TAG_H4: case WEB_TAG_H5: case WEB_TAG_H6:
        out->display = WEB_DISP_BLOCK; out->font_size = 13; out->bold = 1; out->margin[0] = 3; out->margin[2] = 3; break;
    case WEB_TAG_P: case WEB_TAG_DIV: case WEB_TAG_UL: case WEB_TAG_OL:
    case WEB_TAG_FORM: case WEB_TAG_TABLE:
        out->display = WEB_DISP_BLOCK; out->margin[0] = 3; out->margin[2] = 4; break;
    case WEB_TAG_LI:
        out->display = WEB_DISP_BLOCK; out->margin[3] = 16; out->margin[2] = 2; break;
    case WEB_TAG_BLOCKQUOTE:
        out->display = WEB_DISP_BLOCK; out->margin[3] = 14; out->padding[3] = 8; out->border_w = 1; out->border_color = 0xFF64748Bu; break;
    case WEB_TAG_PRE:
        out->display = WEB_DISP_BLOCK; out->has_bg = 1; out->bg_color = 0xFFE2E8F0u; out->padding[0] = out->padding[1] = out->padding[2] = out->padding[3] = 6; break;
    case WEB_TAG_TR: out->display = WEB_DISP_BLOCK; break;
    case WEB_TAG_HEAD: case WEB_TAG_TITLE: case WEB_TAG_STYLE: out->display = WEB_DISP_NONE; break;
    case WEB_TAG_A: out->display = WEB_DISP_INLINE; out->color = 0xFF2563EBu; out->underline = 1; break;
    case WEB_TAG_B: case WEB_TAG_STRONG: out->display = WEB_DISP_INLINE; out->bold = 1; break;
    case WEB_TAG_I: case WEB_TAG_EM: out->display = WEB_DISP_INLINE; out->italic = 1; break;
    default: out->display = WEB_DISP_INLINE; break;
    }

    if (sheet) {
        for (int i = 0; i < sheet->rule_count; i++) {
            if (selector_matches(sheet->rules[i].selector, doc, n)) {
                apply_rule(&sheet->rules[i], out);
            }
        }
    }
    if (n->attr_style >= 0) {
        web_css_parse_inline(web_doc_attr(doc, n->attr_style), out);
    }
}
