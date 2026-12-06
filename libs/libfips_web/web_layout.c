#include "web_layout.h"

#include <ctype.h>
#include <string.h>
#include <strings.h>

typedef struct {
    const web_doc_t *doc;
    const web_sheet_t *sheet;
    web_layout_t *out;
    int32_t cur_x;
    int32_t cur_y;
    int32_t line_h;
} layout_ctx_t;

const char *web_layout_text(const web_layout_t *layout, int32_t off) {
    if (!layout || off < 0 || (size_t)off >= layout->text_len) return "";
    return layout->text_pool + off;
}

static int32_t alloc_text(web_layout_t *out, const char *s, size_t len) {
    if (!s || len == 0 || out->text_len + len + 1 > WEB_LAYOUT_TEXT_POOL) return -1;
    int32_t off = (int32_t)out->text_len;
    memcpy(out->text_pool + off, s, len);
    out->text_pool[off + len] = '\0';
    out->text_len += len + 1;
    return off;
}

static web_box_t *push_box(layout_ctx_t *ctx, web_box_kind_t kind) {
    if (ctx->out->box_count >= WEB_MAX_BOXES) return NULL;
    web_box_t *b = &ctx->out->boxes[ctx->out->box_count++];
    memset(b, 0, sizeof(*b));
    b->kind = kind;
    b->node_idx = -1;
    b->href_node = -1;
    b->form_node = -1;
    b->text_off = -1;
    return b;
}

static int char_adv(uint8_t font_size) {
    if (font_size >= 19) return 10;
    if (font_size >= 15) return 8;
    return 7;
}

static int line_height_for(uint8_t font_size) {
    int lh = (int)font_size + 6;
    return lh < 18 ? 18 : lh;
}

static void newline(layout_ctx_t *ctx, int32_t left_x, int32_t min_h) {
    int32_t step = ctx->line_h > min_h ? ctx->line_h : min_h;
    if (step > 0) ctx->cur_y += step;
    ctx->cur_x = left_x;
    ctx->line_h = 0;
}

static int32_t fit_width(int32_t width, int32_t left, int32_t right) {
    return width < right - left ? width : right - left;
}

static void emit_line(layout_ctx_t *ctx, const web_style_t *st, const char *line,
                      size_t len, int32_t start, int32_t left, int32_t right,
                      int16_t node_idx, int16_t href_node) {
    if (!len) return;
    uint8_t font = st->font_size < 1 ? 1 : (st->font_size > 255 ? 255 : (uint8_t)st->font_size);
    web_box_t *b = push_box(ctx, WEB_BOX_TEXT);
    if (b) {
        b->x = start;
        b->w = fit_width((int32_t)len * char_adv(font), start, right);
        if (start == left && st->text_align == WEB_ALIGN_CENTER) b->x += (right - left - b->w) / 2;
        if (start == left && st->text_align == WEB_ALIGN_RIGHT) b->x = right - b->w;
        b->y = ctx->cur_y; b->h = line_height_for(font);
        b->color = st->color; b->font_size = font;
        b->bold = st->bold; b->underline = st->underline;
        b->node_idx = node_idx; b->href_node = href_node;
        b->text_off = alloc_text(ctx->out, line, len);
    }
    if (ctx->line_h < line_height_for(font)) ctx->line_h = line_height_for(font);
}

static void emit_text_runs(layout_ctx_t *ctx, const char *raw, const web_style_t *st,
                           int32_t left, int32_t right, int16_t node_idx,
                           int16_t href_node, int preserve_ws) {
    uint8_t font = st->font_size < 1 ? 1 : (st->font_size > 255 ? 255 : (uint8_t)st->font_size);
    int32_t cw = char_adv(font);
    int32_t lh = line_height_for(font);
    char line[256];
    size_t len = 0;
    int32_t start = ctx->cur_x;
    int space = 0;

    for (const char *p = raw; *p && ctx->out->box_count < WEB_MAX_BOXES;) {
        if (preserve_ws && *p == '\r') { p++; continue; }
        if (!preserve_ws && isspace((unsigned char)*p)) {
            space = ctx->cur_x > left;
            do { p++; } while (isspace((unsigned char)*p));
            continue;
        }
        const char *word = p;
        size_t count = 0;
        if (!preserve_ws) {
            while (*p && !isspace((unsigned char)*p)) p++;
            count = (size_t)(p - word);
        } else if (*p++ != '\n') {
            count = 1;
        }

        int32_t room = right - ctx->cur_x;
        int32_t word_width = (int32_t)(count + (size_t)space) * cw;
        if (!count || (word_width > room && ctx->cur_x > left)) {
            emit_line(ctx, st, line, len, start, left, right, node_idx, href_node);
            newline(ctx, left, lh);
            start = ctx->cur_x;
            len = 0;
            space = 0;
        }
        if (space && len < sizeof(line)) {
            line[len++] = ' ';
            ctx->cur_x += cw;
        }
        space = 0;
        while (count && ctx->out->box_count < WEB_MAX_BOXES) {
            size_t take = (size_t)((right - ctx->cur_x) / cw);
            if (!take && ctx->cur_x == left) take = 1;
            if (take > count) take = count;
            if (take > sizeof(line) - len) take = sizeof(line) - len;
            memcpy(line + len, word, take);
            len += take;
            ctx->cur_x += fit_width((int32_t)take * cw, ctx->cur_x, right);
            word += take;
            count -= take;
            if (count) {
                emit_line(ctx, st, line, len, start, left, right, node_idx, href_node);
                newline(ctx, left, lh);
                start = left;
                len = 0;
            }
        }
    }
    emit_line(ctx, st, line, len, start, left, right, node_idx, href_node);
}

static void place_inline(layout_ctx_t *ctx, int32_t left, int32_t right,
                         int32_t width, int32_t height) {
    if (width > right - ctx->cur_x && ctx->cur_x > left) newline(ctx, left, height);
}

static void layout_node(layout_ctx_t *ctx, int16_t nid, const web_style_t *parent_st,
                        int32_t left_x, int32_t right_x, int16_t href_node,
                        int16_t form_node, int preserve_ws) {
    if (nid < 0 || nid >= ctx->doc->node_count || ctx->out->box_count >= WEB_MAX_BOXES) return;
    const web_node_t *n = &ctx->doc->nodes[nid];

    if (n->tag == WEB_TAG_TEXT) {
        emit_text_runs(ctx, web_doc_text(ctx->doc, n->text_off), parent_st,
                       left_x, right_x, nid, href_node, preserve_ws);
        return;
    }

    web_style_t st;
    web_css_compute_style(ctx->doc, ctx->sheet, nid, parent_st, &st);
    if (st.display == WEB_DISP_NONE) return;

    if (n->tag == WEB_TAG_BODY && st.has_bg) {
        ctx->out->page_bg = st.bg_color;
    }

    int16_t next_href = (n->tag == WEB_TAG_A && n->attr_href >= 0) ? nid : href_node;
    int16_t next_form = (n->tag == WEB_TAG_FORM) ? nid : form_node;
    int next_pre = preserve_ws || (n->tag == WEB_TAG_PRE);

    if (n->tag == WEB_TAG_BR) {
        newline(ctx, left_x, 16);
        return;
    }
    if (n->tag == WEB_TAG_HR) {
        if (ctx->cur_x > left_x) newline(ctx, left_x, 14);
        web_box_t *b = push_box(ctx, WEB_BOX_RECT);
        if (b) {
            b->x = left_x; b->y = ctx->cur_y + 4;
            b->w = right_x - left_x; b->h = 2;
            b->color = 0xFFCBD5E1u; b->node_idx = nid;
        }
        ctx->cur_y += 10;
        ctx->cur_x = left_x;
        return;
    }
    if (n->tag == WEB_TAG_IMG) {
        const int32_t iw = fit_width(64, left_x, right_x), ih = iw;
        place_inline(ctx, left_x, right_x, iw, ih);
        web_box_t *b = push_box(ctx, WEB_BOX_IMG);
        if (b) {
            b->x = ctx->cur_x; b->y = ctx->cur_y; b->w = iw; b->h = ih;
            b->node_idx = nid; b->href_node = next_href;
            b->color = 0xFFE2E8F0u; b->border_color = 0xFF94A3B8u; b->border_w = 1;
            const char *alt = web_doc_attr(ctx->doc, n->attr_alt);
            if (alt[0]) b->text_off = alloc_text(ctx->out, alt, strlen(alt));
        }
        ctx->cur_x += fit_width(iw + 8, ctx->cur_x, right_x);
        if (ctx->line_h < ih + 4) ctx->line_h = ih + 4;
        return;
    }
    if (n->tag == WEB_TAG_INPUT) {
        const char *tp = web_doc_attr(ctx->doc, n->attr_type);
        if (tp[0] && strcasecmp(tp, "submit") == 0) {
            const char *lbl = web_doc_attr(ctx->doc, n->attr_value);
            if (!lbl[0]) lbl = "Enviar";
            int32_t bw = (int32_t)strlen(lbl) * 7 + 20;
            if (bw < 68) bw = 68;
            bw = fit_width(bw, left_x, right_x);
            place_inline(ctx, left_x, right_x, bw, 28);
            web_box_t *b = push_box(ctx, WEB_BOX_BUTTON);
            if (b) {
                b->x = ctx->cur_x; b->y = ctx->cur_y; b->w = bw; b->h = 24;
                b->node_idx = nid; b->form_node = next_form;
                b->color = 0xFF2563EBu; b->border_color = 0xFF1D4ED8u; b->border_w = 1;
                b->text_off = alloc_text(ctx->out, lbl, strlen(lbl));
            }
            ctx->cur_x += fit_width(bw + 8, ctx->cur_x, right_x);
            if (ctx->line_h < 28) ctx->line_h = 28;
            return;
        }
        const int32_t iw = fit_width(190, left_x, right_x), ih = 24;
        place_inline(ctx, left_x, right_x, iw, 28);
        web_box_t *b = push_box(ctx, WEB_BOX_INPUT);
        if (b) {
            b->x = ctx->cur_x; b->y = ctx->cur_y; b->w = iw; b->h = ih;
            b->node_idx = nid; b->form_node = next_form;
            b->color = 0xFFFFFFFFu; b->border_color = 0xFF94A3B8u; b->border_w = 1;
            const char *val = web_doc_attr(ctx->doc, n->attr_value);
            if (val[0]) b->text_off = alloc_text(ctx->out, val, strlen(val));
        }
        ctx->cur_x += fit_width(iw + 8, ctx->cur_x, right_x);
        if (ctx->line_h < 28) ctx->line_h = 28;
        return;
    }
    if (n->tag == WEB_TAG_BUTTON) {
        const char *lbl = "Enviar";
        for (int16_t ch = n->first_child; ch >= 0; ch = ctx->doc->nodes[ch].next_sibling) {
            if (ctx->doc->nodes[ch].tag == WEB_TAG_TEXT) {
                const char *t = web_doc_text(ctx->doc, ctx->doc->nodes[ch].text_off);
                if (t[0]) { lbl = t; break; }
            }
        }
        int32_t bw = (int32_t)strlen(lbl) * 7 + 20;
        if (bw < 68) bw = 68;
        bw = fit_width(bw, left_x, right_x);
        place_inline(ctx, left_x, right_x, bw, 28);
        web_box_t *b = push_box(ctx, WEB_BOX_BUTTON);
        if (b) {
            b->x = ctx->cur_x; b->y = ctx->cur_y; b->w = bw; b->h = 24;
            b->node_idx = nid; b->form_node = next_form;
            b->color = 0xFF2563EBu; b->border_color = 0xFF1D4ED8u; b->border_w = 1;
            b->text_off = alloc_text(ctx->out, lbl, strlen(lbl));
        }
        ctx->cur_x += fit_width(bw + 8, ctx->cur_x, right_x);
        if (ctx->line_h < 28) ctx->line_h = 28;
        return;
    }

    int is_block = (st.display == WEB_DISP_BLOCK);
    int bg_idx = -1;
    int32_t inner_left = left_x;
    int32_t inner_right = right_x;

    if (is_block) {
        if (ctx->cur_x > left_x) newline(ctx, left_x, 0);
        ctx->cur_y += st.margin[0];
        if (st.margin[3] > 0) inner_left += fit_width(st.margin[3], left_x, right_x - 1);
        if (st.margin[1] > 0) inner_right -= fit_width(st.margin[1], inner_left, right_x - 1);
        if (st.has_bg || st.border_w > 0) {
            int idx = ctx->out->box_count;
            web_box_t *bg = push_box(ctx, WEB_BOX_RECT);
            if (bg) {
                bg_idx = idx;
                bg->x = inner_left; bg->y = ctx->cur_y;
                bg->w = inner_right - inner_left; bg->h = 0;
                bg->color = st.has_bg ? st.bg_color : 0u;
                bg->border_color = st.border_color;
                bg->border_w = st.border_w;
                bg->node_idx = nid;
            }
        }
        ctx->cur_y += st.padding[0];
        if (n->tag == WEB_TAG_LI && inner_left >= 10) {
            web_box_t *bul = push_box(ctx, WEB_BOX_TEXT);
            if (bul) {
                bul->x = inner_left - 10; bul->y = ctx->cur_y;
                bul->w = 8; bul->h = 18; bul->color = st.color;
                bul->font_size = (uint8_t)st.font_size;
                bul->text_off = alloc_text(ctx->out, "*", 1);
            }
        }
    }

    int32_t child_left = inner_left;
    int32_t child_right = inner_right;
    if (is_block) {
        if (st.padding[3] > 0) child_left += fit_width(st.padding[3], inner_left, inner_right - 1);
        if (st.padding[1] > 0) child_right -= fit_width(st.padding[1], child_left, inner_right - 1);
        ctx->cur_x = child_left;
    }
    for (int16_t ch = n->first_child; ch >= 0; ch = ctx->doc->nodes[ch].next_sibling) {
        layout_node(ctx, ch, &st, child_left, child_right, next_href, next_form, next_pre);
    }

    if (is_block) {
        if (ctx->cur_x > child_left) newline(ctx, child_left, 0);
        ctx->cur_y += st.padding[2];
        if (bg_idx >= 0) {
            ctx->out->boxes[bg_idx].h = ctx->cur_y - ctx->out->boxes[bg_idx].y;
        }
        ctx->cur_y += st.margin[2];
        ctx->cur_x = left_x;
    }
}

int web_layout_build(const web_doc_t *doc, const web_sheet_t *sheet,
                     int viewport_w, web_layout_t *out) {
    if (!doc || !out || viewport_w <= 0) return -1;
    memset(out, 0, sizeof(*out));
    out->page_bg = 0xFFF8FAFCu;

    web_style_t root_st = {0};
    root_st.color = 0xFF1E293Bu;
    root_st.font_size = 12;
    root_st.display = WEB_DISP_BLOCK;

    layout_ctx_t ctx = {doc, sheet, out, 0, 4, 0};
    int right = viewport_w > 32 ? viewport_w - 14 : viewport_w;
    layout_node(&ctx, 0, &root_st, 0, right, -1, -1, 0);
    if (ctx.cur_x > 0) ctx.cur_y += ctx.line_h;
    out->content_height = ctx.cur_y + 16;
    return 0;
}
