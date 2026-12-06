#include "web_layout.h"

#include <ctype.h>
#include <string.h>

typedef struct {
    const web_doc_t *doc;
    const web_sheet_t *sheet;
    web_layout_t *out;
    int viewport_w;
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

static void emit_text_runs(layout_ctx_t *ctx, const char *raw, const web_style_t *st,
                           int32_t left_x, int32_t right_x, int16_t node_idx,
                           int16_t href_node, int preserve_ws) {
    int cw = char_adv((uint8_t)st->font_size);
    int lh = line_height_for((uint8_t)st->font_size);
    int avail_w = right_x - left_x;
    if (avail_w < 40) avail_w = 40;

    char line_buf[256];
    size_t line_len = 0;
    int32_t line_start_x = ctx->cur_x;

    const char *p = raw;
    int pending_space = 0;
    while (*p) {
        if (!preserve_ws && isspace((unsigned char)*p)) {
            pending_space = (ctx->cur_x > left_x || line_len > 0);
            while (*p && isspace((unsigned char)*p)) p++;
            continue;
        }
        if (preserve_ws && *p == '\n') {
            if (line_len > 0) {
                web_box_t *b = push_box(ctx, WEB_BOX_TEXT);
                if (b) {
                    b->x = line_start_x; b->y = ctx->cur_y;
                    b->w = (int32_t)line_len * cw; b->h = lh;
                    b->color = st->color; b->font_size = (uint8_t)st->font_size;
                    b->bold = st->bold; b->underline = st->underline;
                    b->node_idx = node_idx; b->href_node = href_node;
                    b->text_off = alloc_text(ctx->out, line_buf, line_len);
                }
                line_len = 0;
            }
            ctx->line_h = lh;
            newline(ctx, left_x, lh);
            line_start_x = ctx->cur_x;
            p++;
            continue;
        }

        const char *ws = p;
        while (*p && (preserve_ws ? (*p != '\n') : !isspace((unsigned char)*p))) {
            if (preserve_ws && *p == '\r') break;
            p++;
            if (preserve_ws) break;
        }
        size_t wlen = (size_t)(p - ws);
        if (preserve_ws && *p == '\r') { p++; continue; }
        if (wlen == 0) continue;

        int32_t word_w = (int32_t)wlen * cw;
        int32_t sp_w = pending_space ? cw : 0;
        if (ctx->cur_x + sp_w + word_w > right_x && (ctx->cur_x > left_x || line_len > 0)) {
            if (line_len > 0) {
                web_box_t *b = push_box(ctx, WEB_BOX_TEXT);
                if (b) {
                    b->x = line_start_x; b->y = ctx->cur_y;
                    b->w = (int32_t)line_len * cw; b->h = lh;
                    b->color = st->color; b->font_size = (uint8_t)st->font_size;
                    b->bold = st->bold; b->underline = st->underline;
                    b->node_idx = node_idx; b->href_node = href_node;
                    b->text_off = alloc_text(ctx->out, line_buf, line_len);
                }
                line_len = 0;
            }
            ctx->line_h = lh;
            newline(ctx, left_x, lh);
            line_start_x = ctx->cur_x;
            pending_space = 0;
            sp_w = 0;
        }

        if (pending_space && line_len + 1 < sizeof(line_buf)) {
            line_buf[line_len++] = ' ';
            ctx->cur_x += cw;
            pending_space = 0;
        }
        size_t copy = wlen < (sizeof(line_buf) - 1 - line_len) ? wlen : (sizeof(line_buf) - 1 - line_len);
        if (copy > 0) {
            memcpy(line_buf + line_len, ws, copy);
            line_len += copy;
            ctx->cur_x += (int32_t)copy * cw;
        }
        if (ctx->line_h < lh) ctx->line_h = lh;
    }

    if (line_len > 0) {
        web_box_t *b = push_box(ctx, WEB_BOX_TEXT);
        if (b) {
            int32_t tw = (int32_t)line_len * cw;
            int32_t bx = line_start_x;
            if (st->text_align == WEB_ALIGN_CENTER && line_start_x == left_x && tw < avail_w) {
                bx = left_x + (avail_w - tw) / 2;
            } else if (st->text_align == WEB_ALIGN_RIGHT && line_start_x == left_x && tw < avail_w) {
                bx = right_x - tw;
            }
            b->x = bx; b->y = ctx->cur_y; b->w = tw; b->h = lh;
            b->color = st->color; b->font_size = (uint8_t)st->font_size;
            b->bold = st->bold; b->underline = st->underline;
            b->node_idx = node_idx; b->href_node = href_node;
            b->text_off = alloc_text(ctx->out, line_buf, line_len);
        }
        if (ctx->line_h < lh) ctx->line_h = lh;
    }
}

static void layout_node(layout_ctx_t *ctx, int16_t nid, const web_style_t *parent_st,
                        int32_t left_x, int32_t right_x, int16_t href_node,
                        int16_t form_node, int preserve_ws) {
    if (nid < 0 || nid >= ctx->doc->node_count) return;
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
        const int32_t iw = 64, ih = 64;
        if (ctx->cur_x + iw > right_x && ctx->cur_x > left_x) newline(ctx, left_x, ih);
        web_box_t *b = push_box(ctx, WEB_BOX_IMG);
        if (b) {
            b->x = ctx->cur_x; b->y = ctx->cur_y; b->w = iw; b->h = ih;
            b->node_idx = nid; b->href_node = next_href;
            b->color = 0xFFE2E8F0u; b->border_color = 0xFF94A3B8u; b->border_w = 1;
            const char *alt = web_doc_attr(ctx->doc, n->attr_alt);
            if (alt[0]) b->text_off = alloc_text(ctx->out, alt, strlen(alt));
        }
        ctx->cur_x += iw + 8;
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
            if (ctx->cur_x + bw > right_x && ctx->cur_x > left_x) newline(ctx, left_x, 28);
            web_box_t *b = push_box(ctx, WEB_BOX_BUTTON);
            if (b) {
                b->x = ctx->cur_x; b->y = ctx->cur_y; b->w = bw; b->h = 24;
                b->node_idx = nid; b->form_node = next_form;
                b->color = 0xFF2563EBu; b->border_color = 0xFF1D4ED8u; b->border_w = 1;
                b->text_off = alloc_text(ctx->out, lbl, strlen(lbl));
            }
            ctx->cur_x += bw + 8;
            if (ctx->line_h < 28) ctx->line_h = 28;
            return;
        }
        const int32_t iw = 190, ih = 24;
        if (ctx->cur_x + iw > right_x && ctx->cur_x > left_x) newline(ctx, left_x, 28);
        web_box_t *b = push_box(ctx, WEB_BOX_INPUT);
        if (b) {
            b->x = ctx->cur_x; b->y = ctx->cur_y; b->w = iw; b->h = ih;
            b->node_idx = nid; b->form_node = next_form;
            b->color = 0xFFFFFFFFu; b->border_color = 0xFF94A3B8u; b->border_w = 1;
            const char *val = web_doc_attr(ctx->doc, n->attr_value);
            if (val[0]) b->text_off = alloc_text(ctx->out, val, strlen(val));
        }
        ctx->cur_x += iw + 8;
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
        if (ctx->cur_x + bw > right_x && ctx->cur_x > left_x) newline(ctx, left_x, 28);
        web_box_t *b = push_box(ctx, WEB_BOX_BUTTON);
        if (b) {
            b->x = ctx->cur_x; b->y = ctx->cur_y; b->w = bw; b->h = 24;
            b->node_idx = nid; b->form_node = next_form;
            b->color = 0xFF2563EBu; b->border_color = 0xFF1D4ED8u; b->border_w = 1;
            b->text_off = alloc_text(ctx->out, lbl, strlen(lbl));
        }
        ctx->cur_x += bw + 8;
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
        inner_left = left_x + st.margin[3];
        inner_right = right_x - st.margin[1];
        if (inner_right < inner_left + 40) inner_right = inner_left + 40;
        ctx->cur_x = inner_left + st.padding[3];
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
        if (n->tag == WEB_TAG_LI) {
            web_box_t *bul = push_box(ctx, WEB_BOX_TEXT);
            if (bul) {
                bul->x = inner_left - 10; bul->y = ctx->cur_y;
                bul->w = 8; bul->h = 18; bul->color = st.color;
                bul->font_size = (uint8_t)st.font_size;
                bul->text_off = alloc_text(ctx->out, "*", 1);
            }
        }
    }

    int32_t child_left = is_block ? (inner_left + st.padding[3]) : left_x;
    int32_t child_right = is_block ? (inner_right - st.padding[1]) : right_x;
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
    if (!doc || !out || viewport_w < 80) return -1;
    memset(out, 0, sizeof(*out));
    out->page_bg = 0xFFF8FAFCu;

    web_style_t root_st = {0};
    root_st.color = 0xFF1E293Bu;
    root_st.font_size = 12;
    root_st.display = WEB_DISP_BLOCK;

    layout_ctx_t ctx = {doc, sheet, out, viewport_w, 0, 4, 0};
    layout_node(&ctx, 0, &root_st, 0, viewport_w - 14, -1, -1, 0);
    if (ctx.cur_x > 0) ctx.cur_y += ctx.line_h;
    out->content_height = ctx.cur_y + 16;
    return 0;
}
