#ifndef WEB_CSS_H
#define WEB_CSS_H

#include "web_html.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WEB_MAX_CSS_RULES 128

enum {
    WEB_DISP_INLINE = 0,
    WEB_DISP_BLOCK  = 1,
    WEB_DISP_NONE   = 2
};

enum {
    WEB_ALIGN_LEFT   = 0,
    WEB_ALIGN_CENTER = 1,
    WEB_ALIGN_RIGHT  = 2
};

typedef struct {
    uint32_t color;
    uint32_t bg_color;
    uint8_t  has_bg;
    uint32_t border_color;
    uint8_t  border_w;
    int16_t  font_size;
    int16_t  margin[4];  /* top, right, bottom, left */
    int16_t  padding[4]; /* top, right, bottom, left */
    uint8_t  display;
    uint8_t  text_align;
    uint8_t  bold;
    uint8_t  italic;
    uint8_t  underline;
} web_style_t;

typedef struct {
    char selector[48];
    web_style_t style;
    uint32_t set_mask;
} web_css_rule_t;

typedef struct {
    web_css_rule_t rules[WEB_MAX_CSS_RULES];
    int rule_count;
} web_sheet_t;

/* Parses a CSS stylesheet (<style> content) into bounded rule list. */
int web_css_parse_sheet(const char *css, size_t len, web_sheet_t *sheet);

/* Parses an inline style="..." string onto an existing web_style_t. */
void web_css_parse_inline(const char *style_str, web_style_t *st);

/* Computes final style for a DOM node given parent style and stylesheet. */
void web_css_compute_style(const web_doc_t *doc, const web_sheet_t *sheet,
                           int node_idx, const web_style_t *parent_st, web_style_t *out);

#ifdef __cplusplus
}
#endif

#endif /* WEB_CSS_H */
