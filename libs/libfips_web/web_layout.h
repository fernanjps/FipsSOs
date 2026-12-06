#ifndef WEB_LAYOUT_H
#define WEB_LAYOUT_H

#include "web_css.h"
#include "web_html.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WEB_MAX_BOXES        1024
#define WEB_LAYOUT_TEXT_POOL 32768

typedef enum {
    WEB_BOX_RECT = 0,
    WEB_BOX_TEXT,
    WEB_BOX_IMG,
    WEB_BOX_INPUT,
    WEB_BOX_BUTTON
} web_box_kind_t;

typedef struct {
    web_box_kind_t kind;
    int32_t x;
    int32_t y;
    int32_t w;
    int32_t h;
    uint32_t color;
    uint32_t border_color;
    uint8_t border_w;
    uint8_t font_size;
    uint8_t bold;
    uint8_t underline;
    int16_t node_idx;
    int16_t href_node;
    int16_t form_node;
    int32_t text_off;
} web_box_t;

typedef struct {
    web_box_t boxes[WEB_MAX_BOXES];
    int box_count;
    char text_pool[WEB_LAYOUT_TEXT_POOL];
    size_t text_len;
    int32_t content_height;
    uint32_t page_bg;
} web_layout_t;

/* Builds a flat display list of renderable boxes for the given viewport width. */
int web_layout_build(const web_doc_t *doc, const web_sheet_t *sheet,
                     int viewport_w, web_layout_t *out);

/* Safe text accessor for web_box_t::text_off. */
const char *web_layout_text(const web_layout_t *layout, int32_t off);

#ifdef __cplusplus
}
#endif

#endif /* WEB_LAYOUT_H */
