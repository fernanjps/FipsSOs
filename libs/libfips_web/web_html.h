#ifndef WEB_HTML_H
#define WEB_HTML_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WEB_MAX_NODES   1024
#define WEB_TEXT_POOL   32768
#define WEB_ATTR_POOL   16384
#define WEB_STYLE_POOL  8192

typedef enum {
    WEB_TAG_ROOT = 0,
    WEB_TAG_TEXT,
    WEB_TAG_HTML,
    WEB_TAG_HEAD,
    WEB_TAG_TITLE,
    WEB_TAG_STYLE,
    WEB_TAG_BODY,
    WEB_TAG_H1,
    WEB_TAG_H2,
    WEB_TAG_H3,
    WEB_TAG_H4,
    WEB_TAG_H5,
    WEB_TAG_H6,
    WEB_TAG_P,
    WEB_TAG_BR,
    WEB_TAG_HR,
    WEB_TAG_DIV,
    WEB_TAG_SPAN,
    WEB_TAG_A,
    WEB_TAG_IMG,
    WEB_TAG_UL,
    WEB_TAG_OL,
    WEB_TAG_LI,
    WEB_TAG_PRE,
    WEB_TAG_CODE,
    WEB_TAG_B,
    WEB_TAG_STRONG,
    WEB_TAG_I,
    WEB_TAG_EM,
    WEB_TAG_BLOCKQUOTE,
    WEB_TAG_TABLE,
    WEB_TAG_TR,
    WEB_TAG_TD,
    WEB_TAG_TH,
    WEB_TAG_FORM,
    WEB_TAG_INPUT,
    WEB_TAG_BUTTON,
    WEB_TAG_UNKNOWN
} web_tag_t;

typedef struct {
    web_tag_t tag;
    int16_t parent;
    int16_t first_child;
    int16_t last_child;
    int16_t next_sibling;
    int32_t text_off;
    int32_t attr_id;
    int32_t attr_class;
    int32_t attr_style;
    int32_t attr_href;
    int32_t attr_src;
    int32_t attr_alt;
    int32_t attr_action;
    int32_t attr_method;
    int32_t attr_type;
    int32_t attr_name;
    int32_t attr_value;
    int32_t attr_placeholder;
} web_node_t;

typedef struct {
    web_node_t nodes[WEB_MAX_NODES];
    int node_count;
    char text_pool[WEB_TEXT_POOL];
    size_t text_len;
    char attr_pool[WEB_ATTR_POOL];
    size_t attr_len;
    char style_pool[WEB_STYLE_POOL];
    size_t style_len;
    char title[128];
} web_doc_t;

/* Parses HTML buffer into bounded DOM doc (decodes entities, skips <script> and comments). */
int web_html_parse(const char *html, size_t len, web_doc_t *doc);

/* Safe accessors for text and attribute pools (never return NULL). */
const char *web_doc_text(const web_doc_t *doc, int32_t off);
const char *web_doc_attr(const web_doc_t *doc, int32_t off);
const char *web_html_tag_name(web_tag_t tag);

#ifdef __cplusplus
}
#endif

#endif /* WEB_HTML_H */
