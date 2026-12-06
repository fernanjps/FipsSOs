#include "fips_json.h"
#include <limits.h>
#include <string.h>

typedef struct {
    const char *s;
    size_t len;
    size_t pos;
    fips_json_tok_t *toks;
    int cap;
    int count;
    int depth;
} jparser_t;

static void skip_ws(jparser_t *p) {
    while (p->pos < p->len) {
        char c = p->s[p->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') p->pos++;
        else break;
    }
}

static int alloc_tok(jparser_t *p, fips_json_type_t type, int start, int end, int parent) {
    if (p->count >= p->cap) return -1;
    int idx = p->count++;
    p->toks[idx].type = type;
    p->toks[idx].start = start;
    p->toks[idx].end = end;
    p->toks[idx].size = 0;
    p->toks[idx].parent = parent;
    return idx;
}

static int parse_string_tok(jparser_t *p, int parent) {
    if (p->pos >= p->len || p->s[p->pos] != '"') return -1;
    p->pos++;
    int start = (int)p->pos;
    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->s[p->pos++];
        if (c == '"') {
            return alloc_tok(p, FIPS_JSON_STRING, start, (int)(p->pos - 1U), parent);
        }
        if (c < 0x20U) return -1;
        if (c == '\\') {
            if (p->pos >= p->len) return -1;
            char esc = p->s[p->pos++];
            if (esc == '"' || esc == '\\' || esc == '/' || esc == 'b' ||
                esc == 'f' || esc == 'n' || esc == 'r' || esc == 't') {
                continue;
            }
            if (esc == 'u') {
                uint32_t cp = 0;
                if (p->pos + 4U > p->len || fips_parse_hex_u32(p->s + p->pos, 4U, &cp) != 0) return -1;
                p->pos += 4U;
                continue;
            }
            return -1;
        }
    }
    return -1;
}

static int parse_number_tok(jparser_t *p, int parent) {
    int start = (int)p->pos;
    if (p->pos < p->len && p->s[p->pos] == '-') p->pos++;
    if (p->pos >= p->len) return -1;
    if (p->s[p->pos] == '0') {
        p->pos++;
    } else if (p->s[p->pos] >= '1' && p->s[p->pos] <= '9') {
        while (p->pos < p->len && p->s[p->pos] >= '0' && p->s[p->pos] <= '9') p->pos++;
    } else {
        return -1;
    }
    if (p->pos < p->len && p->s[p->pos] == '.') {
        p->pos++;
        if (p->pos >= p->len || p->s[p->pos] < '0' || p->s[p->pos] > '9') return -1;
        while (p->pos < p->len && p->s[p->pos] >= '0' && p->s[p->pos] <= '9') p->pos++;
    }
    if (p->pos < p->len && (p->s[p->pos] == 'e' || p->s[p->pos] == 'E')) {
        p->pos++;
        if (p->pos < p->len && (p->s[p->pos] == '+' || p->s[p->pos] == '-')) p->pos++;
        if (p->pos >= p->len || p->s[p->pos] < '0' || p->s[p->pos] > '9') return -1;
        while (p->pos < p->len && p->s[p->pos] >= '0' && p->s[p->pos] <= '9') p->pos++;
    }
    return alloc_tok(p, FIPS_JSON_NUMBER, start, (int)p->pos, parent);
}

static int parse_value(jparser_t *p, int parent);

static int parse_object(jparser_t *p, int parent) {
    if (++p->depth > FIPS_JSON_MAX_DEPTH) return -1;
    int start = (int)p->pos;
    int obj_idx = alloc_tok(p, FIPS_JSON_OBJECT, start, start, parent);
    if (obj_idx < 0) return -1;
    p->pos++; /* '{' */
    skip_ws(p);
    if (p->pos < p->len && p->s[p->pos] == '}') {
        p->pos++;
        p->toks[obj_idx].end = (int)p->pos;
        p->depth--;
        return obj_idx;
    }
    for (;;) {
        skip_ws(p);
        if (parse_string_tok(p, obj_idx) < 0) return -1;
        skip_ws(p);
        if (p->pos >= p->len || p->s[p->pos] != ':') return -1;
        p->pos++;
        skip_ws(p);
        if (parse_value(p, obj_idx) < 0) return -1;
        p->toks[obj_idx].size++;
        skip_ws(p);
        if (p->pos >= p->len) return -1;
        if (p->s[p->pos] == '}') {
            p->pos++;
            p->toks[obj_idx].end = (int)p->pos;
            p->depth--;
            return obj_idx;
        }
        if (p->s[p->pos] != ',') return -1;
        p->pos++;
    }
}

static int parse_array(jparser_t *p, int parent) {
    if (++p->depth > FIPS_JSON_MAX_DEPTH) return -1;
    int start = (int)p->pos;
    int arr_idx = alloc_tok(p, FIPS_JSON_ARRAY, start, start, parent);
    if (arr_idx < 0) return -1;
    p->pos++; /* '[' */
    skip_ws(p);
    if (p->pos < p->len && p->s[p->pos] == ']') {
        p->pos++;
        p->toks[arr_idx].end = (int)p->pos;
        p->depth--;
        return arr_idx;
    }
    for (;;) {
        skip_ws(p);
        if (parse_value(p, arr_idx) < 0) return -1;
        p->toks[arr_idx].size++;
        skip_ws(p);
        if (p->pos >= p->len) return -1;
        if (p->s[p->pos] == ']') {
            p->pos++;
            p->toks[arr_idx].end = (int)p->pos;
            p->depth--;
            return arr_idx;
        }
        if (p->s[p->pos] != ',') return -1;
        p->pos++;
    }
}

static int parse_value(jparser_t *p, int parent) {
    skip_ws(p);
    if (p->pos >= p->len) return -1;
    char c = p->s[p->pos];
    if (c == '{') return parse_object(p, parent);
    if (c == '[') return parse_array(p, parent);
    if (c == '"') return parse_string_tok(p, parent);
    if (c == '-' || (c >= '0' && c <= '9')) return parse_number_tok(p, parent);
    if (p->pos + 4U <= p->len && memcmp(p->s + p->pos, "true", 4U) == 0) {
        int idx = alloc_tok(p, FIPS_JSON_BOOL, (int)p->pos, (int)(p->pos + 4U), parent);
        p->pos += 4U;
        return idx;
    }
    if (p->pos + 5U <= p->len && memcmp(p->s + p->pos, "false", 5U) == 0) {
        int idx = alloc_tok(p, FIPS_JSON_BOOL, (int)p->pos, (int)(p->pos + 5U), parent);
        p->pos += 5U;
        return idx;
    }
    if (p->pos + 4U <= p->len && memcmp(p->s + p->pos, "null", 4U) == 0) {
        int idx = alloc_tok(p, FIPS_JSON_NULL, (int)p->pos, (int)(p->pos + 4U), parent);
        p->pos += 4U;
        return idx;
    }
    return -1;
}

int fips_json_parse(const char *src, size_t len, fips_json_tok_t *tokens, int tok_cap, int *out_count) {
    if (!src || !tokens || tok_cap <= 0 || !out_count || len > INT_MAX) return -1;
    jparser_t p = { src, len, 0, tokens, tok_cap, 0, 0 };
    if (parse_value(&p, -1) < 0) return -1;
    skip_ws(&p);
    if (p.pos != p.len) return -1;
    *out_count = p.count;
    return 0;
}

static int skip_subtree(const fips_json_tok_t *tokens, int count, int idx) {
    if (idx < 0 || idx >= count) return count;
    int end_off = tokens[idx].end;
    int next = idx + 1;
    while (next < count && tokens[next].start < end_off) next++;
    return next;
}

int fips_json_obj_get(const char *src, const fips_json_tok_t *tokens, int count, int obj_idx, const char *key) {
    if (!src || !tokens || !key || obj_idx < 0 || obj_idx >= count ||
        tokens[obj_idx].type != FIPS_JSON_OBJECT) return -1;
    int i = obj_idx + 1;
    int obj_end = tokens[obj_idx].end;
    char kbuf[128];
    while (i < count && tokens[i].start < obj_end) {
        int val_idx = i + 1;
        if (val_idx >= count) return -1;
        if (tokens[i].parent == obj_idx && tokens[i].type == FIPS_JSON_STRING &&
            fips_json_unescape_str(src, &tokens[i], kbuf, sizeof(kbuf)) == 0 &&
            strcmp(kbuf, key) == 0) {
            return val_idx;
        }
        i = skip_subtree(tokens, count, val_idx);
    }
    return -1;
}

int fips_json_arr_get(const fips_json_tok_t *tokens, int count, int arr_idx, int elem_idx) {
    if (!tokens || arr_idx < 0 || arr_idx >= count || elem_idx < 0 ||
        tokens[arr_idx].type != FIPS_JSON_ARRAY) return -1;
    int i = arr_idx + 1;
    int arr_end = tokens[arr_idx].end;
    int seen = 0;
    while (i < count && tokens[i].start < arr_end) {
        if (tokens[i].parent == arr_idx) {
            if (seen == elem_idx) return i;
            seen++;
        }
        i = skip_subtree(tokens, count, i);
    }
    return -1;
}

int fips_json_unescape_str(const char *src, const fips_json_tok_t *tok, char *dst, size_t dst_cap) {
    if (!src || !tok || !dst || dst_cap == 0 || tok->type != FIPS_JSON_STRING ||
        tok->start < 0 || tok->end < tok->start) return -1;
    fips_buf_t b;
    fips_buf_init(&b, dst, dst_cap);
    for (int i = tok->start; i < tok->end; i++) {
        char c = src[i];
        if (c != '\\') {
            if (fips_buf_append_char(&b, c) != 0) return -1;
            continue;
        }
        if (++i >= tok->end) return -1;
        char e = src[i];
        if (e == '"' || e == '\\' || e == '/') {
            if (fips_buf_append_char(&b, e) != 0) return -1;
        } else if (e == 'b' || e == 'f' || e == 'n' || e == 'r' || e == 't') {
            char mapped = (e == 'b') ? '\b' : (e == 'f') ? '\f' : (e == 'n') ? '\n' : (e == 'r') ? '\r' : '\t';
            if (fips_buf_append_char(&b, mapped) != 0) return -1;
        } else if (e == 'u' && tok->end - i > 4) {
            uint32_t cp = 0;
            if (fips_parse_hex_u32(src + i + 1, 4U, &cp) != 0) return -1;
            i += 4;
            if (cp < 0x80U) {
                if (fips_buf_append_char(&b, (char)cp) != 0) return -1;
            } else if (cp < 0x800U) {
                char u[2] = { (char)(0xC0U | (cp >> 6)), (char)(0x80U | (cp & 0x3FU)) };
                if (fips_buf_append(&b, u, 2U) != 0) return -1;
            } else {
                char u[3] = { (char)(0xE0U | (cp >> 12)), (char)(0x80U | ((cp >> 6) & 0x3FU)), (char)(0x80U | (cp & 0x3FU)) };
                if (fips_buf_append(&b, u, 3U) != 0) return -1;
            }
        } else {
            return -1;
        }
    }
    return 0;
}

int fips_json_get_i64(const char *src, const fips_json_tok_t *tok, int64_t *out) {
    if (!src || !tok || !out || tok->type != FIPS_JSON_NUMBER ||
        tok->start < 0 || tok->end <= tok->start) return -1;
    return fips_parse_i64(src + tok->start, (size_t)(tok->end - tok->start), out);
}

int fips_json_get_bool(const char *src, const fips_json_tok_t *tok, int *out) {
    if (!src || !tok || !out || tok->type != FIPS_JSON_BOOL) return -1;
    *out = (src[tok->start] == 't') ? 1 : 0;
    return 0;
}

void fips_json_w_init(fips_json_writer_t *w, char *storage, size_t cap) {
    fips_buf_init(&w->buf, storage, cap);
    w->depth = 0;
    memset(w->need_comma, 0, sizeof(w->need_comma));
}

static void w_comma_if_needed(fips_json_writer_t *w) {
    if (w->depth > 0 && w->depth <= FIPS_JSON_MAX_DEPTH && w->need_comma[w->depth - 1]) {
        (void)fips_buf_append_char(&w->buf, ',');
    }
}

static void w_mark_value(fips_json_writer_t *w) {
    if (w->depth > 0 && w->depth <= FIPS_JSON_MAX_DEPTH) {
        w->need_comma[w->depth - 1] = 1;
    }
}

int fips_json_w_begin_obj(fips_json_writer_t *w) {
    if (!w || w->depth >= FIPS_JSON_MAX_DEPTH) return -1;
    w_comma_if_needed(w);
    w_mark_value(w);
    w->need_comma[w->depth++] = 0;
    return fips_buf_append_char(&w->buf, '{');
}

int fips_json_w_end_obj(fips_json_writer_t *w) {
    if (!w || w->depth <= 0) return -1;
    w->depth--;
    return fips_buf_append_char(&w->buf, '}');
}

static int write_escaped_str(fips_buf_t *b, const char *s) {
    if (fips_buf_append_char(b, '"') != 0) return -1;
    for (const unsigned char *p = (const unsigned char *)s; p && *p; p++) {
        if (*p == '"' || *p == '\\') {
            if (fips_buf_append_char(b, '\\') != 0 || fips_buf_append_char(b, (char)*p) != 0) return -1;
        } else if (*p == '\n') {
            if (fips_buf_append(b, "\\n", 2U) != 0) return -1;
        } else if (*p == '\r') {
            if (fips_buf_append(b, "\\r", 2U) != 0) return -1;
        } else if (*p == '\t') {
            if (fips_buf_append(b, "\\t", 2U) != 0) return -1;
        } else if (*p >= 0x20U) {
            if (fips_buf_append_char(b, (char)*p) != 0) return -1;
        }
    }
    return fips_buf_append_char(b, '"');
}

int fips_json_w_key(fips_json_writer_t *w, const char *key) {
    if (!w || !key || w->depth <= 0) return -1;
    w_comma_if_needed(w);
    w->need_comma[w->depth - 1] = 0;
    if (write_escaped_str(&w->buf, key) != 0) return -1;
    return fips_buf_append_char(&w->buf, ':');
}

int fips_json_w_str(fips_json_writer_t *w, const char *val) {
    if (!w || !val) return -1;
    w_mark_value(w);
    return write_escaped_str(&w->buf, val);
}

int fips_json_w_i64(fips_json_writer_t *w, int64_t val) {
    if (!w) return -1;
    w_mark_value(w);
    if (val < 0) {
        if (fips_buf_append_char(&w->buf, '-') != 0) return -1;
        uint64_t mag = (val == INT64_MIN) ? ((uint64_t)INT64_MAX + 1ULL) : (uint64_t)(-val);
        return fips_buf_append_u64(&w->buf, mag);
    }
    return fips_buf_append_u64(&w->buf, (uint64_t)val);
}

int fips_json_w_bool(fips_json_writer_t *w, int val) {
    if (!w) return -1;
    w_mark_value(w);
    return fips_buf_append_cstr(&w->buf, val ? "true" : "false");
}
