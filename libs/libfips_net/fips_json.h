#ifndef FIPS_JSON_H
#define FIPS_JSON_H

#include "fips_str.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FIPS_JSON_MAX_DEPTH 16

typedef enum {
    FIPS_JSON_OBJECT = 1,
    FIPS_JSON_ARRAY  = 2,
    FIPS_JSON_STRING = 3,
    FIPS_JSON_NUMBER = 4,
    FIPS_JSON_BOOL   = 5,
    FIPS_JSON_NULL   = 6
} fips_json_type_t;

typedef struct {
    fips_json_type_t type;
    int start;
    int end;
    int size;   /* child/pair count for OBJECT/ARRAY */
    int parent; /* token index of parent, or -1 for root */
} fips_json_tok_t;

int fips_json_parse(const char *src, size_t len, fips_json_tok_t *tokens, int tok_cap, int *out_count);
int fips_json_obj_get(const char *src, const fips_json_tok_t *tokens, int count, int obj_idx, const char *key);
int fips_json_arr_get(const fips_json_tok_t *tokens, int count, int arr_idx, int elem_idx);

int fips_json_unescape_str(const char *src, const fips_json_tok_t *tok, char *dst, size_t dst_cap);
int fips_json_get_i64(const char *src, const fips_json_tok_t *tok, int64_t *out);
int fips_json_get_bool(const char *src, const fips_json_tok_t *tok, int *out);

typedef struct {
    fips_buf_t buf;
    int depth;
    int need_comma[FIPS_JSON_MAX_DEPTH];
} fips_json_writer_t;

void fips_json_w_init(fips_json_writer_t *w, char *storage, size_t cap);
int fips_json_w_begin_obj(fips_json_writer_t *w);
int fips_json_w_end_obj(fips_json_writer_t *w);
int fips_json_w_key(fips_json_writer_t *w, const char *key);
int fips_json_w_str(fips_json_writer_t *w, const char *val);
int fips_json_w_i64(fips_json_writer_t *w, int64_t val);
int fips_json_w_bool(fips_json_writer_t *w, int val);

#ifdef __cplusplus
}
#endif

#endif /* FIPS_JSON_H */
