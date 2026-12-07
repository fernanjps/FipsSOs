#include "fips_inflate.h"

#define MAX_BITS 15
#define MAX_LCODES 286
#define MAX_DCODES 30

typedef struct {
    const uint8_t *src;
    size_t len;
    size_t byte_pos;
    uint32_t bit_buf;
    int bit_cnt;
} bit_reader_t;

typedef struct {
    uint16_t count[MAX_BITS + 1];
    uint16_t symbol[288];
} huff_t;

static int br_ensure(bit_reader_t *br, int n) {
    while (br->bit_cnt < n) {
        if (br->byte_pos >= br->len) return -1;
        br->bit_buf |= ((uint32_t)br->src[br->byte_pos++]) << br->bit_cnt;
        br->bit_cnt += 8;
    }
    return 0;
}

static int br_bits(bit_reader_t *br, int n, uint32_t *out) {
    if (n == 0) {
        *out = 0;
        return 0;
    }
    if (br_ensure(br, n) != 0) return -1;
    *out = br->bit_buf & ((1U << n) - 1U);
    br->bit_buf >>= n;
    br->bit_cnt -= n;
    return 0;
}

static void br_align(bit_reader_t *br) {
    int drop = br->bit_cnt & 7;
    br->bit_buf >>= drop;
    br->bit_cnt -= drop;
}

static int huff_build(huff_t *h, const uint8_t *lens, int num_syms,
                      int allow_single, int allow_empty) {
    uint16_t offs[MAX_BITS + 1];
    for (int i = 0; i <= MAX_BITS; i++) h->count[i] = 0;
    for (int i = 0; i < num_syms; i++) {
        if (lens[i] > MAX_BITS) return -1;
        h->count[lens[i]]++;
    }
    if (h->count[0] == (uint16_t)num_syms) return allow_empty ? 0 : -1;

    int left = 1;
    for (int len = 1; len <= MAX_BITS; len++) {
        left <<= 1;
        left -= (int)h->count[len];
        if (left < 0) return -1;
    }
    if (left != 0 && !(allow_single && h->count[1] == 1 &&
                       h->count[0] + 1 == num_syms)) return -1;

    offs[1] = 0;
    for (int len = 1; len < MAX_BITS; len++) {
        offs[len + 1] = (uint16_t)(offs[len] + h->count[len]);
    }
    for (int sym = 0; sym < num_syms; sym++) {
        if (lens[sym] != 0) {
            h->symbol[offs[lens[sym]]++] = (uint16_t)sym;
        }
    }
    return 0;
}

static int huff_decode(bit_reader_t *br, const huff_t *h, int *out_sym) {
    int code = 0, first = 0, index = 0;
    for (int len = 1; len <= MAX_BITS; len++) {
        uint32_t bit = 0;
        if (br_bits(br, 1, &bit) != 0) return -1;
        code |= (int)bit;
        int cnt = (int)h->count[len];
        if (code >= first && code - first < cnt) {
            *out_sym = (int)h->symbol[index + (code - first)];
            return 0;
        }
        index += cnt;
        first += cnt;
        first <<= 1;
        code <<= 1;
    }
    return -1;
}

static int decode_codes(bit_reader_t *br, const huff_t *lit_h, const huff_t *dist_h,
                        uint8_t *dst, size_t dst_cap, size_t *out_pos) {
    static const uint16_t lbase[29] = {
        3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,
        35,43,51,59,67,83,99,115,131,163,195,227,258
    };
    static const uint8_t lextra[29] = {
        0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,
        3,3,3,3,4,4,4,4,5,5,5,5,0
    };
    static const uint16_t dbase[30] = {
        1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,
        257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577
    };
    static const uint8_t dextra[30] = {
        0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,
        7,7,8,8,9,9,10,10,11,11,12,12,13,13
    };

    for (;;) {
        int sym = 0;
        if (huff_decode(br, lit_h, &sym) != 0) return FIPS_INFLATE_ERR_DATA;
        if (sym < 256) {
            if (*out_pos >= dst_cap) return FIPS_INFLATE_ERR_OVER;
            dst[(*out_pos)++] = (uint8_t)sym;
        } else if (sym == 256) {
            return FIPS_INFLATE_OK;
        } else {
            int lidx = sym - 257;
            if (lidx < 0 || lidx >= 29) return FIPS_INFLATE_ERR_DATA;
            uint32_t ex = 0;
            if (br_bits(br, lextra[lidx], &ex) != 0) return FIPS_INFLATE_ERR_DATA;
            size_t match_len = (size_t)lbase[lidx] + (size_t)ex;

            int dsym = 0;
            if (huff_decode(br, dist_h, &dsym) != 0 || dsym >= 30) return FIPS_INFLATE_ERR_DATA;
            uint32_t dex = 0;
            if (br_bits(br, dextra[dsym], &dex) != 0) return FIPS_INFLATE_ERR_DATA;
            size_t dist = (size_t)dbase[dsym] + (size_t)dex;
            if (dist == 0 || dist > *out_pos) return FIPS_INFLATE_ERR_DATA;
            if (match_len > dst_cap - *out_pos) return FIPS_INFLATE_ERR_OVER;
            for (size_t k = 0; k < match_len; k++) {
                dst[*out_pos] = dst[*out_pos - dist];
                (*out_pos)++;
            }
        }
    }
}

static int decode_fixed(bit_reader_t *br, uint8_t *dst, size_t dst_cap, size_t *out_pos) {
    uint8_t ll[288], dl[32];
    for (int i = 0; i <= 143; i++) ll[i] = 8;
    for (int i = 144; i <= 255; i++) ll[i] = 9;
    for (int i = 256; i <= 279; i++) ll[i] = 7;
    for (int i = 280; i <= 287; i++) ll[i] = 8;
    for (int i = 0; i < 32; i++) dl[i] = 5;

    huff_t lit_h, dist_h;
    if (huff_build(&lit_h, ll, 288, 0, 0) != 0 || huff_build(&dist_h, dl, 32, 0, 0) != 0) {
        return FIPS_INFLATE_ERR_DATA;
    }
    return decode_codes(br, &lit_h, &dist_h, dst, dst_cap, out_pos);
}

static int decode_dynamic(bit_reader_t *br, uint8_t *dst, size_t dst_cap, size_t *out_pos) {
    static const uint8_t cl_order[19] = {
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
    };
    uint32_t hlit = 0, hdist = 0, hclen = 0;
    if (br_bits(br, 5, &hlit) != 0 || br_bits(br, 5, &hdist) != 0 || br_bits(br, 4, &hclen) != 0) {
        return FIPS_INFLATE_ERR_DATA;
    }
    int nlit = (int)hlit + 257;
    int ndist = (int)hdist + 1;
    int nclen = (int)hclen + 4;
    if (nlit > MAX_LCODES || ndist > MAX_DCODES) return FIPS_INFLATE_ERR_DATA;

    uint8_t cl_lens[19];
    for (int i = 0; i < 19; i++) cl_lens[i] = 0;
    for (int i = 0; i < nclen; i++) {
        uint32_t v = 0;
        if (br_bits(br, 3, &v) != 0) return FIPS_INFLATE_ERR_DATA;
        cl_lens[cl_order[i]] = (uint8_t)v;
    }

    huff_t cl_h;
    if (huff_build(&cl_h, cl_lens, 19, 0, 0) != 0) return FIPS_INFLATE_ERR_DATA;

    uint8_t lens[MAX_LCODES + MAX_DCODES];
    int total = nlit + ndist;
    int idx = 0;
    while (idx < total) {
        int sym = 0;
        if (huff_decode(br, &cl_h, &sym) != 0) return FIPS_INFLATE_ERR_DATA;
        if (sym < 16) {
            lens[idx++] = (uint8_t)sym;
        } else {
            uint32_t rep = 0;
            uint8_t val = 0;
            if (sym == 16) {
                if (idx == 0 || br_bits(br, 2, &rep) != 0) return FIPS_INFLATE_ERR_DATA;
                val = lens[idx - 1];
                rep += 3;
            } else if (sym == 17) {
                if (br_bits(br, 3, &rep) != 0) return FIPS_INFLATE_ERR_DATA;
                rep += 3;
            } else {
                if (br_bits(br, 7, &rep) != 0) return FIPS_INFLATE_ERR_DATA;
                rep += 11;
            }
            if (idx + (int)rep > total) return FIPS_INFLATE_ERR_DATA;
            for (uint32_t k = 0; k < rep; k++) lens[idx++] = val;
        }
    }

    huff_t lit_h, dist_h;
    if (lens[256] == 0 || huff_build(&lit_h, lens, nlit, 1, 0) != 0 ||
        huff_build(&dist_h, lens + nlit, ndist, 1, 1) != 0) {
        return FIPS_INFLATE_ERR_DATA;
    }
    return decode_codes(br, &lit_h, &dist_h, dst, dst_cap, out_pos);
}

static uint32_t adler32_calc(const uint8_t *buf, size_t len) {
    uint32_t s1 = 1U, s2 = 0U;
    for (size_t i = 0; i < len; i++) {
        s1 = (s1 + buf[i]) % 65521U;
        s2 = (s2 + s1) % 65521U;
    }
    return (s2 << 16) | s1;
}

int fips_deflate_inflate_member(const uint8_t *src, size_t src_len,
                               uint8_t *dst, size_t dst_cap, size_t *out_len, size_t *consumed) {
    if (!src || !dst || !out_len || !consumed || src_len == 0U) return FIPS_INFLATE_ERR_ARG;
    bit_reader_t br = { src, src_len, 0U, 0U, 0 };
    size_t out_pos = 0;
    uint32_t bfinal = 0;

    do {
        uint32_t btype = 0;
        if (br_bits(&br, 1, &bfinal) != 0 || br_bits(&br, 2, &btype) != 0) {
            return FIPS_INFLATE_ERR_DATA;
        }
        if (btype == 0U) {
            br_align(&br);
            if (br.len - br.byte_pos < 4U) return FIPS_INFLATE_ERR_DATA;
            uint16_t len = (uint16_t)br.src[br.byte_pos] | ((uint16_t)br.src[br.byte_pos + 1U] << 8);
            uint16_t nlen = (uint16_t)br.src[br.byte_pos + 2U] | ((uint16_t)br.src[br.byte_pos + 3U] << 8);
            br.byte_pos += 4U;
            if ((uint16_t)(len ^ 0xFFFFU) != nlen) return FIPS_INFLATE_ERR_DATA;
            if (len > br.len - br.byte_pos) return FIPS_INFLATE_ERR_DATA;
            if (len > dst_cap - out_pos) return FIPS_INFLATE_ERR_OVER;
            for (uint16_t i = 0; i < len; i++) dst[out_pos++] = br.src[br.byte_pos++];
        } else if (btype == 1U) {
            int rc = decode_fixed(&br, dst, dst_cap, &out_pos);
            if (rc != FIPS_INFLATE_OK) return rc;
        } else if (btype == 2U) {
            int rc = decode_dynamic(&br, dst, dst_cap, &out_pos);
            if (rc != FIPS_INFLATE_OK) return rc;
        } else {
            return FIPS_INFLATE_ERR_DATA;
        }
    } while (bfinal == 0U);
    *consumed = br.byte_pos;
    *out_len = out_pos;
    return FIPS_INFLATE_OK;
}

int fips_deflate_inflate(const uint8_t *src, size_t src_len,
                         uint8_t *dst, size_t dst_cap, size_t *out_len) {
    if (!out_len) return FIPS_INFLATE_ERR_ARG;
    size_t decoded, consumed;
    int rc = fips_deflate_inflate_member(src, src_len, dst, dst_cap, &decoded, &consumed);
    if (rc != FIPS_INFLATE_OK) return rc;
    if (consumed != src_len) return FIPS_INFLATE_ERR_DATA;
    *out_len = decoded;
    return FIPS_INFLATE_OK;
}

int fips_zlib_inflate(const uint8_t *src, size_t src_len,
                      uint8_t *dst, size_t dst_cap, size_t *out_len) {
    if (!src || !dst || !out_len || src_len < 6U) return FIPS_INFLATE_ERR_ARG;
    uint8_t cmf = src[0], flg = src[1];
    if ((cmf & 0x0FU) != 8U || (cmf >> 4) > 7U) return FIPS_INFLATE_ERR_HEADER;
    if (((uint16_t)cmf * 256U + (uint16_t)flg) % 31U != 0U) return FIPS_INFLATE_ERR_HEADER;
    if ((flg & 0x20U) != 0U) return FIPS_INFLATE_ERR_HEADER; /* FDICT not supported */

    size_t out_pos = 0;
    int rc = fips_deflate_inflate(src + 2U, src_len - 6U, dst, dst_cap, &out_pos);
    if (rc != FIPS_INFLATE_OK) return rc;

    uint32_t expected = ((uint32_t)src[src_len - 4U] << 24) |
                        ((uint32_t)src[src_len - 3U] << 16) |
                        ((uint32_t)src[src_len - 2U] << 8) |
                        (uint32_t)src[src_len - 1U];
    if (adler32_calc(dst, out_pos) != expected) return FIPS_INFLATE_ERR_ADLER;
    *out_len = out_pos;
    return FIPS_INFLATE_OK;
}
