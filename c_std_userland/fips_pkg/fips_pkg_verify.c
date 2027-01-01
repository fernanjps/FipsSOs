/*
 * FipSOs v10.18.1 - fips_pkg_verify.c
 * Gzip member inflater (CRC32 + ISIZE verified) and .apk digest verifier
 * supporting SHA-256 (sha256:<hex>, 64-hex, Q2<b64>) and Alpine v2 Q1<b64>.
 */

#include "fips_pkg.h"
#include "fips_inflate.h"
#include "sha256_hkdf.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

static uint32_t crc32_calc(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1U));
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint16_t le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t rotl32(uint32_t x, unsigned n) { return (x << n) | (x >> (32U - n)); }

/* Compact SHA-1 exclusively for upstream Alpine APKINDEX C:Q1<base64> control-stream hashes. */
static void sha1_calc(const uint8_t *data, size_t len, uint8_t out[20]) {
    uint32_t h[5] = { 0x67452301U, 0xEFCDAB89U, 0x98BADCFEU, 0x10325476U, 0xC3D2E1F0U };
    uint64_t total_bits = (uint64_t)len * 8ULL;
    size_t nblocks = (len + 9U + 63U) / 64U;
    for (size_t blk = 0; blk < nblocks; blk++) {
        uint8_t chunk[64];
        memset(chunk, 0, sizeof(chunk));
        size_t off = blk * 64U;
        if (off < len) {
            size_t take = len - off;
            if (take > 64U) take = 64U;
            memcpy(chunk, data + off, take);
            if (take < 64U) chunk[take] = 0x80U;
        } else if (off == len) {
            chunk[0] = 0x80U;
        }
        if (blk == nblocks - 1U) {
            for (int i = 0; i < 8; i++) chunk[56 + i] = (uint8_t)(total_bits >> (56 - i * 8));
        }
        uint32_t w[80];
        for (int i = 0; i < 16; i++) {
            w[i] = ((uint32_t)chunk[i * 4] << 24) | ((uint32_t)chunk[i * 4 + 1] << 16) |
                   ((uint32_t)chunk[i * 4 + 2] << 8) | (uint32_t)chunk[i * 4 + 3];
        }
        for (int i = 16; i < 80; i++) w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; i++) {
            uint32_t f, k;
            if (i < 20)      { f = (b & c) | ((~b) & d); k = 0x5A827999U; }
            else if (i < 40) { f = b ^ c ^ d;            k = 0x6ED9EBA1U; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCU; }
            else             { f = b ^ c ^ d;            k = 0xCA62C1D6U; }
            uint32_t t = rotl32(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rotl32(b, 30); b = a; a = t;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
    }
    for (int i = 0; i < 5; i++) {
        out[i * 4]     = (uint8_t)(h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(h[i] & 0xFFU);
    }
}

static int b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int b64_decode(const char *src, uint8_t *dst, size_t cap, size_t *out_len) {
    size_t slen = strlen(src), pos = 0;
    if (slen == 0 || (slen % 4) != 0) return -1;
    for (size_t i = 0; i < slen; i += 4) {
        int a = b64_val(src[i]), b = b64_val(src[i + 1]);
        int c = (src[i + 2] == '=') ? -2 : b64_val(src[i + 2]);
        int d = (src[i + 3] == '=') ? -2 : b64_val(src[i + 3]);
        if (a < 0 || b < 0 || c == -1 || d == -1) return -1;
        if ((c == -2 || d == -2) && i + 4 != slen) return -1;
        if (c == -2 && (d != -2 || (b & 15))) return -1;
        if (c >= 0 && d == -2 && (c & 3)) return -1;
        if (pos >= cap) return -1;
        dst[pos++] = (uint8_t)((a << 2) | (b >> 4));
        if (c != -2) {
            if (pos >= cap) return -1;
            dst[pos++] = (uint8_t)(((b & 0xF) << 4) | (c >> 2));
            if (d != -2) {
                if (pos >= cap) return -1;
                dst[pos++] = (uint8_t)(((c & 0x3) << 6) | d);
            }
        }
    }
    *out_len = pos;
    return 0;
}

static int hex_decode_32(const char *hex, uint8_t out[32]) {
    if (!hex || strlen(hex) != 64) return -1;
    for (int i = 0; i < 32; i++) {
        unsigned hi, lo;
        char c0 = (char)tolower((unsigned char)hex[i * 2]);
        char c1 = (char)tolower((unsigned char)hex[i * 2 + 1]);
        if (c0 >= '0' && c0 <= '9') hi = (unsigned)(c0 - '0');
        else if (c0 >= 'a' && c0 <= 'f') hi = (unsigned)(c0 - 'a' + 10);
        else return -1;
        if (c1 >= '0' && c1 <= '9') lo = (unsigned)(c1 - '0');
        else if (c1 >= 'a' && c1 <= 'f') lo = (unsigned)(c1 - 'a' + 10);
        else return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static void sha256_hex(const uint8_t d[32], char hex[65]) {
    static const char H[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        hex[i * 2] = H[(d[i] >> 4) & 0xFU];
        hex[i * 2 + 1] = H[d[i] & 0xFU];
    }
    hex[64] = '\0';
}

int fips_pkg_inflate_gzip_member(const uint8_t *src, size_t src_len,
                                 uint8_t **out_buf, size_t *out_len,
                                 size_t *consumed, size_t max_out) {
    if (!out_buf || !out_len || !consumed) return FIPS_PKG_ERR_ARG;
    *out_buf = NULL;
    *out_len = *consumed = 0;
    if (max_out > FIPS_PKG_MAX_MEMBER_BYTES) max_out = FIPS_PKG_MAX_MEMBER_BYTES;
    if (!src || !max_out || src_len < 18U || src[0] != 0x1FU || src[1] != 0x8BU || src[2] != 8U) {
        return FIPS_PKG_ERR_FORMAT;
    }
    uint8_t flg = src[3];
    if ((flg & 0xE0U) != 0U) return FIPS_PKG_ERR_FORMAT;
    size_t pos = 10U, trailer = src_len - 8U;
    if (flg & 0x04U) {
        if (pos + 2U > trailer) return FIPS_PKG_ERR_FORMAT;
        uint16_t xlen = le16(src + pos);
        pos += 2U;
        if (xlen > trailer - pos) return FIPS_PKG_ERR_FORMAT;
        pos += xlen;
    }
    if (flg & 0x08U) { while (pos < trailer && src[pos]) pos++; if (pos >= trailer) return FIPS_PKG_ERR_FORMAT; pos++; }
    if (flg & 0x10U) { while (pos < trailer && src[pos]) pos++; if (pos >= trailer) return FIPS_PKG_ERR_FORMAT; pos++; }
    if (flg & 0x02U) {
        if (pos + 2U > trailer) return FIPS_PKG_ERR_FORMAT;
        if ((uint16_t)(crc32_calc(src, pos) & 0xFFFFU) != le16(src + pos)) return FIPS_PKG_ERR_FORMAT;
        pos += 2U;
    }
    if (pos >= trailer) return FIPS_PKG_ERR_FORMAT;

    size_t cap = 65536U;
    if (cap > max_out) cap = max_out;
    for (;;) {
        uint8_t *buf = malloc(cap);
        if (!buf) return FIPS_PKG_ERR_IO;
        size_t dec_len = 0, def_used = 0;
        int rc = fips_deflate_inflate_member(src + pos, trailer - pos, buf, cap, &dec_len, &def_used);
        if (rc == FIPS_INFLATE_ERR_OVER && cap < max_out) {
            free(buf);
            cap = (cap <= max_out / 2U) ? (cap * 2U) : max_out;
            continue;
        }
        if (rc != FIPS_INFLATE_OK) {
            free(buf);
            return FIPS_PKG_ERR_FORMAT;
        }
        if (!def_used || def_used > trailer - pos || dec_len > cap ||
            (dec_len > 65536 && (dec_len - 1) / 512 >= def_used)) {
            free(buf);
            return FIPS_PKG_ERR_FORMAT;
        }
        size_t tr = pos + def_used;
        if (crc32_calc(buf, dec_len) != le32(src + tr) ||
            (uint32_t)(dec_len & 0xFFFFFFFFU) != le32(src + tr + 4U)) {
            free(buf);
            return FIPS_PKG_ERR_DIGEST;
        }
        *out_buf = buf;
        *out_len = dec_len;
        *consumed = tr + 8U;
        return FIPS_PKG_OK;
    }
}

/* A Q1 authenticates the compressed control member. Its .PKGINFO must bind
   the entire following compressed data stream, including any trailing bytes. */
static int control_hash(const uint8_t *tar, size_t len, uint8_t hash[32]) {
    size_t off = 0;
    int rc, found = 0;
    fips_tar_entry_t e;
    while ((rc = fips_tar_next(tar, len, &off, &e)) > 0) {
        if (e.type != '0') return -1;
        if (strcmp(e.path, ".PKGINFO")) {
            if (strncmp(e.path, ".pre-", 5) && strncmp(e.path, ".post-", 6) &&
                strcmp(e.path, ".trigger")) return -1;
            continue;
        }
        if (found || memchr(e.data, 0, e.size)) return -1;
        for (size_t i = 0; i < e.size;) {
            const uint8_t *nl = memchr(e.data+i, '\n', e.size-i);
            size_t end = nl ? (size_t)(nl-e.data) : e.size;
            if (end-i >= 11 && !memcmp(e.data+i, "datahash = ", 11)) {
                if (found || end-i != 75) return -1;
                char hex[65] = {0};
                memcpy(hex, e.data+i+11, 64);
                if (hex_decode_32(hex, hash)) return -1;
                found = 1;
            }
            i = end + 1;
        }
    }
    return !rc && found ? 0 : -1;
}

int fips_pkg_verify_apk_digest(const uint8_t *apk, size_t apk_len,
                               const char *expected_checksum, uint64_t expected_size,
                               char out_sha256_hex[65]) {
    if (!apk || !out_sha256_hex || apk_len > FIPS_PKG_MAX_APK_BYTES || apk_len < 18U || !expected_checksum || !*expected_checksum) {
        return FIPS_PKG_ERR_DIGEST;
    }
    if (expected_size > 0 && apk_len != expected_size) {
        return FIPS_PKG_ERR_DIGEST;
    }
    uint8_t full_sha[32];
    fips_sha256(apk, apk_len, full_sha);
    sha256_hex(full_sha, out_sha256_hex);

    if (strncmp(expected_checksum, "sha256:", 7) == 0 || strlen(expected_checksum) == 64) {
        const char *hex = (strncmp(expected_checksum, "sha256:", 7) == 0)
            ? (expected_checksum + 7) : expected_checksum;
        uint8_t exp[32];
        if (hex_decode_32(hex, exp) != 0) return FIPS_PKG_ERR_DIGEST;
        return fips_ct_memcmp(full_sha, exp, 32) == 0 ? FIPS_PKG_OK : FIPS_PKG_ERR_DIGEST;
    }
    if (strncmp(expected_checksum, "Q2", 2) == 0) {
        uint8_t exp[36];
        size_t elen = 0;
        if (b64_decode(expected_checksum + 2, exp, sizeof(exp), &elen) != 0 || elen != 32) {
            return FIPS_PKG_ERR_DIGEST;
        }
        return fips_ct_memcmp(full_sha, exp, 32) == 0 ? FIPS_PKG_OK : FIPS_PKG_ERR_DIGEST;
    }
    if (strncmp(expected_checksum, "Q1", 2) == 0) {
        uint8_t exp[24];
        size_t elen = 0;
        if (b64_decode(expected_checksum + 2, exp, sizeof(exp), &elen) != 0 || elen != 20) {
            return FIPS_PKG_ERR_DIGEST;
        }
        size_t off = 0;
        for (int i = 0; i < 2 && off < apk_len; ++i) {
            uint8_t *dec = NULL;
            size_t dlen = 0, used = 0;
            if (fips_pkg_inflate_gzip_member(apk + off, apk_len - off, &dec, &dlen, &used,
                                             FIPS_PKG_MAX_MEMBER_BYTES) != FIPS_PKG_OK) {
                return FIPS_PKG_ERR_DIGEST;
            }
            if (!i && dlen >= 512 && !memcmp(dec, ".SIGN.", 6)) {
                size_t pos = 0;
                fips_tar_entry_t e;
                int more;
                while ((more = fips_tar_next(dec, dlen, &pos, &e)) > 0)
                    if (e.type != '0' || strncmp(e.path, ".SIGN.", 6)) { more = -1; break; }
                free(dec);
                if (more) return FIPS_PKG_ERR_DIGEST;
            } else {
                uint8_t got[20], want_data[32], got_data[32];
                sha1_calc(apk + off, used, got);
                int bad = fips_ct_memcmp(got, exp, 20) || control_hash(dec, dlen, want_data);
                free(dec);
                off += used;
                if (bad || off >= apk_len) return FIPS_PKG_ERR_DIGEST;
                fips_sha256(apk + off, apk_len - off, got_data);
                return fips_ct_memcmp(got_data, want_data, 32) ? FIPS_PKG_ERR_DIGEST : 0;
            }
            off += used;
        }
        return FIPS_PKG_ERR_DIGEST;
    }
    return FIPS_PKG_ERR_DIGEST;
}
