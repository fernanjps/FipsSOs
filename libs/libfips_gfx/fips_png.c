#include "fips_png.h"
#include "fips_inflate.h"

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint16_t read_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t crc32_chunk(const uint8_t *type_and_data, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t)type_and_data[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1U));
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

static uint8_t paeth_pred(uint8_t a, uint8_t b, uint8_t c) {
    int p = (int)a + (int)b - (int)c;
    int pa = p - (int)a; if (pa < 0) pa = -pa;
    int pb = p - (int)b; if (pb < 0) pb = -pb;
    int pc = p - (int)c; if (pc < 0) pc = -pc;
    if (pa <= pb && pa <= pc) return a;
    if (pb <= pc) return b;
    return c;
}

static int tag_eq(const uint8_t *p, char a, char b, char c, char d) {
    return p[0] == (uint8_t)a && p[1] == (uint8_t)b && p[2] == (uint8_t)c && p[3] == (uint8_t)d;
}

int fips_png_decode(const uint8_t *data, size_t len,
                    uint32_t *out_argb, size_t max_pixels,
                    uint8_t *scratch, size_t scratch_cap,
                    fips_img_info_t *info) {
    static const uint8_t sig[8] = { 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A };
    if (!data || !out_argb || !scratch || len < 33U) return -1;
    for (size_t i = 0; i < 8U; i++) {
        if (data[i] != sig[i]) return -1;
    }

    size_t pos = 8U;
    int saw_ihdr = 0, saw_iend = 0, idat_ended = 0;
    uint32_t w = 0, h = 0;
    uint8_t depth = 0, ctype = 0;
    size_t idat_len = 0;

    while (len - pos >= 12U) {
        uint32_t clen = read_be32(data + pos);
        const uint8_t *ctype_ptr = data + pos + 4U;
        if (clen > 0x7FFFFFFFU || (size_t)clen > len - pos - 12U) return -1;
        if (!saw_ihdr && !tag_eq(ctype_ptr, 'I', 'H', 'D', 'R')) return -1;
        uint32_t expected_crc = read_be32(data + pos + 8U + clen);
        if (crc32_chunk(ctype_ptr, 4U + (size_t)clen) != expected_crc) return -1;

        const uint8_t *cdata = ctype_ptr + 4U;
        if (tag_eq(ctype_ptr, 'I', 'H', 'D', 'R')) {
            if (saw_ihdr || clen != 13U) return -1;
            w = read_be32(cdata);
            h = read_be32(cdata + 4U);
            depth = cdata[8];
            ctype = cdata[9];
            if (w == 0 || h == 0 || w > FIPS_IMG_MAX_DIM || h > FIPS_IMG_MAX_DIM) return -1;
            if ((size_t)w * (size_t)h > max_pixels || (size_t)w * (size_t)h > FIPS_IMG_MAX_PIXELS) return -1;
            if (depth != 8U || (ctype != 2U && ctype != 6U)) return -1;
            if (cdata[10] != 0U || cdata[11] != 0U || cdata[12] != 0U) return -1;
            saw_ihdr = 1;
        } else if (tag_eq(ctype_ptr, 'I', 'D', 'A', 'T')) {
            if (idat_ended) return -1;
            if ((size_t)clen > scratch_cap - idat_len) return -1;
            for (size_t i = 0; i < (size_t)clen; i++) scratch[idat_len++] = cdata[i];
        } else if (tag_eq(ctype_ptr, 'I', 'E', 'N', 'D')) {
            if (clen != 0U || len - pos != 12U) return -1;
            saw_iend = 1;
            break;
        } else if (idat_len != 0U) {
            idat_ended = 1;
        }
        pos += 12U + (size_t)clen;
    }

    if (!saw_ihdr || !saw_iend || idat_len == 0U) return -1;

    size_t bpp = (ctype == 6U) ? 4U : 3U;
    size_t row_bytes = (size_t)w * bpp;
    size_t raw_needed = (size_t)h * (row_bytes + 1U);
    if (raw_needed > scratch_cap - idat_len) return -1;

    uint8_t *raw = scratch + idat_len;
    size_t raw_out = 0;
    if (fips_zlib_inflate(scratch, idat_len, raw, raw_needed, &raw_out) != FIPS_INFLATE_OK) {
        return -1;
    }
    if (raw_out != raw_needed) return -1;

    for (uint32_t y = 0; y < h; y++) {
        uint8_t *cur = raw + (size_t)y * (row_bytes + 1U);
        const uint8_t *prev = (y > 0) ? (raw + (size_t)(y - 1U) * (row_bytes + 1U) + 1U) : NULL;
        uint8_t filter = cur[0];
        uint8_t *row = cur + 1U;
        if (filter > 4U) return -1;

        for (size_t x = 0; x < row_bytes; x++) {
            uint8_t a = (x >= bpp) ? row[x - bpp] : 0U;
            uint8_t b = prev ? prev[x] : 0U;
            uint8_t c = (prev && x >= bpp) ? prev[x - bpp] : 0U;
            if (filter == 1U) row[x] = (uint8_t)(row[x] + a);
            else if (filter == 2U) row[x] = (uint8_t)(row[x] + b);
            else if (filter == 3U) row[x] = (uint8_t)(row[x] + (uint8_t)(((uint16_t)a + (uint16_t)b) >> 1));
            else if (filter == 4U) row[x] = (uint8_t)(row[x] + paeth_pred(a, b, c));
        }

        uint32_t *dst_row = out_argb + (size_t)y * (size_t)w;
        for (uint32_t x = 0; x < w; x++) {
            const uint8_t *px = row + (size_t)x * bpp;
            uint8_t r = px[0], g = px[1], bl = px[2];
            uint8_t al = (bpp == 4U) ? px[3] : 0xFFU;
            dst_row[x] = ((uint32_t)al << 24) | ((uint32_t)r << 16) | ((uint32_t)g << 8) | (uint32_t)bl;
        }
    }

    if (info) {
        info->width = w;
        info->height = h;
        info->color_type = ctype;
        info->bit_depth = depth;
    }
    return 0;
}

int fips_bmp_decode(const uint8_t *data, size_t len,
                    uint32_t *out_argb, size_t max_pixels,
                    fips_img_info_t *info) {
    if (!data || !out_argb || len < 54U) return -1;
    if (data[0] != 'B' || data[1] != 'M') return -1;
    uint32_t pix_off = read_le32(data + 10U);
    uint32_t dib_sz = read_le32(data + 14U);
    if (dib_sz < 40U || pix_off < 14U || dib_sz > pix_off - 14U || pix_off >= len) return -1;

    int32_t raw_w = (int32_t)read_le32(data + 18U);
    int32_t raw_h = (int32_t)read_le32(data + 22U);
    uint16_t planes = read_le16(data + 26U);
    uint16_t bpp = read_le16(data + 28U);
    uint32_t comp = read_le32(data + 30U);
    if (raw_w <= 0 || raw_h == 0 || planes != 1U || comp != 0U) return -1;
    if (bpp != 24U && bpp != 32U) return -1;

    int top_down = raw_h < 0;
    uint32_t w = (uint32_t)raw_w;
    uint32_t h = (uint32_t)(top_down ? -(int64_t)raw_h : raw_h);
    if (w > FIPS_IMG_MAX_DIM || h > FIPS_IMG_MAX_DIM) return -1;
    if ((size_t)w * (size_t)h > max_pixels || (size_t)w * (size_t)h > FIPS_IMG_MAX_PIXELS) return -1;

    size_t byte_pp = (size_t)(bpp / 8U);
    size_t row_stride = ((size_t)w * byte_pp + 3U) & ~3U;
    if (row_stride * (size_t)h > len - pix_off) return -1;

    for (uint32_t y = 0; y < h; y++) {
        uint32_t src_y = top_down ? y : (h - 1U - y);
        const uint8_t *srow = data + pix_off + (size_t)src_y * row_stride;
        uint32_t *drow = out_argb + (size_t)y * (size_t)w;
        for (uint32_t x = 0; x < w; x++) {
            const uint8_t *px = srow + (size_t)x * byte_pp;
            uint8_t al = (byte_pp == 4U) ? px[3] : 0xFFU;
            drow[x] = ((uint32_t)al << 24) | ((uint32_t)px[2] << 16) | ((uint32_t)px[1] << 8) | (uint32_t)px[0];
        }
    }

    if (info) {
        info->width = w;
        info->height = h;
        info->color_type = (bpp == 32U) ? 6U : 2U;
        info->bit_depth = 8U;
    }
    return 0;
}
