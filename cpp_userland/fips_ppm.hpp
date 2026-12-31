#pragma once

extern "C" {
#include "fips_png.h"
}

inline bool ppm_space(uint8_t c) noexcept {
    return c == ' ' || (c >= 9U && c <= 13U);
}

inline int ppm_read_u32(const uint8_t* data, size_t len, size_t& pos, uint32_t& out) noexcept {
    while (pos < len) {
        if (data[pos] == '#') {
            while (pos < len && data[pos] != '\n' && data[pos] != '\r') ++pos;
        } else if (ppm_space(data[pos])) {
            ++pos;
        } else {
            break;
        }
    }
    if (pos >= len || data[pos] < '0' || data[pos] > '9') return -1;
    uint64_t v = 0;
    while (pos < len && data[pos] >= '0' && data[pos] <= '9') {
        v = v * 10ULL + static_cast<uint64_t>(data[pos++] - '0');
        if (v > 65535ULL) return -1;
    }
    out = static_cast<uint32_t>(v);
    return 0;
}

inline int decode_ppm_p6(const uint8_t* src, size_t len, uint32_t* out, size_t max_pixels, fips_img_info_t* info) noexcept {
    if (!src || !out || !info || len < 11U || src[0] != 'P' || src[1] != '6' || !ppm_space(src[2])) return -1;
    size_t pos = 2U;
    uint32_t w = 0, h = 0, maxv = 0;
    if (ppm_read_u32(src, len, pos, w) != 0 || ppm_read_u32(src, len, pos, h) != 0 ||
        ppm_read_u32(src, len, pos, maxv) != 0 || pos >= len || !ppm_space(src[pos])) return -1;
    // CRLF is one line ending even on short input. Never skip binary whitespace or '#'.
    const uint8_t sep = src[pos++];
    if (w == 0U || h == 0U || w > FIPS_IMG_MAX_DIM || h > FIPS_IMG_MAX_DIM || maxv != 255U) return -1;
    if (w > max_pixels / h || w > FIPS_IMG_MAX_PIXELS / h) return -1;
    const size_t pixels = static_cast<size_t>(w) * h;
    if (sep == '\r' && pos < len && src[pos] == '\n') ++pos;
    if (pixels > (len - pos) / 3U) return -1;
    for (size_t i = 0; i < pixels; ++i) {
        const size_t off = pos + i * 3U;
        out[i] = 0xFF000000U | (static_cast<uint32_t>(src[off]) << 16) |
                 (static_cast<uint32_t>(src[off + 1]) << 8) | src[off + 2];
    }
    info->width = w;
    info->height = h;
    info->color_type = 2U;
    info->bit_depth = 8U;
    return 0;
}
