#include "fips_surface.h"

uint32_t fips_blend_pixel(uint32_t dst, uint32_t src_argb) {
    uint32_t sa = (src_argb >> 24) & 0xFFU;
    if (sa == 0U) return dst;
    if (sa == 255U) return src_argb;

    uint32_t inv = 255U - sa;
    uint32_t sr = (src_argb >> 16) & 0xFFU;
    uint32_t sg = (src_argb >> 8) & 0xFFU;
    uint32_t sb = src_argb & 0xFFU;

    uint32_t da = (dst >> 24) & 0xFFU;
    uint32_t dr = (dst >> 16) & 0xFFU;
    uint32_t dg = (dst >> 8) & 0xFFU;
    uint32_t db = dst & 0xFFU;

    uint32_t oa = sa + ((da * inv + 127U) / 255U);
    uint32_t or_ = (sr * sa + dr * inv + 127U) / 255U;
    uint32_t og = (sg * sa + dg * inv + 127U) / 255U;
    uint32_t ob = (sb * sa + db * inv + 127U) / 255U;
    return (oa << 24) | (or_ << 16) | (og << 8) | ob;
}

static uint32_t scale_alpha(uint32_t argb, uint32_t alpha_255) {
    uint32_t a = ((argb >> 24) & 0xFFU);
    uint32_t na = (a * alpha_255 + 127U) / 255U;
    return (na << 24) | (argb & 0x00FFFFFFU);
}

static uint32_t isqrt_u32(uint32_t v) {
    uint32_t res = 0U, bit = 1U << 30;
    while (bit > v) bit >>= 2;
    while (bit != 0U) {
        if (v >= res + bit) {
            v -= res + bit;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    return res;
}

static uint32_t corner_coverage(int32_t px, int32_t py, int32_t x, int32_t y,
                                int32_t w, int32_t h, int32_t r) {
    if (r <= 0) return 255U;
    int32_t cx = (px < x + r) ? (x + r - px) : (px >= x + w - r ? (px - (x + w - r - 1)) : 0);
    int32_t cy = (py < y + r) ? (y + r - py) : (py >= y + h - r ? (py - (y + h - r - 1)) : 0);
    if (cx == 0 || cy == 0) return 255U;
    uint32_t d_fp = isqrt_u32((uint32_t)((cx * cx + cy * cy) * 256));
    int32_t r_fp = r * 16;
    if ((int32_t)d_fp <= r_fp - 8) return 255U;
    if ((int32_t)d_fp >= r_fp + 8) return 0U;
    return (uint32_t)(((r_fp + 8 - (int32_t)d_fp) * 255) / 16);
}

void fips_surface_clear(fips_surface_t *s, uint32_t argb) {
    if (!s || !s->pixels) return;
    for (uint32_t y = 0; y < s->height; y++) {
        uint32_t *row = s->pixels + (size_t)y * (size_t)s->stride;
        for (uint32_t x = 0; x < s->width; x++) row[x] = argb;
    }
}

void fips_surface_fill_rect(fips_surface_t *s, int32_t x, int32_t y, int32_t w, int32_t h, uint32_t argb) {
    if (!s || !s->pixels || w <= 0 || h <= 0) return;
    int32_t x0 = x < 0 ? 0 : x;
    int32_t y0 = y < 0 ? 0 : y;
    int32_t x1 = (x + w > (int32_t)s->width) ? (int32_t)s->width : (x + w);
    int32_t y1 = (y + h > (int32_t)s->height) ? (int32_t)s->height : (y + h);
    for (int32_t py = y0; py < y1; py++) {
        uint32_t *row = s->pixels + (size_t)py * (size_t)s->stride;
        for (int32_t px = x0; px < x1; px++) {
            row[px] = fips_blend_pixel(row[px], argb);
        }
    }
}

void fips_surface_rounded_rect(fips_surface_t *s, int32_t x, int32_t y, int32_t w, int32_t h,
                               int32_t radius, uint32_t argb) {
    if (!s || !s->pixels || w <= 0 || h <= 0) return;
    if (radius * 2 > w) radius = w / 2;
    if (radius * 2 > h) radius = h / 2;
    int32_t x0 = x < 0 ? 0 : x;
    int32_t y0 = y < 0 ? 0 : y;
    int32_t x1 = (x + w > (int32_t)s->width) ? (int32_t)s->width : (x + w);
    int32_t y1 = (y + h > (int32_t)s->height) ? (int32_t)s->height : (y + h);
    for (int32_t py = y0; py < y1; py++) {
        uint32_t *row = s->pixels + (size_t)py * (size_t)s->stride;
        for (int32_t px = x0; px < x1; px++) {
            uint32_t cov = corner_coverage(px, py, x, y, w, h, radius);
            if (cov > 0U) {
                row[px] = fips_blend_pixel(row[px], scale_alpha(argb, cov));
            }
        }
    }
}

void fips_surface_drop_shadow(fips_surface_t *s, int32_t x, int32_t y, int32_t w, int32_t h,
                              int32_t radius, int32_t blur, int32_t offset_y, uint8_t alpha) {
    if (!s || !s->pixels || w <= 0 || h <= 0 || blur <= 0 || alpha == 0U) return;
    for (int32_t ring = blur; ring >= 1; ring--) {
        uint32_t ring_a = ((uint32_t)alpha * (uint32_t)(blur + 1 - ring)) / (uint32_t)(blur * blur);
        if (ring_a == 0U) ring_a = 1U;
        fips_surface_rounded_rect(
            s, x - ring / 2, y + offset_y - ring / 2, w + ring, h + ring,
            radius + ring / 2, (ring_a << 24)
        );
    }
}

void fips_surface_bevel_rim(fips_surface_t *s, int32_t x, int32_t y, int32_t w, int32_t h,
                            int32_t radius, uint32_t top_argb, uint32_t bottom_argb) {
    if (!s || !s->pixels || w <= 2 || h <= 2) return;
    int32_t inset = (radius > 2) ? (radius / 2) : 1;
    fips_surface_fill_rect(s, x + inset, y, w - inset * 2, 1, top_argb);
    fips_surface_fill_rect(s, x + inset, y + h - 1, w - inset * 2, 1, bottom_argb);
}

void fips_surface_blit_alpha(fips_surface_t *dst, const fips_surface_t *src, int32_t dx, int32_t dy) {
    if (!dst || !src || !dst->pixels || !src->pixels) return;
    for (uint32_t sy = 0; sy < src->height; sy++) {
        int32_t py = dy + (int32_t)sy;
        if (py < 0 || py >= (int32_t)dst->height) continue;
        const uint32_t *srow = src->pixels + (size_t)sy * (size_t)src->stride;
        uint32_t *drow = dst->pixels + (size_t)py * (size_t)dst->stride;
        for (uint32_t sx = 0; sx < src->width; sx++) {
            int32_t px = dx + (int32_t)sx;
            if (px < 0 || px >= (int32_t)dst->width) continue;
            drow[px] = fips_blend_pixel(drow[px], srow[sx]);
        }
    }
}

static uint32_t bilerp_argb(uint32_t c00, uint32_t c10, uint32_t c01, uint32_t c11,
                            uint32_t fx, uint32_t fy) {
    uint32_t ix = 256U - fx, iy = 256U - fy;
    uint32_t w00 = (ix * iy) >> 8, w10 = (fx * iy) >> 8;
    uint32_t w01 = (ix * fy) >> 8, w11 = (fx * fy) >> 8;
    uint32_t out = 0U;
    for (int shift = 0; shift <= 24; shift += 8) {
        uint32_t v = (((c00 >> shift) & 0xFFU) * w00 +
                      ((c10 >> shift) & 0xFFU) * w10 +
                      ((c01 >> shift) & 0xFFU) * w01 +
                      ((c11 >> shift) & 0xFFU) * w11) >> 8;
        if (v > 255U) v = 255U;
        out |= (v << shift);
    }
    return out;
}

void fips_surface_scale_bilinear(fips_surface_t *dst, const fips_surface_t *src,
                                 int32_t dx, int32_t dy, int32_t dw, int32_t dh) {
    if (!dst || !src || !dst->pixels || !src->pixels ||
        src->width == 0U || src->height == 0U || dw <= 0 || dh <= 0) return;

    uint32_t x_step = (src->width << 16) / (uint32_t)dw;
    uint32_t y_step = (src->height << 16) / (uint32_t)dh;

    for (int32_t y = 0; y < dh; y++) {
        int32_t py = dy + y;
        if (py < 0 || py >= (int32_t)dst->height) continue;
        uint32_t sy_fp = (uint32_t)y * y_step;
        uint32_t y0 = sy_fp >> 16;
        uint32_t y1 = (y0 + 1U < src->height) ? (y0 + 1U) : (src->height - 1U);
        uint32_t fy = (sy_fp >> 8) & 0xFFU;
        uint32_t *drow = dst->pixels + (size_t)py * (size_t)dst->stride;

        for (int32_t x = 0; x < dw; x++) {
            int32_t px = dx + x;
            if (px < 0 || px >= (int32_t)dst->width) continue;
            uint32_t sx_fp = (uint32_t)x * x_step;
            uint32_t x0 = sx_fp >> 16;
            uint32_t x1 = (x0 + 1U < src->width) ? (x0 + 1U) : (src->width - 1U);
            uint32_t fx = (sx_fp >> 8) & 0xFFU;

            uint32_t c00 = src->pixels[(size_t)y0 * src->stride + x0];
            uint32_t c10 = src->pixels[(size_t)y0 * src->stride + x1];
            uint32_t c01 = src->pixels[(size_t)y1 * src->stride + x0];
            uint32_t c11 = src->pixels[(size_t)y1 * src->stride + x1];
            drow[px] = fips_blend_pixel(drow[px], bilerp_argb(c00, c10, c01, c11, fx, fy));
        }
    }
}
