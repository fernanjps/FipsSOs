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

static int surface_valid(const fips_surface_t *s) {
    return s && s->pixels && s->width && s->height && s->stride >= s->width &&
           s->stride <= SIZE_MAX / sizeof(*s->pixels) / s->height;
}

typedef struct {
    int64_t x0, y0, x1, y1;
} rect_t;

static rect_t clip(const fips_surface_t *s, int64_t x, int64_t y, int64_t w, int64_t h) {
    return (rect_t){
        x < 0 ? 0 : x, y < 0 ? 0 : y,
        x + w > s->width ? s->width : x + w,
        y + h > s->height ? s->height : y + h
    };
}

static int64_t sqrt_fp(uint64_t squared) {
    uint64_t root = 0, bit = UINT64_C(1) << 62;
    while (bit > squared) bit >>= 2;
    while (bit != 0) {
        if (squared >= root + bit) {
            squared -= root + bit;
            root = (root >> 1) + bit;
        } else {
            root >>= 1;
        }
        bit >>= 2;
    }
    /* Refine the integer root with the remainder, avoiding distance² * 256. */
    uint64_t frac = 0;
    for (uint64_t step = 8; step; step >>= 1) {
        uint64_t next = frac + step;
        if ((32U * root + next) * next <= squared * 256U) frac = next;
    }
    return (int64_t)(root * 16U + frac);
}

static int64_t corner_offset(int64_t p, int64_t start, int64_t size, int64_t radius) {
    if (p < start + radius) return start + radius - p;
    if (p >= start + size - radius) return p - (start + size - radius - 1);
    return 0;
}

static uint32_t corner_coverage(int64_t px, int64_t py, int64_t x, int64_t y,
                                int64_t w, int64_t h, int64_t r) {
    if (r <= 0) return 255U;
    uint64_t cx = (uint64_t)corner_offset(px, x, w, r);
    uint64_t cy = (uint64_t)corner_offset(py, y, h, r);
    if (cx == 0 || cy == 0) return 255U;
    int64_t coverage = r * 16 + 8 - sqrt_fp(cx * cx + cy * cy);
    if (coverage <= 0) return 0U;
    if (coverage >= 16) return 255U;
    return (uint32_t)(coverage * 255 / 16);
}

void fips_surface_clear(fips_surface_t *s, uint32_t argb) {
    if (!surface_valid(s)) return;
    for (uint32_t y = 0; y < s->height; y++) {
        uint32_t *row = s->pixels + (size_t)y * s->stride;
        for (uint32_t x = 0; x < s->width; x++) row[x] = argb;
    }
}

static void rounded_rect(fips_surface_t *s, int64_t x, int64_t y, int64_t w, int64_t h,
                         int64_t radius, uint32_t argb) {
    if (radius > w / 2) radius = w / 2;
    if (radius > h / 2) radius = h / 2;
    rect_t r = clip(s, x, y, w, h);
    if (r.x0 >= r.x1 || r.y0 >= r.y1) return;
    for (int64_t py = r.y0; py < r.y1; py++) {
        uint32_t *row = s->pixels + (size_t)py * s->stride;
        for (int64_t px = r.x0; px < r.x1; px++) {
            uint32_t cov = corner_coverage(px, py, x, y, w, h, radius);
            if (cov > 0U) row[px] = fips_blend_pixel(row[px], scale_alpha(argb, cov));
        }
    }
}

void fips_surface_fill_rect(fips_surface_t *s, int32_t x, int32_t y, int32_t w, int32_t h, uint32_t argb) {
    fips_surface_rounded_rect(s, x, y, w, h, 0, argb);
}

void fips_surface_rounded_rect(fips_surface_t *s, int32_t x, int32_t y, int32_t w, int32_t h,
                               int32_t radius, uint32_t argb) {
    if (!surface_valid(s) || w <= 0 || h <= 0) return;
    rounded_rect(s, x, y, w, h, radius, argb);
}

void fips_surface_drop_shadow(fips_surface_t *s, int32_t x, int32_t y, int32_t w, int32_t h,
                              int32_t radius, int32_t blur, int32_t offset_y, uint8_t alpha) {
    if (!surface_valid(s) || w <= 0 || h <= 0 || blur <= 0 || alpha == 0U) return;
    int64_t shadow_y = (int64_t)y + offset_y;
    rect_t bounds = clip(s, (int64_t)x - blur / 2, shadow_y - blur / 2,
                         (int64_t)w + blur, (int64_t)h + blur);
    if (bounds.x0 >= bounds.x1 || bounds.y0 >= bounds.y1) return;
    uint64_t area = (uint64_t)blur * (uint64_t)blur;
    for (int64_t ring = blur; ring >= 1; ring--) {
        uint32_t ring_a = (uint32_t)((alpha * (uint64_t)(blur + 1LL - ring)) / area);
        if (ring_a == 0U) ring_a = 1U;
        rounded_rect(s, x - ring / 2, shadow_y - ring / 2, w + ring, h + ring,
                     radius + ring / 2, ring_a << 24);
    }
}

void fips_surface_bevel_rim(fips_surface_t *s, int32_t x, int32_t y, int32_t w, int32_t h,
                            int32_t radius, uint32_t top_argb, uint32_t bottom_argb) {
    if (!surface_valid(s) || w <= 2 || h <= 2) return;
    int64_t inset = radius > 2 ? radius / 2 : 1;
    if (inset * 2 >= w) return;
    rounded_rect(s, x + inset, y, w - inset * 2, 1, 0, top_argb);
    rounded_rect(s, x + inset, (int64_t)y + h - 1, w - inset * 2, 1, 0, bottom_argb);
}

void fips_surface_blit_alpha(fips_surface_t *dst, const fips_surface_t *src, int32_t dx, int32_t dy) {
    if (!surface_valid(dst) || !surface_valid(src)) return;
    rect_t r = clip(dst, dx, dy, src->width, src->height);
    if (r.x0 >= r.x1 || r.y0 >= r.y1) return;
    for (int64_t y = r.y0; y < r.y1; y++) {
        const uint32_t *srow = src->pixels + (size_t)(y - dy) * src->stride;
        uint32_t *drow = dst->pixels + (size_t)y * dst->stride;
        for (int64_t x = r.x0; x < r.x1; x++) {
            drow[x] = fips_blend_pixel(drow[x], srow[x - dx]);
        }
    }
}

static uint32_t bilerp_argb(uint32_t c00, uint32_t c10, uint32_t c01, uint32_t c11,
                            uint32_t fx, uint32_t fy) {
    uint32_t ix = 256U - fx, iy = 256U - fy;
    uint32_t w00 = ix * iy, w10 = fx * iy, w01 = ix * fy, w11 = fx * fy;
    uint32_t out = 0U;
    for (int shift = 0; shift <= 24; shift += 8) {
        uint32_t v = (((c00 >> shift) & 0xFFU) * w00 +
                      ((c10 >> shift) & 0xFFU) * w10 +
                      ((c01 >> shift) & 0xFFU) * w01 +
                      ((c11 >> shift) & 0xFFU) * w11) >> 16;
        out |= v << shift;
    }
    return out;
}

void fips_surface_scale_bilinear(fips_surface_t *dst, const fips_surface_t *src,
                                 int32_t dx, int32_t dy, int32_t dw, int32_t dh) {
    if (!surface_valid(dst) || !surface_valid(src) || dw <= 0 || dh <= 0) return;
    rect_t r = clip(dst, dx, dy, dw, dh);
    if (r.x0 >= r.x1 || r.y0 >= r.y1) return;
    uint64_t x_step = ((uint64_t)src->width << 16) / (uint32_t)dw;
    uint64_t y_step = ((uint64_t)src->height << 16) / (uint32_t)dh;

    for (int64_t y = r.y0; y < r.y1; y++) {
        uint64_t sy_fp = (uint64_t)(y - dy) * y_step;
        uint32_t y0 = (uint32_t)(sy_fp >> 16);
        uint32_t y1 = y0 + 1U < src->height ? y0 + 1U : y0;
        uint32_t fy = (sy_fp >> 8) & 0xFFU;
        const uint32_t *src0 = src->pixels + (size_t)y0 * src->stride;
        const uint32_t *src1 = src->pixels + (size_t)y1 * src->stride;
        uint32_t *drow = dst->pixels + (size_t)y * dst->stride;

        for (int64_t x = r.x0; x < r.x1; x++) {
            uint64_t sx_fp = (uint64_t)(x - dx) * x_step;
            uint32_t x0 = (uint32_t)(sx_fp >> 16);
            uint32_t x1 = x0 + 1U < src->width ? x0 + 1U : x0;
            uint32_t fx = (sx_fp >> 8) & 0xFFU;

            drow[x] = fips_blend_pixel(drow[x], bilerp_argb(src0[x0], src0[x1], src1[x0], src1[x1], fx, fy));
        }
    }
}
