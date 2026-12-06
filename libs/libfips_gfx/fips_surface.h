#ifndef FIPS_SURFACE_H
#define FIPS_SURFACE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t *pixels;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
} fips_surface_t;

uint32_t fips_blend_pixel(uint32_t dst, uint32_t src_argb);
void fips_surface_clear(fips_surface_t *s, uint32_t argb);
void fips_surface_fill_rect(fips_surface_t *s, int32_t x, int32_t y, int32_t w, int32_t h, uint32_t argb);
void fips_surface_rounded_rect(fips_surface_t *s, int32_t x, int32_t y, int32_t w, int32_t h,
                               int32_t radius, uint32_t argb);
void fips_surface_drop_shadow(fips_surface_t *s, int32_t x, int32_t y, int32_t w, int32_t h,
                              int32_t radius, int32_t blur, int32_t offset_y, uint8_t alpha);
void fips_surface_bevel_rim(fips_surface_t *s, int32_t x, int32_t y, int32_t w, int32_t h,
                            int32_t radius, uint32_t top_argb, uint32_t bottom_argb);
void fips_surface_blit_alpha(fips_surface_t *dst, const fips_surface_t *src, int32_t dx, int32_t dy);
void fips_surface_scale_bilinear(fips_surface_t *dst, const fips_surface_t *src,
                                 int32_t dx, int32_t dy, int32_t dw, int32_t dh);

#ifdef __cplusplus
}
#endif

#endif /* FIPS_SURFACE_H */
