#ifndef FIPS_PNG_H
#define FIPS_PNG_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FIPS_IMG_MAX_DIM    1024U
#define FIPS_IMG_MAX_PIXELS (262144U)

typedef struct {
    uint32_t width;
    uint32_t height;
    uint8_t color_type;
    uint8_t bit_depth;
} fips_img_info_t;

int fips_png_decode(const uint8_t *data, size_t len,
                    uint32_t *out_argb, size_t max_pixels,
                    uint8_t *scratch, size_t scratch_cap,
                    fips_img_info_t *info);

int fips_bmp_decode(const uint8_t *data, size_t len,
                    uint32_t *out_argb, size_t max_pixels,
                    fips_img_info_t *info);

#ifdef __cplusplus
}
#endif

#endif /* FIPS_PNG_H */
