#include "sdl12_fbdev.h"

struct channel {
    uint32_t mask;
    uint8_t shift, max;
};

static int describe_channel(uint32_t mask, unsigned depth, struct channel *channel) {
    *channel = (struct channel){ .mask = mask };
    if (!mask) return 1;
    if (depth < 32 && mask >> depth) return 0;

    while (!(mask & 1)) {
        mask >>= 1;
        channel->shift++;
    }
    if (mask > UINT8_MAX || (mask & (mask + 1U))) return 0;
    channel->max = (uint8_t)mask;
    return 1;
}

static int fb_channel(struct fb_bitfield field, unsigned depth, uint32_t *mask,
                      uint8_t *shift, uint8_t *loss) {
    if (field.msb_right || field.length > 8) return 0;
    *loss = (uint8_t)(8 - field.length);
    if (!field.length) {
        *mask = 0;
        *shift = 0;
        return 1;
    }
    if (field.offset >= depth || field.length > depth - field.offset) return 0;
    *shift = (uint8_t)field.offset;
    *mask = ((1U << field.length) - 1U) << field.offset;
    return 1;
}

static int separate_masks(uint32_t r, uint32_t g, uint32_t b, uint32_t a) {
    return r && g && b && !(r & (g | b | a)) && !(g & (b | a)) && !(b & a);
}

int sdl12_framebuffer_format(const struct fb_var_screeninfo *var,
                             const struct fb_fix_screeninfo *fix, uint32_t width,
                             uint32_t height, SDL_PixelFormat *format) {
    unsigned depth = var->bits_per_pixel;
    if (fix->type != 0 || fix->visual != 2 || var->nonstd || var->grayscale ||
        var->xoffset || var->yoffset || depth < 8 || depth > 32 || depth % 8 ||
        !width || !height || width > INT16_MAX || height > INT16_MAX ||
        width > var->xres || height > var->yres || fix->line_length > UINT16_MAX ||
        fix->line_length < width * (depth / 8U) ||
        (uint64_t)fix->line_length * height > fix->smem_len) {
        return 0;
    }

    SDL_PixelFormat out = {
        .BitsPerPixel = (uint8_t)depth, .BytesPerPixel = (uint8_t)(depth / 8U), .alpha = 255
    };
    if (!fb_channel(var->red, depth, &out.Rmask, &out.Rshift, &out.Rloss) ||
        !fb_channel(var->green, depth, &out.Gmask, &out.Gshift, &out.Gloss) ||
        !fb_channel(var->blue, depth, &out.Bmask, &out.Bshift, &out.Bloss) ||
        !fb_channel(var->transp, depth, &out.Amask, &out.Ashift, &out.Aloss) ||
        !separate_masks(out.Rmask, out.Gmask, out.Bmask, out.Amask)) {
        return 0;
    }
    *format = out;
    return 1;
}

static int describe_surface(const SDL_Surface *surface, struct channel channels[4]) {
    if (!surface || !surface->pixels || !surface->format || surface->offset ||
        surface->w <= 0 || surface->w > INT16_MAX || surface->h <= 0 || surface->h > INT16_MAX) {
        return 0;
    }
    const SDL_PixelFormat *format = surface->format;
    unsigned depth = format->BitsPerPixel;
    unsigned bytes = format->BytesPerPixel;
    if (!depth || depth > 32 || bytes != (depth + 7U) / 8U ||
        (unsigned)surface->w * bytes > surface->pitch ||
        !separate_masks(format->Rmask, format->Gmask, format->Bmask, format->Amask)) {
        return 0;
    }
    return describe_channel(format->Rmask, depth, &channels[0])
        && describe_channel(format->Gmask, depth, &channels[1])
        && describe_channel(format->Bmask, depth, &channels[2])
        && describe_channel(format->Amask, depth, &channels[3]);
}

static int clip_axis(int *source, int source_limit, int *dest, int clip_start, int clip_end,
                     int length) {
    if (*source < 0) {
        length += *source;
        *dest -= *source;
        *source = 0;
    }
    if (*dest < clip_start) {
        int skip = clip_start - *dest;
        length -= skip;
        *source += skip;
        *dest = clip_start;
    }
    int source_left = source_limit - *source;
    int dest_left = clip_end - *dest;
    if (length > source_left) length = source_left;
    if (length > dest_left) length = dest_left;
    return length > 0 ? length : 0;
}

static uint32_t read_pixel(const uint8_t *pixel, unsigned bytes) {
    uint32_t value = 0;
    for (unsigned i = 0; i < bytes; i++) value |= (uint32_t)pixel[i] << (8U * i);
    return value;
}

static void write_pixel(uint8_t *pixel, unsigned bytes, uint32_t value) {
    for (unsigned i = 0; i < bytes; i++) pixel[i] = (uint8_t)(value >> (8U * i));
}

static uint32_t convert_pixel(uint32_t pixel, const struct channel src[4],
                               const struct channel dst[4]) {
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; i++) {
        if (!dst[i].max) continue;
        uint32_t converted = dst[i].max;
        if (src[i].max) {
            uint32_t raw = (pixel & src[i].mask) >> src[i].shift;
            converted = (raw * dst[i].max + src[i].max / 2U) / src[i].max;
        }
        value |= converted << dst[i].shift;
    }
    return value;
}

static int minimum(int a, int b) {
    return a < b ? a : b;
}

int SDL_UpperBlit(SDL_Surface *src, SDL_Rect *sr, SDL_Surface *dst, SDL_Rect *dr) {
    struct channel source[4], dest[4];
    if (!describe_surface(src, source) || !describe_surface(dst, dest)) return -1;

    int sx = sr ? sr->x : 0, sy = sr ? sr->y : 0;
    int dx = dr ? dr->x : 0, dy = dr ? dr->y : 0;
    SDL_Rect clip = dst->clip_rect;
    int width = clip_axis(&sx, src->w, &dx, clip.x < 0 ? 0 : clip.x,
                          minimum(dst->w, clip.x + clip.w), sr ? sr->w : src->w);
    int height = clip_axis(&sy, src->h, &dy, clip.y < 0 ? 0 : clip.y,
                           minimum(dst->h, clip.y + clip.h), sr ? sr->h : src->h);
    if (!width || !height) {
        if (dr) dr->w = dr->h = 0;
        return 0;
    }

    unsigned src_bytes = src->format->BytesPerPixel, dst_bytes = dst->format->BytesPerPixel;
    int equal = src_bytes == dst_bytes;
    for (unsigned i = 0; i < 4; i++) equal = equal && source[i].mask == dest[i].mask;
    size_t src_off = (size_t)sy * src->pitch + (size_t)sx * src_bytes;
    size_t dst_off = (size_t)dy * dst->pitch + (size_t)dx * dst_bytes;
    size_t src_end = src_off + (size_t)(height - 1) * src->pitch + (size_t)width * src_bytes;
    size_t dst_end = dst_off + (size_t)(height - 1) * dst->pitch + (size_t)width * dst_bytes;
    uintptr_t src_base = (uintptr_t)src->pixels, dst_base = (uintptr_t)dst->pixels;
    if (src_end > UINTPTR_MAX - src_base || dst_end > UINTPTR_MAX - dst_base) return -1;
    int overlap = src_base + src_off < dst_base + dst_end && dst_base + dst_off < src_base + src_end;
    if (overlap && (!equal || src->pitch != dst->pitch)) return -1;
    int reverse = overlap && dst_base + dst_off > src_base + src_off;

    for (int row = 0; row < height; row++) {
        int y = reverse ? height - 1 - row : row;
        const uint8_t *s = (const uint8_t *)src->pixels + src_off + (size_t)y * src->pitch;
        uint8_t *d = (uint8_t *)dst->pixels + dst_off + (size_t)y * dst->pitch;
        if (equal) {
            size_t bytes = (size_t)width * src_bytes;
            if (reverse) {
                for (size_t i = bytes; i > 0; i--) d[i - 1] = s[i - 1];
            } else {
                for (size_t i = 0; i < bytes; i++) d[i] = s[i];
            }
        } else {
            for (int x = 0; x < width; x++, s += src_bytes, d += dst_bytes) {
                write_pixel(d, dst_bytes, convert_pixel(read_pixel(s, src_bytes), source, dest));
            }
        }
    }
    if (dr) *dr = (SDL_Rect){ (int16_t)dx, (int16_t)dy, (uint16_t)width, (uint16_t)height };
    return 0;
}
