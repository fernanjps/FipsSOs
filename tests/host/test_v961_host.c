#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "netsurf_config.h"
#include "sdl12_fbdev.h"

static void check_framebuffer_format(void) {
    struct fb_var_screeninfo var = {
        .xres = 320, .yres = 200, .bits_per_pixel = 32,
        .red = {16, 8, 0}, .green = {8, 8, 0}, .blue = {0, 8, 0}
    };
    struct fb_fix_screeninfo fix = { .line_length = 1292, .smem_len = 1292 * 200, .visual = 2 };
    SDL_PixelFormat format;
    assert(sdl12_framebuffer_format(&var, &fix, 320, 200, &format));
    assert(format.BytesPerPixel == 4 && format.Rshift == 16 && format.Rloss == 0);
    assert(format.Rmask == 0xff0000 && format.Bmask == 0xff && format.Amask == 0);
    assert(!sdl12_framebuffer_format(&var, &fix, 0, 200, &format));
    assert(!sdl12_framebuffer_format(&var, &fix, 320, UINT32_MAX, &format));
    fix.smem_len--;
    assert(!sdl12_framebuffer_format(&var, &fix, 320, 200, &format));
    assert(sdl12_framebuffer_format(&var, &fix, 320, 199, &format));
    fix.smem_len++;
    fix.line_length = 1279;
    assert(!sdl12_framebuffer_format(&var, &fix, 320, 200, &format));
    fix.line_length = UINT16_MAX + 1U;
    assert(!sdl12_framebuffer_format(&var, &fix, 320, 200, &format));
    fix.line_length = 1292;
    var.red.offset = 32;
    assert(!sdl12_framebuffer_format(&var, &fix, 320, 200, &format));
    var.red.offset = 8;
    assert(!sdl12_framebuffer_format(&var, &fix, 320, 200, &format));
    var.red.offset = 16;
    var.xoffset = 1;
    assert(!sdl12_framebuffer_format(&var, &fix, 320, 200, &format));
    var.xoffset = 0;
    var.bits_per_pixel = 16;
    var.red = (struct fb_bitfield){11, 5, 0};
    var.green = (struct fb_bitfield){5, 6, 0};
    var.blue = (struct fb_bitfield){0, 5, 0};
    assert(sdl12_framebuffer_format(&var, &fix, 320, 200, &format));
    assert(format.BytesPerPixel == 2 && format.Rmask == 0xf800 && format.Gloss == 2);
}

static void check_pixel_conversion(void) {
    SDL_PixelFormat xrgb = {
        .BitsPerPixel = 32, .BytesPerPixel = 4, .Rmask = 0xff0000, .Gmask = 0xff00, .Bmask = 0xff
    };
    SDL_PixelFormat rgb565 = {
        .BitsPerPixel = 16, .BytesPerPixel = 2, .Rmask = 0xf800, .Gmask = 0x7e0, .Bmask = 0x1f
    };
    SDL_PixelFormat bgr = {
        .BitsPerPixel = 24, .BytesPerPixel = 3, .Rmask = 0xff, .Gmask = 0xff00, .Bmask = 0xff0000
    };
    uint8_t source[17] = {0, 0, 0, 255, 0, 0, 255, 0, 255};
    uint8_t converted[9];
    memset(converted, 0xa5, sizeof(converted));
    SDL_Surface src = {
        .format = &xrgb, .w = 2, .h = 1, .pitch = 9, .pixels = source + 1,
        .clip_rect = {0, 0, 2, 1}
    };
    SDL_Surface dst = {
        .format = &rgb565, .w = 2, .h = 1, .pitch = 7, .pixels = converted + 1,
        .clip_rect = {0, 0, 2, 1}
    };
    assert(SDL_UpperBlit(&src, NULL, &dst, NULL) == 0);
    const uint8_t expected_565[] = {0xa5, 0, 0xf8, 0xe0, 0x07, 0xa5, 0xa5, 0xa5, 0xa5};
    assert(!memcmp(converted, expected_565, sizeof(converted)));

    uint8_t final[9];
    memset(final, 0xa5, sizeof(final));
    SDL_Surface out = {
        .format = &bgr, .w = 2, .h = 1, .pitch = 8, .pixels = final,
        .clip_rect = {0, 0, 2, 1}
    };
    assert(SDL_UpperBlit(&dst, NULL, &out, NULL) == 0);
    const uint8_t expected_24[] = {255, 0, 0, 0, 255, 0, 0xa5, 0xa5, 0xa5};
    assert(!memcmp(final, expected_24, sizeof(final)));
}

static void check_regions(void) {
    SDL_PixelFormat format = {
        .BitsPerPixel = 32, .BytesPerPixel = 4, .Rmask = 0xff0000, .Gmask = 0xff00, .Bmask = 0xff
    };
    uint32_t pixels[4][4] = {
        {1, 2, 3, 4}, {5, 6, 7, 8}, {9, 10, 11, 12}, {13, 14, 15, 16}
    };
    uint32_t other[4][4] = {{0}};
    SDL_Surface src = {
        .format = &format, .w = 4, .h = 4, .pitch = 16, .pixels = pixels,
        .clip_rect = {0, 0, 4, 4}
    };
    SDL_Surface dst = src;
    dst.pixels = other;
    dst.clip_rect = (SDL_Rect){1, 1, 2, 2};
    SDL_Rect sr = {-1, -1, 7, 7}, dr = {-1, -1, 0, 0};
    assert(SDL_UpperBlit(&src, &sr, &dst, &dr) == 0);
    assert(dr.x == 1 && dr.y == 1 && dr.w == 2 && dr.h == 2);
    const uint32_t clipped[4][4] = {{0}, {0, 6, 7, 0}, {0, 10, 11, 0}, {0}};
    assert(!memcmp(other, clipped, sizeof(other)));
    dr = (SDL_Rect){INT16_MIN, INT16_MIN, UINT16_MAX, UINT16_MAX};
    assert(SDL_UpperBlit(&src, NULL, &dst, &dr) == 0 && dr.w == 0 && dr.h == 0);
    assert(!memcmp(other, clipped, sizeof(other)));

    dr = (SDL_Rect){1, 1, 0, 0};
    sr = (SDL_Rect){0, 0, 3, 3};
    assert(SDL_UpperBlit(&src, &sr, &src, &dr) == 0);
    const uint32_t moved[4][4] = {{1, 2, 3, 4}, {5, 1, 2, 3}, {9, 5, 6, 7}, {13, 9, 10, 11}};
    assert(!memcmp(pixels, moved, sizeof(pixels)));

    dst.pitch = 15;
    assert(SDL_UpperBlit(&src, NULL, &dst, NULL) == -1);
    dst.pitch = 16;
    dst.h = INT32_MAX;
    assert(SDL_UpperBlit(&src, NULL, &dst, NULL) == -1);
    dst.h = 4;
    format.Rmask = 0x550000;
    assert(SDL_UpperBlit(&src, NULL, &dst, NULL) == -1);
    assert(!memcmp(other, clipped, sizeof(other)));
}

static void check_mouse(void) {
    SdlInputState state = {.x = 130, .y = 8};
    SDL_Event events[4];
    assert(!sdl12_mouse_byte(&state, 0, 139, 9, events));
    assert(!sdl12_mouse_byte(&state, 0x3f, 139, 9, events));
    assert(state.packet_len == 1);
    assert(!sdl12_mouse_byte(&state, 0x80, 139, 9, events));
    assert(sdl12_mouse_byte(&state, 0xfe, 139, 9, events) == 4);
    assert(events[0].type == SDL_MOUSEMOTION && events[0].motion.state == 7);
    assert(events[0].motion.x == 2 && events[0].motion.y == 9);
    assert(events[0].motion.xrel == -128 && events[0].motion.yrel == 1);
    for (unsigned i = 1; i < 4; i++) {
        assert(events[i].type == SDL_MOUSEBUTTONDOWN && events[i].button.button == i);
    }

    assert(!sdl12_mouse_byte(&state, 0xca, 139, 9, events)); /* Right button and positive overflow. */
    assert(!sdl12_mouse_byte(&state, 1, 139, 9, events));
    assert(sdl12_mouse_byte(&state, 1, 139, 9, events) == 3);
    assert(events[0].motion.state == 4 && events[0].motion.x == 139 && events[0].motion.y == 0);
    assert(events[1].type == SDL_MOUSEBUTTONUP && events[1].button.button == 1);
    assert(events[2].type == SDL_MOUSEBUTTONUP && events[2].button.button == 2);
    assert(!sdl12_mouse_byte(&state, 0x18, 139, 9, events));
    assert(!sdl12_mouse_byte(&state, 0, 139, 9, events));
    assert(sdl12_mouse_byte(&state, 0, 139, 9, events) == 2);
    assert(events[0].motion.x == 0 && events[0].motion.xrel == -139);
    assert(events[1].type == SDL_MOUSEBUTTONUP && events[1].button.button == 3);
}

static void check_keyboard(void) {
    SdlInputState state = {0};
    SDL_Event event = {0};
    assert(!sdl12_key_event(&state, UINT16_MAX, 1, &event));
    assert(!sdl12_key_event(&state, 127, 1, &event));
    assert(!sdl12_key_event(&state, 30, -1, &event));
    assert(sdl12_key_event(&state, 103, 1, &event));
    assert(event.type == SDL_KEYDOWN && event.key.keysym.sym == SDLK_UP && !event.key.keysym.unicode);
    assert(sdl12_key_event(&state, 42, 1, &event) && event.key.keysym.sym == SDLK_LSHIFT);
    assert(sdl12_key_event(&state, 54, 1, &event) && event.key.keysym.sym == SDLK_RSHIFT);
    assert(sdl12_key_event(&state, 42, 0, &event));
    assert(event.type == SDL_KEYUP && event.key.keysym.mod == 2);
    assert(sdl12_key_event(&state, 30, 2, &event));
    assert(event.key.keysym.sym == 'a' && event.key.keysym.unicode == 'A' && event.key.keysym.scancode == 30);
    assert(sdl12_key_event(&state, 2, 1, &event) && event.key.keysym.unicode == '!');
    assert(sdl12_key_event(&state, 58, 1, &event));
    assert(sdl12_key_event(&state, 30, 1, &event) && event.key.keysym.unicode == 'a');
    assert(sdl12_key_event(&state, 97, 1, &event) && event.key.keysym.sym == SDLK_RCTRL);
    assert(sdl12_key_event(&state, 30, 1, &event) && event.key.keysym.unicode == 1);
    assert(sdl12_key_event(&state, 16, 1, &event) && event.type == SDL_QUIT);
}

static void check_config(void) {
    struct netsurf_config config = {0};
    char *const argv[] = {"fips_netsurf.elf", "https://cli.example/", "--ca=/ca one"};
    assert(netsurf_config_args(&config, 3, argv));
    FILE *stream = tmpfile();
    assert(stream);
    assert(fputs("url=https://config.example/\r\nca=/ca two\r\n", stream) >= 0);
    rewind(stream);
    assert(netsurf_config_read(&config, stream));
    assert(fclose(stream) == 0);
    assert(netsurf_config_env(&config, "https://env.example/", "/ca three"));
    assert(!strcmp(config.url, "https://cli.example/") && !strcmp(config.ca_host, "/ca one"));

    config = (struct netsurf_config){0};
    char *const no_ca[] = {"fips_netsurf.elf", "--ca"};
    char *const bad_url[] = {"fips_netsurf.elf", "-f"};
    char *const bad_ca[] = {"fips_netsurf.elf", "--ca", "/tmp/CA\nurl=bad"};
    assert(!netsurf_config_args(&config, 2, no_ca));
    assert(!netsurf_config_args(&config, 2, bad_url));
    assert(!netsurf_config_args(&config, 3, bad_ca));
    assert(!config.url[0] && !config.ca_host[0]);

    stream = tmpfile();
    assert(stream);
    assert(fputs("url=-bad\nurl=", stream) >= 0);
    for (unsigned i = 0; i < 640; i++) assert(fputc('x', stream) != EOF);
    assert(fputs("url=https://ignored.example/\n", stream) >= 0);
    assert(fputs("url=https://ignored.example/", stream) >= 0);
    assert(fputc(0, stream) != EOF);
    assert(fputs("rest\nurl=https://site.example/?x=y\r\nurl=https://duplicate.example/\n"
                 "unknown=value\nca=\nca=/valid-ca", stream) >= 0);
    rewind(stream);
    assert(netsurf_config_read(&config, stream));
    assert(fclose(stream) == 0);
    assert(netsurf_config_env(&config, "https://env.example/", "/ca env"));
    assert(!strcmp(config.url, "https://site.example/?x=y"));
    assert(!strcmp(config.ca_host, "/valid-ca"));

    config = (struct netsurf_config){0};
    char max_url[sizeof(config.url) + 1];
    memset(max_url, 'x', sizeof(max_url));
    max_url[sizeof(max_url) - 1] = '\0';
    assert(!netsurf_config_env(&config, max_url, NULL));
    max_url[sizeof(max_url) - 2] = '\0';
    stream = tmpfile();
    assert(stream);
    assert(fprintf(stream, "url=%s\r\n", max_url) > 0);
    rewind(stream);
    assert(netsurf_config_read(&config, stream));
    assert(fclose(stream) == 0);
    assert(!strcmp(config.url, max_url));

    config = (struct netsurf_config){0};
    assert(netsurf_config_env(&config, NULL, NULL));
    assert(!strcmp(config.url, NETSURF_DEFAULT_URL) && !config.ca_host[0]);
}

int main(void) {
    check_framebuffer_format();
    check_pixel_conversion();
    check_regions();
    check_mouse();
    check_keyboard();
    check_config();
    puts("[v961_host] SDL framebuffer, evdev, mouse packets, and NetSurf configuration OK");
    return 0;
}
