#include "c_std_userland/firefox_config.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

extern void wl_v102_host_tests(void);

static void test_firefox_config_helpers(void) {
    struct firefox_config cfg;
    char *argv_default[] = { "fips_firefox" };
    assert(firefox_parse_args(&cfg, 1, argv_default) == 1);
    assert(cfg.setup_mode == 0 && cfg.headless_mode == 0);
    assert(cfg.width == 1024 && cfg.height == 640);
    assert(strcmp(cfg.url, "about:blank") == 0);

    char *argv_setup[] = { "fips_firefox", "--setup", "--rootfs", "/mnt/ext2/containers/alpine_ff" };
    assert(firefox_parse_args(&cfg, 4, argv_setup) == 1);
    assert(cfg.setup_mode == 1);
    assert(strcmp(cfg.rootfs, "/mnt/ext2/containers/alpine_ff") == 0);

    char *argv_hl[] = {
        "fips_firefox", "--headless", "--window-size", "1024,640",
        "--screenshot", "/tmp/ff_shot.png", "http://10.0.2.2:8080/index.html"
    };
    assert(firefox_parse_args(&cfg, 7, argv_hl) == 1);
    assert(cfg.headless_mode == 1 && cfg.width == 1024 && cfg.height == 640);
    assert(strcmp(cfg.screenshot, "/tmp/ff_shot.png") == 0);
    assert(strcmp(cfg.url, "http://10.0.2.2:8080/index.html") == 0);

    char script[2048];
    assert(firefox_build_launch_script(&cfg, script, sizeof(script)) > 0);
    assert(strstr(script, "--headless") != NULL);
    assert(strstr(script, "--screenshot '/tmp/ff_shot.png'") != NULL);
    assert(strstr(script, "MOZ_DISABLE_CONTENT_SANDBOX") == NULL);
    assert(strstr(script, "MOZ_DISABLE_RDD_SANDBOX") == NULL);
    assert(strstr(script, "MOZ_DISABLE_GMP_SANDBOX") == NULL);
    assert(strstr(script, "MOZ_DISABLE_SOCKET_PROCESS_SANDBOX") == NULL);
    assert(strstr(script, "MOZ_DISABLE_UTILITY_SANDBOX") == NULL);
    assert(strstr(script, "LIBGL_ALWAYS_SOFTWARE=1") != NULL);

    char *argv_wl[] = { "fips_firefox", "http://10.0.2.2:9000/" };
    assert(firefox_parse_args(&cfg, 2, argv_wl) == 1);
    assert(cfg.headless_mode == 0);
    assert(firefox_build_launch_script(&cfg, script, sizeof(script)) > 0);
    assert(strstr(script, "MOZ_ENABLE_WAYLAND=1") != NULL);
    assert(strstr(script, "GDK_BACKEND=wayland") != NULL);
    assert(strstr(script, "MOZ_DISABLE_WAYLAND_PROXY=1") != NULL);
    assert(strstr(script, "MOZ_AVOID_OPENGL_ALTOGETHER=1") != NULL);
    assert(strstr(script, "gtk-decoration-layout=:") != NULL);
    assert(strstr(script, "MOZ_DISABLE_CONTENT_SANDBOX") == NULL);
    assert(strstr(script, "MOZ_DISABLE_RDD_SANDBOX") == NULL);
    assert(strstr(script, "MOZ_DISABLE_GMP_SANDBOX") == NULL);
    assert(strstr(script, "MOZ_DISABLE_SOCKET_PROCESS_SANDBOX") == NULL);
    assert(strstr(script, "MOZ_DISABLE_UTILITY_SANDBOX") == NULL);

    assert(strstr(script, FIPS_FF_PROFILE_DIR));
    cfg.ephemeral = 1;
    for (int headless = 0; headless <= 1; headless++) {
        cfg.headless_mode = headless;
        assert(firefox_build_launch_script(&cfg, script, sizeof(script)) > 0);
        assert(strstr(script, FIPS_FF_LIVE_PROFILE) && !strstr(script, FIPS_FF_PROFILE_DIR));
        assert(strstr(script, "TMPDIR=/tmp") && strstr(script, "HOME=/tmp/"));
        assert(headless || strstr(script, "ALSA_CONFIG_PATH=/tmp/fips_alsa.conf"));
    }
    char user_js[4096];
    assert(firefox_build_user_js(user_js, sizeof(user_js)) > 0);
    assert(strstr(user_js, "gfx.webrender.software") != NULL);
    assert(strstr(user_js, "user_pref(\"security.sandbox.content.level\", 4);") != NULL);
    assert(strstr(user_js, "layers.acceleration.disabled") != NULL);
    assert(strstr(user_js, "media.cubeb.sandbox") != NULL);
    assert(strstr(user_js, "toolkit.telemetry.enabled") != NULL);
    assert(strstr(user_js, "network.http.http3.enable\", false") != NULL);
    assert(strstr(user_js, "media.av1.enabled\", false") != NULL);
    assert(strstr(user_js, "network.captive-portal-service.enabled\", false") != NULL);
    assert(strstr(user_js, "toolkit.telemetry.unified\", false") != NULL);

    assert(strstr(user_js, "user_pref(\"javascript.options.content_process_write_protect_code\", true);") != NULL);

    char ini[512];
    assert(firefox_build_profiles_ini(ini, sizeof(ini)) > 0);
    assert(strstr(ini, "Path=fipsos.default") != NULL);

    char setup_sh[512];
    assert(firefox_build_setup_script(setup_sh, sizeof(setup_sh)) > 0);
    assert(strstr(setup_sh, "apk add --no-cache firefox font-dejavu") != NULL);

    /* Reject shell metacharacter injection in URL, screenshot, and rootfs */
    char *bad1[] = { "fips_firefox", "http://10.0.2.2/;id" };
    char *bad2[] = { "fips_firefox", "--screenshot", "/tmp/a'b.png" };
    char *bad3[] = { "fips_firefox", "--rootfs", "relative/path" };
    char *bad4[] = { "fips_firefox", "--window-size", "100,100" };
    assert(firefox_parse_args(&cfg, 2, bad1) == 0);
    assert(firefox_parse_args(&cfg, 3, bad2) == 0);
    assert(firefox_parse_args(&cfg, 3, bad3) == 0);
    assert(firefox_parse_args(&cfg, 3, bad4) == 0);
}

int main(void) {
    test_firefox_config_helpers();
    wl_v102_host_tests();
    printf("[PASS] test_v102_host (Wayland geometry/maximize/popup/wheel + fips_firefox config)\n");
    return 0;
}
