#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/statvfs.h>

static unsigned mount_queries;
static int interrupt_directory;

static int mock_mount(const char *path, struct statvfs *fs) {
    int downloads = !strcmp(path, "/mnt/ext2");
    assert(downloads || !strcmp(path, "/mnt/usb0/test-root"));
    *fs = (struct statvfs){.f_flag = downloads ? ST_RDONLY : 0};
    mount_queries |= downloads ? 2 : 1;
    return 0;
}

static struct dirent *read_directory(DIR *dir) {
    if (interrupt_directory) {
        interrupt_directory = 0;
        errno = EINTR;
        return NULL;
    }
    return readdir(dir);
}

#define main firefox_launcher_entry
#define statvfs(path, fs) mock_mount(path, fs)
#define readdir read_directory
// --setup on a mixed mount must fail before the first file write.
#define open(...) (assert(!mount_queries), open(__VA_ARGS__))
#include "c_std_userland/firefox_launcher.c"
#undef open
#undef readdir
#undef statvfs
#undef main

extern void wl_v102_host_tests(void);

static void test_live_tree(void) {
    // Use two private siblings so that a followed symlink fails the test.
    char root[] = "/tmp/fips1071.XXXXXX";
    assert(mkdtemp(root));
    int dir = open(root, O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    assert(dir >= 0 && !mkdirat(dir, "outside", 0700));
    int sentinel = openat(dir, "outside/keep", O_CREAT | O_EXCL | O_WRONLY, 0600);
    assert(sentinel >= 0 && !close(sentinel));
    assert(!mkdirat(dir, "session", 0700));
    char session[100];
    snprintf(session, sizeof(session), "%s/session", root);
    assert(!prepare_live_profile(session));
    assert(!symlinkat("../../outside", dir, "session/Downloads/link"));
    assert(!mkdirat(dir, "session/cache", 0700));
    for (int i = 0; i < 1200; ++i) {
        char name[64];
        snprintf(name, sizeof(name), "session/cache/firefox-cache-entry-%04d", i);
        int fd = openat(dir, name, O_CREAT | O_EXCL | O_WRONLY, 0600);
        assert(fd >= 0 && !close(fd));
    }
    interrupt_directory = 1;
    assert(!cleanup_live(session) && !interrupt_directory);
    assert(faccessat(dir, "session", F_OK, 0) == -1 && errno == ENOENT);
    assert(!unlinkat(dir, "outside/keep", 0));
    assert(!unlinkat(dir, "outside", AT_REMOVEDIR));
    assert(!close(dir) && !rmdir(root));
}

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
    strcpy(cfg.screenshot, "/mnt/ext2/shot.png");
    assert(firefox_build_launch_script(&cfg, script, sizeof(script)) < 0);
    strcpy(cfg.screenshot, "/tmp/a/../../shot.png");
    assert(firefox_build_launch_script(&cfg, script, sizeof(script)) < 0);
    strcpy(cfg.screenshot, "/root/Downloads/shot.png");
    assert(firefox_build_launch_script(&cfg, script, sizeof(script)) > 0);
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
    assert(strstr(setup_sh, "ffmpeg-libavcodec") != NULL);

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
    char *setup[] = {"fips_firefox", "--setup", "--rootfs", "/mnt/usb0/test-root", NULL};
    assert(firefox_launcher_entry(4, setup) == 1 && mount_queries == 3);
    mount_queries = 0;
    test_firefox_config_helpers();
    test_live_tree();
    wl_v102_host_tests();
    printf("[PASS] test_v102_host (Wayland geometry/maximize/popup/wheel + fips_firefox config)\n");
    return 0;
}
