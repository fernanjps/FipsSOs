#ifndef FIPSOS_FIREFOX_CONFIG_H
#define FIPSOS_FIREFOX_CONFIG_H

#include <stddef.h>

#define FIPS_FF_DEFAULT_ROOTFS "/mnt/ext2/containers/alpine_firefox-rootfs"
#define FIPS_FF_FALLBACK_ROOTFS "/mnt/ext2/containers/alpine-rootfs"
#define FIPS_FF_PROFILE_DIR "/root/.mozilla/firefox/fipsos.default"
#define FIPS_FF_LIVE_PROFILE "/tmp/fips_live_profile"
#define FIPS_FF_DEFAULT_URL "about:blank"

struct firefox_config {
    int ephemeral;
    int setup_mode;
    int headless_mode;
    int width;
    int height;
    char rootfs[128];
    char screenshot[160];
    char url[256];
};

int firefox_safe_token(const char *s, size_t max_len);
int firefox_parse_args(struct firefox_config *cfg, int argc, char **argv);
int firefox_build_user_js(char *out, size_t cap);
int firefox_build_profiles_ini(char *out, size_t cap);
int firefox_build_launch_script(const struct firefox_config *cfg, char *out, size_t cap);
int firefox_build_setup_script(char *out, size_t cap);

#endif
