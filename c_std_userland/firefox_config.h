#ifndef FIPSOS_FIREFOX_CONFIG_H
#define FIPSOS_FIREFOX_CONFIG_H

#include <stddef.h>

#define FIPS_FF_DEFAULT_ROOTFS "/mnt/ext2/containers/alpine_firefox-rootfs"
#define FIPS_FF_FALLBACK_ROOTFS "/mnt/ext2/containers/alpine-rootfs"
#define FIPS_FF_PROFILE_DIR "/root/.mozilla/firefox/fipsos.default"
#define FIPS_FF_LIVE_PROFILE "/tmp/fips_live_profile"
#define FIPS_FF_USB_GUEST_PROFILE "/tmp/fips_usb_profile"
#define FIPS_FF_USB_MOUNT "/mnt/usb0"
#define FIPS_FF_USB_PROFILE "/mnt/usb0/fipsos_firefox_profile"
#define FIPS_FF_USB_DOWNLOADS "/mnt/usb0/Downloads"
#define FIPS_FF_JS_CAP 4096
#define FIPS_FF_DEFAULT_URL "about:blank"

enum firefox_profile_mode {
    FIPS_FF_PROF_REJECTED = -1,
    FIPS_FF_PROF_EXT2_RW = 0,
    FIPS_FF_PROF_USB_RW = 1,
    FIPS_FF_PROF_CUSTOM = 2,
    FIPS_FF_PROF_EPHEMERAL = 3,
};

struct firefox_config {
    int ephemeral;
    int force_ephemeral;
    int rw_profile;
    int usb_profile;
    int setup_mode;
    int headless_mode;
    int width;
    int height;
    char rootfs[128];
    char profile_dir[64];
    char screenshot[160];
    char url[256];
};

int firefox_usb_mount_line(const char *line);
int firefox_safe_token(const char *s, size_t max_len);
int firefox_validate_profile_path(const char *raw, char *norm, size_t cap);
int firefox_is_protected_internal_path(const char *norm);
enum firefox_profile_mode firefox_select_profile(
    const struct firefox_config *cfg,
    int live_ro,
    int usb_rw_ok,
    int custom_ro,
    char *host_profile,
    size_t profile_cap,
    char *host_downloads,
    size_t dl_cap
);
int firefox_parse_args(struct firefox_config *cfg, int argc, char **argv);
int firefox_build_user_js(char *out, size_t cap);
int firefox_build_policies_json(char *out, size_t cap);
int firefox_build_distribution_ini(char *out, size_t cap);
int firefox_build_profiles_ini(char *out, size_t cap);
int firefox_build_launch_script(const struct firefox_config *cfg, char *out, size_t cap);
int firefox_build_setup_script(char *out, size_t cap);

#endif
