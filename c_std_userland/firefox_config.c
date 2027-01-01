#include "firefox_config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int firefox_safe_token(const char *s, size_t max_len) {
    if (!s || !*s) return 0;
    size_t len = 0;
    while (len < max_len && s[len]) ++len;
    if (len >= max_len) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x21U || c > 0x7EU) return 0;
        if (c == '\'' || c == '"' || c == '\\' || c == ';' || c == '|' ||
            c == '&' || c == '$' || c == '`' || c == '<' || c == '>' ||
            c == '(' || c == ')' || c == '{' || c == '}' || c == '*' ||
            c == '!' || c == '#') {
            return 0;
        }
    }
    return 1;
}

static int copy_checked(char *dst, size_t cap, const char *src) {
    if (!firefox_safe_token(src, cap)) return 0;
    size_t n = strlen(src);
    memcpy(dst, src, n + 1);
    return 1;
}

static int has_path_prefix(const char *path, const char *prefix) {
    size_t plen = strlen(prefix);
    return strncmp(path, prefix, plen) == 0 && (path[plen] == '\0' || path[plen] == '/');
}

/* A complete /proc/mounts record, as emitted by volumes::mount_line.
 * Reject partial fields, conflicting modes and partition lookalikes. */
int firefox_usb_mount_line(const char *line) {
    if (!line || strlen(line) >= 512) return 0;
    char copy[512], *fields[6], *save = NULL;
    strcpy(copy, line);
    for (int i = 0; i < 6; ++i) {
        fields[i] = strtok_r(i ? NULL : copy, " \t\n", &save);
        if (!fields[i]) return 0;
    }
    if (strtok_r(NULL, " \t\n", &save) || strcmp(fields[1], FIPS_FF_USB_MOUNT)
        || strcmp(fields[2], "vfat") || strcmp(fields[4], "0") || strcmp(fields[5], "0")
        || strncmp(fields[0], "/dev/usb0", 9)) return 0;
    const char *part = fields[0] + 9;
    if (*part) {
        if (*part++ != 'p' || *part < '1' || *part > '9') return 0;
        if (strspn(part, "0123456789") != strlen(part) || strlen(part) > 3) return 0;
    }
    int rw = 0;
    for (char *opt = strtok_r(fields[3], ",", &save); opt; opt = strtok_r(NULL, ",", &save)) {
        if (!strcmp(opt, "ro")) return 0;
        if (!strcmp(opt, "rw")) ++rw;
    }
    return rw == 1;
}

int firefox_is_protected_internal_path(const char *norm) {
    if (!norm || norm[0] != '/') return 0;
    return has_path_prefix(norm, "/mnt/ext2")
        || has_path_prefix(norm, "/mnt/fat0")
        || has_path_prefix(norm, "/mnt/nvme0")
        || has_path_prefix(norm, "/disk");
}

int firefox_validate_profile_path(const char *raw, char *norm, size_t cap) {
    if (!raw || !norm || cap < 4 || raw[0] != '/') return 0;
    if (!firefox_safe_token(raw, 256) || strchr(raw, ':')) return 0;

    size_t out = 0;
    const char *p = raw;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *seg = p;
        while (*p && *p != '/') p++;
        size_t slen = (size_t)(p - seg);
        if ((slen == 1 && seg[0] == '.') || (slen == 2 && seg[0] == '.' && seg[1] == '.')) {
            return 0;
        }
        if (out + 1 + slen >= cap || out + 1 + slen >= 64) return 0;
        norm[out++] = '/';
        memmove(norm + out, seg, slen);
        out += slen;
    }
    if (out == 0) return 0;
    norm[out] = '\0';

    static const char *const forbidden[] = {
        "/dev", "/proc", "/sys", "/run", "/bin", "/lib", "/etc", "/usr", "/models",
    };
    for (size_t i = 0; i < sizeof(forbidden) / sizeof(forbidden[0]); i++) {
        if (has_path_prefix(norm, forbidden[i])) return 0;
    }
    if (!strcmp(norm, "/tmp") || !strcmp(norm, "/mnt") || !strcmp(norm, "/disk")) return 0;
    if (has_path_prefix(norm, "/mnt") && !firefox_is_protected_internal_path(norm)
        && !has_path_prefix(norm, FIPS_FF_USB_MOUNT)) return 0;
    if (!strcmp(norm, FIPS_FF_USB_MOUNT) || !strcmp(norm, "/mnt/ext2")
        || !strcmp(norm, "/mnt/nvme0") || !strcmp(norm, "/mnt/fat0")) return 0;
    return 1;
}

enum firefox_profile_mode firefox_select_profile(
    const struct firefox_config *cfg,
    int live_ro,
    int usb_rw_ok,
    int custom_ro,
    char *host_profile,
    size_t profile_cap,
    char *host_downloads,
    size_t dl_cap
) {
    if (!cfg || !host_profile || !host_downloads || profile_cap < 64 || dl_cap < 64) {
        return FIPS_FF_PROF_REJECTED;
    }
    host_profile[0] = '\0';
    host_downloads[0] = '\0';

    if (cfg->force_ephemeral) {
        return FIPS_FF_PROF_EPHEMERAL;
    }

    if (cfg->profile_dir[0]) {
        char norm[64];
        if (!firefox_validate_profile_path(cfg->profile_dir, norm, sizeof(norm))) {
            return FIPS_FF_PROF_REJECTED;
        }
        if (live_ro && firefox_is_protected_internal_path(norm)) {
            return FIPS_FF_PROF_REJECTED;
        }
        if (custom_ro || (has_path_prefix(norm, FIPS_FF_USB_MOUNT) && !usb_rw_ok)) {
            return FIPS_FF_PROF_REJECTED;
        }
        snprintf(host_profile, profile_cap, "%s", norm);
        if (has_path_prefix(norm, FIPS_FF_USB_MOUNT)) {
            snprintf(host_downloads, dl_cap, "%s", FIPS_FF_USB_DOWNLOADS);
        } else if (!live_ro) {
            snprintf(host_downloads, dl_cap, "/mnt/ext2/Downloads");
        }
        return FIPS_FF_PROF_CUSTOM;
    }

    if (cfg->rw_profile) {
        if (live_ro) return FIPS_FF_PROF_REJECTED;
        snprintf(host_downloads, dl_cap, "/mnt/ext2/Downloads");
        return FIPS_FF_PROF_EXT2_RW;
    }

    if (live_ro) {
        if (usb_rw_ok) {
            snprintf(host_profile, profile_cap, "%s", FIPS_FF_USB_PROFILE);
            snprintf(host_downloads, dl_cap, "%s", FIPS_FF_USB_DOWNLOADS);
            return FIPS_FF_PROF_USB_RW;
        }
        return FIPS_FF_PROF_EPHEMERAL;
    }

    snprintf(host_downloads, dl_cap, "/mnt/ext2/Downloads");
    return FIPS_FF_PROF_EXT2_RW;
}

int firefox_parse_args(struct firefox_config *cfg, int argc, char **argv) {
    if (!cfg || !argv || argc < 1) return 0;
    memset(cfg, 0, sizeof(*cfg));
    cfg->width = 1024;
    cfg->height = 640;
    memcpy(cfg->url, FIPS_FF_DEFAULT_URL, sizeof(FIPS_FF_DEFAULT_URL));

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (!arg || !*arg) return 0;
        if (!strcmp(arg, "--setup") || !strcmp(arg, "setup")) {
            cfg->setup_mode = 1;
        } else if (!strcmp(arg, "--headless")) {
            cfg->headless_mode = 1;
        } else if (!strcmp(arg, "--ephemeral")) {
            cfg->force_ephemeral = 1;
        } else if (!strcmp(arg, "--rw-profile")) {
            cfg->rw_profile = 1;
        } else if (!strcmp(arg, "--profile") && i + 1 < argc) {
            char norm[64];
            if (cfg->profile_dir[0] || !firefox_validate_profile_path(argv[++i], norm, sizeof(norm))) return 0;
            memcpy(cfg->profile_dir, norm, strlen(norm) + 1);
        } else if (!strcmp(arg, "--rootfs") && i + 1 < argc) {
            const char *val = argv[++i];
            if (!val || val[0] != '/' || !copy_checked(cfg->rootfs, sizeof(cfg->rootfs), val)) return 0;
        } else if (!strcmp(arg, "--screenshot") && i + 1 < argc) {
            const char *val = argv[++i];
            if (!val || val[0] != '/' || !copy_checked(cfg->screenshot, sizeof(cfg->screenshot), val)) return 0;
            cfg->headless_mode = 1;
        } else if (!strcmp(arg, "--window-size") && i + 1 < argc) {
            int w = 0, h = 0;
            if (sscanf(argv[++i], "%d,%d", &w, &h) != 2 || w < 320 || w > 4096 || h < 200 || h > 4096) {
                return 0;
            }
            cfg->width = w;
            cfg->height = h;
        } else if (arg[0] == '-') {
            return 0;
        } else {
            if (!copy_checked(cfg->url, sizeof(cfg->url), arg)) return 0;
        }
    }
    if (cfg->force_ephemeral && (cfg->profile_dir[0] || cfg->rw_profile)) return 0;
    if (cfg->profile_dir[0] && cfg->rw_profile) return 0;
    return 1;
}

int firefox_build_user_js(char *out, size_t cap) {
    if (cap > FIPS_FF_JS_CAP) cap = FIPS_FF_JS_CAP;
    if (!out || cap == 0) return -1;
    int n = snprintf(
        out, cap,
        "// FipSOs v10.19.1 preconfigured Firefox profile\n"
        "user_pref(\"gfx.webrender.software\", true);\n"
        "user_pref(\"layers.acceleration.disabled\", true);\n"
        "user_pref(\"browser.download.folderList\", 2);\n"
        "user_pref(\"browser.download.dir\", \"/root/Downloads\");\n"
        "user_pref(\"media.cubeb.backend\", \"alsa\");\n"
        "user_pref(\"media.cubeb.force_sample_rate\", 48000);\n"
        "user_pref(\"media.cubeb.sandbox\", false);\n"
        "user_pref(\"toolkit.telemetry.enabled\", false);\n"
        "user_pref(\"datareporting.healthreport.uploadEnabled\", false);\n"
        "user_pref(\"datareporting.policy.dataSubmissionEnabled\", false);\n"
        "user_pref(\"browser.tabs.inTitlebar\", 0);\n"
        "user_pref(\"browser.warnOnQuitShortcut\", false);\n"
        "user_pref(\"browser.tabs.warnOnClose\", false);\n"
        "user_pref(\"browser.aboutwelcome.enabled\", false);\n"
        "user_pref(\"browser.startup.homepage_override.mstone\", \"ignore\");\n"
        "user_pref(\"security.sandbox.content.level\", 4);\n"
        "user_pref(\"dom.ipc.forkserver.enable\", false);\n"
        "user_pref(\"dom.ipc.processPrelaunch.enabled\", false);\n"
        "user_pref(\"dom.ipc.processCount\", 1);\n"
        "user_pref(\"dom.ipc.processCount.webIsolated\", 1);\n"
        "user_pref(\"dom.ipc.processCount.file\", 1);\n"
        "user_pref(\"dom.ipc.processCount.extension\", 1);\n"
        "user_pref(\"dom.ipc.processCount.privilegedabout\", 1);\n"
        "user_pref(\"dom.ipc.processCount.inference\", 0);\n"
        "user_pref(\"fission.autostart\", false);\n"
        "user_pref(\"network.process.enabled\", false);\n"
        "user_pref(\"media.rdd-process.enabled\", false);\n"
        "user_pref(\"browser.tabs.remote.warmup.enabled\", false);\n"
        "user_pref(\"browser.ml.enable\", false);\n"
        "user_pref(\"browser.ml.chat.enabled\", false);\n"
        /* Bounded RAM & MSE cache budget for long YouTube/Facebook streaming without OOM. */
        "user_pref(\"browser.cache.disk.enable\", false);\n"
        "user_pref(\"browser.cache.memory.capacity\", 65536);\n"
        "user_pref(\"browser.sessionhistory.max_total_viewers\", 1);\n"
        "user_pref(\"media.cache_size\", 65536);\n"
        "user_pref(\"media.memory_cache_max_size\", 16384);\n"
        "user_pref(\"media.memory_caches_combined_limit_kb\", 65536);\n"
        "user_pref(\"media.mediasource.eviction_threshold.video\", 33554432);\n"
        "user_pref(\"media.mediasource.eviction_threshold.audio\", 8388608);\n"
        /* IPv4-only DNS + HTTP/2 keep-alive + H.264/AAC/VP9/Opus MSE streaming pipeline. */
        "user_pref(\"network.dns.disableIPv6\", true);\n"
        "user_pref(\"network.http.http2.enabled\", true);\n"
        "user_pref(\"network.http.max-persistent-connections-per-server\", 8);\n"
        "user_pref(\"network.http.keep-alive.timeout\", 115);\n"
        "user_pref(\"network.http.max-connections\", 256);\n"
        "user_pref(\"dom.workers.maxPerDomain\", 8);\n"
        "user_pref(\"media.ffmpeg.enabled\", true);\n"
        "user_pref(\"media.mp4.enabled\", true);\n"
        "user_pref(\"media.ffmpeg.vaapi.enabled\", false);\n"
        "user_pref(\"media.hardware-video-decoding.enabled\", false);\n"
        "user_pref(\"media.mediasource.enabled\", true);\n"
        "user_pref(\"media.mediasource.mp4.enabled\", true);\n"
        "user_pref(\"media.mediasource.webm.enabled\", true);\n"
        "user_pref(\"media.mediasource.webm.audio.enabled\", true);\n"
        "user_pref(\"media.mediasource.experimental.enabled\", true);\n"
        "user_pref(\"dom.media.mediasource.experimental.enabled\", true);\n"
        "user_pref(\"media.rdd-process.startup_timeout_ms\", 240000);\n"
        "user_pref(\"media.rdd-retryonfailure.enabled\", true);\n"
        "user_pref(\"media.utility-process.enabled\", false);\n"
        "user_pref(\"media.allow-audio-non-utility\", true);\n"
        "user_pref(\"browser.tabs.remote.autostart\", false);\n"
        "user_pref(\"toolkit.startup.max_resumed_crashes\", -1);\n"
        "user_pref(\"gfx.x11-egl.force-disabled\", true);\n"
        "user_pref(\"network.http.http3.enable\", false);\n"
        "user_pref(\"media.av1.enabled\", false);\n"
        "user_pref(\"network.http.http3.enable_0rtt\", false);\n"
        "user_pref(\"toolkit.telemetry.unified\", false);\n"
        "user_pref(\"captivedetect.canonicalURL\", \"\");\n"
        "user_pref(\"network.captive-portal-service.enabled\", false);\n"
        "user_pref(\"network.connectivity-service.enabled\", false);\n"
        /* Strict W^X SpiderMonkey profile: blinterp + baselinejit + WASM without Ion storms. */
        "user_pref(\"javascript.options.content_process_write_protect_code\", true);\n"
        "user_pref(\"javascript.options.blinterp\", true);\n"
        "user_pref(\"javascript.options.baselinejit\", true);\n"
        "user_pref(\"javascript.options.ion\", false);\n"
        "user_pref(\"javascript.options.native_regexp\", true);\n"
        "user_pref(\"javascript.options.wasm\", true);\n"
        "user_pref(\"javascript.options.wasm_baselinejit\", true);\n"
        "user_pref(\"javascript.options.wasm_optimizingjit\", false);\n"
    );
    if (n > 0 && (size_t)n < cap) return n;
    out[0] = '\0';
    return -1;
}

int firefox_build_policies_json(char *out, size_t cap) {
    if (!out || cap == 0) return -1;
    int n = snprintf(
        out, cap,
        "{\n"
        "  \"policies\": {\n"
        "    \"SearchEngines\": {\n"
        "      \"Default\": \"DuckDuckGo\"\n"
        "    },\n"
        "    \"OverrideFirstRunPage\": \"\",\n"
        "    \"OverridePostUpdatePage\": \"\",\n"
        "    \"DontCheckDefaultBrowser\": true,\n"
        "    \"DisableFirefoxStudies\": true,\n"
        "    \"DisableTelemetry\": true,\n"
        "    \"DisablePocket\": true,\n"
        "    \"FirefoxHome\": {\n"
        "      \"SponsoredTopSites\": false,\n"
        "      \"SponsoredPocket\": false,\n"
        "      \"Pocket\": false,\n"
        "      \"Highlights\": false\n"
        "    },\n"
        "    \"UserMessaging\": {\n"
        "      \"WhatsNew\": false,\n"
        "      \"ExtensionRecommendations\": false,\n"
        "      \"FeatureRecommendations\": false,\n"
        "      \"SkipOnboarding\": true,\n"
        "      \"MoreFromMozilla\": false\n"
        "    }\n"
        "  }\n"
        "}\n"
    );
    if (n > 0 && (size_t)n < cap) return n;
    out[0] = '\0';
    return -1;
}

int firefox_build_distribution_ini(char *out, size_t cap) {
    if (!out || cap == 0) return -1;
    int n = snprintf(
        out, cap,
        "[Global]\n"
        "id=fipsos\n"
        "version=10.19.1\n"
        "about=Mozilla Firefox for FipSOs\n\n"
        "[Preferences]\n"
        "app.distributor=fipsos\n"
        "app.distributor.channel=firefox\n"
    );
    if (n > 0 && (size_t)n < cap) return n;
    out[0] = '\0';
    return -1;
}

int firefox_build_profiles_ini(char *out, size_t cap) {
    if (!out || cap == 0) return -1;
    int n = snprintf(
        out, cap,
        "[General]\n"
        "StartWithLastProfile=1\n"
        "Version=2\n\n"
        "[Profile0]\n"
        "Name=fipsos\n"
        "IsRelative=1\n"
        "Path=fipsos.default\n"
        "Default=1\n"
    );
    if (n > 0 && (size_t)n < cap) return n;
    out[0] = '\0';
    return -1;
}

int firefox_build_launch_script(const struct firefox_config *cfg, char *out, size_t cap) {
    if (!cfg || !out || cap == 0) return -1;
    if (!firefox_safe_token(cfg->url, sizeof(cfg->url))) return -1;
    if (cfg->screenshot[0] && !firefox_safe_token(cfg->screenshot, sizeof(cfg->screenshot))) return -1;

    int live_confined = cfg->ephemeral || cfg->usb_profile;
    if (live_confined && cfg->screenshot[0]) {
        const char *path = cfg->screenshot;
        if (strncmp(path, "/tmp/", 5) && strncmp(path, "/root/Downloads/", 16)) return -1;
        for (const char *part = path; (part = strchr(part, '/')); ++part) {
            if (!strncmp(part, "/..", 3) && (!part[3] || part[3] == '/')) return -1;
        }
    }

    const char *profile = cfg->ephemeral ? FIPS_FF_LIVE_PROFILE
                        : (cfg->usb_profile ? FIPS_FF_USB_GUEST_PROFILE : FIPS_FF_PROFILE_DIR);
    const char *tmp = live_confined ? "export TMPDIR=/tmp\n" : "";
    int n = 0;
    if (cfg->headless_mode) {
        if (cfg->screenshot[0]) {
            n = snprintf(
                out, cap,
                "#!/bin/sh\n%s"
                "mkdir -p /tmp/fips_ff_home/.config /tmp/fips_ff_home/.cache\n"
                "export HOME=/tmp/fips_ff_home\n"
                "export XDG_CONFIG_HOME=/tmp/fips_ff_home/.config\n"
                "export XDG_CACHE_HOME=/tmp/fips_ff_home/.cache\n"
                "export DBUS_SESSION_BUS_ADDRESS=\n"
                "export MOZ_DBUS_REMOTE=0\n"
                "export LIBGL_ALWAYS_SOFTWARE=1\n"
                "export MOZ_AVOID_OPENGL_ALTOGETHER=1\n"
                "export MOZ_HEADLESS=1\n"
                "export MOZ_HEADLESS_WIDTH=%d\n"
                "export MOZ_HEADLESS_HEIGHT=%d\n"
                "exec /usr/bin/firefox --no-remote --profile '%s' --headless --window-size %d,%d --screenshot '%s' '%s'\n",
                tmp, cfg->width, cfg->height, profile, cfg->width, cfg->height, cfg->screenshot, cfg->url
            );
        } else {
            n = snprintf(
                out, cap,
                "#!/bin/sh\n%s"
                "mkdir -p /tmp/fips_ff_home/.config /tmp/fips_ff_home/.cache\n"
                "export HOME=/tmp/fips_ff_home\n"
                "export XDG_CONFIG_HOME=/tmp/fips_ff_home/.config\n"
                "export XDG_CACHE_HOME=/tmp/fips_ff_home/.cache\n"
                "export DBUS_SESSION_BUS_ADDRESS=\n"
                "export MOZ_DBUS_REMOTE=0\n"
                "export LIBGL_ALWAYS_SOFTWARE=1\n"
                "export MOZ_AVOID_OPENGL_ALTOGETHER=1\n"
                "export MOZ_HEADLESS=1\n"
                "exec /usr/bin/firefox --no-remote --profile '%s' --headless '%s'\n",
                tmp, profile, cfg->url
            );
        }
    } else {
        n = snprintf(
            out, cap,
            "#!/bin/sh\n%s"
            "mkdir -p /tmp/fips_ff_home/.config /tmp/fips_ff_home/.cache\n"
            "export HOME=/tmp/fips_ff_home\n"
            "export XDG_CONFIG_HOME=/tmp/fips_ff_home/.config\n"
            "export XDG_CACHE_HOME=/tmp/fips_ff_home/.cache\n"
            "export DBUS_SESSION_BUS_ADDRESS=\n"
            "export MOZ_DBUS_REMOTE=0\n"
            "export MOZ_ENABLE_WAYLAND=1\n"
            /* Connect directly to the compositor and use its window controls.
             * GTK's built-in decoration icons need loaders absent on minimal Alpine. */
            "export MOZ_DISABLE_WAYLAND_PROXY=1\n"
            "export MOZ_AVOID_OPENGL_ALTOGETHER=1\n"
            "export GDK_GL=disable\n"
            "export MOZ_GTK_TITLEBAR_DECORATION=none GTK_CSD=0\n"
            "mkdir -p $XDG_CONFIG_HOME/gtk-3.0\n"
            "printf '[Settings]\\ngtk-decoration-layout=:\\n' > $XDG_CONFIG_HOME/gtk-3.0/settings.ini\n"
            "exec 2>&1\n"
            "export LIBGL_ALWAYS_SOFTWARE=1\n"
            "export ALSA_CONFIG_PATH=/tmp/fips_alsa.conf\n"
            "export GDK_BACKEND=wayland\n"
            "export XDG_RUNTIME_DIR=/run/user/0\n"
            "export WAYLAND_DISPLAY=wayland-0\n"
            "exec /usr/bin/firefox --no-remote --profile '%s' --width %d --height %d '%s'\n",
            tmp, profile, cfg->width, cfg->height, cfg->url
        );
    }
    if (n > 0 && (size_t)n < cap) return n;
    out[0] = '\0';
    return -1;
}

int firefox_build_setup_script(char *out, size_t cap) {
    if (!out || cap == 0) return -1;
    int n = snprintf(
        out, cap,
        "#!/bin/sh\n"
        "set -e\n"
        "mkdir -p /etc/apk\n"
        "if ! grep -q '/community' /etc/apk/repositories 2>/dev/null; then\n"
        "  echo 'https://dl-cdn.alpinelinux.org/alpine/v3.24/main' > /etc/apk/repositories\n"
        "  echo 'https://dl-cdn.alpinelinux.org/alpine/v3.24/community' >> /etc/apk/repositories\n"
        "fi\n"
        "apk update\n"
        "apk add --no-cache firefox font-dejavu ffmpeg-libavcodec ffmpeg-libavutil ffmpeg-libswresample ca-certificates-bundle\n"
        "echo '[fips_firefox] Instalacion de Firefox completada en ext2.'\n"
    );
    if (n > 0 && (size_t)n < cap) return n;
    out[0] = '\0';
    return -1;
}
