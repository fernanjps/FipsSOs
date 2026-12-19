#include "firefox_config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int firefox_safe_token(const char *s, size_t max_len) {
    if (!s || !*s) return 0;
    size_t len = strlen(s);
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

int firefox_parse_args(struct firefox_config *cfg, int argc, char **argv) {
    if (!cfg) return 0;
    memset(cfg, 0, sizeof(*cfg));
    cfg->width = 960;
    cfg->height = 620;
    memcpy(cfg->url, FIPS_FF_DEFAULT_URL, sizeof(FIPS_FF_DEFAULT_URL));

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (!arg || !*arg) return 0;
        if (!strcmp(arg, "--setup") || !strcmp(arg, "setup")) {
            cfg->setup_mode = 1;
        } else if (!strcmp(arg, "--headless")) {
            cfg->headless_mode = 1;
        } else if (!strcmp(arg, "--rootfs") && i + 1 < argc) {
            const char *val = argv[++i];
            if (val[0] != '/' || !copy_checked(cfg->rootfs, sizeof(cfg->rootfs), val)) return 0;
        } else if (!strcmp(arg, "--screenshot") && i + 1 < argc) {
            const char *val = argv[++i];
            if (val[0] != '/' || !copy_checked(cfg->screenshot, sizeof(cfg->screenshot), val)) return 0;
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
    return 1;
}

int firefox_build_user_js(char *out, size_t cap) {
    if (!out || cap == 0) return -1;
    int n = snprintf(
        out, cap,
        "// FipSOs v10.2 preconfigured Firefox profile\n"
        "user_pref(\"gfx.webrender.software\", true);\n"
        "user_pref(\"layers.acceleration.disabled\", true);\n"
        "user_pref(\"media.cubeb.sandbox\", false);\n"
        "user_pref(\"toolkit.telemetry.enabled\", false);\n"
        "user_pref(\"datareporting.healthreport.uploadEnabled\", false);\n"
        "user_pref(\"datareporting.policy.dataSubmissionEnabled\", false);\n"
        "user_pref(\"browser.shell.checkDefaultBrowser\", false);\n"
        "user_pref(\"browser.tabs.inTitlebar\", 0);\n"
        "user_pref(\"browser.aboutwelcome.enabled\", false);\n"
        "user_pref(\"browser.newtabpage.enabled\", false);\n"
        "user_pref(\"browser.startup.page\", 0);\n"
        "user_pref(\"browser.tabs.warnOnClose\", false);\n"
        "user_pref(\"browser.warnOnQuitShortcut\", false);\n"
        "user_pref(\"browser.startup.homepage_override.mstone\", \"ignore\");\n"
        "user_pref(\"security.sandbox.content.level\", 0);\n"
        "user_pref(\"dom.ipc.forkserver.enable\", false);\n"
        "user_pref(\"dom.ipc.processPrelaunch.enabled\", false);\n"
        "user_pref(\"dom.ipc.processCount\", 1);\n"
        "user_pref(\"fission.autostart\", false);\n"
        "user_pref(\"network.process.enabled\", false);\n"
        "user_pref(\"media.rdd-process.enabled\", false);\n"
        "user_pref(\"browser.tabs.remote.warmup.enabled\", false);\n"
        "user_pref(\"browser.ml.chat.enabled\", false);\n"
        "user_pref(\"browser.cache.memory.capacity\", 65536);\n"
        "user_pref(\"media.utility-process.enabled\", false);\n"
        "user_pref(\"browser.tabs.remote.autostart\", false);\n"
        "user_pref(\"browser.sessionstore.resume_from_crash\", false);\n"
        "user_pref(\"toolkit.startup.max_resumed_crashes\", -1);\n"
        "user_pref(\"gfx.x11-egl.force-disabled\", true);\n"
        "user_pref(\"network.http.http3.enable\", false);\n"
        "user_pref(\"network.http.http3.enable_0rtt\", false);\n"
        "user_pref(\"network.dns.disablePrefetch\", true);\n"
        "user_pref(\"network.prefetch-next\", false);\n"
        "user_pref(\"network.predictor.enabled\", false);\n"
        "user_pref(\"toolkit.telemetry.unified\", false);\n"
        "user_pref(\"toolkit.telemetry.archive.enabled\", false);\n"
        "user_pref(\"toolkit.telemetry.shutdownPingSender.enabled\", false);\n"
        "user_pref(\"app.normandy.enabled\", false);\n"
        "user_pref(\"browser.ping-centre.telemetry\", false);\n"
        "user_pref(\"browser.newtabpage.activity-stream.feeds.telemetry\", false);\n"
        "user_pref(\"browser.newtabpage.activity-stream.telemetry\", false);\n"
        "user_pref(\"toolkit.telemetry.server\", \"\");\n"
        "user_pref(\"captivedetect.canonicalURL\", \"\");\n"
        "user_pref(\"network.captive-portal-service.enabled\", false);\n"
        "user_pref(\"network.connectivity-service.enabled\", false);\n"
        "user_pref(\"browser.safebrowsing.malware.enabled\", false);\n"
        "user_pref(\"browser.safebrowsing.phishing.enabled\", false);\n"
        "user_pref(\"extensions.getAddons.cache.enabled\", false);\n"
        "user_pref(\"app.update.enabled\", false);\n"
        "user_pref(\"browser.region.network.url\", \"\");\n"
        "user_pref(\"services.settings.server\", \"\");\n"
        /* Firefox 160 uses a separate W^X preference for SpiderMonkey in tabs. */
        "user_pref(\"javascript.options.content_process_write_protect_code\", true);\n"
        "user_pref(\"javascript.options.baselinejit\", false);\n"
        "user_pref(\"javascript.options.ion\", false);\n"
        "user_pref(\"javascript.options.blinterp\", false);\n"
        "user_pref(\"javascript.options.native_regexp\", false);\n"
        "user_pref(\"javascript.options.wasm\", false);\n"
        "user_pref(\"javascript.options.wasm_baselinejit\", false);\n"
        "user_pref(\"javascript.options.wasm_optimizingjit\", false);\n"
    );
    return (n > 0 && (size_t)n < cap) ? n : -1;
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
    return (n > 0 && (size_t)n < cap) ? n : -1;
}

int firefox_build_launch_script(const struct firefox_config *cfg, char *out, size_t cap) {
    if (!cfg || !out || cap == 0) return -1;
    if (!firefox_safe_token(cfg->url, sizeof(cfg->url))) return -1;
    if (cfg->screenshot[0] && !firefox_safe_token(cfg->screenshot, sizeof(cfg->screenshot))) return -1;

    int n = 0;
    if (cfg->headless_mode) {
        if (cfg->screenshot[0]) {
            n = snprintf(
                out, cap,
                "#!/bin/sh\n"
                "mkdir -p /tmp/fips_ff_home/.config /tmp/fips_ff_home/.cache\n"
                "export HOME=/tmp/fips_ff_home\n"
                "export XDG_CONFIG_HOME=/tmp/fips_ff_home/.config\n"
                "export XDG_CACHE_HOME=/tmp/fips_ff_home/.cache\n"
                "export DBUS_SESSION_BUS_ADDRESS=\n"
                "export MOZ_DBUS_REMOTE=0\n"
                "export MOZ_DISABLE_CONTENT_SANDBOX=1\n"
                "export MOZ_DISABLE_RDD_SANDBOX=1\n"
                "export MOZ_DISABLE_GMP_SANDBOX=1\n"
                "export MOZ_DISABLE_SOCKET_PROCESS_SANDBOX=1\n"
                "export MOZ_DISABLE_UTILITY_SANDBOX=1\n"
                "export LIBGL_ALWAYS_SOFTWARE=1\n"
                "export MOZ_AVOID_OPENGL_ALTOGETHER=1\n"
                "export MOZ_HEADLESS=1\n"
                "export MOZ_HEADLESS_WIDTH=%d\n"
                "export MOZ_HEADLESS_HEIGHT=%d\n"
                "exec /usr/bin/firefox --no-remote --profile '%s' --headless --window-size %d,%d --screenshot '%s' '%s'\n",
                cfg->width, cfg->height, FIPS_FF_PROFILE_DIR, cfg->width, cfg->height, cfg->screenshot, cfg->url
            );
        } else {
            n = snprintf(
                out, cap,
                "#!/bin/sh\n"
                "mkdir -p /tmp/fips_ff_home/.config /tmp/fips_ff_home/.cache\n"
                "export HOME=/tmp/fips_ff_home\n"
                "export XDG_CONFIG_HOME=/tmp/fips_ff_home/.config\n"
                "export XDG_CACHE_HOME=/tmp/fips_ff_home/.cache\n"
                "export DBUS_SESSION_BUS_ADDRESS=\n"
                "export MOZ_DBUS_REMOTE=0\n"
                "export MOZ_DISABLE_CONTENT_SANDBOX=1\n"
                "export MOZ_DISABLE_RDD_SANDBOX=1\n"
                "export MOZ_DISABLE_GMP_SANDBOX=1\n"
                "export MOZ_DISABLE_SOCKET_PROCESS_SANDBOX=1\n"
                "export MOZ_DISABLE_UTILITY_SANDBOX=1\n"
                "export LIBGL_ALWAYS_SOFTWARE=1\n"
                "export MOZ_AVOID_OPENGL_ALTOGETHER=1\n"
                "export MOZ_HEADLESS=1\n"
                "exec /usr/bin/firefox --no-remote --profile '%s' --headless '%s'\n",
                FIPS_FF_PROFILE_DIR, cfg->url
            );
        }
    } else {
        n = snprintf(
            out, cap,
            "#!/bin/sh\n"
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
            "export MOZ_DISABLE_CONTENT_SANDBOX=1\n"
            "export MOZ_DISABLE_RDD_SANDBOX=1\n"
            "export MOZ_DISABLE_GMP_SANDBOX=1\n"
            "export MOZ_DISABLE_SOCKET_PROCESS_SANDBOX=1\n"
            "export MOZ_DISABLE_UTILITY_SANDBOX=1\n"
            "export LIBGL_ALWAYS_SOFTWARE=1\n"
            "export GDK_BACKEND=wayland\n"
            "export XDG_RUNTIME_DIR=/run/user/0\n"
            "export WAYLAND_DISPLAY=wayland-0\n"
            "exec /usr/bin/firefox --no-remote --profile '%s' --width %d --height %d '%s'\n",
            FIPS_FF_PROFILE_DIR, cfg->width, cfg->height, cfg->url
        );
    }
    return (n > 0 && (size_t)n < cap) ? n : -1;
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
        "apk add --no-cache firefox font-dejavu\n"
        "echo '[fips_firefox] Instalacion de Firefox completada en ext2.'\n"
    );
    return (n > 0 && (size_t)n < cap) ? n : -1;
}
