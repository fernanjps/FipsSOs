// Exercise the actual file reader and its private parser against bounded host fixtures.
#include <cassert>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <unistd.h>
#include "cpp_userland/ui_app_manifest.cpp"

int main() {
    using namespace fipsos::ui;
    constexpr auto ram = "/tmp/fips_apps/";
    char filename[] = "/tmp/fips_manifest.XXXXXX";
    int fd = mkstemp(filename);
    assert(fd >= 0);
    FILE *fp = fdopen(fd, "w");
    assert(fp);
    fputs("Bad|/bin/sh|tty|foo|gui\nBad|/tmp/fips_apps2/a|tty|kw|gui\n"
          "Bad|/tmp/fips_apps/../etc/evil|tty|k|gui\nBad|/tmp/fips_apps//x|tty|k|gui\n"
          "Bad|/mnt/usb0/fips_apps/a|tty|kw|gui\nBad|/tmp/fips_apps/a|tty|kw|fb\n"
          "Bad|/tmp/fips_apps/a|tty|kw|gui|extra\nBad|/tmp/fips_apps/b\n", fp);
    fprintf(fp, "Nul|/tmp/fips_apps/a|tty|k%c|gui\n", 0);
    fprintf(fp, "Long|/tmp/fips_apps/a|tty|%0400d|gui\n", 0);
    fputs("Valid|/tmp/fips_apps/usr/bin/foo|tty|kw|gui,fs_ro\r\n"
          "Repeat|/tmp/fips_apps/usr/bin/foo|tty|other|spawn\n"
          "Partial|/tmp/fips_apps/usr/bin/bar|tty|other|gui", fp);
    assert(fclose(fp) == 0);
    parse_manifest_file(filename, ram);
    assert(unlink(filename) == 0);
    assert(g_app_count == 1 && !strcmp(g_apps[0].title, "Valid"));
    assert(g_apps[0].cap_mask == (fipsos::CAP_GUI | fipsos::CAP_FS_RO));
    for (int i = 0; i < 80; ++i) {
        char line[128];
        snprintf(line, sizeof(line), "App|/mnt/usb0/fips_apps/bin/x%d|orb3d|kw|gui", i);
        parse_manifest_line(line, false, "/mnt/usb0/fips_apps/");
    }
    assert(g_app_count == kMaxStartApps);
    assert(!strcmp(g_apps[kMaxStartApps-1].exec_path, "/mnt/usb0/fips_apps/bin/x22"));
    puts("[PASS] apps.conf roots, fields, profiles, duplicates, truncation and capacity");
}
