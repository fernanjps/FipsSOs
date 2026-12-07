#include "pkg_https.h"
#include "fips_str.h"

#include <errno.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

int pkg_select_root(char *root, size_t cap) {
    if (!root || cap == 0) return -1;
    static const char *const bases[] = { "/mnt/fat0", "/mnt/ext2", "/tmp" };
    for (size_t i = 0; i < sizeof(bases) / sizeof(bases[0]); i++) {
        if (access(bases[i], W_OK) != 0) continue;
        char candidate[128];
        snprintf(candidate, sizeof(candidate), "%s/apps", bases[i]);
        if (mkdir(candidate, 0755) != 0 && errno != EEXIST) continue;
        struct stat st;
        if (stat(candidate, &st) == 0 && S_ISDIR(st.st_mode) && access(candidate, W_OK | X_OK) == 0) {
            return fips_strlcpy(root, candidate, cap) < cap ? 0 : -1;
        }
    }
    return -1;
}
