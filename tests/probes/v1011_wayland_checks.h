#pragma once
#include "docker_build.h"

#define REQUIRE(expr) do { if (!(expr)) { \
    fprintf(stderr, "[v101_wl] FAIL %s errno=%d\n", #expr, errno); return 1; \
} } while (0)

static int check_no_gui(void) {
    int ctl = open("/dev/fipsos_ctl", O_RDONLY);
    REQUIRE(ctl >= 0);
    struct container_meta_req meta = {0};
    struct container_ctl_req req = { .op = CTR_OP_SET_META, .id = UINT32_MAX,
        .data_ptr = (uintptr_t)&meta };
    /* With all other caps, normal metadata reaches lookup, Wayland must stop before it. */
    REQUIRE(syscall(450L, 0x1fUL, 0UL) == 0x1f);
    REQUIRE(syscall(SYS_IOCTL_NR, ctl, FIPSOS_IOCTL_CONTAINER_CTL, &req) == -1 && errno == ENOENT);
    req.mem_mb = 4;
    REQUIRE(syscall(SYS_IOCTL_NR, ctl, FIPSOS_IOCTL_CONTAINER_CTL, &req) == -1 && errno == EACCES);
    close(ctl);
    puts("WAYLAND_CAP_DENIED_OK");
    return 0;
}

static int check_socket(int fd, const char *path, int container) {
    char proc[64], target[64], expected[64];
    struct stat st, fs;
    snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
    REQUIRE(fstat(fd, &fs) == 0 && S_ISSOCK(fs.st_mode));
    REQUIRE(lstat(proc, &st) == 0 && S_ISLNK(st.st_mode));
    REQUIRE(stat(proc, &st) == 0 && S_ISSOCK(st.st_mode) && st.st_ino == fs.st_ino);
    int len = snprintf(expected, sizeof(expected), "socket:[%llu]", (unsigned long long)fs.st_ino);
    REQUIRE(readlink(proc, target, sizeof(target)) == len && !memcmp(expected, target, len));
    REQUIRE(open(proc, O_RDONLY) == -1 && errno == ENXIO);
    REQUIRE(open(path, O_RDONLY) == -1 && errno == ENXIO);
    if (!container) return 0;
    REQUIRE(chmod(path, 0600) == -1 && errno == EACCES);
    REQUIRE(open(path, O_WRONLY | O_CREAT, 0600) == -1 && errno == EACCES);
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    strcpy(addr.sun_path, "/run/user/0/wayland-0");
    int other = socket(AF_UNIX, SOCK_STREAM, 0);
    REQUIRE(other >= 0);
    REQUIRE(bind(other, (struct sockaddr *)&addr, sizeof(addr)) == -1 && errno == EACCES);
    close(other);
    REQUIRE(stat("/run/user/0/wayland-0/../host_canary", &st) == -1 && errno == ENOTDIR);
    REQUIRE(stat("/tmp/host_link", &st) == -1 && errno == ENOENT);
    REQUIRE(stat("/run/user/0/../0/host_canary", &st) == -1);
    return 0;
}
#undef REQUIRE
