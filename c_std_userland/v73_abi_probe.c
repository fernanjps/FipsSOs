#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { printf("V73 ABI failed at %d errno=%d\n", __LINE__, errno); return 1; } } while (0)

static unsigned char random_data[65539];

int main(int argc, char **argv) {
    if (argc == 2) {
        int fd = atoi(argv[1]);
        CHECK(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
        CHECK(read(fd, random_data, 1) == -1 && errno == EBADF);
        return 0;
    }
    CHECK(getauxval(AT_RANDOM) && memcmp((void *)getauxval(AT_RANDOM), random_data, 16));
    CHECK(getrandom(random_data, sizeof(random_data), 0) == sizeof(random_data));
    const char *devices[] = {"/dev/random", "/dev/urandom"};
    for (unsigned i = 0; i < 2; ++i) {
        unsigned char buf[32];
        int fd = open(devices[i], O_RDONLY);
        CHECK(fd >= 0 && read(fd, buf, sizeof(buf)) == sizeof(buf));
        CHECK(memcmp(buf, random_data, sizeof(buf)) && close(fd) == 0);
    }
    int p[2];
    CHECK(syscall(SYS_pipe2, NULL, 0) == -1 && errno == EFAULT);
    CHECK(pipe2(p, O_NONBLOCK | O_CLOEXEC) == 0);
    CHECK(read(p[0], random_data, 1) == -1 && errno == EAGAIN);
    CHECK(fcntl(p[0], F_GETFD) == FD_CLOEXEC);
    CHECK(dup3(p[0], 101, O_CLOEXEC) == 101);
    CHECK(syscall(SYS_ioctl, 1, TCSETS, NULL) == -1 && errno == EFAULT);
    CHECK(syscall(SYS_statx, AT_FDCWD, "/", 0, 0, NULL) == -1 && errno == EFAULT);
    unsigned char term[36], check[36];
    CHECK(ioctl(1, TCGETS, term) == 0);
    term[12] ^= 8;
    CHECK(ioctl(1, TCSETS, term) == 0 && ioctl(1, TCGETS, check) == 0);
    CHECK(!memcmp(term, check, sizeof(term)));
    term[12] ^= 8;
    CHECK(ioctl(1, TCSETS, term) == 0);
    CHECK(fcntl(101, F_SETFL, 0) == 0 && !(fcntl(p[0], F_GETFL) & O_NONBLOCK));
    CHECK(fcntl(p[0], F_SETFD, 0) == 0 && fcntl(101, F_GETFD) == FD_CLOEXEC);
    int dir = open("/", O_RDONLY | O_DIRECTORY);
    CHECK(dir >= 0 && fchdir(dir) == 0);
    CHECK(fchdir(p[0]) == -1 && errno == ENOTDIR);
    int pid = vfork();
    if (pid == 0) {
        execl("/mnt/ext2/v73_abi_probe", "v73_abi_probe", "101", (char *)NULL);
        _exit(127);
    }
    int status;
    CHECK(pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(fcntl(101, F_GETFD) == FD_CLOEXEC);
    puts("V73_ABI_OK");
    return 0;
}
