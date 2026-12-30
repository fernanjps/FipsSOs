/* Full USB only. The fork precedes both mappings: no inherited file PTEs. */
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define XUL "/mnt/ext2/containers/alpine_firefox-rootfs/usr/lib/firefox/libxul.so"
#define SPAN (8 * 1024 * 1024)
#define CHECK(x) do { if (!(x)) { printf("private fail line %d\n", __LINE__); return 1; } } while (0)

static long metric(const char *key) {
    char buf[2048];
    int fd = open("/proc/meminfo", O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = 0;
    const char *p = strstr(buf, key);
    return p ? strtol(p + strlen(key), NULL, 10) : -1;
}

static int child(int gate, int ack) {
    char token;
    CHECK(read(gate, &token, 1) == 1);
    int fd = open(XUL, O_RDONLY);
    CHECK(fd >= 0);
    long free_kb = metric("MemFree:");
    const unsigned char *rx = mmap(NULL, SPAN, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    volatile unsigned char *rw = mmap(NULL, SPAN, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    CHECK(rx != MAP_FAILED && rw != MAP_FAILED && rx[0] == 0x7f && rw[0] == rx[0]);
    long after = metric("MemFree:");
    CHECK(free_kb > 0 && after > 0 && free_kb - after < 256);
    long copies = metric("CoWCopies:");
    rw[0] = 42;
    rw[1] = 43;
    long changed = metric("CoWCopies:");
    CHECK(copies >= 0 && changed == copies + 1);
    unsigned char original;
    CHECK(read(fd, &original, 1) == 1 && original == 0x7f && rx[0] == original && rw[0] == 42);
    printf("private aliases overhead=%ld KiB CoW=%ld\n", free_kb - after, changed - copies);
    CHECK(write(ack, "y", 1) == 1);
    CHECK(read(gate, &token, 1) == 1);
    return 0;
}

static int snapshots(void) {
    const char *path = "/mnt/ext2/v102_private_test";
    int fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(fd >= 0 && write(fd, "abc", 3) == 3);
    const char *a = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
    CHECK(a != MAP_FAILED && a[2] == 'c' && !a[3] && !a[4095]);
    long kb = metric("MemFree:");
    volatile char *tail = mmap(NULL, SPAN, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    CHECK(tail != MAP_FAILED && !tail[4096] && !tail[SPAN - 1]);
    CHECK(kb > 0 && kb - metric("MemFree:") < 256);
    tail[4096] = 'q';
    CHECK(!tail[8192] && tail[4096] == 'q' && !a[3]);
    CHECK(mprotect((void *)tail, 4096, PROT_WRITE | PROT_EXEC) == -1);
    CHECK(pwrite(fd, "X", 1, 0) == 1);
    const char *b = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
    CHECK(b != MAP_FAILED && b[0] == 'X' && a[0] == 'a');
    CHECK(ftruncate(fd, 1) == 0);
    const char *c = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
    CHECK(c != MAP_FAILED && !c[1] && b[1] == 'b');
    CHECK(unlink(path) == 0 && close(fd) == 0);
    fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(fd >= 0 && write(fd, "z", 1) == 1);
    const char *d = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
    CHECK(d != MAP_FAILED && d[0] == 'z' && c[0] == 'X');
    CHECK(unlink(path) == 0 && close(fd) == 0);
    return 0;
}

int v1023_ipc(void);

int main(int argc, char **argv) {
    int force = argc > 1 && !strcmp(argv[1], "kill");
    int gate[2], ack[2], status;
    CHECK(pipe(gate) == 0 && pipe(ack) == 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        close(gate[1]);
        close(ack[0]);
        exit(child(gate[0], ack[1]));
    }
    close(gate[0]);
    close(ack[1]);
    int fd = open(XUL, O_RDONLY);
    CHECK(fd >= 0);
    const unsigned char *rx = mmap(NULL, SPAN, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    CHECK(rx != MAP_FAILED && rx[0] == 0x7f);
    char token;
    CHECK(write(gate[1], "y", 1) == 1 && read(ack[0], &token, 1) == 1);
    CHECK(rx[0] == 0x7f);
    if (force) CHECK(kill(pid, SIGKILL) == 0);
    else CHECK(write(gate[1], "y", 1) == 1);
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(force ? WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL
                : WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(rx[0] == 0x7f && snapshots() == 0);
    CHECK(v1023_ipc() == 0);
    printf("private PASS %s\n", force ? "SIGKILL" : "exit");
    return 0;
}
