/* Exercise the same Linux ABI calls on the host and inside FipSOs. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

enum { PAGE = 4096, RW = PROT_READ | PROT_WRITE, ANON = MAP_ANONYMOUS | MAP_PRIVATE };

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "v9111:%d: %s (errno=%d)\n", __LINE__, #expr, errno); \
        return 1; \
    } \
} while (0)

int v9111_vm_edges(void) {
    unsigned char *p = mmap(NULL, 10 * PAGE, PROT_NONE, ANON, -1, 0);
    CHECK(p != MAP_FAILED);
    CHECK(mprotect(p, 2 * PAGE, RW) == 0);
    CHECK(p[0] == 0 && p[2 * PAGE - 1] == 0);
    p[0] = 53;
    p[PAGE] = 77;
    CHECK(mmap(p + 2 * PAGE, PAGE, RW, ANON | MAP_FIXED, -1, 0) == p + 2 * PAGE);
    p[2 * PAGE] = 99;
    const int move = MREMAP_MAYMOVE | MREMAP_FIXED;
    errno = 0;
    CHECK(mremap(p, 2 * PAGE, 2 * PAGE, move, p + PAGE) == MAP_FAILED && errno == EINVAL);
    CHECK(p[0] == 53 && p[PAGE] == 77 && p[2 * PAGE] == 99);
    CHECK(mremap(p, 2 * PAGE, PAGE, 0) == p);
    CHECK(mremap(p, PAGE, 2 * PAGE, 0) == p);
    CHECK(p[0] == 53 && p[PAGE] == 0);
    errno = 0;
    CHECK(mremap(p, 2 * PAGE, 3 * PAGE, 0) == MAP_FAILED && errno == ENOMEM);
    CHECK(mprotect(p, 2 * PAGE, PROT_NONE) == 0);
    unsigned char *q = p + 5 * PAGE;
    CHECK(mremap(p, 2 * PAGE, 3 * PAGE, move, q) == q);
    CHECK(mprotect(q, 3 * PAGE, RW) == 0);
    CHECK(q[0] == 53 && q[2 * PAGE] == 0 && p[2 * PAGE] == 99);
    CHECK(munmap(p + 2 * PAGE, 8 * PAGE) == 0);

    uint32_t *shared = mmap(NULL, PAGE, RW, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(shared != MAP_FAILED);
    *shared = 42;
    uint32_t *dst = mmap(NULL, PAGE, PROT_NONE, ANON, -1, 0);
    CHECK(dst != MAP_FAILED);
    CHECK(mremap(shared, PAGE, PAGE, move, dst) == dst);
    shared = dst;
    CHECK(*shared == 42);
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        if (madvise(shared, PAGE, MADV_DONTNEED) || *shared != 42) _exit(2);
        *shared = 84;
        _exit(munmap(shared, PAGE) != 0);
    }
    int status = 0;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(*shared == 84 && munmap(shared, PAGE) == 0);
    return 0;
}
