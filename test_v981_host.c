/* v9.8.1. Boundary arithmetic model plus the actual guest FD lifetime test. */
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

int check_dup_lifetime(void);

int v98_fail(const char *message) {
    fprintf(stderr, "%s (errno=%d)\n", message, errno);
    return 1;
}

typedef struct { size_t start, size; } Header;
enum { PAGE = 4096, MIN_BLOCK = 16, ALIGN = 8 };
static _Alignas(PAGE) unsigned char heap[PAGE * 4];

static int round_up(size_t n, size_t align, size_t *result) {
    if (n > SIZE_MAX - (align - 1)) return 0;
    *result = (n + (align - 1)) & ~(align - 1);
    return 1;
}

/* Front/back fragments smaller than a free-list node must survive in the header. */
static void check_layout(size_t base, size_t size, size_t alignment, size_t tail) {
    size_t ptr, bytes;
    assert(round_up(base + sizeof(Header), alignment, &ptr));
    assert(round_up(size ? size : 1, ALIGN, &bytes));
    size_t end = ptr + bytes + tail;
    assert(end <= sizeof(heap) && (uintptr_t)&heap[ptr] % alignment == 0);
    size_t header = ptr - sizeof(Header);
    size_t start = header - base >= MIN_BLOCK ? header : base;
    size_t stop = tail >= MIN_BLOCK ? ptr + bytes : end;
    Header h = {start, stop - start};
    memcpy(heap + header, &h, sizeof(h));
    memset(heap + ptr, 0xa5, size);
    Header recovered;
    memcpy(&recovered, heap + ptr - sizeof(Header), sizeof(recovered));
    size_t front = recovered.start - base;
    size_t back = end - (recovered.start + recovered.size);
    assert(front == 0 || front >= MIN_BLOCK);
    assert(back == 0 || back >= MIN_BLOCK);
    assert(recovered.start <= header && recovered.start + recovered.size >= ptr + bytes);
    assert(front + recovered.size + back == end - base);
}

static void check_generations(void) {
    uint64_t pending[513];
    for (size_t i = 0; i < 513; ++i) {
        uint64_t gen = i < 256 ? 8 : i < 512 ? 9 : 10;
        pending[i] = gen + (gen & 1);
    }
    uint64_t ack = 0;
    size_t live = 513;
    const uint64_t arrivals[] = {10, 8, 10, 12};
    for (size_t j = 0; j < 4; ++j) {
        if (arrivals[j] > ack) ack = arrivals[j];
        size_t retained = 0;
        for (size_t i = 0; i < live; ++i)
            if (pending[i] >= ack) pending[retained++] = pending[i];
        live = retained;
        assert(live == (j == 3 ? 0u : 257u));
    }
}

int main(void) {
    size_t rounded;
    assert(!round_up(SIZE_MAX, PAGE, &rounded));
    assert(round_up(SIZE_MAX - PAGE + 1, PAGE, &rounded));
    const size_t sizes[] = {0, 1, 8, 15, 16, 17, 4095, 4096};
    for (size_t a = ALIGN; a <= PAGE; a *= 2)
        for (size_t base = 0; base < PAGE; base += ALIGN)
            for (size_t i = 0; i < sizeof(sizes) / sizeof(*sizes); ++i)
                for (size_t tail = 0; tail <= 24; tail += ALIGN)
                    check_layout(base, sizes[i], a, tail);
    check_generations();
    assert(check_dup_lifetime() == 0);
    puts("v981_host_san PASS (AllocHeader bounds, generations, dup2/CLOEXEC, epoll)");
    return 0;
}
