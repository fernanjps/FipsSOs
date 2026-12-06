#define _GNU_SOURCE
#include "fips_thread.h"
#include "fips_sys.h"

#include <errno.h>
#include <linux/futex.h>
#include <string.h>
#include <sys/syscall.h>

#define FIPS_STRINGIFY_IMPL(n) #n
#define FIPS_STRINGIFY(n) FIPS_STRINGIFY_IMPL(n)

#define FIPS_CLONE_FLAGS (0x00000100UL | 0x00000200UL | 0x00000400UL | 0x00000800UL | \
                          0x00010000UL | 0x00080000UL | 0x00100000UL | 0x00200000UL | 0x01000000UL)

#define FIPS_THREAD_STACK_BYTES (64U * 1024U)

extern long __fips_clone_thread(
    unsigned long flags, void *stack_top, int *ptid, int *ctid,
    unsigned long tls, int (*fn)(void *), void *arg);
extern long __fips_thread_futex(volatile void *word, int op, int val);

/* These entry points return raw syscall results without accessing libc TLS. */
__asm__(
".global __fips_thread_futex\n"
".hidden __fips_thread_futex\n"
"__fips_thread_futex:\n"
"    xor %r10d, %r10d\n"
"    xor %r8d, %r8d\n"
"    xor %r9d, %r9d\n"
"    mov $" FIPS_STRINGIFY(SYS_futex) ", %eax\n"
"    syscall\n"
"    ret\n"
".global __fips_clone_thread\n"
"__fips_clone_thread:\n"
"    mov 8(%rsp), %rax\n"
"    and $-16, %rsi\n"
"    sub $16, %rsi\n"
"    mov %r9, 0(%rsi)\n"
"    mov %rax, 8(%rsi)\n"
"    mov %rcx, %r10\n"
"    mov $56, %rax\n"
"    syscall\n"
"    test %rax, %rax\n"
"    jnz 1f\n"
"    xor %rbp, %rbp\n"
"    pop %rax\n"
"    pop %rdi\n"
"    call *%rax\n"
"    mov %eax, %edi\n"
"    mov $60, %eax\n"
"    syscall\n"
"    hlt\n"
"1:\n"
"    ret\n"
);

void fips_mutex_init(fips_mutex_t *m) {
    if (m) __atomic_store_n(&m->state, 0U, __ATOMIC_RELAXED);
}

void fips_mutex_lock(fips_mutex_t *m) {
    uint32_t expected = 0U;
    if (__atomic_compare_exchange_n(&m->state, &expected, 1U, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        return;
    }
    while (__atomic_exchange_n(&m->state, 2U, __ATOMIC_ACQUIRE) != 0U) {
        (void)__fips_thread_futex(&m->state, FUTEX_WAIT_PRIVATE, 2);
    }
}

void fips_mutex_unlock(fips_mutex_t *m) {
    if (__atomic_exchange_n(&m->state, 0U, __ATOMIC_RELEASE) == 2U) {
        (void)__fips_thread_futex(&m->state, FUTEX_WAKE_PRIVATE, 1);
    }
}

static int thread_trampoline(void *raw) {
    fips_thread_t *thr = (fips_thread_t *)raw;
    int rc = thr->entry_fn(thr->entry_arg);
    __atomic_store_n(&thr->exit_code, rc, __ATOMIC_RELEASE);
    return rc;
}

int fips_thread_spawn(fips_thread_t *thr, int (*fn)(void *), void *arg) {
    if (!thr || !fn) return -1;
    memset(thr, 0, sizeof(*thr));
    void *stk = fips_mmap_anon(FIPS_THREAD_STACK_BYTES, 1);
    if (!stk) return -1;

    thr->stack_base = stk;
    thr->stack_size = FIPS_THREAD_STACK_BYTES;
    thr->entry_fn = fn;
    thr->entry_arg = arg;
    thr->ctid = 1;
    thr->tls_block[0] = (uint64_t)(uintptr_t)&thr->tls_block[0];

    void *stack_top = (uint8_t *)stk + FIPS_THREAD_STACK_BYTES;
    long tid = __fips_clone_thread(
        FIPS_CLONE_FLAGS,
        stack_top,
        &thr->tid,
        (int *)&thr->ctid,
        (unsigned long)(uintptr_t)&thr->tls_block[0],
        thread_trampoline,
        thr
    );
    if (tid <= 0) {
        (void)fips_munmap(stk, FIPS_THREAD_STACK_BYTES);
        memset(thr, 0, sizeof(*thr));
        return -1;
    }
    return 0;
}

int fips_thread_join(fips_thread_t *thr, int *out_rc) {
    if (!thr || !thr->stack_base) return -1;
    for (;;) {
        int cur = __atomic_load_n(&thr->ctid, __ATOMIC_ACQUIRE);
        if (cur == 0) break;
        /* Linux clear_child_tid wakes FUTEX_WAIT without the PRIVATE flag. */
        long rc = __fips_thread_futex(&thr->ctid, FUTEX_WAIT, cur);
        if (rc < 0 && rc != -EINTR && rc != -EAGAIN) return -1;
    }
    if (fips_munmap(thr->stack_base, thr->stack_size) != 0) return -1;
    if (out_rc) {
        *out_rc = __atomic_load_n(&thr->exit_code, __ATOMIC_ACQUIRE);
    }
    thr->stack_base = NULL;
    thr->stack_size = 0;
    return 0;
}
