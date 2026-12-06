#ifndef FIPS_THREAD_H
#define FIPS_THREAD_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    volatile uint32_t state;
} fips_mutex_t;

#define FIPS_MUTEX_INIT { 0U }

typedef struct {
    int tid;
    volatile int ctid;
    void *stack_base;
    size_t stack_size;
    int (*entry_fn)(void *);
    void *entry_arg;
    volatile int exit_code;
    uint64_t tls_block[4] __attribute__((aligned(64)));
} fips_thread_t;

void fips_mutex_init(fips_mutex_t *m);
void fips_mutex_lock(fips_mutex_t *m);
void fips_mutex_unlock(fips_mutex_t *m);

/* Keep thr alive through join. The callback uses the SDK TLS block, not libc pthread TLS. */
int fips_thread_spawn(fips_thread_t *thr, int (*fn)(void *), void *arg);
int fips_thread_join(fips_thread_t *thr, int *out_rc);

#ifdef __cplusplus
}
#endif

#endif /* FIPS_THREAD_H */
