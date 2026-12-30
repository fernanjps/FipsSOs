#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stddef.h>
#include <ucontext.h>
#include <linux/futex.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern int v9111_vm_edges(void);

static volatile sig_atomic_t info_offset;
static volatile sig_atomic_t fp_aligned;

static void record_frame(int sig, siginfo_t *info, void *context) {
    const ucontext_t *uc = context;
    if (sig == SIGUSR1 && info->si_signo == sig) {
        info_offset = (sig_atomic_t)((uintptr_t)info - (uintptr_t)uc);
        fp_aligned = uc->uc_mcontext.fpregs != NULL &&
                     ((uintptr_t)uc->uc_mcontext.fpregs & 63) == 0;
    }
}

static void check_linux_frame(void) {
    struct sigaction act = {0}, old;
    act.sa_sigaction = record_frame;
    act.sa_flags = SA_SIGINFO | SA_RESETHAND;
    sigemptyset(&act.sa_mask);
    assert(sigaction(SIGUSR1, &act, &old) == 0);
    assert(raise(SIGUSR1) == 0);
    assert(sigaction(SIGUSR1, &old, &act) == 0);
    assert(act.sa_handler == SIG_DFL);
    printf("[Linux x86_64] siginfo offset=%d, fpstate aligned=%d\n", info_offset, fp_aligned);
    assert(info_offset == offsetof(ucontext_t, uc_sigmask) + sizeof(uint64_t));
    assert(fp_aligned);
}

static void requeue(int *from, int *to) {
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        struct timespec timeout = {5, 0};
        long result = syscall(SYS_futex, from, FUTEX_WAIT, 0, &timeout, NULL, 0);
        _exit(result != 0);
    }
    long moved = 0;
    for (int i = 0; !moved && i < 2000; ++i) {
        moved = syscall(SYS_futex, from, FUTEX_CMP_REQUEUE, 0, 1, to, 0);
        assert(moved >= 0);
        if (!moved) usleep(1000);
    }
    assert(moved == 1);
    assert(syscall(SYS_futex, to, FUTEX_CMP_REQUEUE, 0, 1, from, 1) == -1 && errno == EAGAIN);
    assert(syscall(SYS_futex, to, FUTEX_REQUEUE, 0, 1, from, 0) == 1);
    assert(syscall(SYS_futex, from, FUTEX_WAKE, INT_MAX, NULL, NULL, 0) == 1);
    int status;
    assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int main(void) {
    check_linux_frame();
    assert(v9111_vm_edges() == 0);
    int *words = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    assert(words != MAP_FAILED);
    requeue(words, words + 1);
    requeue(words + 1, words);
    assert(munmap(words, 4096) == 0);
    puts("[PASS] v9111_host_san: lazy guards, fixed remap, shared discard, futex requeue");
    return 0;
}
