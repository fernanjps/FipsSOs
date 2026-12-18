/* Runtime x86-64 checks, linked only into the full USB ABI probe. */
#pragma once
#include <signal.h>
#include <asm/prctl.h>

static int check_gs(unsigned long expected) {
    unsigned long value = ~expected;
    return syscall(SYS_arch_prctl, ARCH_GET_GS, &value) == 0 && value == expected;
}

static volatile sig_atomic_t gs_handler_ok;
static void change_gs(int sig) {
    gs_handler_ok = sig == SIGUSR1 && check_gs(0x12345678UL) &&
                    syscall(SYS_arch_prctl, ARCH_SET_GS, 0x4321UL) == 0;
}

static int test_gs_wait(void) {
    unsigned long original;
    if (syscall(SYS_arch_prctl, ARCH_GET_GS, &original) ||
        syscall(SYS_arch_prctl, ARCH_SET_GS, 0x12345678UL) ||
        syscall(SYS_arch_prctl, ARCH_SET_GS, 1UL << 47) != -1 || errno != EINVAL ||
        syscall(SYS_arch_prctl, ARCH_GET_GS, 1UL) != -1 || errno != EFAULT ||
        !check_gs(0x12345678UL)) return fail("arch_prctl GS", errno);

    struct sigaction action = {0}, old;
    action.sa_handler = change_gs;
    if (sigaction(SIGUSR1, &action, &old) || kill(getpid(), SIGUSR1) ||
        !gs_handler_ok || !check_gs(0x12345678UL) || sigaction(SIGUSR1, &old, NULL))
        return fail("GS after rt_sigreturn", errno);

    pid_t child = fork();
    if (child < 0) return fail("GS fork", errno);
    if (!child) {
        if (!check_gs(0x12345678UL) || syscall(SYS_arch_prctl, ARCH_SET_GS, 0x5678UL))
            _exit(2);
        const char *path = "/bin/v913_abi_closure_probe.elf";
        execl(path, path, "--gs-exec", (char *)NULL);
        _exit(3);
    }
    siginfo_t si = {0};
    if (syscall(SYS_waitid, P_PID, child, &si, 0, NULL) != -1 || errno != EINVAL ||
        syscall(SYS_waitid, P_PID, child, 1UL, WEXITED, NULL) != -1 || errno != EFAULT ||
        waitid(P_PID, child, &si, WEXITED | WNOWAIT) || si.si_pid != child ||
        si.si_code != CLD_EXITED || si.si_status || !check_gs(0x12345678UL))
        return fail("waitid peek or GS exec", si.si_status);
    int status;
    if (waitpid(child, &status, 0) != child || status ||
        syscall(SYS_arch_prctl, ARCH_SET_GS, original) || !check_gs(original))
        return fail("wait after WNOWAIT", errno);
    puts("[v102] GS fork/exec/sigreturn and waitid PASS");
    return 0;
}
