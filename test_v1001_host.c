/* Run the same ABI checks and message helpers used by the Ring 3 probe. */
#define main fipsos_probe_main
#include "c_std_userland/v100_ipc_modern_probe.c"
#undef main

int main(void) {
    _Static_assert(sizeof(struct signalfd_siginfo) == 128, "Linux signalfd ABI");
    _Static_assert(CMSG_LEN(sizeof(int)) == 20 && CMSG_SPACE(sizeof(int)) == 24,
                   "Linux x86_64 cmsghdr ABI");
    return ipc_edges(0);
}
