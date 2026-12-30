/* Release four writers together. Every 240-byte line fits in one COM1 record. */
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
    int p[2], status;
    if (pipe(p)) return 1;
    for (int i = 0; i < 4; ++i) {
        pid_t pid = fork();
        if (pid < 0) return 2;
        if (!pid) {
            char data[240];
            close(p[1]);
            if (read(p[0], data, 1) != 1) _exit(3);
            close(p[0]);
            for (int k = 0; k < 40; ++k) {
                int n = snprintf(data, sizeof data, "TX%d-%02d:", i, k);
                if (n != 7) _exit(4);
                memset(data + n, 'a' + i, sizeof data - n - 1);
                data[sizeof data - 1] = '\n';
                if (write(STDOUT_FILENO, data, sizeof data) != sizeof data) _exit(5);
            }
            _exit(0);
        }
    }
    close(p[0]);
    if (write(p[1], "abcd", 4) != 4) return 6;
    close(p[1]);
    for (int i = 0; i < 4; ++i) {
        if (waitpid(-1, &status, 0) < 0 || status) return 7;
    }
    puts("TX_DONE");
    return 0;
}
