#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sendfile.h>
#include <termios.h>
#include <unistd.h>

static void require(int ok, const char *step) {
    if (!ok) {
        fprintf(stderr, "SENDFILE_QA_FAIL %s errno=%d\n", step, errno);
        exit(1);
    }
}

static void read_exact(int fd, const char *expected, size_t len, const char *step) {
    char actual[32];
    size_t received = 0;
    while (received < len) {
        ssize_t n = read(fd, actual + received, len - received);
        require(n > 0, step);
        received += (size_t)n;
    }
    require(memcmp(actual, expected, len) == 0, "copied bytes");
}

static void copy_to_stdout(int saved_stdout, int input, int target, off_t start, size_t len) {
    require(dup2(target, STDOUT_FILENO) == STDOUT_FILENO, "dup2 destination");
    ssize_t copied = sendfile(STDOUT_FILENO, input, &start, len);
    int saved_errno = errno;
    require(dup2(saved_stdout, STDOUT_FILENO) == STDOUT_FILENO, "restore stdout");
    errno = saved_errno;
    require(copied == (ssize_t)len, "sendfile copied length");
}

int main(void) {
    static const char seed[] = "USB_SEED_V87_PERSIST_OK\n";
    const char *output_path = "/tmp/v871_sf.out";
    int input = open("/mnt/usb0/usb_seed.txt", O_RDONLY);
    int output = open(output_path, O_CREAT | O_TRUNC | O_RDWR, 0600);
    int saved_stdout = dup(STDOUT_FILENO);
    require(input >= 0 && output >= 0 && saved_stdout >= 0, "open files");
    int alias = dup(input);
    require(alias >= 0, "dup input");

    require(dup2(output, STDOUT_FILENO) == STDOUT_FILENO, "dup2 regular output");
    off_t offset = 4;
    ssize_t copied = sendfile(STDOUT_FILENO, alias, &offset, 4);
    require(dup2(saved_stdout, STDOUT_FILENO) == STDOUT_FILENO, "restore regular stdout");
    require(copied == 4 && offset == 8 && lseek(input, 0, SEEK_CUR) == 0, "explicit offset");
    require(sendfile(output, alias, NULL, 4) == 4 && lseek(input, 0, SEEK_CUR) == 4, "shared offset");
    require(lseek(output, 0, SEEK_SET) == 0, "rewind output");
    read_exact(output, "SEEDUSB_", 8, "read regular output");
    offset = -1;
    require(sendfile(output, input, &offset, 4) == -1 && errno == EINVAL, "negative offset");
    offset = (off_t)INT64_MAX;
    require(sendfile(output, input, &offset, SIZE_MAX) == 0 && offset == (off_t)INT64_MAX, "large offset and count");

    int ends[2];
    require(pipe(ends) == 0, "create pipe");
    copy_to_stdout(saved_stdout, input, ends[1], 9, 3);
    read_exact(ends[0], seed + 9, 3, "read pipe output");
    close(ends[0]);
    close(ends[1]);

    int master = posix_openpt(O_RDWR | O_NOCTTY | O_NONBLOCK);
    require(master >= 0 && grantpt(master) == 0 && unlockpt(master) == 0, "create PTY");
    const char *slave_path = ptsname(master);
    require(slave_path != NULL, "PTY slave path");
    int slave = open(slave_path, O_RDWR | O_NOCTTY);
    require(slave >= 0, "open PTY slave");
    copy_to_stdout(saved_stdout, input, slave, 13, 7);
    read_exact(master, seed + 13, 7, "read PTY output");
    close(slave);
    close(master);

    offset = 0;
    require(sendfile(STDOUT_FILENO, input, &offset, sizeof(seed) - 1) == (ssize_t)(sizeof(seed) - 1),
            "console output");
    close(saved_stdout);
    close(alias);
    close(input);
    close(output);
    require(unlink(output_path) == 0, "remove output");
    puts("SENDFILE_QA_OK");
    return 0;
}
