"""Run the HDA descriptor lifecycle against a disposable Live RO guest, SMP 4."""
from test_v1014_shmem_stress import (
    assert_quarantine_zero, base, cli, no_internal_writes, run_guest,
)

PROBE = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sched.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define ACTIVE 0xc0105017UL
#define DELAY  0xc0105016UL
#define RATE   0xc0105012UL
#define GET_VOL 0xc0105013UL
#define VOLUME 0xc0105014UL
#define MUTE 0xc0105015UL
#define CHECK(x) do { if (!(x)) { dprintf(2, "HDA_FAIL line=%d errno=%d\n", __LINE__, errno); _exit(1); } } while (0)
static int ready[2], stream;
static short samples[2048] = {1234, -1234};

static void *writer(void *unused) {
    (void)unused;
    CHECK(write(stream, samples, sizeof samples) == sizeof samples);
    CHECK(write(ready[1], "x", 1) == 1);
    for (;;) {
        CHECK(write(stream, samples, sizeof samples) > 0);
        CHECK(ioctl(stream, DELAY, 0UL) >= 0);
    }
}

static void fatal_close(int signal_no, int peer) {
    CHECK(pipe(ready) == 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        close(ready[0]);
        CHECK(!ioctl(peer, ACTIVE, 0UL));  /* Inherited description. */
        CHECK(!close(peer));
        stream = open("/dev/audio", O_WRONLY);
        CHECK(stream >= 0 && ioctl(stream, ACTIVE, 1UL) == 0);
        pthread_t t;
        CHECK(!pthread_create(&t, NULL, writer, NULL));
        for (;;) usleep(10000);
    }
    close(ready[1]);
    char c;
    CHECK(read(ready[0], &c, 1) == 1 && c == 'x');
    close(ready[0]);
    CHECK(open("/dev/dsp", O_WRONLY) < 0 && errno == EBUSY);
    CHECK(write(peer, samples, 4) < 0 && errno == EAGAIN);
    CHECK(!ioctl(peer, ACTIVE, 1UL));
    CHECK(write(peer, samples, sizeof samples) == sizeof samples);
    CHECK(kill(pid, signal_no) == 0);
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == signal_no);
    int recycled = open("/dev/audio", O_WRONLY);
    CHECK(recycled >= 0 && ioctl(recycled, DELAY, 0UL) == 0);
    CHECK(!close(recycled) && write(peer, samples, sizeof samples) == sizeof samples);
    printf("HDA_FATAL_OK signal=%d\n", signal_no);
}

int main(void) {
    int fd[16];
    for (int i = 0; i < 16; ++i) {
        fd[i] = open(i % 2 ? "/dev/dsp" : "/dev/audio", O_WRONLY);
        CHECK(fd[i] >= 0);
    }
    CHECK(open("/dev/audio", O_WRONLY) < 0 && errno == EBUSY);
    int capture = open("/dev/dsp", O_RDONLY);
    CHECK(capture >= 0);
    CHECK(ioctl(capture, DELAY, 0UL) < 0 && errno == EBADF);
    CHECK(write(capture, samples, 4) < 0 && errno == EBADF);
    CHECK(read(fd[0], samples, 4) < 0 && errno == EBADF);
    CHECK(ioctl(fd[1], RATE, 48000UL + (1UL << 32)) < 0 && errno == EINVAL);
    CHECK(ioctl(fd[1], VOLUME, 100UL + (1UL << 32)) < 0 && errno == EINVAL);
    CHECK(ioctl(fd[1], ACTIVE, 2UL) < 0 && errno == EINVAL);
    CHECK(ioctl(fd[0], MUTE, 2UL) < 0 && errno == EINVAL);
    CHECK(ioctl(fd[0], MUTE, 1UL << 32) < 0 && errno == EINVAL);
    CHECK(ioctl(capture, GET_VOL, 0UL) == 100);
    int snap = open("/proc/fipsos/audio", O_RDONLY);
    CHECK(snap >= 0);
    pid_t sandbox = fork();
    CHECK(sandbox >= 0);
    if (!sandbox) {
        CHECK(unshare(CLONE_NEWUSER) == 0);
        unsigned char state[4] = {9, 9, 9, 9};
        CHECK(ioctl(capture, GET_VOL, state) < 0 && errno == EACCES);
        CHECK(state[0] == 9 && state[1] == 9 && state[2] == 9 && state[3] == 9);
        CHECK(ioctl(fd[0], GET_VOL, 0UL) < 0 && errno == EACCES);
        CHECK(ioctl(fd[0], VOLUME, 50UL) < 0 && errno == EACCES);
        CHECK(ioctl(fd[1], MUTE, 2UL) < 0 && errno == EACCES);
        CHECK(read(snap, state, sizeof state) < 0 && errno == EACCES);
        CHECK(open("/proc/fipsos/audio", O_RDONLY) < 0 && errno == EACCES);
        CHECK(open("/sys/fipsos/hwmon", O_RDONLY) < 0 && errno == EACCES);
        _exit(0);
    }
    int status;
    CHECK(waitpid(sandbox, &status, 0) == sandbox && status == 0);
    CHECK(!close(snap) && ioctl(capture, GET_VOL, 0UL) == 100);
    int peer = dup(fd[0]);
    CHECK(peer >= 0 && !close(fd[0]));
    CHECK(dup2(peer, fd[15]) == fd[15]);
    CHECK(!ioctl(peer, ACTIVE, 1UL));
    CHECK(write(peer, samples, sizeof samples) == sizeof samples);
    CHECK(!ioctl(fd[15], ACTIVE, 0UL) && !ioctl(peer, DELAY, 0UL));
    CHECK(write(peer, samples, 4) < 0 && errno == EAGAIN);
    CHECK(!ioctl(peer, ACTIVE, 1UL) && !close(fd[15]));
    for (int i = 0; i < 4; ++i) {
        fatal_close(SIGKILL, peer);
        fatal_close(SIGSEGV, peer);
    }
    short input[2048];
    CHECK(read(capture, input, sizeof input) == sizeof input);
    CHECK(!close(capture));
    CHECK(!ioctl(peer, ACTIVE, 0UL) && !close(peer));
    for (int i = 1; i < 15; ++i) CHECK(!close(fd[i]));
    for (int i = 0; i < 16; ++i) {
        fd[i] = open("/dev/audio", O_WRONLY);
        CHECK(fd[i] >= 0 && !ioctl(fd[i], DELAY, 0UL));
    }
    for (int i = 0; i < 16; ++i) CHECK(!close(fd[i]));
    puts("HDA_SMP_OK");
    return 0;
}
"""


def exercise(q):
    assert base.wait_for_serial("fipsos:/#", timeout=90)[0]
    cli.run_cli_cmd(q, "uname -r", "10.19.1-FipSOs")
    start = cli.parse_used_frames(q)
    log = cli.run_cli_cmd(q, "/mnt/ext2/livecheck", "fipsos:/#", timeout=60)
    assert "HDA_SMP_OK" in log and log.count("HDA_FATAL_OK") == 8, log[-1600:]
    report = cli.run_cli_cmd(q, "cat /sys/fipsos/hwmon", "OSD0_RUN=")
    assert "Active_Streams=0 " in report and "OSD0_RUN=0" in report, report[-1800:]
    no_internal_writes(q)
    assert_quarantine_zero(q, "HDA exit")
    delta = cli.parse_used_frames(q) - start
    assert delta == 0, delta
    print("[PASS] Mixer bounds and namespace EACCES, 16 slots, dup/dup2, fork, SIGKILL/SIGSEGV, ISD0 capture, OSD0 stopped, UsedFr +0")


if __name__ == "__main__":
    run_guest(PROBE, f"{base.BUILD_DIR}/v10151_audio_serial.log", exercise, devices=(
        "-audiodev", "none,id=audio0", "-device", "intel-hda",
        "-device", "hda-duplex,audiodev=audio0",
    ))
