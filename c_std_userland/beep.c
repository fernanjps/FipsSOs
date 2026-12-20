#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define DSP_IOCTL_GET_STATUS 0xC0105010UL
#define DSP_IOCTL_PLAY_TONE  0xC0105011UL
#define DSP_IOCTL_SET_RATE   0xC0105012UL

typedef struct {
    uint32_t present;
    uint32_t sample_rate;
    uint32_t last_lpib;
    uint32_t streams_played;
    uint64_t frames_played;
    uint32_t dac_nid;
    uint32_t pin_nid;
} dsp_status_t;

static int send_note(int fd, const char* note, size_t len) {
    if (len == 0) return 0;
    ssize_t n = write(fd, note, len);
    return (n > 0) ? 1 : 0;
}

static int run_hda_status(void) {
    int fd = open("/dev/audio", O_RDONLY);
    if (fd < 0) {
        printf("[audio] Intel HDA PCM: OFF (open /dev/audio failed errno=%d)\n", errno);
        return 1;
    }
    dsp_status_t st;
    memset(&st, 0, sizeof(st));
    if (ioctl(fd, DSP_IOCTL_GET_STATUS, &st) < 0) {
        close(fd);
        printf("[audio] Intel HDA PCM: OFF (ioctl error)\n");
        return 1;
    }
    close(fd);
    const char* label = !st.present ? "OFF" : (st.frames_played > 0 && st.last_lpib > 0 ? "PLAYED" : "READY");
    printf("[audio] Intel HDA PCM: %s | %uHz S16LE 2ch | DAC=%u PinOut=%u | frames=%llu | LPIB=%u | DMA_Bytes=%llu | OSD0_Starts=%u\n",
           label, st.sample_rate, st.dac_nid, st.pin_nid,
           (unsigned long long)st.frames_played, st.last_lpib, 4ULL * st.frames_played, st.streams_played);
    return st.present ? 0 : 1;
}

static int run_hda_test(uint32_t freq_hz, uint32_t dur_ms) {
    int fd = open("/dev/dsp", O_RDWR);
    if (fd < 0) {
        printf("[audio] Intel HDA PCM: OFF (open /dev/dsp failed errno=%d)\n", errno);
        return 1;
    }
    (void)ioctl(fd, DSP_IOCTL_SET_RATE, 48000UL);
    unsigned long arg = (unsigned long)(freq_hz & 0xFFFFU) | ((unsigned long)(dur_ms & 0xFFFFU) << 16);
    long lpib = ioctl(fd, DSP_IOCTL_PLAY_TONE, arg);
    if (lpib < 0) {
        close(fd);
        printf("[audio] Intel HDA PCM: OFF (no HDA controller present, errno=%d)\n", errno);
        return 1;
    }
    /* Also verify direct PCM write() to /dev/dsp with a short 256-byte silence tail */
    uint8_t tail[256];
    memset(tail, 0, sizeof(tail));
    ssize_t wr = write(fd, tail, sizeof(tail));
    if (wr != (ssize_t)sizeof(tail)) {
        perror("[audio] PCM write");
        close(fd);
        return 1;
    }

    dsp_status_t st;
    memset(&st, 0, sizeof(st));
    (void)ioctl(fd, DSP_IOCTL_GET_STATUS, &st);
    close(fd);
    printf("[audio] Intel HDA PCM: PLAYED | %uHz %ums | 48000Hz S16LE 2ch | frames=%llu | LPIB=%u\n",
           freq_hz ? freq_hz : 440U, dur_ms ? dur_ms : 200U,
           (unsigned long long)st.frames_played, st.last_lpib);
    return (st.last_lpib > 0) ? 0 : 1;
}

static int check_dsp(void) {
    uint8_t frame[4] = {0};
    int fd = open("/dev/dsp", O_RDONLY);
    if (fd < 0) return 1;
    int ok = write(fd, frame, sizeof(frame)) == -1 && errno == EBADF;
    ok = ok && ioctl(fd, DSP_IOCTL_PLAY_TONE, 0UL) == -1 && errno == EBADF;
    close(fd);
    fd = open("/dev/dsp", O_WRONLY);
    if (fd < 0) return 1;
    static uint8_t oversized[65540];
    ok = ok && write(fd, frame, 3) == -1 && errno == EINVAL;
    ok = ok && write(fd, oversized, sizeof(oversized)) == -1 && errno == EINVAL;
    ok = ok && ioctl(fd, DSP_IOCTL_SET_RATE, 44100UL) == -1 && errno == EINVAL;
    ok = ok && ioctl(fd, DSP_IOCTL_SET_RATE, 48000UL) == 48000;
    for (int i = 0; ok && i < 3; ++i) ok = write(fd, frame, sizeof(frame)) == sizeof(frame);
    /* Sample the device while the writer crosses several full CBLs. */
    int monitor = open("/dev/audio", O_RDONLY);
    if (monitor < 0) ok = 0;
    for (int i = 1; ok && i <= 72; ++i) {
        const size_t block = 480 * 4;
        ok = write(fd, oversized, block) == (ssize_t)block;
        if (ok && i % 24 == 0) {
            dsp_status_t st;
            ok = ioctl(monitor, DSP_IOCTL_GET_STATUS, &st) == 0;
            if (ok) printf("[audio] blocks=%d DMA_Bytes=%llu OSD0_Starts=%u\n",
                           i, 4ULL * st.frames_played, st.streams_played);
        }
    }
    if (monitor >= 0) close(monitor);
    close(fd);
    puts(ok ? "[audio] DSP checks passed" : "[audio] DSP checks failed");
    return ok ? 0 : 1;
}

int main(int argc, char** argv) {
    if (argc == 2 && strcmp(argv[1], "--check-dsp") == 0) return check_dsp();
    if (argc >= 2 && strcmp(argv[1], "--hda") == 0) {
        uint32_t freq = (argc >= 3) ? (uint32_t)atoi(argv[2]) : 440U;
        uint32_t dur  = (argc >= 4) ? (uint32_t)atoi(argv[3]) : 200U;
        return run_hda_test(freq, dur);
    }
    if (argc >= 2 && strcmp(argv[1], "--status") == 0) {
        return run_hda_status();
    }

    int fd = open("/dev/audio", O_WRONLY);
    if (fd < 0) {
        printf("[beep] error opening /dev/audio\n");
        return 1;
    }
    if (argc >= 3 && strcmp(argv[1], "--melody") == 0 && argv[2][0]) {
        const char* p = argv[2];
        int notes = 0;
        while (*p != '\0') {
            const char* comma = strchr(p, ',');
            size_t len = comma ? (size_t)(comma - p) : strlen(p);
            notes += send_note(fd, p, len);
            if (!comma) break;
            p = comma + 1;
        }
        close(fd);
        printf("[beep] /dev/audio <- melody (%d notas)\n", notes);
        return (notes > 0) ? 0 : 1;
    }
    const char* msg = (argc > 1 && argv[1] && argv[1][0]) ? argv[1] : "880:45";
    int ok = send_note(fd, msg, strlen(msg));
    close(fd);
    if (!ok) {
        printf("[beep] write failed\n");
        return 1;
    }
    printf("[beep] /dev/audio <- %s\n", msg);
    return 0;
}
