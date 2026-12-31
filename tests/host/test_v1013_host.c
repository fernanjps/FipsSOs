/*
 * FipSOs v10.17.1 - ASan / UBSan Host Tests:
 *   1. Deterministic Firefox profile selection (Live RO USB RW vs RAM fallback vs --ephemeral,
 *      custom --profile validation, path traversal & protected internal RO disk rejection,
 *      and persistent RW compatibility).
 *   2. Daily anti-friction policies.json (DuckDuckGo default, Google retained, onboarding off)
 *      and user.js (<4096 B, Sandbox Level 4, W^X, bounded MSE/media caches, keep-alive).
 *   3. fips_pcm.c sustained streaming, backpressure, pause/resume notify, and reset recovery.
 */

#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "c_std_userland/firefox_config.h"

/* Mocked DSP backend for fips_pcm.c sustained playback & pause/resume/reset verification. */
static long g_mock_dsp_delay = 0;
static int g_delay_errno, g_auto_drain;
static int g_mock_dsp_fd = -2;
static unsigned g_mock_writes = 0;
static unsigned g_mock_ioctls = 0;
static unsigned g_mock_active_calls = 0;
static int g_mock_active_state = 0;

static ssize_t mock_write(int fd, const void *buf, size_t bytes);
static int mock_ioctl(int fd, unsigned long req, ...);

#define write mock_write
#define ioctl mock_ioctl
#include "c_std_userland/fips_pcm.c"
#undef ioctl
#undef write

static ssize_t mock_write(int fd, const void *buf, size_t bytes) {
    if (fd == g_mock_dsp_fd) {
        g_mock_writes++;
        g_mock_dsp_delay += (long)(bytes / 4);
        return (ssize_t)bytes;
    }
    return write(fd, buf, bytes);
}

static int mock_ioctl(int fd, unsigned long req, ...) {
    if (fd == g_mock_dsp_fd) {
        g_mock_ioctls++;
        if (req == DSP_IOCTL_OUTPUT_DELAY) {
            if (g_delay_errno) { errno = g_delay_errno; g_delay_errno = 0; return -1; }
            if (g_auto_drain) g_mock_dsp_delay = 0;
            return (int)g_mock_dsp_delay;
        }
        if (req == DSP_IOCTL_OUTPUT_ACTIVE) {
            va_list ap;
            va_start(ap, req);
            unsigned long active = va_arg(ap, unsigned long);
            va_end(ap);
            g_mock_active_calls++;
            g_mock_active_state = active ? 1 : 0;
            if (!active) g_mock_dsp_delay = 0;
            return 0;
        }
        return 0;
    }
    errno = ENOSYS;
    return -1;
}

static void test_profile_selection_matrix(void) {
    struct firefox_config cfg;
    char prof[64], dl[64];

    /* 1. Live RO + writable USB -> automatic USB persistent profile + Downloads */
    char *argv_live[] = { "fips_firefox", "https://duckduckgo.com/" };
    assert(firefox_parse_args(&cfg, 2, argv_live) == 1);
    assert(firefox_select_profile(&cfg, 1, 1, 0, prof, sizeof(prof), dl, sizeof(dl)) == FIPS_FF_PROF_USB_RW);
    assert(strcmp(prof, FIPS_FF_USB_PROFILE) == 0);
    assert(strcmp(dl, FIPS_FF_USB_DOWNLOADS) == 0);

    /* 2. Live RO + no USB -> RAM ephemeral fallback */
    assert(firefox_select_profile(&cfg, 1, 0, 0, prof, sizeof(prof), dl, sizeof(dl)) == FIPS_FF_PROF_EPHEMERAL);
    assert(prof[0] == '\0' && dl[0] == '\0');

    /* 3. Live RO + writable USB + --ephemeral -> forced RAM ephemeral */
    char *argv_eph[] = { "fips_firefox", "--ephemeral", "http://10.0.2.2:8080/" };
    assert(firefox_parse_args(&cfg, 3, argv_eph) == 1);
    assert(cfg.force_ephemeral == 1);
    assert(firefox_select_profile(&cfg, 1, 1, 0, prof, sizeof(prof), dl, sizeof(dl)) == FIPS_FF_PROF_EPHEMERAL);

    /* 4. Live RO + custom --profile on writable USB -> allowed */
    char *argv_cust[] = { "fips_firefox", "--profile", "/mnt/usb0/my_profile//", "about:blank" };
    assert(firefox_parse_args(&cfg, 4, argv_cust) == 1);
    assert(strcmp(cfg.profile_dir, "/mnt/usb0/my_profile") == 0);
    assert(firefox_select_profile(&cfg, 1, 1, 0, prof, sizeof(prof), dl, sizeof(dl)) == FIPS_FF_PROF_CUSTOM);
    assert(strcmp(prof, "/mnt/usb0/my_profile") == 0);
    assert(strcmp(dl, FIPS_FF_USB_DOWNLOADS) == 0);

    assert(firefox_select_profile(&cfg, 1, 0, 0, prof, sizeof(prof), dl, sizeof(dl)) == FIPS_FF_PROF_REJECTED);
    assert(firefox_select_profile(&cfg, 0, 0, 0, prof, sizeof(prof), dl, sizeof(dl)) == FIPS_FF_PROF_REJECTED);

    /* 5. Live RO + custom --profile on RO target -> rejected */
    assert(firefox_select_profile(&cfg, 1, 1, 1, prof, sizeof(prof), dl, sizeof(dl)) == FIPS_FF_PROF_REJECTED);

    /* 6. Live RO + --profile targeting internal SATA/NVMe/ext2/disk -> ALWAYS rejected */
    const char *internal_targets[] = {
        "/mnt/ext2/ff_prof",
        "/mnt/fat0/ff_prof",
        "/mnt/nvme0/ff_prof",
        "/disk/ff_prof",
    };
    for (size_t i = 0; i < sizeof(internal_targets) / sizeof(internal_targets[0]); i++) {
        char *argv_int[] = { "fips_firefox", "--profile", (char *)internal_targets[i] };
        assert(firefox_parse_args(&cfg, 3, argv_int) == 1);
        assert(firefox_is_protected_internal_path(cfg.profile_dir) == 1);
        assert(firefox_select_profile(&cfg, 1, 1, 0, prof, sizeof(prof), dl, sizeof(dl)) == FIPS_FF_PROF_REJECTED);
    }

    /* 7. Live RO + --rw-profile -> rejected */
    char *argv_rw[] = { "fips_firefox", "--rw-profile" };
    assert(firefox_parse_args(&cfg, 2, argv_rw) == 1);
    assert(firefox_select_profile(&cfg, 1, 1, 0, prof, sizeof(prof), dl, sizeof(dl)) == FIPS_FF_PROF_REJECTED);

    /* 8. Persistent RW mode (default & --rw-profile) -> EXT2_RW preserved for QA compatibility */
    assert(firefox_select_profile(&cfg, 0, 0, 0, prof, sizeof(prof), dl, sizeof(dl)) == FIPS_FF_PROF_EXT2_RW);
    assert(strcmp(dl, "/mnt/ext2/Downloads") == 0);
    assert(firefox_parse_args(&cfg, 2, argv_live) == 1);
    assert(firefox_select_profile(&cfg, 0, 1, 0, prof, sizeof(prof), dl, sizeof(dl)) == FIPS_FF_PROF_EXT2_RW);

    /* 9. Path traversal, relative paths, forbidden system roots, shell injection & conflicting flags */
    const char *bad_profiles[] = {
        "/mnt/usb0/../ext2/p",
        "/mnt/usb0/./p",
        "mnt/usb0/p",
        "/",
        "/mnt",
        "/tmp",
        "/etc/ff",
        "/proc/self",
        "/dev/shm",
        "/usr/lib/firefox",
        "/mnt/usb0/bad;id", "/mnt/usb0_fake/p", "/mnt/ext22/test",
        "/mnt/usb0", "/mnt/usb0/p:/mnt/ext2", "/mnt//usb0//..//bad",
        "/mnt/usb0/bad'quote",
    };
    for (size_t i = 0; i < sizeof(bad_profiles) / sizeof(bad_profiles[0]); i++) {
        char norm[64];
        assert(firefox_validate_profile_path(bad_profiles[i], norm, sizeof(norm)) == 0);
        char *argv_bad[] = { "fips_firefox", "--profile", (char *)bad_profiles[i] };
        assert(firefox_parse_args(&cfg, 3, argv_bad) == 0);
    }

    char *dup_arg[] = { "ff", "--profile", "/tmp/p", "--profile", "/tmp/q" };
    assert(!firefox_parse_args(&cfg, 5, dup_arg));
    char *conflict1[] = { "fips_firefox", "--ephemeral", "--profile", "/mnt/usb0/p" };
    char *conflict2[] = { "fips_firefox", "--ephemeral", "--rw-profile" };
    char *conflict3[] = { "fips_firefox", "--profile", "/mnt/usb0/p", "--rw-profile" };
    assert(firefox_parse_args(&cfg, 4, conflict1) == 0);
    assert(firefox_parse_args(&cfg, 3, conflict2) == 0);
    assert(firefox_parse_args(&cfg, 4, conflict3) == 0);
}

static void test_daily_policies_and_user_js(void) {
    char policies[2048];
    int plen = firefox_build_policies_json(policies, sizeof(policies));
    assert(plen > 0 && (size_t)plen < sizeof(policies));
    assert(strstr(policies, "\"Default\": \"DuckDuckGo\"") != NULL);
    assert(strstr(policies, "\"Remove\"") == NULL); /* Keep Google available */
    assert(strstr(policies, "\"OverrideFirstRunPage\": \"\"") != NULL);
    assert(strstr(policies, "\"DontCheckDefaultBrowser\": true") != NULL);
    assert(strstr(policies, "\"DisablePocket\": true") != NULL);
    assert(strstr(policies, "\"SkipOnboarding\": true") != NULL);

    char dist_ini[512];
    assert(firefox_build_distribution_ini(dist_ini, sizeof(dist_ini)) > 0);
    assert(strstr(dist_ini, "version=10.17.1") != NULL);

    char user_js[4096];
    int ulen = firefox_build_user_js(user_js, sizeof(user_js));
    assert(ulen > 0 && (size_t)ulen < sizeof(user_js));
    /* Sandbox Level 4 & strict W^X intact */
    assert(strstr(user_js, "\"security.sandbox.content.level\", 4") != NULL);
    assert(strstr(user_js, "\"javascript.options.content_process_write_protect_code\", true") != NULL);
    /* Daily MSE / H.264 / AAC / bounded cache / keep-alive prefs */
    assert(strstr(user_js, "\"media.ffmpeg.enabled\", true") != NULL);
    assert(strstr(user_js, "\"media.mp4.enabled\", true") != NULL);
    assert(strstr(user_js, "\"media.mediasource.enabled\", true") != NULL);
    assert(strstr(user_js, "\"media.mediasource.mp4.enabled\", true") != NULL);
    assert(strstr(user_js, "\"dom.media.mediasource.experimental.enabled\", true") != NULL);
    assert(strstr(user_js, "\"media.mediasource.eviction_threshold.video\", 33554432") != NULL);
    assert(strstr(user_js, "\"media.mediasource.eviction_threshold.audio\", 8388608") != NULL);
    assert(strstr(user_js, "\"network.http.max-persistent-connections-per-server\", 8") != NULL);
    assert(strstr(user_js, "\"network.http.keep-alive.timeout\", 115") != NULL);

    /* USB profile launch script uses bound FIPS_FF_PROFILE_DIR and confines TMPDIR & screenshots */
    struct firefox_config cfg;
    char *argv[] = { "fips_firefox", "https://duckduckgo.com/" };
    assert(firefox_parse_args(&cfg, 2, argv) == 1);
    cfg.usb_profile = 1;
    char script[2048];
    assert(firefox_build_launch_script(&cfg, script, sizeof(script)) > 0);
    assert(strstr(script, "export TMPDIR=/tmp") != NULL);
    assert(strstr(script, FIPS_FF_USB_GUEST_PROFILE) != NULL);

    cfg.headless_mode = 1;
    strcpy(cfg.screenshot, "/mnt/ext2/escape.png");
    assert(firefox_build_launch_script(&cfg, script, sizeof(script)) < 0);
    strcpy(cfg.screenshot, "/root/Downloads/ok.png");
    assert(firefox_build_launch_script(&cfg, script, sizeof(script)) > 0);
}

static void test_fips_pcm_sustained_pause_and_reset(void) {
    int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    assert(efd >= 0);

    Pcm p = {
        .io = { .format = S16_LE, .channels = 2, .rate = 48000, .poll_fd = efd },
        .dsp = g_mock_dsp_fd,
        .lock = PTHREAD_MUTEX_INITIALIZER,
    };
    g_mock_dsp_delay = 0;
    g_mock_writes = 0;
    g_mock_ioctls = 0;
    g_mock_active_calls = 0;
    g_mock_active_state = 0;

    uint32_t frames[CHUNK * 2];
    for (unsigned i = 0; i < CHUNK * 2; i++) frames[i] = 0x10000000U + i;
    Area a = { frames, 0, 32 };

    /* 1. Sustained streaming across 500 CHUNK submissions (>5 s, multiple CAP wraps). */
    assert(start(&p.io) == 0 && p.running == 1 && g_mock_active_state == 1);
    uint64_t prev_done = 0;
    for (unsigned iter = 0; iter < 500; iter++) {
        assert(transfer(&p.io, &a, 0, CHUNK) == CHUNK);
        if (iter == 0) {
            /* Prebuffer second chunk before first pop. */
            assert(transfer(&p.io, &a, CHUNK, CHUNK) == CHUNK);
        }
        uint32_t block[CHUNK];
        Frames n = next_block(&p, block);
        assert(n == CHUNK);
        assert(mock_write(p.dsp, block, (size_t)n * 4) == (ssize_t)(n * 4));
        p.submitted += n;
        /* Simulate HDA DMA retiring half a period + querying delay cleanly. */
        if (g_mock_dsp_delay > (long)CHUNK) g_mock_dsp_delay -= (long)CHUNK;
        long backlog = mock_ioctl(p.dsp, DSP_IOCTL_OUTPUT_DELAY, 0);
        assert(backlog >= 0);
        p.kernel_backlog = (uint64_t)backlog;
        retire(&p, p.kernel_backlog);
        assert(p.done >= prev_done);
        prev_done = p.done;
    }
    assert(g_mock_writes == 500 && p.done > 490 * CHUNK);

    /* 2. Pause -> Resume wakes eventfd when ring has free space. */
    uint64_t drain_val = 0;
    while (read(efd, &drain_val, sizeof(drain_val)) == sizeof(drain_val)) {}
    assert(pause_pcm(&p.io, 1) == 0 && p.running == 0 && g_mock_active_state == 0);
    assert(pause_pcm(&p.io, 0) == 0 && p.running == 1 && g_mock_active_state == 1);
    uint64_t wake_cnt = 0;
    assert(read(efd, &wake_cnt, sizeof(wake_cnt)) == sizeof(wake_cnt) && wake_cnt >= 1);

    /* 3. Underrun / seek reset clears kernel_backlog & deactivates DSP cleanly. */
    assert(reset(&p.io) == 0);
    assert(g_mock_active_state == 0 && g_mock_active_calls >= 4);
    assert(p.kernel_backlog == 0 && p.running == 0 && p.sent == 0 && p.done == 0 && p.submitted == 0);
    assert(p.error == 0);

    assert(pthread_mutex_destroy(&p.lock) == 0);
    close(efd);
}

#include <sys/syscall.h>
static int sync_errno;
static long mock_sync(long call) {
    assert(call == SYS_sync);
    errno = sync_errno;
    return sync_errno ? -1 : 0;
}

#define syscall mock_sync
#define main launcher_main
#include "c_std_userland/firefox_launcher.c"
#undef main
#undef syscall

static void test_mount_and_files(void) {
    assert(firefox_usb_mount_line("/dev/usb0p1 /mnt/usb0 vfat rw 0 0"));
    assert(firefox_usb_mount_line("/dev/usb0 /mnt/usb0 vfat noexec,rw 0 0"));
    const char *bad[] = {
        "/dev/usb0fake /mnt/usb0 vfat rw 0 0", "/dev/usb0p /mnt/usb0 vfat rw 0 0",
        "/dev/usb01 /mnt/usb0 vfat rw 0 0", "/dev/sda /mnt/usb0 vfat rw 0 0",
        "/dev/usb0 /mnt/usb0_fake vfat rw 0 0", "/dev/usb0 /mnt/usb0 vfat rw,ro 0 0",
        "/dev/usb0 /mnt/usb0 vfat rw", "/dev/usb0 /mnt/usb0 ext2 rw 0 0",
        "/dev/usb0 /mnt/usb0 vfat ro 0 0", "/dev/usb0 /mnt/usb0 vfat rwrite 0 0",
    };
    for (size_t i = 0; i < sizeof(bad)/sizeof(*bad); i++) assert(!firefox_usb_mount_line(bad[i]));
    FILE *mounts = tmpfile();
    assert(mounts);
    for (int i = 0; i < 100; ++i) fputs("/dev/sda /mnt/fat0 vfat ro 0 0\n", mounts);
    fputs("/dev/usb0p2 /mnt/usb0 vfat rw 0 0", mounts);
    rewind(mounts);
    assert(!mounted_usb(fileno(mounts))); /* truncated final record */
    assert(!fseek(mounts, 0, SEEK_END));
    fputc('\n', mounts);
    rewind(mounts);
    assert(mounted_usb(fileno(mounts)));
    fclose(mounts);

    char temp[] = "/tmp/v10131-XXXXXX", path[128], alias[128];
    assert(mkdtemp(temp));
    for (int complete = 0; complete < 2; ++complete) {
        int dir = open_dir_chain(temp, 0);
        assert(dir >= 0 && !write_at(dir, "fips_pcm.so", "test", 4, 0755));
        if (complete) assert(!write_at(dir, "fips_alsa.conf", "test", 4, 0644));
        assert(!cleanup_audio(dir));
        assert(fcntl(dir, F_GETFD) < 0 && errno == EBADF);
        snprintf(path, sizeof path, "%s/fips_pcm.so", temp);
        assert(access(path, F_OK) < 0 && errno == ENOENT);
        snprintf(path, sizeof path, "%s/fips_alsa.conf", temp);
        assert(access(path, F_OK) < 0 && errno == ENOENT);
    }
    snprintf(alias, sizeof alias, "%s/link", temp);
    assert(!symlink(temp, alias));
    snprintf(path, sizeof path, "%s/link/inner", temp);
    assert(write_preferences(path, 0600) < 0);
    assert(write_preferences(alias, 0600) < 0);
    assert(!unlink(alias));
    snprintf(path, sizeof path, "%s/user.js", temp);
    assert(!symlink("outside", path));
    assert(write_preferences(temp, 0600) < 0);
    assert(!unlink(path));
    assert(!write_preferences(temp, 0600));
    assert(ensure_dir_chain(path, 0700) < 0); /* file in place of directory */
    assert(!write_policies_into(temp));
    assert(!sync_profile(0));
    sync_errno = EIO;
    assert(sync_profile(0) == 1 && sync_profile(27) == 27);
    assert(!cleanup_live(temp));
    assert(access(temp, F_OK) < 0 && errno == ENOENT);
}

static void test_bounds(void) {
    int (*builders[])(char *, size_t) = {
        firefox_build_user_js, firefox_build_policies_json, firefox_build_distribution_ini,
        firefox_build_profiles_ini, firefox_build_setup_script
    };
    char buf[4097];
    for (size_t i = 0; i < sizeof(builders)/sizeof(*builders); ++i) {
        int n = builders[i](buf, sizeof buf);
        assert(n > 0 && n < 4096 && (size_t)n == strlen(buf));
        assert(builders[i](buf, (size_t)n + 1) == n);
        buf[n] = '!';
        assert(builders[i](buf, (size_t)n) < 0 && !buf[0] && buf[n] == '!');
        assert(builders[i](NULL, 0) < 0);
    }
}

static void *consume_drain(void *arg) {
    Pcm *p = arg;
    for (;;) {
        pthread_mutex_lock(&p->lock);
        int ready = p->draining || p->quit;
        pthread_mutex_unlock(&p->lock);
        if (ready) return consume(p);
        usleep(100);
    }
}

static void test_delay_drain_and_errors(void) {
    int fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    assert(fd >= 0);
    Pcm p = { .io.poll_fd = fd, .dsp = g_mock_dsp_fd, .lock = PTHREAD_MUTEX_INITIALIZER };
    p.sent = 6;
    complete_block(&p, 6, 12, 0, -1, EAGAIN);
    assert(p.submitted == 3 && !p.done && !p.error);
    complete_block(&p, 3, -1, EIO, -1, EINTR);
    assert(p.error == -EIO && p.submitted == 3);
    assert(pause_pcm(&p.io, 0) == -EIO && !p.running);
    assert(!reset(&p.io));
    complete_block(&p, 1, 5, 0, 0, 0);
    assert(p.error == -EIO && !p.submitted);
    assert(!reset(&p.io));
    g_auto_drain = 1;
    /* Force worker to observe a high backlog and a tail shorter than CHUNK.
     * With no RUN until drain(), the write cannot precede the drain request. */
    for (int i = 0; i < 2; ++i) {
        p.sent = CHUNK + 3;
        p.submitted = CHUNK;
        p.kernel_backlog = HDA_HIGH_WATER;
        g_delay_errno = i ? EIO : EINTR;
        g_mock_writes = 0;
        assert(!pthread_create(&p.worker, NULL, consume_drain, &p));
        int rc = drain(&p.io);
        pthread_mutex_lock(&p.lock);
        p.quit = 1;
        pthread_mutex_unlock(&p.lock);
        assert(!pthread_join(p.worker, NULL));
        assert(g_mock_writes == 1);
        if (i) assert(rc == -EIO && p.error == -EIO && p.done == 0);
        else assert(!rc && p.submitted == p.sent && p.sent == p.done && !p.kernel_backlog);
        assert(pause_pcm(&p.io, 0) == -ECANCELED && reset(&p.io) == -ECANCELED);
        p.quit = 0;
        assert(!reset(&p.io));
        p.quit = 1;
        assert(!reset(&p.io) && !p.sent && !p.submitted && !p.running);
        p.quit = 0;
    }
    g_auto_drain = 0;
    assert(!pthread_mutex_destroy(&p.lock));
    close(fd);
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--policies")) {
        char json[1536];
        assert(firefox_build_policies_json(json, sizeof json) > 0);
        puts(json);
        return 0;
    }
    test_mount_and_files();
    test_bounds();
    test_delay_drain_and_errors();
    test_profile_selection_matrix();
    test_daily_policies_and_user_js();
    test_fips_pcm_sustained_pause_and_reset();
    puts("[PASS] test_v1013_host (USB profile policy, DuckDuckGo policies.json, user.js, fips_pcm sustained)");
    return 0;
}
