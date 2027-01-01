#define _GNU_SOURCE
#include "c_std_userland/sh/sh_readline.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static void fixture(const char *path, const char *text, int mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    assert(fd >= 0 && write(fd, text, strlen(text)) == (ssize_t)strlen(text));
    assert(!close(fd));
}

static void edit(const char *keys, const char *expected, const char *display) {
    int p[2], in = dup(0), out = dup(1);
    assert(in >= 0 && out >= 0 && !pipe(p));
    size_t n = strlen(keys);
    assert(write(p[1], keys, n) == (ssize_t)n && !close(p[1]));
    assert(!dup2(p[0], 0) && !close(p[0]));
    fflush(stdout);
    FILE *log = tmpfile();
    assert(log && dup2(fileno(log), 1) == 1);
    char line[CMD_HISTORY_LINE_LEN];
    assert(read_shell_line(line, sizeof line, "# ") == (int)strlen(expected));
    assert(!strcmp(line, expected));
    fflush(stdout);
    rewind(log);
    char screen[8192] = {0};
    assert(fread(screen, 1, sizeof screen - 1, log) && strstr(screen, display));
    assert(!dup2(in, 0) && dup2(out, 1) == 1);
    assert(!fclose(log) && !close(in) && !close(out));
}

static void persistence(void) {
    const char *ram = "tmp/.fips_history";
    const char *ext = "mnt/ext2/root/.fips_history";
    const char *usb = "mnt/usb0/.fips_history";
    fixture("proc/mounts", "a /mnt/ext2 ext2 ro,relatime 0 0\nb /mnt/usb0 vfat ro 0 0\n", 0600);
    edit("echo last\n", "echo last", "# ");
    edit("\033[A\n", "echo last", "echo last");
    assert(!access(ram, F_OK) && access(ext, F_OK) && access(usb, F_OK));
    assert(history_count() == 1);
    edit("echo ac\033[D\033[A\033[Bb\n", "echo abc", "\033[1D");
    edit("bad\003abcd\033[H\033[C\033[3~\033[F\177\014\n", "ac", "\033[2J");
    edit("\033[A\033[A\033[B\n", "ac", "# ac");
    assert(history_count() == 3);
    fixture("proc/mounts", "a /mnt/ext2 ext2 ro 0 0\nb /mnt/usb0 vfat rw 0 0\n", 0600);
    history_save("usb");
    assert(!access(usb, F_OK) && access(ext, F_OK));
    fixture("proc/mounts", "b /mnt/usb0 vfat rw 0 0\na /mnt/ext2 ext2 rw,relatime 0 0\n", 0600);
    for (int i = 0; i < 260; ++i) {
        char cmd[32];
        snprintf(cmd, sizeof cmd, "echo %d", i);
        history_save(cmd);
    }
    history_load();
    assert(history_count() == 256 && !strcmp(history_at(0), "echo 4"));
    assert(!strcmp(history_at(255), "echo 259") && !history_at(256));
    FILE *file = fopen(ext, "r");
    assert(file);
    int lines = 0;
    for (int ch; (ch = fgetc(file)) != EOF;) lines += ch == '\n';
    assert(!fclose(file) && lines == 256);
    fixture(ext, "foreign\nbad\033[2J\npartial", 0600);
    edit("\033[A\n", "foreign", "foreign");
    assert(history_count() == 1);
    assert(!unlink(ext) && !unlink(ram) && !unlink(usb));
}

static void completion(void) {
    fixture("bin/fips_firefox", "", 0700);
    fixture("bin/fips_data", "", 0600);
    fixture("usr/bin/localtool", "", 0700);
    fixture("bin/echo", "", 0700);
    fixture("dir/alpha", "", 0600);
    fixture("dir/alpine", "", 0600);
    edit("ech\t\n", "echo", "# echo");
    edit("fips_\t\n", "fips_firefox", "firefox");
    edit("localt\t\n", "localtool", "localtool");
    edit("cat di\t\n", "cat dir/", "dir/");
    edit("cat dir/a\t\n", "cat dir/alp", "alpha  alpine  \n\r\033[K# cat dir/alp");
    edit("cat dir/a\t\t\n", "cat dir/alpha", "# cat dir/alpha");
    edit("cat dir/a\t\t\t\n", "cat dir/alpine", "# cat dir/alpine");
    edit("cat dir/a\t\t\t\t\n", "cat dir/alpha", "# cat dir/alpha");
    edit("cat dir/alp\t\n", "cat dir/alpha", "alpha  alpine  \n\r\033[K# cat dir/alpha");
    edit("cat dir/alp\t\t\n", "cat dir/alpine", "# cat dir/alpine");
    edit("cat dir/alp\t\t\t\n", "cat dir/alpha", "# cat dir/alpha");
    edit("cat dir/alp\t --ok\n", "cat dir/alpha --ok", "# cat dir/alpha --ok");
    edit("cat dir/alph\t\n", "cat dir/alpha", "dir/alpha");
    edit("ech x\033[D\033[D\t\n", "echo x", "# echo x");
    edit("cat /de\t\n", "cat /dev/", "/dev/");
    char small[] = "ech";
    size_t pos = 3;
    assert(!shell_complete(small, sizeof small, &pos, 0) && pos == 3 && !strcmp(small, "ech"));

    /* Audit B5-3: >64 matching directory entries (80 files) -> realloc growth, sort, and cyclic Tab. */
    for (int i = 0; i < 80; ++i) {
        char p[64];
        snprintf(p, sizeof p, "dir/many_%02d", i);
        fixture(p, "", 0600);
    }
    struct tab_cycle cyc = {0};
    char buf[CMD_HISTORY_LINE_LEN];
    strcpy(buf, "cat dir/many_");
    pos = strlen(buf);
    assert(shell_complete_cycle(buf, sizeof buf, &pos, &cyc) == 1);
    assert(cyc.count == 80 && !strcmp(buf, "cat dir/many_00") && pos == strlen(buf));
    for (int i = 1; i < 80; ++i) {
        char exp[64];
        snprintf(exp, sizeof exp, "cat dir/many_%02d", i);
        assert(shell_complete_cycle(buf, sizeof buf, &pos, &cyc) == 1);
        assert(!strcmp(buf, exp) && pos == strlen(buf));
    }
    /* Wraps cleanly back to many_00. */
    assert(shell_complete_cycle(buf, sizeof buf, &pos, &cyc) == 1);
    assert(!strcmp(buf, "cat dir/many_00"));
    tab_cycle_reset(&cyc);
    for (int i = 0; i < 80; ++i) {
        char p[64];
        snprintf(p, sizeof p, "dir/many_%02d", i);
        assert(!unlink(p));
    }

    /* Audit B5-3: oversized candidate mid-cycle skips cleanly without wedging rotation, and
     * paths near CMD_HISTORY_LINE_LEN / PATH_MAX never overflow. */
    fixture("dir/lim_a", "", 0600);
    char longname[220];
    strcpy(longname, "dir/lim_");
    memset(longname + 8, 'x', 200);
    longname[208] = 0;
    fixture(longname, "", 0600);
    fixture("dir/lim_z", "", 0600);
    char tight[24];
    strcpy(tight, "cat dir/lim_");
    pos = strlen(tight);
    assert(shell_complete_cycle(tight, sizeof tight, &pos, &cyc) == 1);
    assert(!strcmp(tight, "cat dir/lim_a"));
    /* Next Tab must skip oversized lim_xxxx... and land directly on lim_z. */
    assert(shell_complete_cycle(tight, sizeof tight, &pos, &cyc) == 1);
    assert(!strcmp(tight, "cat dir/lim_z"));
    assert(shell_complete_cycle(tight, sizeof tight, &pos, &cyc) == 1);
    assert(!strcmp(tight, "cat dir/lim_a"));
    tab_cycle_reset(&cyc);
    /* Near-cap input line does not overflow. */
    memset(buf, 'a', CMD_HISTORY_LINE_LEN - 1);
    buf[CMD_HISTORY_LINE_LEN - 1] = 0;
    pos = CMD_HISTORY_LINE_LEN - 1;
    assert(shell_complete_cycle(buf, sizeof buf, &pos, &cyc) == 0);
    tab_cycle_reset(&cyc);
    assert(!unlink("dir/lim_a") && !unlink(longname) && !unlink("dir/lim_z"));

    /* Audit B5-3: Backspace and Ctrl+C mid-Tab cycle cleanly reset cycle without leaks. */
    edit("cat dir/alp\t\177x\n", "cat dir/alphx", "# cat dir/alphx");
    edit("cat dir/alp\t\t\003echo ok\n", "echo ok", "# echo ok");

    assert(!unlink("bin/fips_firefox") && !unlink("bin/fips_data") && !unlink("bin/echo"));
    assert(!unlink("usr/bin/localtool") && !unlink("dir/alpha") && !unlink("dir/alpine"));
}

static void write_all(int fd, const char *s) {
    size_t n = strlen(s), off = 0;
    while (off < n) {
        ssize_t w = write(fd, s + off, n - off);
        assert(w > 0);
        off += (size_t)w;
    }
}

static size_t read_until(int fd, char *buf, size_t cap, const char *needle) {
    size_t used = 0;
    buf[0] = 0;
    for (int i = 0; i < 60 && used + 1 < cap; ++i) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        int pr = poll(&pfd, 1, 50);
        if (pr <= 0) {
            if (needle && strstr(buf, needle)) break;
            continue;
        }
        ssize_t n = read(fd, buf + used, cap - 1 - used);
        if (n <= 0) break;
        used += (size_t)n;
        buf[used] = 0;
        if (needle && strstr(buf, needle)) break;
    }
    return used;
}

static void pty_interactive_tab_and_history(const char *root) {
    fixture("bin/fips_fetch.elf", "", 0755);
    fixture("bin/fips_firefox", "", 0755);
    fixture("proc/mounts", "a /mnt/ext2 ext2 ro,relatime 0 0\n", 0600);
    int mfd = posix_openpt(O_RDWR | O_NOCTTY);
    assert(mfd >= 0 && !grantpt(mfd) && !unlockpt(mfd));
    const char *sname = ptsname(mfd);
    assert(sname != NULL);
    int sfd = open(sname, O_RDWR | O_NOCTTY);
    assert(sfd >= 0);

    // Ensure PTY slave starts in default canonical + echo mode (exact FipSOs PTY default).
    struct termios t;
    assert(!tcgetattr(sfd, &t));
    t.c_lflag |= (ICANON | ECHO | ISIG);
    assert(!tcsetattr(sfd, TCSANOW, &t));

    char prefix[256], cand_fetch[256], cand_ff[256], expected_accept[280];
    int pl = snprintf(prefix, sizeof prefix, "%s/bin/fips_f\t", root);
    int fl = snprintf(cand_fetch, sizeof cand_fetch, "%s/bin/fips_fetch.elf", root);
    int el = snprintf(cand_ff, sizeof cand_ff, "%s/bin/fips_firefox", root);
    int al = snprintf(expected_accept, sizeof expected_accept, "%s/bin/fips_fetch.elf --ok", root);
    assert(pl > 0 && (size_t)pl < sizeof prefix && fl > 0 && (size_t)fl < sizeof cand_fetch &&
           el > 0 && (size_t)el < sizeof cand_ff && al > 0 && (size_t)al < sizeof expected_accept);

    int done_pipe[2];
    assert(!pipe(done_pipe));
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        close(mfd);
        close(done_pipe[0]);
        assert(dup2(sfd, 0) == 0 && dup2(sfd, 1) == 1 && dup2(sfd, 2) == 2);
        if (sfd > 2) close(sfd);
        char line1[CMD_HISTORY_LINE_LEN] = {0}, line2[CMD_HISTORY_LINE_LEN] = {0},
             line3[CMD_HISTORY_LINE_LEN] = {0};
        int n1 = read_shell_line(line1, sizeof line1, "# ");
        assert(n1 == (int)strlen(cand_ff) && !strcmp(line1, cand_ff));
        // Confirm line discipline was restored after read_shell_line returned.
        struct termios after;
        assert(!tcgetattr(0, &after) && (after.c_lflag & (ICANON | ECHO | ISIG)) == (ICANON | ECHO | ISIG));
        int n2 = read_shell_line(line2, sizeof line2, "# ");
        assert(n2 == (int)strlen(cand_ff) && !strcmp(line2, cand_ff));
        int n3 = read_shell_line(line3, sizeof line3, "# ");
        assert(n3 == (int)strlen(expected_accept) && !strcmp(line3, expected_accept));
        assert(write(done_pipe[1], "OK", 2) == 2);
        close(done_pipe[1]);
        _exit(0);
    }
    close(sfd);
    close(done_pipe[1]);

    char screen[4096];
    read_until(mfd, screen, sizeof screen, "# ");
    // 1st Tab at LCP: shows suggestions and completes 1st candidate (fips_fetch.elf), no raw '\t'.
    write_all(mfd, prefix);
    read_until(mfd, screen, sizeof screen, cand_fetch);
    assert(strstr(screen, "fips_fetch.elf") && strstr(screen, "fips_firefox"));
    assert(strstr(screen, cand_fetch) != NULL && strchr(screen, '\t') == NULL);
    // 2nd Tab: rotates inline to fips_firefox, clearing previous suffix via \033[K.
    write_all(mfd, "\t");
    read_until(mfd, screen, sizeof screen, cand_ff);
    assert(strstr(screen, "\033[K") != NULL && strstr(screen, cand_ff) != NULL);
    // 3rd Tab: wraps back to fips_fetch.elf.
    write_all(mfd, "\t");
    read_until(mfd, screen, sizeof screen, cand_fetch);
    assert(strstr(screen, cand_fetch) != NULL);
    // 4th Tab: rotates to fips_firefox again, then Enter submits cleanly.
    write_all(mfd, "\t");
    read_until(mfd, screen, sizeof screen, cand_ff);
    assert(strstr(screen, cand_ff) != NULL);
    write_all(mfd, "\r");

    // Second prompt: Up recovers history, Down clears back to draft, Up recovers again.
    read_until(mfd, screen, sizeof screen, "# ");
    write_all(mfd, "\033[A");
    read_until(mfd, screen, sizeof screen, cand_ff);
    assert(strstr(screen, cand_ff) != NULL);
    write_all(mfd, "\033[B");
    read_until(mfd, screen, sizeof screen, "\033[K# ");
    write_all(mfd, "\033[A\r");

    // Third prompt: typing any non-Tab key mid-cycle accepts current candidate and ends cycle.
    read_until(mfd, screen, sizeof screen, "# ");
    write_all(mfd, prefix);
    read_until(mfd, screen, sizeof screen, cand_fetch);
    write_all(mfd, " --ok\r");

    char ok[4] = {0};
    assert(read(done_pipe[0], ok, 2) == 2 && !strcmp(ok, "OK"));
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    close(done_pipe[0]);
    close(mfd);
    assert(!unlink("bin/fips_fetch.elf") && !unlink("bin/fips_firefox") && !unlink("tmp/.fips_history"));
}

int main(void) {
    char dir[] = "/tmp/fips109.XXXXXX";
    assert(mkdtemp(dir) && !chdir(dir));
    const char *dirs[] = {"proc", "mnt", "mnt/ext2", "mnt/usb0", "tmp", "bin", "usr", "usr/bin", "dir"};
    size_t n = sizeof dirs / sizeof *dirs;
    for (size_t i = 0; i < n; ++i) assert(!mkdir(dirs[i], 0700));
    int baseline = dup(0);
    assert(baseline >= 0 && !close(baseline));
    persistence();
    completion();
    fixture("dir/cmd;other", "", 0600);
    char quoted[64] = "cat dir/cmd";
    size_t pos = strlen(quoted);
    shell_complete(quoted, sizeof(quoted), &pos, 0);
    assert(!strcmp(quoted, "cat 'dir/cmd;other'") && !unlink("dir/cmd;other"));
    char small[4] = {'x','x','x','x'};
    size_t cur = 2;
    assert(!shell_complete(small, sizeof(small), NULL, 0));
    assert(!shell_complete(small, sizeof(small), &cur, 0));
    pty_interactive_tab_and_history(dir);
    assert(dup(0) == baseline && !close(baseline));
    assert(!unlink("proc/mounts") && !unlink("mnt/ext2/root/.fips_history") && !rmdir("mnt/ext2/root"));
    while (n) assert(!rmdir(dirs[--n]));
    assert(!chdir("/") && !rmdir(dir));
    puts("[PASS] v10.18.1 editor, cyclic PTY Tab/history, history x256, >64/PATH_MAX/Ctrl+C/BS, RW/RO, completion and FD balance");
}
