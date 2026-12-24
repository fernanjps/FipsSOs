#include "c_std_userland/sh/sh_readline.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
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
    edit("cat dir/a\t\t\n", "cat dir/alp", "alpha  alpine  \n\r\033[K# cat dir/alp");
    edit("cat dir/alph\t\n", "cat dir/alpha", "dir/alpha");
    edit("ech x\033[D\033[D\t\n", "echo x", "# echo x");
    edit("cat /de\t\n", "cat /dev/", "/dev/");
    char small[] = "ech";
    size_t pos = 3;
    assert(!shell_complete(small, sizeof small, &pos, 0) && pos == 3 && !strcmp(small, "ech"));
    assert(!unlink("bin/fips_firefox") && !unlink("bin/fips_data") && !unlink("bin/echo"));
    assert(!unlink("usr/bin/localtool") && !unlink("dir/alpha") && !unlink("dir/alpine"));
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
    assert(dup(0) == baseline && !close(baseline));
    assert(!unlink("proc/mounts") && !unlink("mnt/ext2/root/.fips_history") && !rmdir("mnt/ext2/root"));
    while (n) assert(!rmdir(dirs[--n]));
    assert(!chdir("/") && !rmdir(dir));
    puts("[PASS] v10.9 editor, history x256, RW/RO, completion and FD balance");
}
