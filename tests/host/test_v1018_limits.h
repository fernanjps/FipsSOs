/* Included by test_v1018_host.c to reuse the tar/gzip and builtin fixtures. */
#include "fips_http.h"
#include "sh_builtins.h"
#include <dirent.h>
#include <signal.h>
#include <sys/wait.h>

static int fail_pipe, fail_fork, fail_write, fail_rename, downloads;
static uint8_t *served;
static size_t served_len;
extern int __real_pipe(int fds[2]);
extern pid_t __real_fork(void);
extern ssize_t __real_write(int, const void *, size_t);
extern int __real_rename(const char *, const char *);

int __wrap_pipe(int fds[2]) {
    if (fail_pipe && !--fail_pipe) { errno = EMFILE; return -1; }
    return __real_pipe(fds);
}
pid_t __wrap_fork(void) {
    if (fail_fork && !--fail_fork) { errno = EAGAIN; return -1; }
    return __real_fork();
}
ssize_t __wrap_write(int fd, const void *buf, size_t len) {
    if (fd > 2 && fail_write && !--fail_write) { errno = ENOSPC; return -1; }
    return __real_write(fd, buf, len);
}
int __wrap_rename(const char *a, const char *b) {
    if (fail_rename && !--fail_rename) { errno = EIO; return -1; }
    return __real_rename(a, b);
}
int __wrap_fips_http_stream(const fips_http_req_t *req, fips_http_sink_fn sink, void *ctx,
                            int *status, int *tls) {
    assert(req && served);
    ++downloads;
    *status = 200;
    *tls = 0;
    return sink(served, served_len, ctx);
}

static void checksum_tar(uint8_t *hdr) {
    unsigned sum = 0;
    memset(hdr + 148, ' ', 8);
    for (int i = 0; i < 512; i++) sum += hdr[i];
    snprintf((char *)hdr+148, 8, "%06o", sum);
}

static void test_archive_limits(const char *tmp) {
    /* Independent tarfile/gzip fixture. Q1 binds control, then datahash binds payload. */
    uint8_t alpine[] = {
        31, 139, 8, 0, 0, 0, 0, 0, 2, 10, 237, 205, 59, 14, 194, 48,
        16, 132, 97, 215, 156, 34, 39, 64, 126, 4, 188, 41, 104, 65, 8, 9,
        184, 194, 198, 177, 65, 66, 1, 196, 227, 254, 68, 32, 81, 208, 67, 195,
        255, 53, 179, 51, 205, 142, 183, 171, 197, 114, 61, 223, 152, 47, 178, 131,
        105, 93, 63, 115, 240, 153, 214, 133, 240, 190, 95, 123, 180, 181, 53, 149,
        53, 63, 112, 191, 222, 244, 50, 188, 52, 255, 233, 124, 216, 29, 181, 207,
        213, 172, 234, 114, 127, 26, 117, 122, 211, 189, 94, 247, 67, 247, 173, 243,
        209, 91, 201, 94, 82, 35, 18, 100, 34, 185, 216, 228, 163, 132, 80, 124,
        106, 74, 83, 90, 23, 36, 59, 219, 6, 149, 46, 231, 168, 49, 181, 37,
        135, 102, 170, 222, 105, 26, 25, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 192, 247, 60, 0, 66, 58, 207, 106, 0, 40, 0, 0,
        31, 139, 8, 0, 0, 0, 0, 0, 2, 10, 237, 205, 49, 10, 194, 64,
        20, 4, 208, 173, 61, 133, 55, 200, 95, 88, 114, 159, 13, 177, 16, 212,
        72, 98, 138, 220, 222, 213, 74, 236, 21, 196, 247, 154, 25, 166, 153, 117,
        153, 187, 225, 120, 233, 198, 195, 121, 74, 31, 18, 77, 95, 202, 51, 155,
        247, 140, 200, 47, 253, 177, 231, 200, 125, 73, 251, 72, 95, 176, 46, 183,
        58, 183, 251, 244, 159, 174, 117, 59, 77, 117, 220, 37, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 126, 202, 29, 140, 137, 235, 101, 0, 40, 0, 0,
    };
    const char *key = "Q1uRyy3FFIqSE062t5o7zqbhWbK6w=";
    char actual[65];
    assert(!fips_pkg_verify_apk_digest(alpine, sizeof(alpine), key, sizeof(alpine), actual));
    alpine[sizeof(alpine)-12] ^= 1;
    assert(fips_pkg_verify_apk_digest(alpine, sizeof(alpine), key, sizeof(alpine), actual) == FIPS_PKG_ERR_DIGEST);
    assert(fips_pkg_verify_apk_digest(alpine, sizeof(alpine), "Q1AA=A", 0, actual) == FIPS_PKG_ERR_DIGEST);
    char victim[256], alias[256];
    snprintf(victim, sizeof(victim), "%s/victim", tmp);
    snprintf(alias, sizeof(alias), "%s/alias", tmp);
    for (int i = 0; i < 15; ++i) {
        tar_builder_t tb = {0};
        tar_add_entry(&tb, "victim", '0', NULL, 0644, "x", 1);
        if (i <= 3) {
            const char *sizes[] = {"-1000000000","00000800000","77777777777","0000000 001"};
            memcpy(tb.buf+124, sizes[i], 11);
            checksum_tar(tb.buf);
        } else if (i <= 5) {
            if (i == 4) tar_add_entry(&tb, "alias", '2', "inside", 0777, NULL, 0);
            else assert(!symlink("/tmp", alias));
            tar_add_entry(&tb, "alias/child", '0', NULL, 0644, "y", 1);
        } else if (i <= 8) {
            const char *pax[] = {"1 path=a\n", "18446744073709551619 path=b\n", "16 path=../evil\n"};
            tar_add_entry(&tb, "PaxHeader", 'x', NULL, 0644, pax[i-6], strlen(pax[i-6]));
            tar_add_entry(&tb, "short", '0', NULL, 0644, NULL, 0);
        } else if (i == 9) {
            tar_add_entry(&tb, "././@LongLink", 'L', NULL, 0644, "../escape", 10);
            tar_add_entry(&tb, "short", '0', NULL, 0644, NULL, 0);
        } else if (i == 10) {
            memset(tb.buf, 'a', 100);
            memset(tb.buf+345, 'b', 155);
            checksum_tar(tb.buf);
        } else if (i == 11 || i == 12) {
            assert(!symlink("/tmp", alias));
            tar_add_entry(&tb, "usr/bad", '2', i == 11 ? "../alias" : "../alias/file", 0777, NULL, 0);
        } else if (i == 13) {
            tar_add_entry(&tb, "link", '2', "alias/file", 0777, NULL, 0);
            tar_add_entry(&tb, "alias", '2', "safe", 0777, NULL, 0);
        } else {
            tar_add_entry(&tb, "link", '2', "db/installed.idx", 0777, NULL, 0);
        }
        tar_finish(&tb);
        size_t len;
        uint8_t *gz = make_gzip_member(tb.buf, tb.len, &len);
        fips_pkg_extract_res_t res;
        assert(fips_pkg_extract_apk(gz, len, tmp, &res) != 0);
        assert(!res.files && access(victim, F_OK) && !res.file_count);
        assert(fips_pkg_extract_apk(gz, len-1, tmp, &res) != 0);
        if (i == 5 || i == 11 || i == 12) assert(!unlink(alias));
        free(gz);
        free(tb.buf);
    }
    for (int i = 0; i < 3; ++i) {
        tar_builder_t safe = {0};
        if (i == 0) tar_add_entry(&safe, "PaxHeader", 'x', NULL, 0644, "19 path=dir/nested\n", 19);
        if (i == 1) tar_add_entry(&safe, "././@LongLink", 'L', NULL, 0644, "dir/nested", 11);
        tar_add_entry(&safe, "nested", '0', NULL, 0644, "hello", 5);
        if (i == 2) { memcpy(safe.buf+345, "dir", 3); checksum_tar(safe.buf); }
        tar_finish(&safe);
        fips_tar_entry_t e;
        size_t off = 0;
        assert(fips_tar_next(safe.buf, safe.len, &off, &e) == 1);
        assert(!strcmp(e.path, "dir/nested") && e.size == 5 && !memcmp(e.data, "hello", 5));
        assert(!fips_tar_next(safe.buf, safe.len, &off, &e));
        free(safe.buf);
    }
    tar_builder_t tb = {0};
    tar_add_entry(&tb, "APKINDEX", '0', NULL, 0644, "index", 5);
    tar_finish(&tb);
    size_t n, bytes, used;
    uint8_t *valid = make_gzip_member(tb.buf, tb.len, &n), *out;
    valid = realloc(valid, n+1);
    assert(valid);
    valid[n] = 0;
    assert(fips_pkg_extract_targz_member(valid, n+1, "APKINDEX", &out, &bytes, 8192));
    assert(!out && !bytes);
    assert(fips_pkg_extract_targz_member(valid, n-1, "APKINDEX", &out, &bytes, 8192));
    assert(!fips_pkg_extract_targz_member(valid, n, "APKINDEX", &out, &bytes, 8192));
    assert(bytes == 5 && !strcmp((char *)out, "index"));
    free(out);
    free(valid);
    free(tb.buf);
    /* gzip.compress(bytes(131072), mtime=0), a valid stream expanding >512x. */
    static const uint8_t compressed[161] = {
        [0]=31, [1]=139, [2]=8, [8]=2, [9]=10, [10]=237, [11]=193, [12]=49, [13]=1, [17]=194, [18]=160, [19]=245, [20]=79, [21]=237, [22]=97, [23]=13, [24]=160, [152]=110, [153]=205, [154]=205, [155]=232, [156]=126, [159]=2
    };
    n = sizeof(compressed);
    assert(fips_pkg_inflate_gzip_member(compressed, n, &out, &bytes, &used, 200000));
    assert(!out && !bytes && !used);

    /* Rollback owns only directories it actually created, even on a short write. */
    char prior[256], created[256];
    snprintf(prior, sizeof(prior), "%s/prior", tmp);
    snprintf(created, sizeof(created), "%s/created", tmp);
    assert(!mkdir(prior, 0700));
    tar_builder_t dirs = {0};
    tar_add_entry(&dirs, "prior/file", '0', NULL, 0644, "x", 1);
    tar_add_entry(&dirs, "created/subdir", '5', NULL, 0755, NULL, 0);
    tar_add_entry(&dirs, "created/next/partial", '0', NULL, 0644, "y", 1);
    tar_finish(&dirs);
    uint8_t *gz = make_gzip_member(dirs.buf, dirs.len, &n);
    fips_pkg_extract_res_t res;
    fail_write = 2;
    assert(fips_pkg_extract_apk(gz, n, tmp, &res) == FIPS_PKG_ERR_IO);
    assert(!fail_write && !res.files && !res.created_dirs);
    assert(access(created, F_OK) && errno == ENOENT);
    assert(!rmdir(prior));
    free(gz);
    free(dirs.buf);
}

static void test_index_transactions(const char *tmp) {
    fips_pkg_root_t root;
    char path[256], idx[256], db[256], bin[256], buf[4096];
    snprintf(path, sizeof(path), "%s/txn", tmp);
    assert(!fips_pkg_select_root(1, path, &root));
    assert(!fips_pkg_ensure_layout(&root));
    snprintf(idx, sizeof(idx), "%s/db/APKINDEX", root.path);
    snprintf(db, sizeof(db), "%s/db/installed.idx", root.path);
    snprintf(bin, sizeof(bin), "%s/usr/bin/tool", root.path);
    const char *names[] = {"x..y", "bad/name", "has space", "x;y", "..", "."};
    for (size_t i = 0; i < sizeof(names)/sizeof(*names); ++i) assert(!fips_pkg_valid_name(names[i]));
    assert(!fips_pkg_usb_mount_line("/dev/usb0evil /mnt/usb0 vfat rw 0 0"));
    fips_pkg_meta_t meta;
    assert(fips_pkg_parse_stanza("P:x\nV:../y\n", &meta));
    assert(fips_pkg_parse_stanza("P:x\nV:1\nS:18446744073709551616\n", &meta));
    assert(fips_pkg_parse_stanza("P:x\nP:y\nV:1\n", &meta));
    snprintf(buf, sizeof(buf), "P:x\nV:1\nD:%0300d\n", 0);
    assert(fips_pkg_parse_stanza(buf, &meta));
    snprintf(buf, sizeof(buf), "P:x\nV:1\nD:%03000d\n\nP:y\nV:2\n", 0);
    write_text_file(idx, buf);
    assert(fips_pkg_index_lookup(idx, "x", &meta) && !fips_pkg_index_lookup(idx, "y", &meta));
    write_text_file(idx, "P:ok\r\nV:1\r\n\r\nP:partial\nV:1\nD:miss");
    assert(!fips_pkg_index_lookup(idx, "ok", &meta));
    assert(fips_pkg_index_lookup(idx, "partial", &meta));
    assert(!unlink(idx) && !symlink("/dev/null", idx));
    assert(fips_pkg_index_lookup(idx, "ok", &meta));
    assert(!unlink(idx) && !mkfifo(idx, 0600));
    assert(fips_pkg_index_lookup(idx, "ok", &meta));
    assert(!unlink(idx));
    write_text_file(idx, "P:a\nV:1\nD:b\n\nP:b\nV:1\nD:a\n");
    assert(fips_pkg_cmd_install(1, path, "a", NULL, NULL) && !downloads);
    write_text_file(idx, "P:a\nV:1\nD:a\n");
    assert(fips_pkg_cmd_install(1, path, "a", NULL, NULL) && !downloads);
    fips_pkg_inst_t inst;
    size_t count;
    snprintf(buf, sizeof(buf), "x|1|%064d|1|||%0600d\n", 0, 0);
    write_text_file(db, buf);
    assert(fips_pkg_db_load(path, &inst, 1, &count) && !count);
    assert(!unlink(db));

    tar_builder_t tb = {0};
    tar_add_entry(&tb, "usr/bin/tool", '0', NULL, 0755, "first", 5);
    tar_add_entry(&tb, "usr/bin/tool2", '0', NULL, 0755, "second", 6);
    tar_finish(&tb);
    served = make_gzip_member(tb.buf, tb.len, &served_len);
    free(tb.buf);
    char hex[65];
    sha256_hex_buf(served, served_len, hex);
    /* A later branch cycles through a provider after a real dependency was
       extracted. Neither that dependency nor its manifest may survive. */
    snprintf(buf, sizeof(buf),
             "P:app\nV:1\nD:tool so:cycle\nC:sha256:%s\nS:%zu\n\n"
             "P:cycle\nV:1\np:so:cycle=1\nD:app>=1\nC:sha256:%s\nS:%zu\n\n"
             "P:tool\nV:1\nC:sha256:%s\nS:%zu\n",
             hex, served_len, hex, served_len, hex, served_len);
    write_text_file(idx, buf);
    assert(fips_pkg_cmd_install(1, path, "app", NULL, NULL) && downloads == 1);
    char manifest[256], stage[256];
    snprintf(manifest, sizeof(manifest), "%s/db/files/tool.list", root.path);
    snprintf(stage, sizeof(stage), "%s/db/.txn", root.path);
    assert(access(bin, F_OK) && access(manifest, F_OK) && access(db, F_OK) && access(stage, F_OK));
    downloads = 0;
    snprintf(buf, sizeof(buf), "P:tool\nV:1\nC:sha256:%s\nS:%zu\n", hex, served_len);
    write_text_file(idx, buf);
    for (int n = 2; n <= 4; ++n) {
        fail_write = n;
        assert(fips_pkg_cmd_install(1, path, "tool", NULL, NULL));
        assert(!fail_write && access(bin, F_OK) && access(db, F_OK));
    }
    fail_rename = 3;
    assert(fips_pkg_cmd_install(1, path, "tool", NULL, NULL));
    assert(!fail_rename && access(bin, F_OK) && access(db, F_OK));
    assert(!fips_pkg_cmd_install(1, path, "tool", NULL, NULL));
    assert(!fips_pkg_cmd_install(1, path, "tool", NULL, NULL));
    assert(downloads == 5);
    fail_write = 1;
    assert(fips_pkg_cmd_remove(1, path, "tool"));
    assert(!fail_write && !access(bin, F_OK));
    fail_rename = 7;
    assert(fips_pkg_cmd_remove(1, path, "tool"));
    assert(!fail_rename && !access(bin, F_OK));
    assert(!fips_pkg_db_load(path, &inst, 1, &count) && count == 1);
    read_text_file(bin, buf, sizeof(buf));
    assert(!strcmp(buf, "first") && !access(manifest, F_OK) && access(stage, F_OK));
    assert(!fips_pkg_cmd_remove(1, path, "tool") && access(bin, F_OK));
    assert(access(manifest, F_OK) && access(stage, F_OK));
    assert(!fips_pkg_db_load(path, &inst, 1, &count) && !count);
    free(served);
    served = NULL;
}

static void test_run_limits(const char *tmp) {
    char exe[256], bad[256];
    snprintf(exe, sizeof(exe), "%s/usr/bin/runner", tmp);
    snprintf(bad, sizeof(bad), "%s/usr/bin/bad", tmp);
    char dir[256];
    snprintf(dir, sizeof(dir), "%s/usr/bin", tmp);
    assert(!fips_pkg_mkdir_p(dir, 0755));
    snprintf(dir, sizeof(dir), "%s/usr/lib", tmp);
    assert(!fips_pkg_mkdir_p(dir, 0755));
    write_text_file(exe, "#!/bin/sh\n"
        "[ \"$PATH\" = \"$FIPS_PKG_ROOT/usr/bin:$FIPS_PKG_ROOT/bin:$FIPS_PKG_ROOT/usr/local/bin:/bin:/usr/bin\" ] || exit 8\n"
        "[ \"${LD_LIBRARY_PATH%%:*}\" = \"$FIPS_PKG_ROOT/usr/lib\" ] || exit 7\n"
        "[ \"$1\" = 'a b' ] && [ -n \"$FIPS_PKG_ROOT\" ] && exit 37\nexit 9\n");
    assert(!chmod(exe, 0755));
    char *argv[] = {"runner", "a b", NULL};
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) _exit(fips_pkg_cmd_run(1, tmp, 2, argv));
    int st;
    assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 37);
    assert(fips_pkg_cmd_run(1, tmp, 64, argv) == 126);
    pid = fork();
    assert(pid >= 0);
    if (!pid) {
        char value[300];
        memset(value, 't', sizeof(value)-1);
        value[sizeof(value)-1] = 0;
        assert(!setenv("TERM", value, 1));
        _exit(fips_pkg_cmd_run(1, tmp, 2, argv));
    }
    assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 126);
    char *outside[] = {"/bin/true", NULL};
    assert(fips_pkg_cmd_run(1, tmp, 1, outside) == 127);
    assert(fips_pkg_cmd_run(1, "/mnt/ext2/", 1, argv) == 127);
    uint8_t hdr[128] = {0x7f, 'E','L','F',2};
    hdr[32] = 64; hdr[54] = 56; hdr[56] = 1; hdr[64] = 3; hdr[96] = 4;
    memset(hdr+72, 0xff, 8);
    assert(!pkg_write_new(bad, hdr, sizeof(hdr)));
    char *corrupt[] = {"bad", NULL};
    assert(fips_pkg_cmd_run(1, tmp, 1, corrupt) == 126);
}

static int open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    assert(d);
    int n = 0;
    while (readdir(d)) ++n;
    assert(!closedir(d));
    return n;
}

static void test_shell_limits(const char *tmp) {
    char header[4096];
    memset(header, 'a', sizeof(header));
    assert(!sh_http_body_offset(header, sizeof(header)));
    memcpy(header+4092, "\r\n\r\n", 4);
    assert(!sh_http_body_offset(header, sizeof(header)-1));
    assert(sh_http_body_offset(header, sizeof(header)) == sizeof(header));
    char *cwd = getcwd(NULL, 0);
    assert(cwd && !chdir(tmp));
    int baseline = open_fds();
    alarm(30);
    for (int valid = 0; valid <= 1; ++valid) {
        int fd = open("ring-fixture", O_CREAT | O_RDWR | O_TRUNC, 0600);
        struct VmoRingHeader h = {.magic = valid ? VMO_RING_MAGIC : 0, .cq_tail = 3};
        assert(fd >= 0 && write(fd, &h, sizeof(h)) == sizeof(h) && !ftruncate(fd, 65536));
        assert(run_ringtest(fd) == !valid);
        assert(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
        FILE *maps = fopen("/proc/self/maps", "r");
        assert(maps);
        char mapping[512];
        while (fgets(mapping, sizeof(mapping), maps)) assert(!strstr(mapping, "/ring-fixture"));
        assert(!fclose(maps) && !unlink("ring-fixture"));
    }
    for (int n = 2; n <= 16; ++n) {
        char cmd[240] = "echo data";
        for (int j = 1; j < n; ++j) strcat(cmd, " | cat");
        strcat(cmd, " > output");
        assert(!sh_exec_line(cmd));
        if (n == 2 || n == 16) {
            fail_pipe = n - 1;
            assert(sh_exec_line(cmd) == 1 && !fail_pipe);
            fail_fork = n;
            assert(sh_exec_line(cmd) == 1 && !fail_fork);
            assert(waitpid(-1, NULL, WNOHANG) == -1 && errno == ECHILD);
        }
        assert(open_fds() == baseline);
    }
    /* Pipe endpoints and open() can reuse descriptors 0..2. */
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        close(0); close(1); close(2);
        if (sh_exec_line("echo isolated | cat | wc -c > reused")) _exit(1);
        if (sh_exec_line("head -n 1 < reused > restored")) _exit(2);
        for (int fd = 0; fd < 3; ++fd)
            if (fcntl(fd, F_GETFD) != -1 || errno != EBADF) _exit(3);
        _exit(0);
    }
    int status;
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    char restored[32];
    read_text_file("restored", restored, sizeof(restored));
    assert(!strcmp(restored, "9\n"));
    assert(!sh_exec_line("echo x | no_command_10181 | wc -c > output"));
    char buf[16400];
    read_text_file("output", buf, sizeof(buf));
    assert(!strcmp(buf, "0\n"));
    assert(sh_exec_line("echo x | no_command_10181") == 127 && sh_last_status() == 127);
    assert(!sh_exec_line("echo $? > output"));
    read_text_file("output", buf, sizeof(buf));
    assert(!strcmp(buf, "127\n"));
    assert(sh_exec_line("echo x | cat > missing/target") == 1);
    assert(!sh_exec_line("echo x | cat < missing | cat > output"));
    assert(!sh_exec_line("echo x | cat > missing/target | wc -c > output"));
    read_text_file("output", buf, sizeof(buf));
    assert(!strcmp(buf, "0\n"));
    assert(sh_exec_line("echo hi > output 2> missing/target") == 1);
    assert(!sh_exec_line("echo ok > empty > output"));
    read_text_file("empty", buf, sizeof(buf));
    assert(!*buf);
    fail_pipe = 2;
    assert(sh_exec_line("cat < empty | cat | cat") == 1 && !fail_pipe);
    fail_fork = 2;
    assert(sh_exec_line("sleep 60 | cat | cat") == 1 && !fail_fork);
    assert(sh_exec_line("true | /bin/sh -c 'kill -TERM $$'") == 143);
    assert(sh_exec_line("cat < empty | ./empty") == 126);
    assert(waitpid(-1, NULL, WNOHANG) == -1 && errno == ECHILD);
    assert(!sh_exec_line("echo 'x&' > output"));
    read_text_file("output", buf, sizeof(buf));
    assert(!strcmp(buf, "x&\n"));
    assert(sh_exec_line("echo bad & unexpected") == 2);
    assert(sh_exec_line("echo bad & > output &") == 2);
    const char *bg[] = {"echo desktop & > output", "echo desktop > output &"};
    for (size_t i = 0; i < 2; ++i) {
        assert(!sh_exec_line(bg[i]));
        assert(waitpid(-1, &status, 0) > 0 && WIFEXITED(status) && !WEXITSTATUS(status));
        read_text_file("output", buf, sizeof(buf));
        assert(!strcmp(buf, "desktop\n"));
        assert(open_fds() == baseline);
    }
    memset(buf, 'a', 8192);
    strcpy(buf+8192, ":last");
    write_text_file("long", buf);
    assert(!setenv("LONG10181", buf, 1));
    assert(sh_exec_line("echo $LONG10181") == 2);
    assert(!unsetenv("LONG10181"));
    const char *cmds[] = {"grep last long", "sort long", "head -n 1 long", "tail -n 1 long", "cut -d : -f 1 long"};
    for (int i = 0; i < 5; ++i) {
        char cmd[96];
        snprintf(cmd, sizeof(cmd), "%s > output", cmds[i]);
        assert(!sh_exec_line(cmd));
        read_text_file("output", buf, sizeof(buf));
        assert(strspn(buf, "a") == 8192);
        assert(!strcmp(buf+8192, i < 2 ? ":last\n" : i < 4 ? ":last" : "\n"));
    }
    assert(!sh_exec_line("wc -lwc < long > output"));
    read_text_file("output", buf, sizeof(buf));
    assert(!strcmp(buf, "0 1 8197\n"));
    assert(!sh_exec_line("head -n 0 long > output; tail -n 0 long >> output; sort empty >> output"));
    read_text_file("output", buf, sizeof(buf));
    assert(!*buf);
    assert(sh_exec_line("grep x empty") == 1);
    assert(sh_exec_line("grep x tree > output") == 2);
    assert(sh_exec_line("head tree > output") == 1 && sh_exec_line("tail tree > output") == 1);
    assert(sh_exec_line("cut -f 1 tree > output") == 1 && sh_exec_line("sort tree > output") == 1);
    assert(sh_exec_line("wc tree > output") == 1 && sh_exec_line("cat tree > output") == 1);
    assert(sh_exec_line("cut -f 0 empty") && sh_exec_line("cut -f --1 empty"));
    assert(sh_exec_line("cut -f 2-1 empty") && sh_exec_line("cut -f 1, empty"));
    assert(sh_exec_line("cut -f 18446744073709551616 empty"));
    assert(!sh_exec_line("cut -d : -f 999 long > output"));
    read_text_file("output", buf, sizeof(buf));
    assert(!strcmp(buf, "\n"));
    memset(buf, ':', 300);
    strcpy(buf+300, "field");
    write_text_file("many", buf);
    assert(!sh_exec_line("cut -d : -f 301 many > output"));
    read_text_file("output", buf, sizeof(buf));
    assert(!strcmp(buf, "field\n"));
    assert(!symlink(".", "tree/loop"));
    assert(!sh_exec_line("find tree -type l > output"));
    read_text_file("output", buf, sizeof(buf));
    assert(!strcmp(buf, "tree/loop\n"));
    strcpy(buf, "tree");
    for (int i = 0; i < 50; ++i) assert(!mkdir(strcat(buf, "/d"), 0700));
    assert(sh_exec_line("find tree > output") == 1);
    assert(open_fds() == baseline && !chdir(cwd));
    free(cwd);
    alarm(0);
}
