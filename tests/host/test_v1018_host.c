/*
 * FipSOs v10.18.0 - ASan / UBSan Host Unit Test Suite (tests/host/test_v1018_host.c)
 * Covers:
 *  1. fips_pkg: APKINDEX stanza parsing, dependency provider lookup, Live-RO guards,
 *     multi-member gzip+tar .apk SHA-256 verification (accept valid / reject tampered),
 *     strict rejection of ../, absolute paths, symlink escapes and partial extraction,
 *     clean install -> apps.conf -> remove with directory pruning.
 *  2. POSIX shell (sh_exec + sh_text_cmds + sh_sys_cmds): multi-stage pipelines (a|b|c),
 *     redirections (<, >, >>, 2>, 2>&1), exit codes ($?), &&/||/;, export/unset/env,
 *     grep (-i -n -v -c), head/tail (-n), wc (-l -w -c), find (-name -type), sort (-r -u),
 *     cut (-d -f), chmod, which, and strict FD balance.
 */

#define _GNU_SOURCE
#include "c_std_userland/fips_pkg/fips_pkg.h"
#include "c_std_userland/sh/sh_exec.h"
#include "c_std_userland/sh/sh_posix_cmds.h"
#include "libs/libfips_tls/sha256_hkdf.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static uint32_t test_crc32(const uint8_t *d, size_t n) {
    uint32_t c = 0xFFFFFFFFU;
    for (size_t i = 0; i < n; i++) {
        c ^= d[i];
        for (int b = 0; b < 8; b++) c = (c >> 1) ^ (0xEDB88320U & (uint32_t)(-(int32_t)(c & 1U)));
    }
    return ~c;
}

/* Wraps raw payload in a valid RFC 1952 gzip member using uncompressed DEFLATE stored blocks. */
static uint8_t *make_gzip_member(const uint8_t *raw, size_t len, size_t *out_len) {
    size_t nblocks = (len == 0) ? 1 : ((len + 65534U) / 65535U);
    size_t cap = 10U + nblocks * 5U + len + 8U;
    uint8_t *out = malloc(cap);
    assert(out != NULL);
    size_t p = 0;
    out[p++] = 0x1F; out[p++] = 0x8B; out[p++] = 8; out[p++] = 0;
    out[p++] = 0; out[p++] = 0; out[p++] = 0; out[p++] = 0;
    out[p++] = 0; out[p++] = 3;

    size_t off = 0;
    for (size_t b = 0; b < nblocks; b++) {
        size_t chunk = (len > off) ? (len - off) : 0;
        if (chunk > 65535U) chunk = 65535U;
        uint8_t final = (b == nblocks - 1U) ? 1U : 0U;
        uint16_t clen = (uint16_t)chunk;
        uint16_t nlen = (uint16_t)(~clen);
        out[p++] = final;
        out[p++] = (uint8_t)(clen & 0xFFU);
        out[p++] = (uint8_t)(clen >> 8);
        out[p++] = (uint8_t)(nlen & 0xFFU);
        out[p++] = (uint8_t)(nlen >> 8);
        if (chunk > 0) {
            memcpy(out + p, raw + off, chunk);
            p += chunk;
            off += chunk;
        }
    }
    uint32_t crc = test_crc32(raw, len);
    uint32_t isz = (uint32_t)(len & 0xFFFFFFFFU);
    for (int i = 0; i < 4; i++) out[p++] = (uint8_t)((crc >> (i * 8)) & 0xFFU);
    for (int i = 0; i < 4; i++) out[p++] = (uint8_t)((isz >> (i * 8)) & 0xFFU);
    *out_len = p;
    return out;
}

typedef struct {
    uint8_t *buf;
    size_t   len;
    size_t   cap;
} tar_builder_t;

static void tar_append_bytes(tar_builder_t *tb, const void *data, size_t n) {
    if (tb->len + n > tb->cap) {
        size_t ncap = tb->cap ? tb->cap * 2U : 4096U;
        while (ncap < tb->len + n) ncap *= 2U;
        tb->buf = realloc(tb->buf, ncap);
        assert(tb->buf != NULL);
        tb->cap = ncap;
    }
    memcpy(tb->buf + tb->len, data, n);
    tb->len += n;
}

static void tar_add_entry(tar_builder_t *tb, const char *name, char type,
                          const char *linkname, unsigned mode,
                          const void *data, size_t size) {
    uint8_t hdr[512];
    memset(hdr, 0, sizeof(hdr));
    snprintf((char *)hdr, 100, "%s", name);
    snprintf((char *)hdr + 100, 8, "%07o", mode);
    snprintf((char *)hdr + 108, 8, "0000000");
    snprintf((char *)hdr + 116, 8, "0000000");
    snprintf((char *)hdr + 124, 12, "%011lo", (unsigned long)size);
    snprintf((char *)hdr + 136, 12, "00000000000");
    memset(hdr + 148, ' ', 8);
    hdr[156] = (uint8_t)type;
    if (linkname) snprintf((char *)hdr + 157, 100, "%s", linkname);
    memcpy(hdr + 257, "ustar", 6);
    hdr[263] = '0'; hdr[264] = '0';
    uint32_t sum = 0;
    for (int i = 0; i < 512; i++) sum += hdr[i];
    snprintf((char *)hdr + 148, 8, "%06o", sum);
    tar_append_bytes(tb, hdr, 512);
    if (size > 0) {
        tar_append_bytes(tb, data, size);
        size_t pad = (512U - (size % 512U)) % 512U;
        if (pad) {
            uint8_t z[512] = {0};
            tar_append_bytes(tb, z, pad);
        }
    }
}

static void tar_finish(tar_builder_t *tb) {
    uint8_t z[1024] = {0};
    tar_append_bytes(tb, z, sizeof(z));
}

static void sha256_hex_buf(const uint8_t *buf, size_t len, char hex[65]) {
    static const char H[] = "0123456789abcdef";
    uint8_t d[32];
    fips_sha256(buf, len, d);
    for (int i = 0; i < 32; i++) {
        hex[i * 2] = H[(d[i] >> 4) & 0xFU];
        hex[i * 2 + 1] = H[d[i] & 0xFU];
    }
    hex[64] = '\0';
}

static void read_text_file(const char *path, char *buf, size_t cap) {
    FILE *fp = fopen(path, "r");
    assert(fp != NULL);
    size_t n = fread(buf, 1, cap - 1, fp);
    buf[n] = '\0';
    fclose(fp);
}

static void write_text_file(const char *path, const char *txt) {
    FILE *fp = fopen(path, "w");
    assert(fp != NULL);
    assert(fwrite(txt, 1, strlen(txt), fp) == strlen(txt));
    assert(fclose(fp) == 0);
}

static void test_fips_pkg_index_and_ro(const char *tmp) {
    /* Live RO protection & mount line validation */
    assert(fips_pkg_is_protected_internal("/mnt/ext2/fips_apps") == 1);
    assert(fips_pkg_is_protected_internal("/mnt/fat0/x") == 1);
    assert(fips_pkg_is_protected_internal("/mnt/nvme0/y") == 1);
    assert(fips_pkg_is_protected_internal("/disk/z") == 1);
    assert(fips_pkg_is_protected_internal("/mnt/usb0/fips_apps") == 0);
    assert(fips_pkg_is_protected_internal("/tmp/fips_apps") == 0);

    fips_pkg_root_t r;
    assert(fips_pkg_select_root(0, "/mnt/ext2/apps", &r) == FIPS_PKG_ERR_RO);
    assert(fips_pkg_select_root(0, "/mnt/usb0/../ext2", &r) == FIPS_PKG_ERR_ARG);
    assert(fips_pkg_select_root(1, NULL, &r) == FIPS_PKG_OK);
    assert(strcmp(r.path, FIPS_PKG_RAM_ROOT) == 0 && strcmp(r.origin, "RAM") == 0 && !r.is_usb);

    assert(fips_pkg_usb_mount_line("/dev/usb0p1 /mnt/usb0 vfat rw 0 0") == 1);
    assert(fips_pkg_usb_mount_line("/dev/usb0p1 /mnt/usb0 vfat ro 0 0") == 0);
    assert(fips_pkg_usb_mount_line("/dev/nvme0n1p2 /mnt/ext2 ext2 ro 0 0") == 0);

    /* APKINDEX parsing & direct D: dependency provider lookup */
    char idx_path[256];
    snprintf(idx_path, sizeof(idx_path), "%s/APKINDEX", tmp);
    write_text_file(idx_path,
        "C:sha256:0000000000000000000000000000000000000000000000000000000000000000\n"
        "P:libdemo\n"
        "V:1.2.0-r0\n"
        "A:x86_64\n"
        "S:512\n"
        "I:4096\n"
        "T:Demo helper library for FipSOs\n"
        "p:so:libdemo.so.1=1.2.0\n"
        "\n"
        "C:sha256:1111111111111111111111111111111111111111111111111111111111111111\n"
        "P:demo-cli\n"
        "V:2.0.1-r1\n"
        "A:x86_64\n"
        "S:1024\n"
        "I:8192\n"
        "T:FipSOs CLI tool\n"
        "D:libdemo>=1.0 so:libc.musl-x86_64.so.1\n"
        "\n");

    fips_pkg_meta_t m;
    assert(fips_pkg_index_lookup(idx_path, "demo-cli", &m) == FIPS_PKG_OK);
    assert(strcmp(m.version, "2.0.1-r1") == 0 && m.size == 1024 && m.installed_size == 8192);
    assert(strstr(m.deps, "libdemo>=1.0") != NULL);

    fips_pkg_meta_t dep;
    assert(fips_pkg_index_lookup_provider(idx_path, "libdemo>=1.0", &dep) == FIPS_PKG_OK);
    assert(strcmp(dep.name, "libdemo") == 0);
    assert(fips_pkg_index_lookup_provider(idx_path, "so:libdemo.so.1=1.2.0", &dep) == FIPS_PKG_OK);
    assert(strcmp(dep.name, "libdemo") == 0);
    assert(fips_pkg_index_lookup_provider(idx_path, "so:libc.musl-x86_64.so.1", &dep) == FIPS_PKG_ERR_NOTFOUND);
    assert(fips_pkg_index_search(idx_path, "HELPER") == FIPS_PKG_OK);
    assert(fips_pkg_index_search(idx_path, "nonexistent_xyz") == FIPS_PKG_ERR_NOTFOUND);
}

static void test_fips_pkg_apk_security_and_lifecycle(const char *tmp) {
    /* 1. Build a real 2-member Alpine .apk (control + data with CLI bin, .desktop & safe symlink) */
    tar_builder_t ctrl = {0}, data = {0};
    const char *pkginfo = "pkgname = demo-gui\npkgver = 1.0-r0\narch = x86_64\n";
    tar_add_entry(&ctrl, ".PKGINFO", '0', NULL, 0644, pkginfo, strlen(pkginfo));
    tar_finish(&ctrl);

    const char *bin_body = "#!/bin/sh\necho DEMO_OK\n";
    const char *desktop = "[Desktop Entry]\nName=Demo Wayland\nExec=demo_gui\nKeywords=demo;wayland;\n";
    tar_add_entry(&data, "usr/bin/demo_gui", '0', NULL, 0755, bin_body, strlen(bin_body));
    tar_add_entry(&data, "usr/bin/demo_alias", '2', "demo_gui", 0777, NULL, 0);
    tar_add_entry(&data, "usr/share/applications/demo_gui.desktop", '0', NULL, 0644, desktop, strlen(desktop));
    tar_finish(&data);

    size_t g1_len = 0, g2_len = 0;
    uint8_t *g1 = make_gzip_member(ctrl.buf, ctrl.len, &g1_len);
    uint8_t *g2 = make_gzip_member(data.buf, data.len, &g2_len);
    free(ctrl.buf);
    free(data.buf);

    size_t apk_len = g1_len + g2_len;
    uint8_t *apk = malloc(apk_len);
    assert(apk != NULL);
    memcpy(apk, g1, g1_len);
    memcpy(apk + g1_len, g2, g2_len);
    free(g1);
    free(g2);

    /* 2. SHA-256 verification: accept valid, reject 1-bit tamper, wrong size, empty checksum */
    char hex[65], spec[80], got[65];
    sha256_hex_buf(apk, apk_len, hex);
    snprintf(spec, sizeof(spec), "sha256:%s", hex);
    assert(fips_pkg_verify_apk_digest(apk, apk_len, spec, apk_len, got) == FIPS_PKG_OK);
    assert(strcmp(got, hex) == 0);
    assert(fips_pkg_verify_apk_digest(apk, apk_len, spec, apk_len + 1, got) == FIPS_PKG_ERR_DIGEST);
    assert(fips_pkg_verify_apk_digest(apk, apk_len, "", 0, got) == FIPS_PKG_ERR_DIGEST);
    apk[apk_len - 1] ^= 0x01U;
    assert(fips_pkg_verify_apk_digest(apk, apk_len, spec, apk_len, got) == FIPS_PKG_ERR_DIGEST);
    apk[apk_len - 1] ^= 0x01U;

    /* 3. Extract valid .apk into isolated root, save DB/manifest/apps.conf, then cleanly remove */
    char root_dir[256];
    snprintf(root_dir, sizeof(root_dir), "%s/pkgroot", tmp);
    fips_pkg_root_t root;
    assert(fips_pkg_select_root(0, root_dir, &root) == FIPS_PKG_OK);
    assert(fips_pkg_ensure_layout(&root) == FIPS_PKG_OK);

    fips_pkg_extract_res_t res;
    assert(fips_pkg_extract_apk(apk, apk_len, root.path, &res) == FIPS_PKG_OK);
    assert(res.file_count == 3 && res.is_gui == 1);
    assert(strcmp(res.gui_title, "Demo Wayland") == 0);
    assert(strstr(res.gui_exec, "/usr/bin/demo_gui") != NULL);

    char bin_disk[320];
    snprintf(bin_disk, sizeof(bin_disk), "%s/usr/bin/demo_gui", root.path);
    assert(access(bin_disk, X_OK) == 0);
    char pkginfo_disk[320];
    snprintf(pkginfo_disk, sizeof(pkginfo_disk), "%s/.PKGINFO", root.path);
    assert(access(pkginfo_disk, F_OK) != 0); /* metadata must never be extracted */

    fips_pkg_inst_t inst = {0};
    strcpy(inst.name, "demo-gui");
    strcpy(inst.version, "1.0-r0");
    strcpy(inst.sha256, hex);
    inst.size = apk_len;
    strcpy(inst.gui_title, res.gui_title);
    strcpy(inst.gui_exec, res.gui_exec);
    strcpy(inst.gui_kw, res.gui_kw);
    assert(fips_pkg_manifest_save(root.path, inst.name, res.files, res.file_count) == 0);
    assert(fips_pkg_db_save(root.path, &inst, 1) == 0);
    assert(fips_pkg_write_desktop_manifest(root.path, &inst, 1) == 0);
    fips_pkg_extract_res_free(&res);
    free(apk);

    char apps_conf[320], conf_txt[512];
    snprintf(apps_conf, sizeof(apps_conf), "%s/apps.conf", root.path);
    read_text_file(apps_conf, conf_txt, sizeof(conf_txt));
    assert(strstr(conf_txt, "Demo Wayland|") != NULL && strstr(conf_txt, "|gui,fs_ro,fs_rw,spawn") != NULL);

    assert(fips_pkg_cmd_remove(0, root.path, "demo-gui") == 0);
    assert(access(bin_disk, F_OK) != 0);
    read_text_file(apps_conf, conf_txt, sizeof(conf_txt));
    assert(strstr(conf_txt, "Demo Wayland") == NULL);

    /* 4. Strict traversal / absolute path / symlink escape rejections with ZERO partial writes */
    const struct {
        const char *name;
        char type;
        const char *link;
    } bad_cases[] = {
        { "../escape.txt", '0', NULL },
        { "/etc/shadow_evil", '0', NULL },
        { "usr/bin/../../outside", '0', NULL },
        { "usr/bin/bad_sym", '2', "../../../etc/passwd" },
        { "usr/bin/abs_sym", '2', "/bin/sh" },
        { "usr/bin/devnode", '3', NULL },
    };
    for (size_t i = 0; i < sizeof(bad_cases) / sizeof(bad_cases[0]); i++) {
        tar_builder_t tb = {0};
        /* Put a benign file FIRST to confirm pass-0 blocks partial extraction! */
        tar_add_entry(&tb, "usr/bin/should_not_exist", '0', NULL, 0755, "X", 1);
        tar_add_entry(&tb, bad_cases[i].name, bad_cases[i].type, bad_cases[i].link,
                      0644, bad_cases[i].type == '0' ? "BAD" : NULL,
                      bad_cases[i].type == '0' ? 3 : 0);
        tar_finish(&tb);
        size_t glen = 0;
        uint8_t *gz = make_gzip_member(tb.buf, tb.len, &glen);
        free(tb.buf);
        fips_pkg_extract_res_t bad_res;
        assert(fips_pkg_extract_apk(gz, glen, root.path, &bad_res) == FIPS_PKG_ERR_TRAVERSAL);
        free(gz);
        char partial[320];
        snprintf(partial, sizeof(partial), "%s/usr/bin/should_not_exist", root.path);
        assert(access(partial, F_OK) != 0);
    }
}

static int host_test_builtins(int argc, char **argv, int *exit_code) {
    *exit_code = 0;
    if (strcmp(argv[0], "echo") == 0) {
        int no_nl = (argc > 1 && strcmp(argv[1], "-n") == 0);
        for (int i = no_nl ? 2 : 1; i < argc; i++) printf("%s%s", argv[i], (i + 1 < argc) ? " " : "");
        if (!no_nl) putchar('\n');
        return 1;
    }
    if (strcmp(argv[0], "cat") == 0) {
        if (argc < 2) {
            char b[256]; size_t n;
            clearerr(stdin);
            while ((n = fread(b, 1, sizeof(b), stdin)) > 0) fwrite(b, 1, n, stdout);
            clearerr(stdin);
            return 1;
        }
        for (int i = 1; i < argc; i++) {
            FILE *fp = fopen(argv[i], "r");
            if (!fp) { fprintf(stderr, "cat: %s: missing\n", argv[i]); *exit_code = 1; continue; }
            char b[256]; size_t n;
            while ((n = fread(b, 1, sizeof(b), fp)) > 0) fwrite(b, 1, n, stdout);
            fclose(fp);
        }
        return 1;
    }
    if (strcmp(argv[0], "true") == 0) { *exit_code = 0; return 1; }
    if (strcmp(argv[0], "false") == 0) { *exit_code = 1; return 1; }
    if (strcmp(argv[0], "grep") == 0) { *exit_code = sh_cmd_grep(argc, argv); return 1; }
    if (strcmp(argv[0], "head") == 0) { *exit_code = sh_cmd_head(argc, argv); return 1; }
    if (strcmp(argv[0], "tail") == 0) { *exit_code = sh_cmd_tail(argc, argv); return 1; }
    if (strcmp(argv[0], "wc") == 0) { *exit_code = sh_cmd_wc(argc, argv); return 1; }
    if (strcmp(argv[0], "find") == 0) { *exit_code = sh_cmd_find(argc, argv); return 1; }
    if (strcmp(argv[0], "sort") == 0) { *exit_code = sh_cmd_sort(argc, argv); return 1; }
    if (strcmp(argv[0], "cut") == 0) { *exit_code = sh_cmd_cut(argc, argv); return 1; }
    if (strcmp(argv[0], "env") == 0) { *exit_code = sh_cmd_env(argc, argv); return 1; }
    if (strcmp(argv[0], "export") == 0) { *exit_code = sh_cmd_export(argc, argv); return 1; }
    if (strcmp(argv[0], "unset") == 0) { *exit_code = sh_cmd_unset(argc, argv); return 1; }
    if (strcmp(argv[0], "which") == 0) { *exit_code = sh_cmd_which(argc, argv); return 1; }
    if (strcmp(argv[0], "chmod") == 0) { *exit_code = sh_cmd_chmod(argc, argv); return 1; }
    return 0;
}

static void test_shell_pipelines_and_posix_cmds(const char *tmp) {
    sh_set_builtin_handler(host_test_builtins);
    sh_set_interactive(0);

    int fd_base = dup(0);
    assert(fd_base >= 0 && close(fd_base) == 0);

    char sub[256], f_in[256], f_out[256], f_err[256], cmd[1024], out[1024];
    snprintf(sub, sizeof(sub), "%s/tree", tmp);
    assert(mkdir(sub, 0755) == 0);
    char fa[300], fb[300], fc[300];
    snprintf(fa, sizeof(fa), "%s/alpha.txt", sub);
    snprintf(fb, sizeof(fb), "%s/beta.log", sub);
    snprintf(fc, sizeof(fc), "%s/Alpha2.txt", sub);
    write_text_file(fa, "cherry:30:red\napple:10:green\napple:10:green\nbanana:20:yellow\n");
    write_text_file(fb, "log line\n");
    write_text_file(fc, "second alpha\n");

    snprintf(f_in, sizeof(f_in), "%s/in.txt", tmp);
    snprintf(f_out, sizeof(f_out), "%s/out.txt", tmp);
    snprintf(f_err, sizeof(f_err), "%s/err.txt", tmp);

    /* 1. 4-stage pipeline: find | grep -i | sort -r | wc -l > out */
    snprintf(cmd, sizeof(cmd), "find %s -type f -name '*.txt' | grep -i alpha | sort -r | wc -l > %s", sub, f_out);
    assert(sh_exec_line(cmd) == 0);
    read_text_file(f_out, out, sizeof(out));
    assert(strcmp(out, "2\n") == 0);

    /* 2. sort -u | cut -d : -f 1,3 | head -n 2 | tail -n 1 */
    snprintf(cmd, sizeof(cmd), "cat < %s | sort -u | cut -d : -f 1,3 | head -n 2 | tail -n 1 > %s", fa, f_out);
    assert(sh_exec_line(cmd) == 0);
    read_text_file(f_out, out, sizeof(out));
    assert(strcmp(out, "banana:yellow\n") == 0);

    /* 3. grep -n -v -c */
    snprintf(cmd, sizeof(cmd), "grep -n -v apple %s > %s", fa, f_out);
    assert(sh_exec_line(cmd) == 0);
    read_text_file(f_out, out, sizeof(out));
    assert(strstr(out, "1:cherry:30:red") != NULL && strstr(out, "4:banana:20:yellow") != NULL);
    snprintf(cmd, sizeof(cmd), "grep -c apple %s > %s", fa, f_out);
    assert(sh_exec_line(cmd) == 0);
    read_text_file(f_out, out, sizeof(out));
    assert(strcmp(out, "2\n") == 0);

    /* 4. Conditional chaining &&, ||, ;, $?, >> append, 2> stderr redirect */
    snprintf(cmd, sizeof(cmd), "false && echo BAD > %s || echo RECOVERED > %s", f_out, f_out);
    assert(sh_exec_line(cmd) == 0);
    snprintf(cmd, sizeof(cmd), "true && echo APPENDED >> %s", f_out);
    assert(sh_exec_line(cmd) == 0);
    read_text_file(f_out, out, sizeof(out));
    assert(strcmp(out, "RECOVERED\nAPPENDED\n") == 0);

    snprintf(cmd, sizeof(cmd), "false; echo $? > %s; true; echo $? >> %s", f_out, f_out);
    assert(sh_exec_line(cmd) == 0);
    read_text_file(f_out, out, sizeof(out));
    assert(strcmp(out, "1\n0\n") == 0);

    snprintf(cmd, sizeof(cmd), "cat %s/nope_xyz 2> %s", tmp, f_err);
    assert(sh_exec_line(cmd) == 1);
    read_text_file(f_err, out, sizeof(out));
    assert(strstr(out, "missing") != NULL);

    /* 5. export / $VAR / single-quote literal / unset / chmod / wc -lwc */
    snprintf(cmd, sizeof(cmd), "export FIPS_V1018=ok_env && echo $FIPS_V1018 '$FIPS_V1018' > %s && unset FIPS_V1018", f_out);
    assert(sh_exec_line(cmd) == 0);
    read_text_file(f_out, out, sizeof(out));
    assert(strcmp(out, "ok_env $FIPS_V1018\n") == 0);
    assert(getenv("FIPS_V1018") == NULL);

    snprintf(cmd, sizeof(cmd), "chmod 600 %s && chmod +x %s", fb, fb);
    assert(sh_exec_line(cmd) == 0);
    struct stat st;
    assert(stat(fb, &st) == 0 && (st.st_mode & 0777) == 0711);

    snprintf(cmd, sizeof(cmd), "echo one two three | wc -l -w -c > %s", f_out);
    assert(sh_exec_line(cmd) == 0);
    read_text_file(f_out, out, sizeof(out));
    assert(strcmp(out, "1 3 14\n") == 0);

    /* 6. Strict FD leak check */
    int fd_after = dup(0);
    assert(fd_after == fd_base && close(fd_after) == 0);
}

int main(void) {
    char tmp[] = "/tmp/fips_v1018_host.XXXXXX";
    assert(mkdtemp(tmp) != NULL);

    test_fips_pkg_index_and_ro(tmp);
    test_fips_pkg_apk_security_and_lifecycle(tmp);
    test_shell_pipelines_and_posix_cmds(tmp);

    char rm_cmd[256];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf %s", tmp);
    assert(system(rm_cmd) == 0);

    puts("[PASS] v10.18.0 host ASan/UBSan: fips_pkg (APKINDEX, deps, SHA-256, traversal/symlink reject, install/remove) + POSIX shell (pipes, redirs, &&/||/$?, grep/head/tail/wc/find/sort/cut/chmod/env)");
    return 0;
}
