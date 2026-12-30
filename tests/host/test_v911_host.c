#include "aes_gcm.h"
#include "ecdsa_p256.h"
#include "fips_http.h"
#include "fips_http_gzip.h"
#include "fips_inflate.h"
#include "fips_str.h"
#include "pkg_https.h"
#include "sha256_hkdf.h"
#include "tls13_record.h"
#include "x509_verify.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static const char *apps_dir;
static char download_tmp[64];

int __wrap_pkg_select_root(char *root, size_t cap) {
    return fips_strlcpy(root, apps_dir, cap) < cap ? 0 : -1;
}

int __real_mkstemp(char *path);
int __wrap_mkstemp(char *path) {
    int fd = __real_mkstemp(path);
    if (fd >= 0 && strncmp(path, "/tmp/pkg_", 9) == 0) {
        assert(fips_strlcpy(download_tmp, path, sizeof(download_tmp)) < sizeof(download_tmp));
    }
    return fd;
}

static void decode_hex(const char *text, uint8_t *out, size_t len) {
    assert(strlen(text) == 2 * len);
    for (size_t i = 0; i < len; i++) {
        unsigned byte;
        assert(sscanf(text + i * 2, "%2x", &byte) == 1);
        out[i] = (uint8_t)byte;
    }
}

static void test_aes(void) {
    /* NIST AES-GCM test case with AAD and a partial final block. */
    uint8_t key[16], nonce[12], aad[20], plain[60], cipher[60], expected[60];
    uint8_t tag[16], expected_tag[16], opened[60];
    decode_hex("feffe9928665731c6d6a8f9467308308", key, sizeof(key));
    decode_hex("cafebabefacedbaddecaf888", nonce, sizeof(nonce));
    decode_hex("feedfacedeadbeeffeedfacedeadbeefabaddad2", aad, sizeof(aad));
    decode_hex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
               "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39", plain, sizeof(plain));
    decode_hex("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
               "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091", expected, sizeof(expected));
    decode_hex("5bc94fbc3221a5db94fae95ae7121a47", expected_tag, sizeof(expected_tag));
    assert(fips_aead_aes128_gcm_seal(key, nonce, aad, sizeof(aad), plain, sizeof(plain), cipher, tag) == 0);
    assert(memcmp(cipher, expected, sizeof(cipher)) == 0 && memcmp(tag, expected_tag, sizeof(tag)) == 0);
    assert(fips_aead_aes128_gcm_open(key, nonce, aad, sizeof(aad), cipher, sizeof(cipher), tag, opened) == 0);
    assert(memcmp(plain, opened, sizeof(plain)) == 0);
    tag[0] ^= 1;
    assert(fips_aead_aes128_gcm_open(key, nonce, aad, sizeof(aad), cipher, sizeof(cipher), tag, opened) != 0);
    assert(memcmp(plain, opened, sizeof(plain)) == 0);

    int fd[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    uint8_t secret[32] = {0}, type;
    fips_tls_cipher_t tx = {.cipher_suite = FIPS_TLS_CS_AES_128_GCM_SHA256}, rx = tx;
    assert(fips_tls_set_traffic_keys(&tx, secret) == 0 && fips_tls_set_traffic_keys(&rx, secret) == 0);
    tx.seq = rx.seq = (UINT64_C(1) << 24) - 1;
    assert(fips_tls_send_enc_record(fd[0], &tx, FIPS_TLS_CT_APPDATA, plain, sizeof(plain)) == 0);
    assert(fips_tls_recv_record(fd[1], &rx, &type, opened, sizeof(opened)) == (int)sizeof(plain));
    assert(type == FIPS_TLS_CT_APPDATA && memcmp(plain, opened, sizeof(plain)) == 0);
    assert(fips_tls_send_enc_record(fd[0], &tx, FIPS_TLS_CT_APPDATA, plain, sizeof(plain)) != 0);
    assert(close(fd[0]) == 0 && close(fd[1]) == 0);
    puts("[PASS] NIST AES-128-GCM vector and TLS record limit");
}

static void test_ecdsa(void) {
    /* RFC 6979 A.2.5, P-256 and SHA-256 over the message 'sample'. */
    uint8_t point[65], sig[72], digest[32];
    decode_hex("0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
               "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299", point, sizeof(point));
    decode_hex("3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
               "022100f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8", sig, sizeof(sig));
    fips_sha256((const uint8_t *)"sample", 6, digest);
    fips_ecdsa_p256_pub_t pub;
    assert(fips_ecdsa_p256_parse_point(point, sizeof(point), &pub) == 0);
    assert(fips_ecdsa_p256_verify_der(&pub, digest, sig, sizeof(sig)) == 0);
    assert(fips_ecdsa_p256_verify_der(&pub, digest, sig, sizeof(sig) - 1) != 0);
    digest[0] ^= 1;
    assert(fips_ecdsa_p256_verify_der(&pub, digest, sig, sizeof(sig)) != 0);
    memset(point + 1, 0, sizeof(point) - 1);
    assert(fips_ecdsa_p256_parse_point(point, sizeof(point), &pub) != 0);
    puts("[PASS] RFC 6979 ECDSA P-256 vector and invalid input");
}

static void test_chain(const char *ca, const char *leaf, const char *intermediate) {
    static fips_ca_store_t store;
    static uint8_t der[2][FIPS_X509_MAX_DER_LEN + 1];
    fips_x509_cert_t chain[2];
    const char *paths[] = {leaf, intermediate};
    for (size_t i = 0; i < 2; i++) {
        FILE *file = fopen(paths[i], "rb");
        assert(file);
        size_t len = fread(der[i], 1, sizeof(der[i]), file);
        assert(feof(file) && fclose(file) == 0);
        assert(fips_x509_parse(der[i], len, &chain[i]) == 0);
    }
    assert(fips_ca_store_load_pem_file(&store, ca) == 0);
    int64_t now = (int64_t)time(NULL);
    assert(fips_x509_verify_chain(chain, 2, &store, "127.0.0.1", now) == 0);
    assert(fips_x509_verify_chain(chain, 2, &store, "FIPSOS.LOCAL", now) == 0);
    assert(fips_x509_verify_chain(chain, 1, &store, "127.0.0.1", now) != 0);
    assert(fips_x509_verify_chain(chain, 2, &store, "localhost", now) != 0);
    assert(fips_x509_verify_chain(chain, 2, &store, "127.0.0.1", chain[0].not_after + 1) != 0);
    puts("[PASS] ECDSA certificate chain, DNS and IPv4 SAN, expiry");
}

static int collect_gzip(const uint8_t *data, size_t len, void *context) {
    size_t *count = context;
    assert(len == 6 && memcmp(data, "abcabc", len) == 0);
    (*count)++;
    return 0;
}

static void test_gzip(void) {
    const uint8_t member[] = {
        0x1f,0x8b,0x08,0,0,0,0,0,0x02,0xff,0x4b,0x4c,0x4a,0x06,0x00,0xc2,0x41,0x24,0x35,3,0,0,0
    };
    uint8_t joined[2 * sizeof(member)], out[6];
    size_t len = 0, count = 0;
    memcpy(joined, member, sizeof(member));
    memcpy(joined + sizeof(member), member, sizeof(member));
    assert(fips_gzip_decompress(joined, sizeof(joined), out, sizeof(out), &len) == 0);
    assert(len == sizeof(out) && memcmp(out, "abcabc", len) == 0);
    assert(fips_gzip_decompress(joined, sizeof(joined), out, sizeof(out) - 1, &len) == FIPS_INFLATE_ERR_OVER);
    fips_http_gzip_ctx_t stream;
    fips_http_gzip_init(&stream, sizeof(out), collect_gzip, &count);
    assert(fips_http_gzip_finish(&stream) != 0);
    for (size_t i = 0; i < sizeof(joined); i++) assert(fips_http_gzip_sink_cb(joined + i, 1, &stream) == 0);
    assert(fips_http_gzip_finish(&stream) == 0 && count == 1);
    fips_http_gzip_free(&stream);
    joined[sizeof(joined) - 8] ^= 1;
    assert(fips_gzip_decompress(joined, sizeof(joined), out, sizeof(out), &len) != 0);
    assert(fips_gzip_decompress(member, sizeof(member) - 1, out, sizeof(out), &len) != 0);
    puts("[PASS] gzip concatenation, output bounds, streaming, CRC and truncation");
}

static unsigned count_fds(void) {
    DIR *dir = opendir("/proc/self/fd");
    assert(dir);
    unsigned count = 0;
    while (readdir(dir)) count++;
    assert(closedir(dir) == 0);
    return count;
}

static void assert_no_download_temp(void) {
    assert(download_tmp[0] && access(download_tmp, F_OK) == -1 && errno == ENOENT);
    download_tmp[0] = '\0';
}

static void test_pkg(const char *url, const char *ca) {
    const unsigned fd_count = count_fds();
    assert(pkg_is_valid_name("sample_tool.elf") && !pkg_is_valid_name("installed.cfg"));
    assert(pkg_cmd_update(url, ca) == 0 && pkg_cmd_list() == 0);
    assert(pkg_cmd_install("sample_tool.elf", ca) == 0);
    assert_no_download_temp();
    assert(pkg_cmd_verify("sample_tool.elf") == 0);
    assert(pkg_cmd_install("corrupt.elf", ca) != 0);
    assert_no_download_temp();
    assert(pkg_cmd_install("missing.elf", ca) != 0);
    assert_no_download_temp();
    assert(pkg_cmd_verify("sample_tool.elf") == 0);
    assert(pkg_cmd_remove("sample_tool.elf") == 0);
    assert(count_fds() == fd_count);
    fips_http_req_t req = {.url = "http://127.0.0.1/", .https_only = 1};
    assert(fips_http_stream(&req, NULL, NULL, NULL, NULL) == FIPS_HTTP_ERR_ARG);
    puts("[PASS] HTTPS pkg lifecycle, download and digest errors, temp and FD cleanup");
}

int main(int argc, char **argv) {
    assert(argc == 6);
    apps_dir = argv[5];
    test_aes();
    test_ecdsa();
    test_chain(argv[1], argv[2], argv[3]);
    test_gzip();
    test_pkg(argv[4], argv[1]);
    return 0;
}
