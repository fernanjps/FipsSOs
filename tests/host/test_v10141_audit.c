#define main fips_sec_audit_main
#include "c_std_userland/fips_sec_audit.c"
#undef main
#include <assert.h>

int main(void) {
    char buf[8192];
    ssize_t n = read_file_all("build/v10141_security.json", buf, sizeof buf);
    assert(n > 0 && n < (ssize_t)sizeof buf);
    const char *alloc = strstr(buf, "\"alloc_fail\"");
    unsigned long long value;
    const char *keys[] = {"\"total\"", "\"suppressed\"", "\"VA_EXHAUSTED\"", "\"VMA_LIMIT\"",
                          "\"SHM_TABLE_FULL\"", "\"OOM_RESERVE\"", "\"NOFILE_LIMIT\""};
    for (size_t i = 0; i < sizeof keys / sizeof keys[0]; ++i) {
        assert(allocation_count(alloc, keys[i], &value) && value == UINT64_MAX);
    }
    assert(!allocation_count("{}", "\"total\"", &value));
    assert(!allocation_count("{\"n\":18446744073709551616}", "\"n\"", &value));
    assert(!allocation_count("{\"n\":1x}", "\"n\"", &value));
    assert(!allocation_count("{}{\"n\":1}", "\"n\"", &value));
    assert(!allocation_count("{\"n\":1", "\"n\"", &value));
    assert(!strstr(buf, "0xffff"));
    int fd = open("build/v10141_security.json", O_RDONLY);
    assert(fd >= 0 && read_security(fd, buf, (size_t)n) == -1);
    assert(lseek(fd, 0, SEEK_SET) == 0 && read_security(fd, buf, (size_t)n + 1) == n);
    close(fd);
    printf("security JSON %zd B, u64 parsing and truncation checks passed\n", n);
    return 0;
}
