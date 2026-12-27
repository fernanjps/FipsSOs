#include "installer.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MIB (1024ULL * 1024ULL)

static int fail_fd = -1;
static unsigned allowed_writes;

ssize_t __real_write(int fd, const void *buf, size_t len);
ssize_t __wrap_write(int fd, const void *buf, size_t len) {
    if (fd == fail_fd) {
        if (allowed_writes == 0) {
            errno = EIO;
            return -1;
        }
        allowed_writes--;
    }
    return __real_write(fd, buf, len);
}

static void read_exact(int fd, void *buf, size_t size, uint64_t offset) {
    assert(inst_pread_all(fd, buf, size, offset) == 0);
}

static void check_gpt(int fd, const install_layout_t *lay) {
    uint8_t pmbr[512], primary[512], backup[512], entries[16384], backup_entries[16384];
    read_exact(fd, pmbr, sizeof(pmbr), 0);
    read_exact(fd, primary, sizeof(primary), 512);
    read_exact(fd, backup, sizeof(backup), lay->backup_hdr_lba * 512);
    assert(pmbr[450] == 0xEE && inst_get_le32(pmbr + 454) == 1);
    uint64_t pmbr_sectors = lay->total_sectors - 1;
    if (pmbr_sectors > UINT32_MAX) pmbr_sectors = UINT32_MAX;
    assert(inst_get_le32(pmbr + 458) == pmbr_sectors);
    assert(inst_get_le64(primary + 40) == lay->esp_start_lba);
    assert(inst_get_le64(primary + 48) == lay->backup_entries_lba - 1);
    assert(inst_get_le64(backup + 24) == lay->backup_hdr_lba);
    assert(inst_get_le32(primary + 80) == 128 && inst_get_le32(backup + 80) == 128);
    assert(memcmp(primary + 56, backup + 56, 16) == 0);
    assert((primary[63] & 0xF0) == 0x40 && (primary[64] & 0xC0) == 0x80);
    read_exact(fd, entries, sizeof(entries), 1024);
    read_exact(fd, backup_entries, sizeof(backup_entries), lay->backup_entries_lba * 512);
    assert(memcmp(entries, backup_entries, sizeof(entries)) == 0);
    assert(memcmp(entries + 16, entries + 144, 16) != 0);
    assert(inst_get_le64(entries + 32) == lay->esp_start_lba);
    assert(inst_get_le64(entries + 128 + 32) == lay->ext2_start_lba);
    assert(inst_get_le64(entries + 128 + 40) == lay->ext2_start_lba + lay->ext2_sectors - 1);
    assert(inst_crc32(entries, sizeof(entries)) == inst_get_le32(primary + 88));
    assert(inst_verify_gpt(fd, lay) == 0);
}

static void check_bios(int fd, const install_layout_t *lay) {
    uint8_t bios[512 + 3 * 512 - 29], mbr[512], old_mbr[512], stage2[3 * 512];
    for (size_t i = 0; i < sizeof(bios); i++) bios[i] = (uint8_t)(i % 251);
    bios[510] = 0x55;
    bios[511] = 0xAA;
    read_exact(fd, old_mbr, sizeof(old_mbr), 0);
    assert(inst_install_limine_bios_gpt(fd, lay, bios, 1024) == -1);
    assert(inst_install_limine_bios_gpt(fd, lay, bios, INSTALL_LIMINE_MAX_BYTES + 1) == -1);

    fail_fd = fd;
    allowed_writes = 1;
    assert(inst_install_limine_bios_gpt(fd, lay, bios, sizeof(bios)) == -1);
    fail_fd = -1;
    read_exact(fd, mbr, sizeof(mbr), 0);
    assert(memcmp(mbr, old_mbr, sizeof(mbr)) == 0);
    assert(inst_install_limine_bios_gpt(fd, lay, bios, sizeof(bios)) == 0);
    read_exact(fd, mbr, sizeof(mbr), 0);
    assert(memcmp(mbr, bios, 0x1A4) == 0);
    assert(memcmp(mbr + 440, old_mbr + 440, 72) == 0);
    assert(inst_get_le16(mbr + 0x1A4) == 1024 && inst_get_le16(mbr + 0x1A6) == 512);
    uint64_t a = inst_get_le64(mbr + 0x1A8), b = inst_get_le64(mbr + 0x1B0);
    assert(a >= 34 * 512 && b == a + 1024 && b + 512 <= lay->esp_start_lba * 512);
    read_exact(fd, stage2, sizeof(stage2), a);
    assert(memcmp(stage2, bios + 512, sizeof(bios) - 512) == 0);
    for (size_t i = sizeof(bios) - 512; i < sizeof(stage2); i++) assert(stage2[i] == 0);
    check_gpt(fd, lay);
}

static uint32_t cluster(const uint8_t *entry) {
    return ((uint32_t)inst_get_le16(entry + 20) << 16) | inst_get_le16(entry + 26);
}

static const uint8_t *find_entry(const uint8_t dir[512], const char sfn[11], const char *lfn) {
    static const uint8_t offsets[] = {1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30};
    for (size_t j = 0; j < 512 && dir[j] != 0; j += 32) {
        const uint8_t *entry = dir + j;
        if (entry[11] == 0x0F || memcmp(entry, sfn, 11) != 0) continue;
        if (!lfn) return entry;
        uint8_t checksum = 0;
        for (size_t i = 0; i < 11; i++) {
            checksum = (uint8_t)((checksum >> 1) + ((checksum & 1U) << 7) + entry[i]);
        }
        size_t len = strlen(lfn);
        size_t slots = (len + 12) / 13;
        assert(j >= slots * 32);
        for (size_t seq = 1; seq <= slots; seq++) {
            const uint8_t *part = entry - seq * 32;
            assert(part[0] == (seq | (seq == slots ? 0x40 : 0)));
            assert(part[11] == 0x0F && part[12] == 0 && part[13] == checksum);
            assert(inst_get_le16(part + 26) == 0);
            for (size_t i = 0; i < 13; i++) {
                size_t pos = (seq - 1) * 13 + i;
                uint16_t expected = pos <= len ? (uint8_t)lfn[pos] : 0xFFFF;
                assert(inst_get_le16(part + offsets[i]) == expected);
            }
        }
        return entry;
    }
    assert(!"FAT directory entry missing");
    return NULL;
}

static void check_fat(int fd, const install_layout_t *lay) {
    FILE *files[ESP_SOURCE_COUNT];
    esp_source_t sources[ESP_SOURCE_COUNT];
    uint8_t payload[16384 + 73];
    for (size_t i = 0; i < sizeof(payload); i++) payload[i] = (uint8_t)(i % 251);
    for (size_t i = 0; i < ESP_SOURCE_COUNT; i++) {
        files[i] = tmpfile();
        assert(files[i]);
        sources[i] = (esp_source_t){fileno(files[i]), i < ESP_KERNEL ? 569U : sizeof(payload)};
        assert(inst_pwrite_all(sources[i].fd, payload, sources[i].size, 0) == 0);
    }

    uint64_t min = inst_esp_min_sectors(sources);
    assert(min > 65525 && min < lay->esp_sectors);
    esp_source_t larger[ESP_SOURCE_COUNT];
    memcpy(larger, sources, sizeof(larger));
    larger[ESP_KERNEL].size = 6 * MIB;
    larger[ESP_INITRAMFS].size = 60 * MIB + 1;
    install_layout_t adaptive;
    assert(inst_compute_layout(128 * INSTALL_MIB_SECTORS, inst_esp_min_sectors(larger), &adaptive) == 0);
    assert(adaptive.esp_sectors > 64 * INSTALL_MIB_SECTORS);
    assert(inst_compute_layout(64 * INSTALL_MIB_SECTORS, inst_esp_min_sectors(larger), &adaptive) == -1);

    esp_summary_t sum;
    assert(inst_format_and_populate_esp(fd, lay, larger, "/dev/sda", &sum) == -1);
    fail_fd = fd;
    allowed_writes = 2;
    assert(inst_format_and_populate_esp(fd, lay, sources, "/dev/sda", &sum) == -1);
    fail_fd = -1;
    assert(inst_format_and_populate_esp(fd, lay, sources, "/dev/sda", &sum) == 0);
    assert(inst_verify_esp_artifacts(fd, lay, &sum) == 0);

    uint8_t bpb[512], backup[512], dir[512], info[512], sec[512];
    uint64_t base = lay->esp_start_lba * 512;
    read_exact(fd, bpb, sizeof(bpb), base);
    read_exact(fd, backup, sizeof(backup), base + 6 * 512);
    assert(memcmp(bpb, backup, sizeof(bpb)) == 0);
    assert(inst_get_le32(bpb + 28) == lay->esp_start_lba);
    assert(inst_get_le16(bpb + 11) == 512 && bpb[13] == 1 && bpb[16] == 2);
    assert(inst_get_le32(bpb + 32) == lay->esp_sectors);
    read_exact(fd, info, sizeof(info), base + 512);
    assert(inst_get_le32(info) == 0x41615252 && inst_get_le32(info + 484) == 0x61417272);
    assert(inst_get_le32(info + 488) >= 2 * INSTALL_MIB_SECTORS);
    uint64_t data_base = base + (uint64_t)sum.cluster_begin_rel * 512;
    read_exact(fd, dir, sizeof(dir), data_base);
    const uint8_t *marker = find_entry(dir, "FIPSOS~1CFG", "fipsos_installed.cfg");
    read_exact(fd, sec, sizeof(sec), data_base + (cluster(marker) - 2) * 512ULL);
    assert(strstr((const char *)sec, "version=10.10.0-FipSOs\n") != NULL);
    assert(strstr((const char *)sec, "mode=installed\n") != NULL);
    uint32_t efi = cluster(find_entry(dir, "EFI        ", NULL));
    uint32_t boot = cluster(find_entry(dir, "BOOT       ", "boot"));
    read_exact(fd, dir, sizeof(dir), data_base + (efi - 2) * 512ULL);
    uint32_t efi_boot = cluster(find_entry(dir, "BOOT       ", NULL));
    read_exact(fd, dir, sizeof(dir), data_base + (efi_boot - 2) * 512ULL);
    find_entry(dir, "BOOTX64 EFI", NULL);
    read_exact(fd, dir, sizeof(dir), data_base + (boot - 2) * 512ULL);
    assert(cluster(find_entry(dir, "INITRA~1TAR", "initramfs.tar")) == sum.initramfs.first_cluster);
    uint32_t limine = cluster(find_entry(dir, "LIMINE     ", "limine"));
    read_exact(fd, dir, sizeof(dir), data_base + (limine - 2) * 512ULL);
    find_entry(dir, "LIMINE  CON", "limine.conf");
    find_entry(dir, "LIMINE~1SYS", "limine-bios.sys");

    uint64_t fat_base = base + 32 * 512;
    uint8_t entry[4];
    read_exact(fd, entry, sizeof(entry), fat_base + sum.kernel.first_cluster * 4ULL);
    assert(inst_get_le32(entry) == sum.kernel.first_cluster + 1);
    uint8_t invalid[4];
    inst_put_le32(invalid, 0x0FFFFFF0);
    assert(inst_pwrite_all(fd, invalid, sizeof(invalid), fat_base + sum.kernel.first_cluster * 4ULL) == 0);
    assert(inst_verify_esp_artifacts(fd, lay, &sum) == -1);
    assert(inst_pwrite_all(fd, entry, sizeof(entry), fat_base + sum.kernel.first_cluster * 4ULL) == 0);
    assert(inst_verify_esp_artifacts(fd, lay, &sum) == 0);

    assert(ftruncate(sources[ESP_KERNEL].fd, 40) == 0);
    assert(inst_format_and_populate_esp(fd, lay, sources, "/dev/sda", &sum) == -1);
    for (size_t i = 0; i < ESP_SOURCE_COUNT; i++) assert(fclose(files[i]) == 0);
}

static void check_ext2(int fd, const install_layout_t *lay) {
    const uint8_t hello[] = "/* hello SDK */\n";
    fail_fd = fd;
    allowed_writes = 5;
    assert(inst_format_and_populate_ext2(fd, lay, hello, sizeof(hello) - 1) == -1);
    fail_fd = -1;
    assert(inst_format_and_populate_ext2(fd, lay, hello, sizeof(hello) - 1) == 0);
    uint8_t sb[1024], backup[1024], gd[4096], root[4096], inodes[4096];
    uint64_t start = lay->ext2_start_lba * 512;
    read_exact(fd, sb, sizeof(sb), start + 1024);
    assert(inst_get_le16(sb + 56) == 0xEF53 && inst_get_le16(sb + 58) == 1);
    assert(inst_get_le32(sb + 24) == 2 && inst_get_le16(sb + 88) == 256);
    uint32_t bpg = inst_get_le32(sb + 32);
    uint32_t count = inst_get_le32(sb + 4);
    assert(bpg == 32768 && count == lay->ext2_sectors / 8);
    assert(inst_get_le32(sb + 100) & 1U);
    if (count > bpg) {
        read_exact(fd, backup, sizeof(backup), start + (uint64_t)bpg * 4096);
        assert(inst_get_le16(backup + 56) == 0xEF53 && inst_get_le16(backup + 90) == 1);
    }
    read_exact(fd, gd, sizeof(gd), start + 4096);
    uint32_t fs_free = 0;
    for (uint32_t i = 0; i < (count + bpg - 1) / bpg; i++) {
        fs_free += inst_get_le16(gd + i * 32 + 12);
    }
    assert(fs_free == inst_get_le32(sb + 12));
    read_exact(fd, inodes, sizeof(inodes), start + (uint64_t)inst_get_le32(gd + 8) * 4096);
    assert(inst_get_le16(inodes + 256) == 0040755);
    read_exact(fd, root, sizeof(root), start + (uint64_t)inst_get_le32(inodes + 256 + 40) * 4096);
    assert(root[8] == '.' && memcmp(root + 24 + 8, "home", 4) == 0);
}

int main(int argc, char **argv) {
    assert(argc == 2);
    const uint8_t check[] = "123456789";
    assert(inst_crc32(check, sizeof(check) - 1) == 0xCBF43926U);
    assert(inst_pwrite_all(-1, check, 1, UINT64_MAX) == -1);
    install_layout_t lay;
    assert(inst_compute_layout(UINT64_MAX, 0, &lay) == -1);
    assert(inst_compute_layout(64 * INSTALL_MIB_SECTORS - 1, 0, &lay) == -1);
    assert(inst_compute_layout(64 * INSTALL_MIB_SECTORS, 0, &lay) == 0);
    assert(lay.esp_sectors == 48 * INSTALL_MIB_SECTORS);

    FILE *disk = tmpfile();
    assert(disk);
    const int fd = fileno(disk);
    assert(inst_compute_layout(128 * INSTALL_MIB_SECTORS, 0, &lay) == 0);
    assert(lay.esp_sectors == 64 * INSTALL_MIB_SECTORS);
    assert(lay.ext2_start_lba % 2048 == 0 && lay.ext2_sectors % 8 == 0);
    assert(ftruncate(fd, 128 * MIB) == 0);
    assert(inst_write_gpt(fd, &lay) == 0);
    check_gpt(fd, &lay);
    check_bios(fd, &lay);
    check_fat(fd, &lay);
    check_ext2(fd, &lay);

    assert(inst_compute_layout(3 * 1024 * INSTALL_MIB_SECTORS, 0, &lay) == 0);
    assert(ftruncate(fd, 3 * 1024 * MIB) == 0);
    assert(inst_write_gpt(fd, &lay) == 0);
    check_gpt(fd, &lay);
    check_ext2(fd, &lay);
    assert(inst_invalidate_gpt(fd, &lay) == 0 && inst_verify_gpt(fd, &lay) == -1);
    assert(fclose(disk) == 0);

    assert(inst_compute_layout(5ULL << 30, 0, &lay) == 0);
    assert(lay.backup_hdr_lba > UINT32_MAX && lay.ext2_sectors == INSTALL_EXT2_MAX_SECTORS);
    assert(lay.ext2_start_lba + lay.ext2_sectors < lay.backup_entries_lba);

    /* e2fsck reads the same formatter output as an independent ext2 implementation. */
    int fs = open(argv[1], O_CREAT | O_TRUNC | O_RDWR, 0600);
    assert(fs >= 0);
    lay.ext2_start_lba = 0;
    lay.ext2_sectors = 300 * INSTALL_MIB_SECTORS;
    assert(ftruncate(fs, 300 * MIB) == 0);
    check_ext2(fs, &lay);
    assert(close(fs) == 0);
    puts("v941 GPT/CRC32, FAT32/LFN, ext2 and Limine BIOS PASS");
    return 0;
}
