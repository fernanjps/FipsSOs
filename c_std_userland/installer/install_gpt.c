#include "installer.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

uint32_t inst_crc32_init(void) {
    return 0xFFFFFFFFU;
}

uint32_t inst_crc32_update(uint32_t crc, const uint8_t *buf, uint64_t len) {
    for (uint64_t i = 0; i < len; i++) {
        crc ^= (uint32_t)buf[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = (crc & 1U) ? 0xEDB88320U : 0U;
            crc = (crc >> 1) ^ mask;
        }
    }
    return crc;
}

uint32_t inst_crc32_final(uint32_t crc) {
    return ~crc;
}

uint32_t inst_crc32(const uint8_t *buf, uint64_t len) {
    return inst_crc32_final(inst_crc32_update(inst_crc32_init(), buf, len));
}

void inst_put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

void inst_put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

void inst_put_le64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        p[i] = (uint8_t)((v >> (i * 8)) & 0xFFU);
    }
}

uint16_t inst_get_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

uint32_t inst_get_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

uint64_t inst_get_le64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) {
        v |= ((uint64_t)p[i]) << (i * 8);
    }
    return v;
}

int inst_pread_all(int fd, void *buf, uint64_t len, uint64_t offset) {
    if (lseek(fd, (off_t)offset, SEEK_SET) < 0) {
        return -1;
    }
    uint8_t *dst = (uint8_t *)buf;
    uint64_t done = 0;
    while (done < len) {
        size_t chunk = (size_t)((len - done) > 16384U ? 16384U : (len - done));
        ssize_t n = read(fd, dst + done, chunk);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return -1;
        }
        done += (uint64_t)n;
    }
    return 0;
}

int inst_pwrite_all(int fd, const void *buf, uint64_t len, uint64_t offset) {
    if (lseek(fd, (off_t)offset, SEEK_SET) < 0) {
        return -1;
    }
    const uint8_t *src = (const uint8_t *)buf;
    uint64_t done = 0;
    while (done < len) {
        size_t chunk = (size_t)((len - done) > 16384U ? 16384U : (len - done));
        ssize_t n = write(fd, src + done, chunk);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return -1;
        }
        done += (uint64_t)n;
    }
    return 0;
}

int inst_compute_layout(uint64_t total_sectors, install_layout_t *out) {
    if (!out || total_sectors < INSTALL_MIN_SECTORS) {
        return -1;
    }
    uint64_t last_usable = total_sectors - 34ULL;
    if (last_usable <= INSTALL_EXT2_START_LBA + 16384ULL) {
        return -1;
    }
    out->total_sectors = total_sectors;
    out->esp_start_lba = INSTALL_ESP_START_LBA;
    out->esp_sectors = INSTALL_ESP_SECTORS;
    out->ext2_start_lba = INSTALL_EXT2_START_LBA;
    out->ext2_sectors = last_usable - INSTALL_EXT2_START_LBA + 1ULL;
    out->backup_entries_lba = total_sectors - 33ULL;
    out->backup_hdr_lba = total_sectors - 1ULL;
    return 0;
}

static void build_gpt_hdr(uint8_t *hdr, uint64_t my_lba, uint64_t alt_lba,
                          uint64_t first_usable, uint64_t last_usable,
                          const uint8_t *disk_guid, uint64_t entry_lba,
                          uint32_t entries_crc32) {
    memset(hdr, 0, 512);
    memcpy(hdr, "EFI PART", 8);
    inst_put_le32(hdr + 8, 0x00010000U);
    inst_put_le32(hdr + 12, 92U);
    inst_put_le64(hdr + 24, my_lba);
    inst_put_le64(hdr + 32, alt_lba);
    inst_put_le64(hdr + 40, first_usable);
    inst_put_le64(hdr + 48, last_usable);
    memcpy(hdr + 56, disk_guid, 16);
    inst_put_le64(hdr + 72, entry_lba);
    inst_put_le32(hdr + 80, 128U);
    inst_put_le32(hdr + 84, 128U);
    inst_put_le32(hdr + 88, entries_crc32);
    inst_put_le32(hdr + 16, inst_crc32(hdr, 92));
}

static void set_gpt_entry(uint8_t *entries, size_t slot,
                          const uint8_t *type_guid, const uint8_t *part_guid,
                          uint64_t first_lba, uint64_t last_lba,
                          const char *name) {
    uint8_t *e = entries + slot * 128U;
    memset(e, 0, 128);
    memcpy(e, type_guid, 16);
    memcpy(e + 16, part_guid, 16);
    inst_put_le64(e + 32, first_lba);
    inst_put_le64(e + 40, last_lba);
    for (size_t i = 0; name[i] != '\0' && (56U + i * 2U + 1U) < 128U; i++) {
        e[56U + i * 2U] = (uint8_t)name[i];
    }
}

int inst_write_gpt(int disk_fd, const install_layout_t *lay) {
    static const uint8_t kGuidEfiSystem[16] = {
        0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
        0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B
    };
    static const uint8_t kGuidLinuxFs[16] = {
        0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47,
        0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4
    };
    static const uint8_t kDiskGuid[16] = {
        0x46, 0x49, 0x50, 0x53, 0x39, 0x34, 0x44, 0x4B,
        0x80, 0x94, 0x47, 0x50, 0x54, 0x44, 0x53, 0x4B
    };
    static const uint8_t kPart1Guid[16] = {
        0x46, 0x49, 0x50, 0x53, 0x45, 0x53, 0x50, 0x01,
        0x80, 0x94, 0x46, 0x41, 0x54, 0x33, 0x32, 0x01
    };
    static const uint8_t kPart2Guid[16] = {
        0x46, 0x49, 0x50, 0x53, 0x52, 0x4F, 0x4F, 0x02,
        0x80, 0x94, 0x45, 0x58, 0x54, 0x32, 0x46, 0x02
    };

    uint8_t pmbr[512];
    memset(pmbr, 0, sizeof(pmbr));
    uint64_t pmbr_len64 = lay->total_sectors - 1ULL;
    uint32_t pmbr_len = (pmbr_len64 > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (uint32_t)pmbr_len64;
    pmbr[446 + 1] = 0x00;
    pmbr[446 + 2] = 0x02;
    pmbr[446 + 3] = 0x00;
    pmbr[446 + 4] = 0xEE;
    pmbr[446 + 5] = 0xFF;
    pmbr[446 + 6] = 0xFF;
    pmbr[446 + 7] = 0xFF;
    inst_put_le32(pmbr + 446 + 8, 1U);
    inst_put_le32(pmbr + 446 + 12, pmbr_len);
    pmbr[510] = 0x55;
    pmbr[511] = 0xAA;

    uint8_t entries[128U * 128U];
    memset(entries, 0, sizeof(entries));
    set_gpt_entry(entries, 0, kGuidEfiSystem, kPart1Guid,
                  lay->esp_start_lba, lay->esp_start_lba + lay->esp_sectors - 1ULL,
                  "FIPSOS_ESP");
    set_gpt_entry(entries, 1, kGuidLinuxFs, kPart2Guid,
                  lay->ext2_start_lba, lay->ext2_start_lba + lay->ext2_sectors - 1ULL,
                  "FIPSOS_ROOT");

    uint32_t entries_crc = inst_crc32(entries, sizeof(entries));
    uint64_t first_usable = 34ULL;
    uint64_t last_usable = lay->total_sectors - 34ULL;

    uint8_t primary_hdr[512];
    uint8_t backup_hdr[512];
    build_gpt_hdr(primary_hdr, 1ULL, lay->backup_hdr_lba, first_usable, last_usable,
                  kDiskGuid, 2ULL, entries_crc);
    build_gpt_hdr(backup_hdr, lay->backup_hdr_lba, 1ULL, first_usable, last_usable,
                  kDiskGuid, lay->backup_entries_lba, entries_crc);

    if (inst_pwrite_all(disk_fd, pmbr, 512, 0ULL) != 0) return -1;
    if (inst_pwrite_all(disk_fd, primary_hdr, 512, 512ULL) != 0) return -1;
    if (inst_pwrite_all(disk_fd, entries, sizeof(entries), 2ULL * 512ULL) != 0) return -1;
    if (inst_pwrite_all(disk_fd, entries, sizeof(entries), lay->backup_entries_lba * 512ULL) != 0) return -1;
    if (inst_pwrite_all(disk_fd, backup_hdr, 512, lay->backup_hdr_lba * 512ULL) != 0) return -1;
    return 0;
}
