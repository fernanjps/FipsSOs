#include "installer.h"

#include <errno.h>
#include <limits.h>
#include <string.h>
#include <sys/random.h>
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
    if (offset > INT64_MAX || len > (uint64_t)INT64_MAX - offset ||
        lseek(fd, (off_t)offset, SEEK_SET) < 0) {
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
    if (offset > INT64_MAX || len > (uint64_t)INT64_MAX - offset ||
        lseek(fd, (off_t)offset, SEEK_SET) < 0) {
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

bool inst_supported_disk(const char *path) {
    return strcmp(path, "/dev/sda") == 0 || strcmp(path, "/dev/sata0") == 0 ||
           strcmp(path, "/dev/nvme0n1") == 0;
}

int inst_compute_layout(uint64_t total_sectors, uint64_t min_esp_sectors, install_layout_t *out) {
    if (!out || total_sectors < INSTALL_MIN_SECTORS ||
        total_sectors > (uint64_t)INT64_MAX / INSTALL_SECTOR_SIZE ||
        min_esp_sectors > UINT32_MAX) {
        return -1;
    }
    uint64_t preferred_mib = total_sectors >= 128ULL * INSTALL_MIB_SECTORS
                             ? INSTALL_ESP_LARGE_MIB : INSTALL_ESP_SMALL_MIB;
    uint64_t esp_sectors = preferred_mib * INSTALL_MIB_SECTORS;
    if (min_esp_sectors > esp_sectors) {
        esp_sectors = (min_esp_sectors + INSTALL_MIB_SECTORS - 1) &
                      ~(INSTALL_MIB_SECTORS - 1);
    }
    uint64_t ext2_start = INSTALL_ESP_START_LBA + esp_sectors;
    uint64_t backup_entries = total_sectors - INSTALL_GPT_ENTRY_SECTORS - 1U;
    if (esp_sectors > UINT32_MAX || ext2_start + INSTALL_EXT2_MIN_SECTORS > backup_entries) {
        return -1;
    }
    uint64_t ext2_sectors = (backup_entries - ext2_start) & ~7ULL;
    if (ext2_sectors > INSTALL_EXT2_MAX_SECTORS) ext2_sectors = INSTALL_EXT2_MAX_SECTORS;
    *out = (install_layout_t){
        .total_sectors = total_sectors,
        .esp_start_lba = INSTALL_ESP_START_LBA,
        .esp_sectors = esp_sectors,
        .ext2_start_lba = ext2_start,
        .ext2_sectors = ext2_sectors,
        .backup_entries_lba = backup_entries,
        .backup_hdr_lba = total_sectors - 1U,
    };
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
    uint8_t guids[3][16];
    ssize_t n;
    do {
        n = getrandom(guids, sizeof(guids), 0);
    } while (n < 0 && errno == EINTR);
    if (n != (ssize_t)sizeof(guids)) return -1;
    for (size_t i = 0; i < sizeof(guids) / sizeof(guids[0]); i++) {
        guids[i][7] = (guids[i][7] & 0x0FU) | 0x40U;
        guids[i][8] = (guids[i][8] & 0x3FU) | 0x80U;
    }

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
    set_gpt_entry(entries, 0, kGuidEfiSystem, guids[1],
                  lay->esp_start_lba, lay->esp_start_lba + lay->esp_sectors - 1ULL,
                  "FIPSOS_ESP");
    set_gpt_entry(entries, 1, kGuidLinuxFs, guids[2],
                  lay->ext2_start_lba, lay->ext2_start_lba + lay->ext2_sectors - 1ULL,
                  "FIPSOS_ROOT");

    uint32_t entries_crc = inst_crc32(entries, sizeof(entries));
    /* The gap after the primary entries holds Limine BIOS stage 2. */
    uint64_t first_usable = lay->esp_start_lba;
    uint64_t last_usable = lay->total_sectors - 34ULL;

    uint8_t primary_hdr[512];
    uint8_t backup_hdr[512];
    build_gpt_hdr(primary_hdr, 1ULL, lay->backup_hdr_lba, first_usable, last_usable,
                  guids[0], 2ULL, entries_crc);
    build_gpt_hdr(backup_hdr, lay->backup_hdr_lba, 1ULL, first_usable, last_usable,
                  guids[0], lay->backup_entries_lba, entries_crc);

    if (inst_pwrite_all(disk_fd, entries, sizeof(entries), INSTALL_GPT_ENTRY_LBA * 512ULL) != 0 ||
        inst_pwrite_all(disk_fd, entries, sizeof(entries), lay->backup_entries_lba * 512ULL) != 0 ||
        inst_pwrite_all(disk_fd, backup_hdr, 512, lay->backup_hdr_lba * 512ULL) != 0 ||
        inst_pwrite_all(disk_fd, primary_hdr, 512, 512ULL) != 0) {
        return -1;
    }
    return inst_pwrite_all(disk_fd, pmbr, sizeof(pmbr), 0);
}

static int verify_gpt_copy(int fd, const install_layout_t *lay, uint64_t header_lba,
                           uint64_t other_lba, uint64_t entries_lba) {
    uint8_t hdr[512], entries[128U * 128U];
    if (inst_pread_all(fd, hdr, sizeof(hdr), header_lba * 512ULL) != 0 ||
        memcmp(hdr, "EFI PART", 8) != 0 ||
        inst_get_le32(hdr + 12) != 92U ||
        inst_get_le64(hdr + 24) != header_lba || inst_get_le64(hdr + 32) != other_lba ||
        inst_get_le64(hdr + 40) != lay->esp_start_lba ||
        inst_get_le64(hdr + 48) != lay->backup_entries_lba - 1U ||
        inst_get_le64(hdr + 72) != entries_lba ||
        inst_get_le32(hdr + 80) != 128U || inst_get_le32(hdr + 84) != 128U) {
        return -1;
    }
    uint32_t expected = inst_get_le32(hdr + 16);
    inst_put_le32(hdr + 16, 0);
    if (inst_crc32(hdr, 92) != expected ||
        inst_pread_all(fd, entries, sizeof(entries), entries_lba * 512ULL) != 0 ||
        inst_crc32(entries, sizeof(entries)) != inst_get_le32(hdr + 88) ||
        inst_get_le64(entries + 32) != lay->esp_start_lba ||
        inst_get_le64(entries + 40) != lay->ext2_start_lba - 1U ||
        inst_get_le64(entries + 128U + 32U) != lay->ext2_start_lba ||
        inst_get_le64(entries + 128U + 40U) != lay->ext2_start_lba + lay->ext2_sectors - 1U) {
        return -1;
    }
    return 0;
}

int inst_verify_gpt(int disk_fd, const install_layout_t *lay) {
    uint8_t mbr[512];
    if (inst_pread_all(disk_fd, mbr, sizeof(mbr), 0) != 0 ||
        mbr[510] != 0x55 || mbr[511] != 0xAA || mbr[450] != 0xEE ||
        verify_gpt_copy(disk_fd, lay, 1, lay->backup_hdr_lba, INSTALL_GPT_ENTRY_LBA) != 0) {
        return -1;
    }
    return verify_gpt_copy(disk_fd, lay, lay->backup_hdr_lba, 1, lay->backup_entries_lba);
}

int inst_invalidate_gpt(int disk_fd, const install_layout_t *lay) {
    uint8_t zero[512] = {0};
    int mbr = inst_pwrite_all(disk_fd, zero, sizeof(zero), 0);
    int primary = inst_pwrite_all(disk_fd, zero, sizeof(zero), 512);
    int backup = inst_pwrite_all(disk_fd, zero, sizeof(zero), lay->backup_hdr_lba * 512ULL);
    return (mbr == 0 && primary == 0 && backup == 0) ? 0 : -1;
}
