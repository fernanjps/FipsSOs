#include "installer.h"

#include <string.h>

#define STAGE2_FIELDS 0x1A4U

bool inst_valid_limine_bios(const uint8_t *payload, size_t len) {
    return payload && len >= 1025U && len <= INSTALL_LIMINE_MAX_BYTES &&
           payload[510] == 0x55 && payload[511] == 0xAA;
}

int inst_install_limine_bios_gpt(int disk_fd, const install_layout_t *lay,
                                 const uint8_t *payload, size_t len) {
    uint8_t mbr[512];
    if (!inst_valid_limine_bios(payload, len) ||
        inst_verify_gpt(disk_fd, lay) != 0 ||
        inst_pread_all(disk_fd, mbr, sizeof(mbr), 0) != 0) {
        return -1;
    }

    const uint64_t gap_lba = INSTALL_GPT_ENTRY_LBA + INSTALL_GPT_ENTRY_SECTORS;
    size_t stage2_bytes = len - sizeof(mbr);
    size_t stage2_sectors = (stage2_bytes + 511U) / 512U;
    uint16_t a_bytes = (uint16_t)((stage2_sectors + 1U) / 2U * 512U);
    uint16_t b_bytes = (uint16_t)(stage2_sectors / 2U * 512U);
    if (gap_lba + stage2_sectors > lay->esp_start_lba) return -1;

    /* Limine accepts explicit byte offsets, so neither GPT entry array is modified. */
    uint64_t a_offset = gap_lba * 512ULL;
    uint64_t b_offset = a_offset + a_bytes;
    const uint8_t *stage2 = payload + sizeof(mbr);
    size_t b_payload = stage2_bytes - a_bytes;
    static const uint8_t zero[512] = {0};
    if (inst_pwrite_all(disk_fd, stage2, a_bytes, a_offset) != 0 ||
        inst_pwrite_all(disk_fd, stage2 + a_bytes, b_payload, b_offset) != 0 ||
        inst_pwrite_all(disk_fd, zero, b_bytes - b_payload, b_offset + b_payload) != 0) {
        return -1;
    }

    /* Preserve the PMBR partition record and disk signature. */
    memcpy(mbr, payload, 440);
    inst_put_le16(mbr + STAGE2_FIELDS, a_bytes);
    inst_put_le16(mbr + STAGE2_FIELDS + 2, b_bytes);
    inst_put_le64(mbr + STAGE2_FIELDS + 4, a_offset);
    inst_put_le64(mbr + STAGE2_FIELDS + 12, b_offset);
    return inst_pwrite_all(disk_fd, mbr, sizeof(mbr), 0);
}
