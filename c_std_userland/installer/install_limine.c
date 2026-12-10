#include "installer.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

static int verify_gpt_header_bytes(const uint8_t hdr[512]) {
    if (memcmp(hdr, "EFI PART", 8) != 0) return -1;
    uint32_t hdr_size = inst_get_le32(hdr + 12);
    if (hdr_size < 92U || hdr_size > 512U) return -1;
    uint8_t copy[512];
    memcpy(copy, hdr, 512);
    uint32_t expected = inst_get_le32(copy + 16);
    memset(copy + 16, 0, 4);
    return inst_crc32(copy, hdr_size) == expected ? 0 : -1;
}

int inst_install_limine_bios_gpt(int disk_fd, const install_layout_t *lay) {
    int hdd_fd = open(PATH_SHARE_LIMINE_HDD, O_RDONLY);
    if (hdd_fd < 0) {
        fprintf(stderr, "[fips_install] No se pudo abrir %s\n", PATH_SHARE_LIMINE_HDD);
        return -1;
    }

    uint8_t *hdd = (uint8_t *)malloc(65536U);
    if (!hdd) {
        close(hdd_fd);
        return -1;
    }
    size_t hdd_len = 0;
    while (hdd_len < 65536U) {
        ssize_t n = read(hdd_fd, hdd + hdd_len, 65536U - hdd_len);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { free(hdd); close(hdd_fd); return -1; }
        if (n == 0) break;
        hdd_len += (size_t)n;
    }
    close(hdd_fd);

    if (hdd_len <= 512U || hdd[510] != 0x55 || hdd[511] != 0xAA) {
        fprintf(stderr, "[fips_install] Payload Limine BIOS HDD invalido (%zu B)\n", hdd_len);
        free(hdd);
        return -1;
    }

    uint8_t mbr[512];
    uint8_t pri_hdr[512];
    uint8_t sec_hdr[512];
    if (inst_pread_all(disk_fd, mbr, 512, 0ULL) != 0 ||
        inst_pread_all(disk_fd, pri_hdr, 512, 512ULL) != 0 ||
        inst_pread_all(disk_fd, sec_hdr, 512, lay->backup_hdr_lba * 512ULL) != 0) {
        free(hdd);
        return -1;
    }
    if (verify_gpt_header_bytes(pri_hdr) != 0 || verify_gpt_header_bytes(sec_hdr) != 0) {
        fprintf(stderr, "[fips_install] Cabecera GPT invalida antes de instalar Limine BIOS\n");
        free(hdd);
        return -1;
    }

    uint64_t entry_lba = inst_get_le64(pri_hdr + 72);
    uint64_t sec_entry_lba = inst_get_le64(sec_hdr + 72);
    uint32_t entry_size = inst_get_le32(pri_hdr + 84);
    uint32_t entry_count = inst_get_le32(pri_hdr + 80);
    if (entry_size != 128U || entry_count != 128U) {
        free(hdd);
        return -1;
    }

    uint8_t entries[128U * 128U];
    if (inst_pread_all(disk_fd, entries, sizeof(entries), entry_lba * 512ULL) != 0) {
        free(hdd);
        return -1;
    }
    int max_used = -1;
    for (int i = 0; i < (int)entry_count; i++) {
        bool non_zero = false;
        for (int b = 0; b < 16; b++) {
            if (entries[i * 128 + 16 + b] != 0) { non_zero = true; break; }
        }
        if (non_zero) max_used = i;
    }

    size_t stage2_size = hdd_len - 512U;
    size_t stage2_sects = (stage2_size + 511U) / 512U;
    uint16_t stage2_size_a = (uint16_t)((stage2_sects / 2U) * 512U + ((stage2_sects % 2U) ? 512U : 0U));
    uint16_t stage2_size_b = (uint16_t)((stage2_sects / 2U) * 512U);

    uint64_t stage2_loc_a = ((entry_lba + 32ULL) * 512ULL - stage2_size_a) & ~511ULL;
    uint64_t stage2_loc_b = ((sec_entry_lba + 32ULL) * 512ULL - stage2_size_b) & ~511ULL;

    uint32_t new_entry_count = (uint32_t)(((stage2_loc_a / 512ULL) - entry_lba) * 4ULL);
    if ((int)new_entry_count <= max_used) {
        fprintf(stderr, "[fips_install] Sin espacio para Limine stage2 en tabla GPT\n");
        free(hdd);
        return -1;
    }

    uint32_t new_crc = inst_crc32(entries, (uint64_t)new_entry_count * 128ULL);
    inst_put_le32(pri_hdr + 80, new_entry_count);
    inst_put_le32(pri_hdr + 88, new_crc);
    inst_put_le32(pri_hdr + 16, 0U);
    inst_put_le32(pri_hdr + 16, inst_crc32(pri_hdr, 92));

    inst_put_le32(sec_hdr + 80, new_entry_count);
    inst_put_le32(sec_hdr + 88, new_crc);
    inst_put_le32(sec_hdr + 16, 0U);
    inst_put_le32(sec_hdr + 16, inst_crc32(sec_hdr, 92));

    if (inst_pwrite_all(disk_fd, pri_hdr, 512, 512ULL) != 0 ||
        inst_pwrite_all(disk_fd, sec_hdr, 512, lay->backup_hdr_lba * 512ULL) != 0) {
        free(hdd);
        return -1;
    }

    uint8_t timestamp[6];
    uint8_t orig_ptab[70];
    memcpy(timestamp, mbr + 218, 6);
    memcpy(orig_ptab, mbr + 440, 70);

    memcpy(mbr, hdd, 512);
    inst_put_le16(mbr + 0x1a4 + 0, stage2_size_a);
    inst_put_le16(mbr + 0x1a4 + 2, stage2_size_b);
    inst_put_le64(mbr + 0x1a4 + 4, stage2_loc_a);
    inst_put_le64(mbr + 0x1a4 + 12, stage2_loc_b);
    memcpy(mbr + 218, timestamp, 6);
    memcpy(mbr + 440, orig_ptab, 70);

    if (inst_pwrite_all(disk_fd, mbr, 512, 0ULL) != 0 ||
        inst_pwrite_all(disk_fd, hdd + 512U, stage2_size_a, stage2_loc_a) != 0 ||
        inst_pwrite_all(disk_fd, hdd + 512U + stage2_size_a, stage2_size - stage2_size_a, stage2_loc_b) != 0) {
        free(hdd);
        return -1;
    }

    free(hdd);
    return 0;
}

static int verify_esp_chain_crc(int disk_fd, const install_layout_t *lay,
                                const esp_summary_t *sum, const esp_file_verify_t *fv,
                                const char *label) {
    uint64_t part_base = lay->esp_start_lba * 512ULL;
    uint64_t fat_base = part_base + 32ULL * 512ULL;
    uint64_t data_base = part_base + (uint64_t)sum->cluster_begin_rel * 512ULL;
    uint32_t clus_bytes = (uint32_t)sum->spc * 512U;

    uint32_t *fat = (uint32_t *)malloc((size_t)sum->fat_sz32 * 512U);
    uint8_t *buf = (uint8_t *)malloc(16384U);
    if (!fat || !buf) {
        free(fat); free(buf);
        return -1;
    }
    if (inst_pread_all(disk_fd, fat, (uint64_t)sum->fat_sz32 * 512ULL, fat_base) != 0) {
        free(fat); free(buf);
        return -1;
    }

    uint32_t crc = inst_crc32_init();
    uint32_t remaining = fv->size_bytes;
    uint32_t cur = fv->first_cluster;
    uint32_t max_steps = sum->fat_sz32 * 128U;

    while (remaining > 0U && cur >= 2U && cur < 0x0FFFFFF8U && max_steps-- > 0U) {
        uint32_t run_start = cur;
        uint32_t run_bytes = 0;
        while (run_bytes + clus_bytes <= 16384U && remaining > run_bytes) {
            uint32_t nxt = fat[cur] & 0x0FFFFFFFU;
            run_bytes += clus_bytes;
            if (nxt != cur + 1U || remaining <= run_bytes) {
                cur = nxt;
                break;
            }
            cur = nxt;
        }
        uint32_t take = remaining < run_bytes ? remaining : run_bytes;
        uint64_t off = data_base + (uint64_t)(run_start - 2U) * (uint64_t)clus_bytes;
        if (inst_pread_all(disk_fd, buf, take, off) != 0) {
            free(fat); free(buf);
            return -1;
        }
        crc = inst_crc32_update(crc, buf, take);
        remaining -= take;
    }

    free(fat);
    free(buf);
    uint32_t got_crc = inst_crc32_final(crc);
    if (remaining != 0U || got_crc != fv->crc32) {
        fprintf(stderr, "[fips_install] Error checksum %s (rem=%u crc=0x%08x vs 0x%08x)\n",
                label, remaining, got_crc, fv->crc32);
        return -1;
    }
    return 0;
}

int inst_verify_esp_artifacts(int disk_fd, const install_layout_t *lay,
                              const esp_summary_t *summary) {
    uint8_t mbr[512], pri[512], sec[512];
    if (inst_pread_all(disk_fd, mbr, 512, 0ULL) != 0 ||
        inst_pread_all(disk_fd, pri, 512, 512ULL) != 0 ||
        inst_pread_all(disk_fd, sec, 512, lay->backup_hdr_lba * 512ULL) != 0) {
        return -1;
    }
    if (mbr[510] != 0x55 || mbr[511] != 0xAA || mbr[446 + 4] != 0xEE) {
        fprintf(stderr, "[fips_install] Protective MBR invalido tras Limine\n");
        return -1;
    }
    if (verify_gpt_header_bytes(pri) != 0 || verify_gpt_header_bytes(sec) != 0) {
        fprintf(stderr, "[fips_install] Cabecera GPT invalida tras Limine\n");
        return -1;
    }
    if (verify_esp_chain_crc(disk_fd, lay, summary, &summary->kernel, "fipsos.elf") != 0) return -1;
    if (verify_esp_chain_crc(disk_fd, lay, summary, &summary->initramfs, "initramfs.tar") != 0) return -1;

    if (ioctl(disk_fd, FIPS_BLKFLSBUF, 0) != 0) return -1;
    if (fsync(disk_fd) != 0) return -1;
    if (ioctl(disk_fd, FIPS_BLKRRPART, 0) != 0) return -1;
    sync();
    return 0;
}
