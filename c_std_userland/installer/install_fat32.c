#include "installer.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define FAT_EOF         0x0FFFFFFFU
#define FAT_SECTORS_RES 32U
#define FAT_NUM_FATS    2U
#define FAT_MIN_CLUSTERS 65525U
#define FAT_MAX_CLUSTERS 0x0FFFFFEFU
#define ESP_DIRECTORIES 5U /* Root, EFI, EFI/BOOT, boot and boot/limine each fit in one cluster. */
#define ESP_FREE_SECTORS (2U * INSTALL_MIB_SECTORS)
#define IO_CHUNK_BYTES  16384U

typedef struct {
    int      disk_fd;
    uint64_t part_start_byte;
    uint32_t part_sectors;
    uint32_t fat_sz32;
    uint32_t cluster_begin_rel;
    uint32_t total_clusters;
    uint32_t next_cluster;
    uint32_t *fat;
} fat_ctx_t;

typedef struct {
    uint8_t  buf[512];
    uint32_t count;
    uint32_t first_cluster;
} fat_dir_t;

static uint64_t fat_sectors_for(uint64_t clusters) {
    return (clusters + 2U + 127U) / 128U;
}

uint64_t inst_esp_min_sectors(const esp_source_t sources[ESP_SOURCE_COUNT]) {
    uint64_t clusters = ESP_DIRECTORIES + 1U + ESP_FREE_SECTORS; /* Plus the installation marker. */
    for (size_t i = 0; i < ESP_SOURCE_COUNT; i++) {
        if (sources[i].size == 0) return 0;
        clusters += ((uint64_t)sources[i].size + 511U) / 512U;
    }
    if (clusters < FAT_MIN_CLUSTERS) clusters = FAT_MIN_CLUSTERS;
    return FAT_SECTORS_RES + FAT_NUM_FATS * fat_sectors_for(clusters) + clusters;
}

static uint64_t cluster_byte_off(const fat_ctx_t *ctx, uint32_t clus) {
    uint64_t rel_lba = (uint64_t)ctx->cluster_begin_rel +
                       (uint64_t)(clus - 2U);
    return ctx->part_start_byte + rel_lba * 512ULL;
}

static uint32_t alloc_cluster(fat_ctx_t *ctx) {
    if (ctx->next_cluster - 2U >= ctx->total_clusters) {
        return 0;
    }
    uint32_t c = ctx->next_cluster++;
    ctx->fat[c] = FAT_EOF;
    return c;
}

static uint8_t lfn_checksum(const uint8_t sfn[11]) {
    uint8_t sum = 0;
    for (int i = 0; i < 11; i++) {
        sum = (uint8_t)(((sum & 1U) ? 0x80U : 0U) + (sum >> 1) + sfn[i]);
    }
    return sum;
}

static bool is_pure_83_upper(const char *name) {
    int base = 0;
    int ext = 0;
    bool in_ext = false;
    for (int i = 0; name[i] != '\0'; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c == '.') {
            if (in_ext || i == 0) return false;
            in_ext = true;
            continue;
        }
        if (c >= 'a' && c <= 'z') return false;
        if (!(isupper(c) || isdigit(c) || c == '_' || c == '-' || c == '~')) return false;
        if (in_ext) ext++;
        else base++;
    }
    return base >= 1 && base <= 8 && ext <= 3;
}

static void make_sfn(const char *name, uint8_t sfn[11], bool need_lfn) {
    memset(sfn, ' ', 11);
    const char *dot = strrchr(name, '.');
    size_t base_len = dot ? (size_t)(dot - name) : strlen(name);
    char base[16];
    char ext[8];
    size_t bi = 0;
    size_t ei = 0;
    for (size_t i = 0; i < base_len && bi < 8; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c == ' ' || c == '.') continue;
        base[bi++] = (char)toupper(c);
    }
    if (dot && dot[1] != '\0') {
        for (size_t i = 1; dot[i] != '\0' && ei < 3; i++) {
            unsigned char c = (unsigned char)dot[i];
            if (c == ' ') continue;
            ext[ei++] = (char)toupper(c);
        }
    }
    if (need_lfn && base_len > 8) {
        size_t keep = bi > 6 ? 6 : bi;
        memcpy(sfn, base, keep);
        sfn[keep] = '~';
        sfn[keep + 1] = '1';
    } else {
        memcpy(sfn, base, bi);
    }
    memcpy(sfn + 8, ext, ei);
}

static void dir_append_raw(fat_dir_t *d, const uint8_t ent[32]) {
    memcpy(d->buf + (size_t)d->count++ * 32U, ent, 32);
}

static int dir_append_entry(fat_dir_t *d, const char *name, uint8_t attr,
                             uint32_t clus, uint32_t size) {
    bool need_lfn = !is_pure_83_upper(name);
    uint8_t sfn[11];
    make_sfn(name, sfn, need_lfn);

    size_t nlen = strlen(name);
    size_t num_lfn = need_lfn ? (nlen + 12U) / 13U : 0;
    if (d->count + num_lfn + 1U > sizeof(d->buf) / 32U) return -1;
    for (uint32_t i = 0; i < d->count; i++) {
        const uint8_t *entry = d->buf + i * 32U;
        if (entry[11] != 0x0F && memcmp(entry, sfn, 11) == 0) return -1;
    }
    if (need_lfn) {
        uint8_t csum = lfn_checksum(sfn);
        for (size_t seq = num_lfn; seq >= 1; seq--) {
            uint8_t ent[32];
            memset(ent, 0xFF, sizeof(ent));
            ent[0] = (uint8_t)(seq | (seq == num_lfn ? 0x40U : 0U));
            ent[11] = 0x0F;
            ent[12] = 0x00;
            ent[13] = csum;
            ent[26] = 0x00;
            ent[27] = 0x00;
            static const uint8_t off[13] = {1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30};
            size_t base_ch = (seq - 1U) * 13U;
            for (size_t k = 0; k < 13U; k++) {
                size_t idx = base_ch + k;
                if (idx < nlen) {
                    ent[off[k]] = (uint8_t)name[idx];
                    ent[off[k] + 1U] = 0x00;
                } else if (idx == nlen) {
                    ent[off[k]] = 0x00;
                    ent[off[k] + 1U] = 0x00;
                }
            }
            dir_append_raw(d, ent);
        }
    }

    uint8_t ent[32];
    memset(ent, 0, sizeof(ent));
    memcpy(ent, sfn, 11);
    ent[11] = attr;
    inst_put_le16(ent + 20, (uint16_t)(clus >> 16));
    inst_put_le16(ent + 26, (uint16_t)(clus & 0xFFFFU));
    inst_put_le32(ent + 28, size);
    dir_append_raw(d, ent);
    return 0;
}

static void dir_init(fat_ctx_t *ctx, fat_dir_t *d, uint32_t parent_clus) {
    memset(d, 0, sizeof(*d));
    d->first_cluster = alloc_cluster(ctx);
    if (parent_clus != 0) {
        uint8_t dot[32];
        uint8_t dotdot[32];
        memset(dot, 0, sizeof(dot));
        memset(dotdot, 0, sizeof(dotdot));
        memset(dot, ' ', 11);
        dot[0] = '.';
        dot[11] = 0x10;
        inst_put_le16(dot + 20, (uint16_t)(d->first_cluster >> 16));
        inst_put_le16(dot + 26, (uint16_t)(d->first_cluster & 0xFFFFU));

        memset(dotdot, ' ', 11);
        dotdot[0] = '.';
        dotdot[1] = '.';
        dotdot[11] = 0x10;
        uint32_t p = (parent_clus == 2U) ? 0U : parent_clus;
        inst_put_le16(dotdot + 20, (uint16_t)(p >> 16));
        inst_put_le16(dotdot + 26, (uint16_t)(p & 0xFFFFU));

        dir_append_raw(d, dot);
        dir_append_raw(d, dotdot);
    }
}

static int dir_flush(fat_ctx_t *ctx, const fat_dir_t *d) {
    return inst_pwrite_all(ctx->disk_fd, d->buf, sizeof(d->buf),
                           cluster_byte_off(ctx, d->first_cluster));
}

static int write_stream_file(fat_ctx_t *ctx, esp_source_t src,
                             const uint8_t *mem_buf, esp_file_verify_t *out) {
    uint8_t *chunk = malloc(IO_CHUNK_BYTES);
    if (!chunk) return -1;

    uint32_t first_clus = ctx->next_cluster;
    uint32_t crc = inst_crc32_init();
    uint32_t off = 0;
    int rc = 0;
    while (off < src.size) {
        uint32_t take = src.size - off;
        if (take > IO_CHUNK_BYTES) take = IO_CHUNK_BYTES;
        if (mem_buf) {
            memcpy(chunk, mem_buf + off, take);
        } else if (inst_pread_all(src.fd, chunk, take, off) != 0) {
            rc = -1;
            break;
        }
        crc = inst_crc32_update(crc, chunk, take);

        uint32_t sectors = (take + 511U) / 512U;
        uint32_t run_start = ctx->next_cluster;
        if (sectors > ctx->total_clusters - (run_start - 2U)) {
            rc = -1;
            break;
        }
        for (uint32_t i = 0; i < sectors; i++) {
            uint32_t c = alloc_cluster(ctx);
            if (c != first_clus) ctx->fat[c - 1U] = c;
        }
        uint32_t padded = sectors * 512U;
        memset(chunk + take, 0, padded - take);
        if (inst_pwrite_all(ctx->disk_fd, chunk, padded, cluster_byte_off(ctx, run_start)) != 0) {
            rc = -1;
            break;
        }
        off += take;
    }
    free(chunk);
    if (rc != 0) return -1;
    *out = (esp_file_verify_t){ first_clus, src.size, inst_crc32_final(crc) };
    return 0;
}

static int populate_file(fat_ctx_t *ctx, fat_dir_t *dir, const char *name,
                         esp_source_t src, esp_file_verify_t *verify) {
    if (write_stream_file(ctx, src, NULL, verify) != 0) return -1;
    return dir_append_entry(dir, name, 0x20, verify->first_cluster, verify->size_bytes);
}

static int write_bpb_fsinfo_fats(fat_ctx_t *ctx, uint64_t start_lba) {
    uint8_t vbr[512];
    memset(vbr, 0, sizeof(vbr));
    vbr[0] = 0xEB; vbr[1] = 0x58; vbr[2] = 0x90;
    memcpy(vbr + 3, "FIPSO941", 8);
    inst_put_le16(vbr + 11, 512U);
    vbr[13] = 1;
    inst_put_le16(vbr + 14, FAT_SECTORS_RES);
    vbr[16] = FAT_NUM_FATS;
    vbr[21] = 0xF8;
    inst_put_le16(vbr + 24, 63U);
    inst_put_le16(vbr + 26, 255U);
    inst_put_le32(vbr + 28, (uint32_t)start_lba);
    inst_put_le32(vbr + 32, ctx->part_sectors);
    inst_put_le32(vbr + 36, ctx->fat_sz32);
    inst_put_le32(vbr + 44, 2U);
    inst_put_le16(vbr + 48, 1U);
    inst_put_le16(vbr + 50, 6U);
    vbr[64] = 0x80;
    vbr[66] = 0x29;
    inst_put_le32(vbr + 67, 0x20260941U);
    memcpy(vbr + 71, "FIPSOS_ESP ", 11);
    memcpy(vbr + 82, "FAT32   ", 8);
    vbr[510] = 0x55;
    vbr[511] = 0xAA;

    uint32_t used_clus = ctx->next_cluster - 2U;
    uint32_t free_clus = (ctx->total_clusters > used_clus) ? (ctx->total_clusters - used_clus) : 0U;
    uint8_t fsinfo[512];
    memset(fsinfo, 0, sizeof(fsinfo));
    inst_put_le32(fsinfo + 0, 0x41615252U);
    inst_put_le32(fsinfo + 484, 0x61417272U);
    inst_put_le32(fsinfo + 488, free_clus);
    inst_put_le32(fsinfo + 492, ctx->next_cluster);
    fsinfo[510] = 0x55;
    fsinfo[511] = 0xAA;

    uint8_t zeros[512];
    memset(zeros, 0, sizeof(zeros));
    for (uint32_t s = 0; s < FAT_SECTORS_RES; s++) {
        const void *sec = zeros;
        if (s == 0U || s == 6U) sec = vbr;
        else if (s == 1U || s == 7U) sec = fsinfo;
        if (inst_pwrite_all(ctx->disk_fd, sec, 512, ctx->part_start_byte + (uint64_t)s * 512ULL) != 0) {
            return -1;
        }
    }

    uint64_t fat_bytes = (uint64_t)ctx->fat_sz32 * 512ULL;
    for (uint32_t f = 0; f < FAT_NUM_FATS; f++) {
        uint64_t fat_off = ctx->part_start_byte +
                           ((uint64_t)FAT_SECTORS_RES + (uint64_t)f * (uint64_t)ctx->fat_sz32) * 512ULL;
        if (inst_pwrite_all(ctx->disk_fd, ctx->fat, fat_bytes, fat_off) != 0) {
            return -1;
        }
    }
    return 0;
}

int inst_format_and_populate_esp(int disk_fd, const install_layout_t *lay,
                                 const esp_source_t sources[ESP_SOURCE_COUNT],
                                 const char *target_dev, esp_summary_t *summary) {
    uint64_t min_sectors = inst_esp_min_sectors(sources);
    if (!lay || !summary || !min_sectors || lay->esp_sectors < min_sectors ||
        lay->esp_sectors > FAT_MAX_CLUSTERS) return -1;

    char marker[256];
    int mlen = snprintf(marker, sizeof(marker),
                        "version=10.13.0-FipSOs\ntarget=%s\nmode=installed\nboot_target=shell\n",
                        target_dev);
    if (mlen < 0 || (size_t)mlen >= sizeof(marker)) return -1;

    fat_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.disk_fd = disk_fd;
    ctx.part_start_byte = lay->esp_start_lba * 512ULL;
    ctx.part_sectors = (uint32_t)lay->esp_sectors;
    /* Smallest FAT that can address the data area after both copies of the FAT. */
    ctx.fat_sz32 = (uint32_t)(((uint64_t)ctx.part_sectors - FAT_SECTORS_RES + 2U + 129U) / 130U);
    ctx.cluster_begin_rel = FAT_SECTORS_RES + FAT_NUM_FATS * ctx.fat_sz32;
    ctx.total_clusters = ctx.part_sectors - ctx.cluster_begin_rel;
    ctx.next_cluster = 2U;
    ctx.fat = calloc((size_t)ctx.fat_sz32 * 128U, sizeof(uint32_t));
    if (!ctx.fat) return -1;

    ctx.fat[0] = 0x0FFFFFF8U;
    ctx.fat[1] = 0x0FFFFFFFU;

    fat_dir_t root_dir, efi_dir, efi_boot_dir, boot_dir, limine_dir;
    dir_init(&ctx, &root_dir, 0);
    uint8_t vol_ent[32];
    memset(vol_ent, 0, sizeof(vol_ent));
    memcpy(vol_ent, "FIPSOS_ESP ", 11);
    vol_ent[11] = 0x08;
    dir_append_raw(&root_dir, vol_ent);

    dir_init(&ctx, &efi_dir, root_dir.first_cluster);
    dir_init(&ctx, &efi_boot_dir, efi_dir.first_cluster);
    dir_init(&ctx, &boot_dir, root_dir.first_cluster);
    dir_init(&ctx, &limine_dir, boot_dir.first_cluster);

    esp_file_verify_t tmp_v;
    int rc = -1;
    if (dir_append_entry(&root_dir, "EFI", 0x10, efi_dir.first_cluster, 0) == 0 &&
        dir_append_entry(&efi_dir, "BOOT", 0x10, efi_boot_dir.first_cluster, 0) == 0 &&
        dir_append_entry(&root_dir, "boot", 0x10, boot_dir.first_cluster, 0) == 0 &&
        dir_append_entry(&boot_dir, "limine", 0x10, limine_dir.first_cluster, 0) == 0 &&
        populate_file(&ctx, &efi_boot_dir, "BOOTX64.EFI", sources[ESP_EFI], &tmp_v) == 0 &&
        populate_file(&ctx, &limine_dir, "limine.conf", sources[ESP_CONF], &tmp_v) == 0 &&
        populate_file(&ctx, &limine_dir, "limine-bios.sys", sources[ESP_BIOS_SYS], &tmp_v) == 0 &&
        populate_file(&ctx, &boot_dir, "fipsos.elf", sources[ESP_KERNEL], &summary->kernel) == 0 &&
        populate_file(&ctx, &boot_dir, "initramfs.tar", sources[ESP_INITRAMFS], &summary->initramfs) == 0 &&
        write_stream_file(&ctx, (esp_source_t){-1, (uint32_t)mlen},
                          (const uint8_t *)marker, &tmp_v) == 0) {
        rc = dir_append_entry(&root_dir, "fipsos_installed.cfg", 0x20, tmp_v.first_cluster, tmp_v.size_bytes);
    }

    if (rc == 0) rc = dir_flush(&ctx, &root_dir);
    if (rc == 0) rc = dir_flush(&ctx, &efi_dir);
    if (rc == 0) rc = dir_flush(&ctx, &efi_boot_dir);
    if (rc == 0) rc = dir_flush(&ctx, &boot_dir);
    if (rc == 0) rc = dir_flush(&ctx, &limine_dir);
    if (rc == 0) rc = write_bpb_fsinfo_fats(&ctx, lay->esp_start_lba);

    summary->fat_sz32 = ctx.fat_sz32;
    summary->cluster_begin_rel = ctx.cluster_begin_rel;
    summary->spc = 1;

    free(ctx.fat);
    return rc;
}

static int verify_esp_chain_crc(int fd, const fat_ctx_t *ctx, const esp_file_verify_t *file) {
    uint8_t *buf = malloc(IO_CHUNK_BYTES);
    if (!buf) return -1;
    uint32_t crc = inst_crc32_init();
    uint32_t remaining = file->size_bytes;
    uint32_t cur = file->first_cluster;
    while (remaining && cur >= 2U && cur - 2U < ctx->total_clusters) {
        uint32_t start = cur;
        uint32_t bytes = 0;
        do {
            uint32_t next = ctx->fat[cur] & 0x0FFFFFFFU;
            bytes += 512U;
            cur = next;
        } while (bytes < IO_CHUNK_BYTES && bytes < remaining &&
                 cur == start + bytes / 512U && cur - 2U < ctx->total_clusters);
        uint32_t take = remaining < bytes ? remaining : bytes;
        if (inst_pread_all(fd, buf, take, cluster_byte_off(ctx, start)) != 0) break;
        crc = inst_crc32_update(crc, buf, take);
        remaining -= take;
    }
    free(buf);
    return remaining == 0 && cur >= 0x0FFFFFF8U && inst_crc32_final(crc) == file->crc32 ? 0 : -1;
}

int inst_verify_esp_artifacts(int disk_fd, const install_layout_t *lay,
                              const esp_summary_t *summary) {
    uint64_t start = lay->esp_start_lba * 512ULL;
    uint8_t bpb[512];
    if (summary->spc != 1U || summary->fat_sz32 == 0 ||
        summary->cluster_begin_rel != FAT_SECTORS_RES + FAT_NUM_FATS * (uint64_t)summary->fat_sz32 ||
        summary->cluster_begin_rel >= lay->esp_sectors ||
        (lay->esp_sectors - summary->cluster_begin_rel + 2U) > (uint64_t)summary->fat_sz32 * 128U ||
        inst_pread_all(disk_fd, bpb, sizeof(bpb), start) != 0 ||
        bpb[510] != 0x55 || bpb[511] != 0xAA || bpb[13] != 1U ||
        inst_get_le16(bpb + 11) != 512U || inst_get_le16(bpb + 14) != FAT_SECTORS_RES ||
        bpb[16] != FAT_NUM_FATS || inst_get_le32(bpb + 36) != summary->fat_sz32 ||
        inst_get_le32(bpb + 32) != lay->esp_sectors) {
        return -1;
    }
    size_t fat_bytes = (size_t)summary->fat_sz32 * 512U;
    fat_ctx_t ctx = {
        .part_start_byte = start,
        .cluster_begin_rel = summary->cluster_begin_rel,
        .total_clusters = (uint32_t)(lay->esp_sectors - summary->cluster_begin_rel),
        .fat = malloc(fat_bytes),
    };
    if (!ctx.fat) return -1;
    int rc = inst_pread_all(disk_fd, ctx.fat, fat_bytes, start + FAT_SECTORS_RES * 512ULL);
    if (rc == 0) rc = verify_esp_chain_crc(disk_fd, &ctx, &summary->kernel);
    if (rc == 0) rc = verify_esp_chain_crc(disk_fd, &ctx, &summary->initramfs);
    free(ctx.fat);
    return rc;
}
