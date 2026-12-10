#include "installer.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define FAT_EOF         0x0FFFFFFFU
#define FAT_SECTORS_RES 32U
#define FAT_NUM_FATS    2U
#define FAT_SPC         1U /* 512 B clusters => 96,736 clusters on 48 MiB (> 65525 FAT32 min) */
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
    uint32_t fat_entries;
} fat_ctx_t;

typedef struct {
    uint8_t  buf[4096];
    uint32_t count;
    uint32_t first_cluster;
} fat_dir_t;

static uint64_t cluster_byte_off(const fat_ctx_t *ctx, uint32_t clus) {
    uint64_t rel_lba = (uint64_t)ctx->cluster_begin_rel +
                       (uint64_t)(clus - 2U) * (uint64_t)FAT_SPC;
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
    if ((size_t)(d->count + 1U) * 32U <= sizeof(d->buf)) {
        memcpy(d->buf + (size_t)d->count * 32U, ent, 32);
        d->count++;
    }
}

static void dir_append_entry(fat_dir_t *d, const char *name, uint8_t attr,
                             uint32_t clus, uint32_t size) {
    bool need_lfn = !is_pure_83_upper(name);
    uint8_t sfn[11];
    make_sfn(name, sfn, need_lfn);

    if (need_lfn) {
        size_t nlen = strlen(name);
        size_t num_lfn = (nlen + 12U) / 13U;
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
    uint32_t total_bytes = d->count * 32U;
    uint32_t clus_bytes = FAT_SPC * 512U;
    uint32_t needed = (total_bytes + clus_bytes - 1U) / clus_bytes;
    if (needed == 0U) needed = 1U;

    uint32_t cur = d->first_cluster;
    for (uint32_t i = 0; i < needed; i++) {
        if (i > 0) {
            uint32_t nxt = alloc_cluster(ctx);
            if (nxt == 0) return -1;
            ctx->fat[cur] = nxt;
            cur = nxt;
        }
        uint8_t sec[512];
        memset(sec, 0, sizeof(sec));
        uint32_t src_off = i * clus_bytes;
        uint32_t take = (total_bytes > src_off) ? (total_bytes - src_off) : 0U;
        if (take > clus_bytes) take = clus_bytes;
        if (take > 0U) {
            memcpy(sec, d->buf + src_off, take);
        }
        if (inst_pwrite_all(ctx->disk_fd, sec, clus_bytes, cluster_byte_off(ctx, cur)) != 0) {
            return -1;
        }
    }
    return 0;
}

static int write_stream_file(fat_ctx_t *ctx, const char *src_path,
                             const uint8_t *mem_buf, uint32_t mem_len,
                             esp_file_verify_t *out) {
    int src_fd = -1;
    if (src_path) {
        src_fd = open(src_path, O_RDONLY);
        if (src_fd < 0) return -1;
    }

    uint8_t *chunk = (uint8_t *)malloc(IO_CHUNK_BYTES);
    if (!chunk) {
        if (src_fd >= 0) close(src_fd);
        return -1;
    }

    uint32_t first_clus = 0;
    uint32_t prev_clus = 0;
    uint32_t total_bytes = 0;
    uint32_t crc = inst_crc32_init();
    uint32_t mem_off = 0;
    int rc = 0;

    for (;;) {
        size_t got = 0;
        if (src_fd >= 0) {
            while (got < IO_CHUNK_BYTES) {
                ssize_t n = read(src_fd, chunk + got, IO_CHUNK_BYTES - got);
                if (n < 0 && errno == EINTR) continue;
                if (n < 0) { rc = -1; break; }
                if (n == 0) break;
                got += (size_t)n;
            }
        } else if (mem_off < mem_len) {
            uint32_t rem = mem_len - mem_off;
            got = rem > IO_CHUNK_BYTES ? IO_CHUNK_BYTES : rem;
            memcpy(chunk, mem_buf + mem_off, got);
            mem_off += (uint32_t)got;
        }
        if (rc != 0 || got == 0) break;

        crc = inst_crc32_update(crc, chunk, (uint64_t)got);
        total_bytes += (uint32_t)got;

        size_t pad_len = (got + 511U) & ~511ULL;
        if (pad_len > got) {
            memset(chunk + got, 0, pad_len - got);
        }
        uint32_t secs = (uint32_t)(pad_len / 512U);
        uint32_t run_start = 0;
        for (uint32_t s = 0; s < secs; s++) {
            uint32_t c = alloc_cluster(ctx);
            if (c == 0) { rc = -1; break; }
            if (first_clus == 0) first_clus = c;
            if (prev_clus != 0) ctx->fat[prev_clus] = c;
            prev_clus = c;
            if (s == 0) run_start = c;
        }
        if (rc != 0) break;

        if (inst_pwrite_all(ctx->disk_fd, chunk, pad_len,
                            cluster_byte_off(ctx, run_start)) != 0) {
            rc = -1;
            break;
        }
    }

    if (rc == 0 && first_clus == 0) {
        first_clus = alloc_cluster(ctx);
        if (first_clus == 0) rc = -1;
    }

    free(chunk);
    if (src_fd >= 0) close(src_fd);
    if (rc != 0) return -1;

    out->first_cluster = first_clus;
    out->size_bytes = total_bytes;
    out->crc32 = inst_crc32_final(crc);
    return 0;
}

static int write_bpb_fsinfo_fats(fat_ctx_t *ctx, uint64_t start_lba) {
    uint8_t vbr[512];
    memset(vbr, 0, sizeof(vbr));
    vbr[0] = 0xEB; vbr[1] = 0x58; vbr[2] = 0x90;
    memcpy(vbr + 3, "FIPSOS94", 8);
    inst_put_le16(vbr + 11, 512U);
    vbr[13] = FAT_SPC;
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
    inst_put_le32(vbr + 67, 0x20260904U);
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
                                 const char *target_dev, esp_summary_t *summary) {
    if (!lay || !summary || lay->esp_sectors < 66000ULL) return -1;

    fat_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.disk_fd = disk_fd;
    ctx.part_start_byte = lay->esp_start_lba * 512ULL;
    ctx.part_sectors = (uint32_t)lay->esp_sectors;
    uint32_t max_clus = (ctx.part_sectors - FAT_SECTORS_RES) / FAT_SPC;
    ctx.fat_sz32 = ((max_clus + 2U) * 4U + 511U) / 512U;
    ctx.cluster_begin_rel = FAT_SECTORS_RES + FAT_NUM_FATS * ctx.fat_sz32;
    ctx.total_clusters = (ctx.part_sectors - ctx.cluster_begin_rel) / FAT_SPC;
    ctx.next_cluster = 2U;
    ctx.fat_entries = ctx.fat_sz32 * 128U;
    ctx.fat = (uint32_t *)calloc(ctx.fat_entries, sizeof(uint32_t));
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

    dir_append_entry(&root_dir, "EFI", 0x10, efi_dir.first_cluster, 0);
    dir_append_entry(&efi_dir, "BOOT", 0x10, efi_boot_dir.first_cluster, 0);
    dir_append_entry(&root_dir, "boot", 0x10, boot_dir.first_cluster, 0);
    dir_append_entry(&boot_dir, "limine", 0x10, limine_dir.first_cluster, 0);

    esp_file_verify_t tmp_v;
    int rc = write_stream_file(&ctx, PATH_SHARE_BOOTX64, NULL, 0, &tmp_v);
    if (rc == 0) dir_append_entry(&efi_boot_dir, "BOOTX64.EFI", 0x20, tmp_v.first_cluster, tmp_v.size_bytes);

    if (rc == 0) rc = write_stream_file(&ctx, PATH_SHARE_LIMINE_CONF, NULL, 0, &tmp_v);
    if (rc == 0) dir_append_entry(&limine_dir, "limine.conf", 0x20, tmp_v.first_cluster, tmp_v.size_bytes);

    if (rc == 0) rc = write_stream_file(&ctx, PATH_SHARE_LIMINE_SYS, NULL, 0, &tmp_v);
    if (rc == 0) dir_append_entry(&limine_dir, "limine-bios.sys", 0x20, tmp_v.first_cluster, tmp_v.size_bytes);

    if (rc == 0) rc = write_stream_file(&ctx, PATH_BOOT_KERNEL, NULL, 0, &summary->kernel);
    if (rc == 0) dir_append_entry(&boot_dir, "fipsos.elf", 0x20, summary->kernel.first_cluster, summary->kernel.size_bytes);

    if (rc == 0) rc = write_stream_file(&ctx, PATH_BOOT_INITRAMFS, NULL, 0, &summary->initramfs);
    if (rc == 0) dir_append_entry(&boot_dir, "initramfs.tar", 0x20, summary->initramfs.first_cluster, summary->initramfs.size_bytes);

    char marker[256];
    int mlen = snprintf(marker, sizeof(marker),
                        "version=9.4.0-FipSOs\ntarget=%s\nmode=installed\nboot_target=shell\n",
                        target_dev ? target_dev : "/dev/sda");
    if (mlen < 0 || (size_t)mlen >= sizeof(marker)) rc = -1;
    if (rc == 0) rc = write_stream_file(&ctx, NULL, (const uint8_t *)marker, (uint32_t)mlen, &tmp_v);
    if (rc == 0) dir_append_entry(&root_dir, "fipsos_installed.cfg", 0x20, tmp_v.first_cluster, tmp_v.size_bytes);

    if (rc == 0) rc = dir_flush(&ctx, &root_dir);
    if (rc == 0) rc = dir_flush(&ctx, &efi_dir);
    if (rc == 0) rc = dir_flush(&ctx, &efi_boot_dir);
    if (rc == 0) rc = dir_flush(&ctx, &boot_dir);
    if (rc == 0) rc = dir_flush(&ctx, &limine_dir);
    if (rc == 0) rc = write_bpb_fsinfo_fats(&ctx, lay->esp_start_lba);

    summary->fat_sz32 = ctx.fat_sz32;
    summary->cluster_begin_rel = ctx.cluster_begin_rel;
    summary->spc = FAT_SPC;

    free(ctx.fat);
    return rc;
}
