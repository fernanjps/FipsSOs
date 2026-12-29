#include "installer.h"

#include <stdlib.h>
#include <string.h>

#define EXT2_BS             4096U
#define EXT2_INODE_SIZE     256U
#define EXT2_DEFAULT_IPG    8192U
#define EXT2_BPG            (8U * EXT2_BS) /* 32768 blocks per group */
#define EXT2_MAX_GROUPS     2048U /* up to 256 GiB via multi-block GDT */
#define EXT2_MAGIC_VAL      0xEF53U

#define EXT2_S_IFDIR        0x4000U
#define EXT2_S_IFREG        0x8000U
#define EXT2_FT_REG         1U
#define EXT2_FT_DIR         2U

#define INO_ROOT            2U
#define INO_HOME            11U
#define INO_HOME_USER       12U
#define INO_ETC             13U
#define INO_APPS            14U
#define INO_ROMS            15U
#define INO_VAR             16U
#define INO_RELEASE         17U
#define INO_HELLO_SDK       18U

typedef struct {
    uint8_t  blk[EXT2_BS];
    uint32_t pos;
} ext2_dir_blk_t;

static void dir_blk_add(ext2_dir_blk_t *d, uint32_t ino, uint8_t ft, const char *name, bool is_last) {
    uint8_t nlen = (uint8_t)strlen(name);
    uint16_t min_len = (uint16_t)((8U + nlen + 3U) & ~3U);
    uint16_t rec_len = is_last ? (uint16_t)(EXT2_BS - d->pos) : min_len;
    uint8_t *p = d->blk + d->pos;
    inst_put_le32(p + 0, ino);
    inst_put_le16(p + 4, rec_len);
    p[6] = nlen;
    p[7] = ft;
    memcpy(p + 8, name, nlen);
    d->pos += min_len;
}

static void dir_blk_init(ext2_dir_blk_t *d, uint32_t self_ino, uint32_t parent_ino, bool has_more) {
    memset(d, 0, sizeof(*d));
    dir_blk_add(d, self_ino, EXT2_FT_DIR, ".", false);
    dir_blk_add(d, parent_ino, EXT2_FT_DIR, "..", !has_more);
}

static void set_inode(uint8_t *itable, uint32_t ino, uint16_t mode, uint32_t size,
                      uint16_t links, uint32_t n_blocks, const uint32_t *blk_ptrs) {
    uint8_t *r = itable + (size_t)(ino - 1U) * EXT2_INODE_SIZE;
    memset(r, 0, EXT2_INODE_SIZE);
    inst_put_le16(r + 0, mode);
    inst_put_le32(r + 4, size);
    inst_put_le32(r + 8, 1760000000U);
    inst_put_le32(r + 12, 1760000000U);
    inst_put_le32(r + 16, 1760000000U);
    inst_put_le16(r + 26, links);
    inst_put_le32(r + 28, n_blocks * (EXT2_BS / 512U));
    for (uint32_t i = 0; i < n_blocks && i < 12U; i++) {
        inst_put_le32(r + 40U + i * 4U, blk_ptrs[i]);
    }
    inst_put_le16(r + 128, 32U); /* i_extra_isize */
}

static int write_ext2_block(int disk_fd, uint64_t part_start_byte, uint32_t blk_no, const void *buf) {
    return inst_pwrite_all(disk_fd, buf, EXT2_BS,
                           part_start_byte + (uint64_t)blk_no * (uint64_t)EXT2_BS);
}

static bool has_superblock(uint32_t group) {
    if (group <= 1U) return true;
    static const uint32_t bases[] = {3U, 5U, 7U};
    for (size_t i = 0; i < sizeof(bases) / sizeof(bases[0]); i++) {
        uint32_t n = group;
        while (n % bases[i] == 0U) n /= bases[i];
        if (n == 1U) return true;
    }
    return false;
}

int inst_format_and_populate_ext2(int disk_fd, const install_layout_t *lay,
                                  const uint8_t *hello_buf, uint32_t hello_len) {
    if (!lay || lay->ext2_sectors < INSTALL_EXT2_MIN_SECTORS ||
        lay->ext2_sectors > INSTALL_EXT2_MAX_SECTORS || lay->ext2_start_lba % 8U != 0 ||
        lay->ext2_sectors % 8U != 0 || !hello_buf ||
        lay->ext2_start_lba > (uint64_t)INT64_MAX / 512U - lay->ext2_sectors ||
        (lay->total_sectors && lay->ext2_start_lba + lay->ext2_sectors > lay->total_sectors) ||
        hello_len == 0 || hello_len > INSTALL_EXAMPLE_MAX_BYTES) return -1;

    uint64_t part_start_byte = lay->ext2_start_lba * 512ULL;
    uint64_t raw_blocks = lay->ext2_sectors / (EXT2_BS / 512ULL);
    uint32_t ipg = (raw_blocks >= EXT2_BPG)
        ? EXT2_DEFAULT_IPG
        : (uint32_t)((((raw_blocks / 4ULL) < 256ULL ? 256ULL : ((raw_blocks / 4ULL) > EXT2_DEFAULT_IPG ? EXT2_DEFAULT_IPG : (raw_blocks / 4ULL))) / 16ULL) * 16ULL);
    uint32_t itable_blocks = (ipg * EXT2_INODE_SIZE + EXT2_BS - 1U) / EXT2_BS;
    uint32_t groups = (uint32_t)((raw_blocks + EXT2_BPG - 1ULL) / EXT2_BPG);
    if (groups == 0U || groups > EXT2_MAX_GROUPS) return -1;
    uint32_t gdt_blocks = (groups * 32U + EXT2_BS - 1U) / EXT2_BS;
    if (groups > 1U) {
        uint64_t last_start = (uint64_t)(groups - 1U) * EXT2_BPG;
        uint32_t last_super = has_superblock(groups - 1U) ? (1U + gdt_blocks) : 0U;
        if (raw_blocks - last_start < last_super + 2U + itable_blocks + 16U) {
            groups--;
            raw_blocks = (uint64_t)groups * EXT2_BPG;
            gdt_blocks = (groups * 32U + EXT2_BS - 1U) / EXT2_BS;
        }
    }
    uint32_t total_blocks = (uint32_t)raw_blocks;
    uint32_t total_inodes = groups * ipg;

    static const char kReleaseText[] =
        "NAME=\"FipSOs\"\nVERSION=\"10.11.0-FipSOs\"\nID=fipsos\nBOOT_MODE=INSTALLED\n";
    uint32_t rel_blocks = ((uint32_t)sizeof(kReleaseText) - 1U + EXT2_BS - 1U) / EXT2_BS;
    uint32_t hello_blocks = (hello_len + EXT2_BS - 1U) / EXT2_BS;

    uint32_t g0_super = 1U + gdt_blocks;
    uint32_t g0_itable = g0_super + 2U;
    uint32_t next_blk = g0_itable + itable_blocks;
    uint32_t blk_root = next_blk++;
    uint32_t blk_home = next_blk++;
    uint32_t blk_user = next_blk++;
    uint32_t blk_etc  = next_blk++;
    uint32_t blk_apps = next_blk++;
    uint32_t blk_roms = next_blk++;
    uint32_t blk_var  = next_blk++;
    uint32_t blk_rel  = next_blk; next_blk += rel_blocks;
    uint32_t blk_hel  = next_blk; next_blk += hello_blocks;
    uint32_t g0_used_blocks = next_blk;

    uint32_t g0_total_blocks = total_blocks < EXT2_BPG ? total_blocks : EXT2_BPG;
    if (g0_used_blocks >= g0_total_blocks) return -1;

    uint8_t *gdt = (uint8_t *)calloc(gdt_blocks, EXT2_BS);
    uint32_t total_free_blocks = 0;
    uint32_t total_free_inodes = 0;
    uint8_t *zero_blk = (uint8_t *)calloc(1, EXT2_BS);
    uint8_t *bmap = (uint8_t *)malloc(EXT2_BS);
    uint8_t *imap = (uint8_t *)malloc(EXT2_BS);
    if (!gdt || !zero_blk || !bmap || !imap) {
        free(gdt); free(zero_blk); free(bmap); free(imap);
        return -1;
    }

    for (uint32_t g = 0; g < groups; g++) {
        uint32_t g_start = g * EXT2_BPG;
        uint32_t g_end = (g_start + EXT2_BPG < total_blocks) ? (g_start + EXT2_BPG) : total_blocks;
        uint32_t g_blocks = g_end - g_start;
        uint32_t super_blocks = has_superblock(g) ? (1U + gdt_blocks) : 0U;
        uint32_t first_meta = g_start + super_blocks;
        uint32_t bmap_blk = first_meta;
        uint32_t imap_blk = first_meta + 1U;
        uint32_t itable_blk = first_meta + 2U;
        uint32_t used_blks = (g == 0U) ? g0_used_blocks : (super_blocks + 2U + itable_blocks);
        uint32_t used_inos = (g == 0U) ? 18U : 0U;
        uint16_t used_dirs = (g == 0U) ? 7U : 0U;
        uint16_t free_blks = (uint16_t)(g_blocks - used_blks);
        uint16_t free_inos = (uint16_t)(ipg - used_inos);
        total_free_blocks += free_blks;
        total_free_inodes += free_inos;

        uint8_t *gd = gdt + (size_t)g * 32U;
        inst_put_le32(gd + 0, bmap_blk);
        inst_put_le32(gd + 4, imap_blk);
        inst_put_le32(gd + 8, itable_blk);
        inst_put_le16(gd + 12, free_blks);
        inst_put_le16(gd + 14, free_inos);
        inst_put_le16(gd + 16, used_dirs);

        memset(bmap, 0xFF, EXT2_BS);
        for (uint32_t b = used_blks; b < g_blocks; b++) {
            bmap[b / 8U] &= (uint8_t)~(1U << (b % 8U));
        }
        if (write_ext2_block(disk_fd, part_start_byte, bmap_blk, bmap) != 0) goto fail;

        memset(imap, 0xFF, EXT2_BS);
        for (uint32_t i = used_inos; i < ipg; i++) {
            imap[i / 8U] &= (uint8_t)~(1U << (i % 8U));
        }
        if (write_ext2_block(disk_fd, part_start_byte, imap_blk, imap) != 0) goto fail;

        for (uint32_t t = 0; t < itable_blocks; t++) {
            if (g > 0U || t >= 2U) {
                if (write_ext2_block(disk_fd, part_start_byte, itable_blk + t, zero_blk) != 0) goto fail;
            }
        }
    }

    uint8_t *it0 = (uint8_t *)calloc(2U, EXT2_BS);
    if (!it0) goto fail;
    set_inode(it0, INO_ROOT, EXT2_S_IFDIR | 0755U, EXT2_BS, 7U, 1U, &blk_root);
    set_inode(it0, INO_HOME, EXT2_S_IFDIR | 0755U, EXT2_BS, 3U, 1U, &blk_home);
    set_inode(it0, INO_HOME_USER, EXT2_S_IFDIR | 0755U, EXT2_BS, 2U, 1U, &blk_user);
    set_inode(it0, INO_ETC, EXT2_S_IFDIR | 0755U, EXT2_BS, 2U, 1U, &blk_etc);
    set_inode(it0, INO_APPS, EXT2_S_IFDIR | 0755U, EXT2_BS, 2U, 1U, &blk_apps);
    set_inode(it0, INO_ROMS, EXT2_S_IFDIR | 0755U, EXT2_BS, 2U, 1U, &blk_roms);
    set_inode(it0, INO_VAR, EXT2_S_IFDIR | 0755U, EXT2_BS, 2U, 1U, &blk_var);
    set_inode(it0, INO_RELEASE, EXT2_S_IFREG | 0644U, (uint32_t)sizeof(kReleaseText) - 1U, 1U, rel_blocks, &blk_rel);
    uint32_t hel_ptrs[12];
    for (uint32_t i = 0; i < hello_blocks; i++) hel_ptrs[i] = blk_hel + i;
    set_inode(it0, INO_HELLO_SDK, EXT2_S_IFREG | 0644U, hello_len, 1U, hello_blocks, hel_ptrs);
    int rc = write_ext2_block(disk_fd, part_start_byte, g0_itable, it0);
    if (rc == 0) rc = write_ext2_block(disk_fd, part_start_byte, g0_itable + 1U, it0 + EXT2_BS);
    free(it0);
    if (rc != 0) goto fail;

    ext2_dir_blk_t d;
    dir_blk_init(&d, INO_ROOT, INO_ROOT, true);
    dir_blk_add(&d, INO_HOME, EXT2_FT_DIR, "home", false);
    dir_blk_add(&d, INO_ETC, EXT2_FT_DIR, "etc", false);
    dir_blk_add(&d, INO_APPS, EXT2_FT_DIR, "apps", false);
    dir_blk_add(&d, INO_ROMS, EXT2_FT_DIR, "roms", false);
    dir_blk_add(&d, INO_VAR, EXT2_FT_DIR, "var", true);
    if (write_ext2_block(disk_fd, part_start_byte, blk_root, d.blk) != 0) goto fail;

    dir_blk_init(&d, INO_HOME, INO_ROOT, true);
    dir_blk_add(&d, INO_HOME_USER, EXT2_FT_DIR, "user", true);
    if (write_ext2_block(disk_fd, part_start_byte, blk_home, d.blk) != 0) goto fail;

    dir_blk_init(&d, INO_HOME_USER, INO_HOME, true);
    dir_blk_add(&d, INO_HELLO_SDK, EXT2_FT_REG, "hello_sdk.c", true);
    if (write_ext2_block(disk_fd, part_start_byte, blk_user, d.blk) != 0) goto fail;

    dir_blk_init(&d, INO_ETC, INO_ROOT, true);
    dir_blk_add(&d, INO_RELEASE, EXT2_FT_REG, "fipsos-release", true);
    if (write_ext2_block(disk_fd, part_start_byte, blk_etc, d.blk) != 0) goto fail;

    dir_blk_init(&d, INO_APPS, INO_ROOT, false);
    if (write_ext2_block(disk_fd, part_start_byte, blk_apps, d.blk) != 0) goto fail;
    dir_blk_init(&d, INO_ROMS, INO_ROOT, false);
    if (write_ext2_block(disk_fd, part_start_byte, blk_roms, d.blk) != 0) goto fail;
    dir_blk_init(&d, INO_VAR, INO_ROOT, false);
    if (write_ext2_block(disk_fd, part_start_byte, blk_var, d.blk) != 0) goto fail;

    uint8_t fblk[EXT2_BS];
    memset(fblk, 0, sizeof(fblk));
    memcpy(fblk, kReleaseText, sizeof(kReleaseText) - 1U);
    if (write_ext2_block(disk_fd, part_start_byte, blk_rel, fblk) != 0) goto fail;

    for (uint32_t i = 0; i < hello_blocks; i++) {
        memset(fblk, 0, sizeof(fblk));
        uint32_t off = i * EXT2_BS;
        uint32_t take = (hello_len > off) ? (hello_len - off) : 0U;
        if (take > EXT2_BS) take = EXT2_BS;
        if (take > 0U) memcpy(fblk, hello_buf + off, take);
        if (write_ext2_block(disk_fd, part_start_byte, blk_hel + i, fblk) != 0) goto fail;
    }

    uint8_t sb_blk[EXT2_BS];
    memset(sb_blk, 0, sizeof(sb_blk));
    uint8_t *sb = sb_blk + 1024U;
    inst_put_le32(sb + 0, total_inodes);
    inst_put_le32(sb + 4, total_blocks);
    inst_put_le32(sb + 8, total_blocks / 20U);
    inst_put_le32(sb + 12, total_free_blocks);
    inst_put_le32(sb + 16, total_free_inodes);
    inst_put_le32(sb + 20, 0U);
    inst_put_le32(sb + 24, 2U); /* 4096 */
    inst_put_le32(sb + 28, 2U);
    inst_put_le32(sb + 32, EXT2_BPG);
    inst_put_le32(sb + 36, EXT2_BPG);
    inst_put_le32(sb + 40, ipg);
    inst_put_le32(sb + 48, 1760000000U); /* s_wtime */
    inst_put_le16(sb + 54, 0xFFFFU); /* s_max_mnt_count */
    inst_put_le16(sb + 56, EXT2_MAGIC_VAL);
    inst_put_le16(sb + 58, 1U);
    inst_put_le16(sb + 60, 1U);
    inst_put_le32(sb + 76, 1U); /* DYNAMIC_REV */
    inst_put_le32(sb + 84, 11U);
    inst_put_le16(sb + 88, EXT2_INODE_SIZE);
    inst_put_le32(sb + 96, 2U); /* INCOMPAT_FILETYPE */
    inst_put_le32(sb + 100, 1U); /* RO_COMPAT_SPARSE_SUPER */
    memcpy(sb + 120, "FIPSOS_EXT2", 11);

    for (uint32_t g = 1; g < groups; g++) {
        if (!has_superblock(g)) continue;
        inst_put_le16(sb + 90, (uint16_t)g);
        for (uint32_t gb = 0; gb < gdt_blocks; gb++) {
            if (write_ext2_block(disk_fd, part_start_byte, g * EXT2_BPG + 1U + gb, gdt + (size_t)gb * EXT2_BS) != 0)
                goto fail;
        }
        if (inst_pwrite_all(disk_fd, sb, 1024U, part_start_byte + (uint64_t)g * EXT2_BPG * EXT2_BS) != 0)
            goto fail;
    }
    inst_put_le16(sb + 90, 0);
    for (uint32_t gb = 0; gb < gdt_blocks; gb++) {
        if (write_ext2_block(disk_fd, part_start_byte, 1U + gb, gdt + (size_t)gb * EXT2_BS) != 0) goto fail;
    }
    if (write_ext2_block(disk_fd, part_start_byte, 0U, sb_blk) != 0) goto fail;

    free(gdt); free(zero_blk); free(bmap); free(imap);
    return 0;

fail:
    free(gdt); free(zero_blk); free(bmap); free(imap);
    return -1;
}
