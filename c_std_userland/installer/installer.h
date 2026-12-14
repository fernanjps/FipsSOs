#ifndef FIPSOS_INSTALLER_H
#define FIPSOS_INSTALLER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define INSTALL_SECTOR_SIZE     512ULL
#define INSTALL_MIN_DISK_MIB    64ULL
#define INSTALL_MIN_SECTORS     (INSTALL_MIN_DISK_MIB * 2048ULL)
#define INSTALL_ESP_START_LBA   2048ULL
#define INSTALL_MIB_SECTORS     2048ULL
#define INSTALL_ESP_SMALL_MIB   48ULL
#define INSTALL_ESP_LARGE_MIB   64ULL
#define INSTALL_EXT2_MIN_SECTORS (8ULL * INSTALL_MIB_SECTORS)
/* The ext2 driver supports multi-block group descriptor tables (>16 GiB). */
#define INSTALL_EXT2_MAX_SECTORS (256ULL * 1024ULL * INSTALL_MIB_SECTORS)
#define INSTALL_GPT_ENTRY_LBA   2ULL
#define INSTALL_GPT_ENTRY_SECTORS 32ULL
#define INSTALL_LIMINE_MAX_BYTES 65536U

#define PATH_BOOT_KERNEL        "/sys/fipsos/boot/kernel.elf"
#define PATH_BOOT_INITRAMFS     "/sys/fipsos/boot/initramfs.tar"
#define PATH_SHARE_BOOTX64      "/usr/share/boot/BOOTX64.EFI"
#define PATH_SHARE_LIMINE_SYS   "/usr/share/boot/limine-bios.sys"
#define PATH_SHARE_LIMINE_HDD   "/usr/share/boot/limine-bios-hdd.bin"
#define PATH_SHARE_LIMINE_CONF  "/usr/share/boot/limine.conf"
#define PATH_EXAMPLE_HELLO      "/usr/share/examples/hello_sdk.c"
#define PATH_SYS_DISKS          "/sys/fipsos/disks"

#define FIPS_BLKGETSIZE64       0x80081272ULL
#define FIPS_BLKSSZGET          0x1268ULL
#define FIPS_BLKFLSBUF          0x1261ULL
#define FIPS_BLKRRPART          0x125FULL

typedef enum {
    ESP_EFI, ESP_CONF, ESP_BIOS_SYS, ESP_KERNEL, ESP_INITRAMFS, ESP_SOURCE_COUNT
} esp_source_id_t;

typedef struct {
    int fd;
    uint32_t size;
} esp_source_t;

typedef struct {
    char     dev_path[64];
    char     bus[16];
    char     model[64];
    uint64_t total_sectors;
    uint64_t size_mib;
    bool     eligible;
} disk_info_t;

typedef struct {
    uint64_t total_sectors;
    uint64_t esp_start_lba;
    uint64_t esp_sectors;
    uint64_t ext2_start_lba;
    uint64_t ext2_sectors;
    uint64_t backup_entries_lba;
    uint64_t backup_hdr_lba;
} install_layout_t;

typedef struct {
    uint32_t first_cluster;
    uint32_t size_bytes;
    uint32_t crc32;
} esp_file_verify_t;

typedef struct {
    esp_file_verify_t kernel;
    esp_file_verify_t initramfs;
    uint32_t          fat_sz32;
    uint32_t          cluster_begin_rel;
    uint8_t           spc;
} esp_summary_t;

/* install_gpt.c */
uint32_t inst_crc32_init(void);
uint32_t inst_crc32_update(uint32_t crc, const uint8_t *buf, uint64_t len);
uint32_t inst_crc32_final(uint32_t crc);
uint32_t inst_crc32(const uint8_t *buf, uint64_t len);

void inst_put_le16(uint8_t *p, uint16_t v);
void inst_put_le32(uint8_t *p, uint32_t v);
void inst_put_le64(uint8_t *p, uint64_t v);
uint16_t inst_get_le16(const uint8_t *p);
uint32_t inst_get_le32(const uint8_t *p);
uint64_t inst_get_le64(const uint8_t *p);

int inst_pread_all(int fd, void *buf, uint64_t len, uint64_t offset);
int inst_pwrite_all(int fd, const void *buf, uint64_t len, uint64_t offset);

bool inst_supported_disk(const char *path);
int inst_compute_layout(uint64_t total_sectors, uint64_t min_esp_sectors, install_layout_t *out);
int inst_verify_gpt(int disk_fd, const install_layout_t *lay);
int inst_invalidate_gpt(int disk_fd, const install_layout_t *lay);
int inst_write_gpt(int disk_fd, const install_layout_t *lay);

/* install_fat32.c */
uint64_t inst_esp_min_sectors(const esp_source_t sources[ESP_SOURCE_COUNT]);
int inst_format_and_populate_esp(int disk_fd, const install_layout_t *lay,
                                 const esp_source_t sources[ESP_SOURCE_COUNT],
                                 const char *target_dev, esp_summary_t *summary);
int inst_verify_esp_artifacts(int disk_fd, const install_layout_t *lay,
                              const esp_summary_t *summary);

/* install_fs.c */
int inst_format_and_populate_ext2(int disk_fd, const install_layout_t *lay,
                                  const uint8_t *example, uint32_t example_len);
#define INSTALL_EXAMPLE_MAX_BYTES (12U * 4096U)

/* install_limine.c */
bool inst_valid_limine_bios(const uint8_t *payload, size_t len);
int inst_install_limine_bios_gpt(int disk_fd, const install_layout_t *lay,
                                 const uint8_t *payload, size_t len);

#endif
