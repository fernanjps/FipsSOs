#include "installer.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

static int query_disk_size(const char *path, uint64_t *sectors_out) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    uint64_t bytes = 0;
    int rc = ioctl(fd, FIPS_BLKGETSIZE64, &bytes);
    close(fd);
    if (rc != 0 || bytes < 512ULL) return -1;
    *sectors_out = bytes / 512ULL;
    return 0;
}

static size_t collect_disks(disk_info_t *out, size_t max_disks) {
    size_t count = 0;
    FILE *fp = fopen(PATH_SYS_DISKS, "r");
    if (fp) {
        char line[256];
        while (count < max_disks && fgets(line, sizeof(line), fp)) {
            disk_info_t d;
            memset(&d, 0, sizeof(d));
            char *tok = line;
            while (*tok) {
                while (*tok == ' ' || *tok == '\t') tok++;
                if (*tok == '\0' || *tok == '\n') break;
                char *end = tok;
                while (*end && *end != ' ' && *end != '\t' && *end != '\n') end++;
                char saved = *end;
                *end = '\0';
                if (strncmp(tok, "DEV=", 4) == 0) snprintf(d.dev_path, sizeof(d.dev_path), "%s", tok + 4);
                else if (strncmp(tok, "BUS=", 4) == 0) snprintf(d.bus, sizeof(d.bus), "%s", tok + 4);
                else if (strncmp(tok, "MODEL=", 6) == 0) snprintf(d.model, sizeof(d.model), "%s", tok + 6);
                else if (strncmp(tok, "SECTORS=", 8) == 0) d.total_sectors = strtoull(tok + 8, NULL, 10);
                else if (strncmp(tok, "SIZE_MIB=", 9) == 0) d.size_mib = strtoull(tok + 9, NULL, 10);
                *end = saved;
                tok = saved ? end + 1 : end;
            }
            if (d.dev_path[0] != '\0') {
                d.eligible = d.total_sectors >= INSTALL_MIN_SECTORS;
                out[count++] = d;
            }
        }
        fclose(fp);
        if (count > 0) return count;
    }

    static const char *kFallback[2] = {"/dev/sda", "/dev/nvme0n1"};
    for (size_t i = 0; i < 2 && count < max_disks; i++) {
        uint64_t secs = 0;
        if (query_disk_size(kFallback[i], &secs) == 0) {
            disk_info_t d;
            memset(&d, 0, sizeof(d));
            snprintf(d.dev_path, sizeof(d.dev_path), "%s", kFallback[i]);
            snprintf(d.bus, sizeof(d.bus), "%s", i == 0 ? "SATA" : "NVME");
            snprintf(d.model, sizeof(d.model), "%s", i == 0 ? "SATA_AHCI_DISK" : "PCIE_NVME_SSD");
            d.total_sectors = secs;
            d.size_mib = secs / 2048ULL;
            d.eligible = secs >= INSTALL_MIN_SECTORS;
            out[count++] = d;
        }
    }
    return count;
}

static int cmd_list_disks(void) {
    disk_info_t disks[8];
    size_t n = collect_disks(disks, 8);
    if (n == 0) {
        fprintf(stderr, "[fips_install] No se detectaron discos de bloque.\n");
        return 1;
    }
    printf("Discos detectados (%zu):\n", n);
    for (size_t i = 0; i < n; i++) {
        printf("  %-14s | %-4s | %-16s | %llu MiB (%llu sectors) | %s\n",
               disks[i].dev_path, disks[i].bus, disks[i].model,
               (unsigned long long)disks[i].size_mib,
               (unsigned long long)disks[i].total_sectors,
               disks[i].eligible ? "ELIGIBLE" : "TOO_SMALL (<64 MiB)");
    }
    return 0;
}

static bool is_valid_whole_disk(const char *target) {
    return strcmp(target, "/dev/sda") == 0 || strcmp(target, "/dev/sata0") == 0 ||
           strcmp(target, "/dev/nvme0n1") == 0;
}

static int check_required_sources(uint64_t *kernel_sz, uint64_t *initramfs_sz) {
    static const char *kReq[6] = {
        PATH_BOOT_KERNEL, PATH_BOOT_INITRAMFS,
        PATH_SHARE_BOOTX64, PATH_SHARE_LIMINE_SYS,
        PATH_SHARE_LIMINE_HDD, PATH_SHARE_LIMINE_CONF
    };
    struct stat st;
    for (size_t i = 0; i < 6; i++) {
        if (stat(kReq[i], &st) != 0 || st.st_size <= 0) {
            fprintf(stderr, "[fips_install] Artefacto requerido ausente: %s\n", kReq[i]);
            return -1;
        }
        if (i == 0) *kernel_sz = (uint64_t)st.st_size;
        if (i == 1) *initramfs_sz = (uint64_t)st.st_size;
    }
    return 0;
}

static int ask_confirmation(const char *target, const install_layout_t *lay) {
    printf("ATENCION: Se borrara por completo el disco %s (%llu MiB).\n",
           target, (unsigned long long)(lay->total_sectors / 2048ULL));
    printf("Plan: ESP FAT32 (%llu..%llu, 48 MiB) + ext2 (%llu..%llu)\n",
           (unsigned long long)lay->esp_start_lba,
           (unsigned long long)(lay->esp_start_lba + lay->esp_sectors - 1ULL),
           (unsigned long long)lay->ext2_start_lba,
           (unsigned long long)(lay->ext2_start_lba + lay->ext2_sectors - 1ULL));
    printf("Escribe SI para continuar: ");
    fflush(stdout);

    char ans[32];
    if (!fgets(ans, sizeof(ans), stdin)) {
        fprintf(stderr, "[fips_install] Confirmacion cancelada (EOF).\n");
        return -1;
    }
    size_t len = strlen(ans);
    while (len > 0 && (ans[len - 1] == '\n' || ans[len - 1] == '\r' || ans[len - 1] == ' ')) {
        ans[--len] = '\0';
    }
    if (strcmp(ans, "SI") != 0 && strcmp(ans, "YES") != 0) {
        fprintf(stderr, "[fips_install] Confirmacion rechazada ('%s'). Disco intacto.\n", ans);
        return -1;
    }
    return 0;
}

static void print_usage(void) {
    printf("Uso: fips_install [--list] [--target <dev>] [--dry-run] [--yes]\n");
}

int main(int argc, char **argv) {
    bool list_only = false;
    bool dry_run = false;
    bool assume_yes = false;
    const char *target = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--list") == 0) list_only = true;
        else if (strcmp(argv[i], "--dry-run") == 0) dry_run = true;
        else if (strcmp(argv[i], "--yes") == 0) assume_yes = true;
        else if (strcmp(argv[i], "--target") == 0 && i + 1 < argc) target = argv[++i];
        else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage();
            return 0;
        } else {
            fprintf(stderr, "[fips_install] Opcion invalida: %s\n", argv[i]);
            print_usage();
            return 1;
        }
    }

    if (list_only) return cmd_list_disks();
    if (!target || !is_valid_whole_disk(target)) {
        fprintf(stderr, "[fips_install] Destino invalido o ausente: %s\n", target ? target : "(none)");
        return 1;
    }

    uint64_t total_sectors = 0;
    if (query_disk_size(target, &total_sectors) != 0) {
        fprintf(stderr, "[fips_install] No se pudo abrir disco destino: %s\n", target);
        return 1;
    }

    install_layout_t lay;
    if (inst_compute_layout(total_sectors, &lay) != 0) {
        fprintf(stderr, "[fips_install] Disco %s demasiado pequeno (%llu MiB < 64 MiB)\n",
                target, (unsigned long long)(total_sectors / 2048ULL));
        return 1;
    }

    uint64_t kernel_sz = 0, initramfs_sz = 0;
    if (check_required_sources(&kernel_sz, &initramfs_sz) != 0) return 1;

    if (dry_run) {
        printf("STAGE 1 20 [DRY-RUN] GPT 48 MiB ESP (%llu..%llu) + ext2 (%llu..%llu) en %s\n",
               (unsigned long long)lay.esp_start_lba,
               (unsigned long long)(lay.esp_start_lba + lay.esp_sectors - 1ULL),
               (unsigned long long)lay.ext2_start_lba,
               (unsigned long long)(lay.ext2_start_lba + lay.ext2_sectors - 1ULL), target);
        printf("STAGE 2 45 [DRY-RUN] ESP FAT32 + Limine UEFI/BIOS\n");
        printf("STAGE 3 70 [DRY-RUN] Copiar kernel=%llu B + initramfs=%llu B\n",
               (unsigned long long)kernel_sz, (unsigned long long)initramfs_sz);
        printf("STAGE 4 85 [DRY-RUN] Formatear ext2 persistente + /home/user/hello_sdk.c\n");
        printf("STAGE 5 100 [DRY-RUN] Verificar checksums y sincronizar\n");
        printf("[fips_install] DRY_RUN_OK target=%s size_mib=%llu\n",
               target, (unsigned long long)(total_sectors / 2048ULL));
        return 0;
    }

    if (!assume_yes && ask_confirmation(target, &lay) != 0) return 2;

    int disk_fd = open(target, O_RDWR);
    if (disk_fd < 0) {
        fprintf(stderr, "[fips_install] Error abriendo %s en R/W (errno=%d)\n", target, errno);
        return 1;
    }

    printf("STAGE 1 15 Escribiendo tabla GPT + Protective MBR en %s...\n", target);
    fflush(stdout);
    if (inst_write_gpt(disk_fd, &lay) != 0) {
        fprintf(stderr, "[fips_install] Error escribiendo tabla GPT\n");
        close(disk_fd);
        return 1;
    }

    printf("STAGE 2 45 Formateando ESP FAT32 y copiando kernel/initramfs/Limine...\n");
    fflush(stdout);
    esp_summary_t sum;
    if (inst_format_and_populate_esp(disk_fd, &lay, target, &sum) != 0) {
        fprintf(stderr, "[fips_install] Error formateando o poblando ESP FAT32\n");
        close(disk_fd);
        return 1;
    }

    printf("STAGE 3 65 Instalando cargador BIOS Limine en MBR + GPT...\n");
    fflush(stdout);
    if (inst_install_limine_bios_gpt(disk_fd, &lay) != 0) {
        fprintf(stderr, "[fips_install] Error instalando Limine BIOS en disco GPT\n");
        close(disk_fd);
        return 1;
    }

    printf("STAGE 4 85 Formateando particion ext2 persistente y creando /home...\n");
    fflush(stdout);
    if (inst_format_and_populate_ext2(disk_fd, &lay) != 0) {
        fprintf(stderr, "[fips_install] Error formateando particion ext2\n");
        close(disk_fd);
        return 1;
    }

    printf("STAGE 5 100 Verificando integridad y sincronizando caches...\n");
    fflush(stdout);
    if (inst_verify_esp_artifacts(disk_fd, &lay, &sum) != 0) {
        fprintf(stderr, "[fips_install] Fallo en verificacion final de integridad\n");
        close(disk_fd);
        return 1;
    }

    close(disk_fd);
    printf("[fips_install] INSTALL_OK target=%s kernel=%u initramfs=%u crc_ok=1\n",
           target, sum.kernel.size_bytes, sum.initramfs.size_bytes);
    return 0;
}
