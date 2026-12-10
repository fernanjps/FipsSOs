#include "installer.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

static int disk_size(int fd, uint64_t *sectors_out) {
    uint64_t bytes = 0;
    int rc = ioctl(fd, FIPS_BLKGETSIZE64, &bytes);
    int sector_size = 0;
    if (rc == 0) rc = ioctl(fd, FIPS_BLKSSZGET, &sector_size);
    if (rc != 0 || sector_size != INSTALL_SECTOR_SIZE ||
        bytes < INSTALL_SECTOR_SIZE || bytes % INSTALL_SECTOR_SIZE != 0) return -1;
    *sectors_out = bytes / 512ULL;
    return 0;
}

static int query_disk_size(const char *path, uint64_t *sectors_out) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    int rc = disk_size(fd, sectors_out);
    close(fd);
    return rc;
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
                d.eligible = inst_supported_disk(d.dev_path) && d.total_sectors >= INSTALL_MIN_SECTORS;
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
               disks[i].eligible ? "ELIGIBLE" :
               (inst_supported_disk(disks[i].dev_path) ? "TOO_SMALL (<64 MiB)" : "UNSUPPORTED"));
    }
    return 0;
}

typedef struct {
    esp_source_t esp[ESP_SOURCE_COUNT];
    uint8_t bios[INSTALL_LIMINE_MAX_BYTES];
    uint8_t example[INSTALL_EXAMPLE_MAX_BYTES];
    uint32_t bios_size;
    uint32_t example_size;
} install_sources_t;

static int open_source(const char *path, uint32_t max_size, esp_source_t *src) {
    struct stat st;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
        st.st_size > 0 && (uint64_t)st.st_size <= max_size) {
        *src = (esp_source_t){fd, (uint32_t)st.st_size};
        return 0;
    }
    if (fd >= 0) close(fd);
    fprintf(stderr, "[fips_install] Artefacto ausente o de tamano invalido: %s\n", path);
    return -1;
}

static int load_source(const char *path, uint8_t *buf, uint32_t cap, uint32_t *size) {
    esp_source_t src;
    if (open_source(path, cap, &src) != 0) return -1;
    int rc = inst_pread_all(src.fd, buf, src.size, 0);
    close(src.fd);
    if (rc == 0) *size = src.size;
    return rc;
}

static int prepare_sources(install_sources_t *src) {
    static const char *const paths[ESP_SOURCE_COUNT] = {
        [ESP_EFI] = PATH_SHARE_BOOTX64, [ESP_CONF] = PATH_SHARE_LIMINE_CONF,
        [ESP_BIOS_SYS] = PATH_SHARE_LIMINE_SYS, [ESP_KERNEL] = PATH_BOOT_KERNEL,
        [ESP_INITRAMFS] = PATH_BOOT_INITRAMFS,
    };
    for (size_t i = 0; i < ESP_SOURCE_COUNT; i++) {
        if (open_source(paths[i], UINT32_MAX, &src->esp[i]) != 0) return -1;
    }
    if (load_source(PATH_SHARE_LIMINE_HDD, src->bios, sizeof(src->bios), &src->bios_size) != 0 ||
        !inst_valid_limine_bios(src->bios, src->bios_size)) {
        fprintf(stderr, "[fips_install] Artefacto Limine BIOS HDD invalido\n");
        return -1;
    }
    return load_source(PATH_EXAMPLE_HELLO, src->example, sizeof(src->example), &src->example_size);
}

static int ask_confirmation(const char *target, const install_layout_t *lay) {
    printf("ATENCION: Se borrara por completo el disco %s (%llu MiB).\n",
           target, (unsigned long long)(lay->total_sectors / 2048ULL));
    printf("Plan: ESP FAT32 (%llu..%llu, %llu MiB) + ext2 (%llu..%llu)\n",
           (unsigned long long)lay->esp_start_lba,
           (unsigned long long)(lay->esp_start_lba + lay->esp_sectors - 1ULL),
           (unsigned long long)(lay->esp_sectors / INSTALL_MIB_SECTORS),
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

static int run_install(const char *target, const install_layout_t *lay,
                       const install_sources_t *src) {
    int disk_fd = open(target, O_RDWR | O_CLOEXEC);
    if (disk_fd < 0) {
        fprintf(stderr, "[fips_install] Error abriendo %s en R/W (errno=%d)\n", target, errno);
        return 1;
    }
    uint64_t sectors;
    if (disk_size(disk_fd, &sectors) != 0 || sectors != lay->total_sectors ||
        ioctl(disk_fd, FIPS_BLKRRPART, 0) != 0) {
        fprintf(stderr, "[fips_install] No se pudo preparar el disco destino\n");
        close(disk_fd);
        return 1;
    }

    const char *failure = "tabla GPT";
    esp_summary_t sum;
    printf("STAGE 1 0 Escribiendo tabla GPT + Protective MBR en %s...\n", target);
    if (inst_write_gpt(disk_fd, lay) != 0) goto fail;

    failure = "ESP FAT32 o copia de artefactos";
    printf("STAGE 2 15 Formateando ESP FAT32 (%llu MiB) y copiando artefactos...\n",
           (unsigned long long)(lay->esp_sectors / INSTALL_MIB_SECTORS));
    if (inst_format_and_populate_esp(disk_fd, lay, src->esp, target, &sum) != 0) goto fail;

    failure = "cargador BIOS Limine";
    puts("STAGE 3 60 Instalando cargador BIOS Limine...");
    if (inst_install_limine_bios_gpt(disk_fd, lay, src->bios, src->bios_size) != 0) goto fail;

    failure = "particion ext2";
    puts("STAGE 4 70 Formateando ext2 persistente y creando /home...");
    if (inst_format_and_populate_ext2(disk_fd, lay, src->example, src->example_size) != 0) goto fail;

    failure = "sincronizacion de disco y relectura de particiones";
    puts("STAGE 5 90 Sincronizando el disco y verificando los artefactos...");
    if (fsync(disk_fd) != 0 || ioctl(disk_fd, FIPS_BLKRRPART, 0) != 0) goto fail;
    failure = "verificacion de ambas copias GPT";
    if (inst_verify_gpt(disk_fd, lay) != 0) goto fail;
    failure = "verificacion de datos y cadenas FAT32";
    if (inst_verify_esp_artifacts(disk_fd, lay, &sum) != 0) goto fail;

    close(disk_fd);
    printf("[fips_install] INSTALL_OK target=%s kernel=%u initramfs=%u crc_ok=1\n",
           target, sum.kernel.size_bytes, sum.initramfs.size_bytes);
    return 0;

fail:
    fprintf(stderr, "[fips_install] Fallo de instalacion: %s\n", failure);
    int invalidated = inst_invalidate_gpt(disk_fd, lay);
    int reread = ioctl(disk_fd, FIPS_BLKRRPART, 0);
    if (invalidated != 0 || reread != 0) {
        fprintf(stderr, "[fips_install] No se pudo retirar la tabla GPT parcial de %s\n", target);
    }
    close(disk_fd);
    return 1;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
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
    if (!target || !inst_supported_disk(target)) {
        fprintf(stderr, "[fips_install] Destino invalido o ausente: %s\n", target ? target : "(none)");
        return 1;
    }

    uint64_t total_sectors = 0;
    if (query_disk_size(target, &total_sectors) != 0) {
        fprintf(stderr, "[fips_install] No se pudo abrir disco destino: %s\n", target);
        return 1;
    }

    install_sources_t *src = calloc(1, sizeof(*src));
    if (!src) return 1;
    for (size_t i = 0; i < ESP_SOURCE_COUNT; i++) src->esp[i].fd = -1;

    int rc = 1;
    install_layout_t lay;
    if (prepare_sources(src) != 0) goto done;
    uint64_t esp_min = inst_esp_min_sectors(src->esp);
    if (inst_compute_layout(total_sectors, esp_min, &lay) != 0) {
        fprintf(stderr, "[fips_install] Disco %s sin capacidad para GPT, ESP y ext2 "
                        "(disco=%llu MiB, ESP requiere al menos %llu MiB, ext2 >= 8 MiB)\n",
                target, (unsigned long long)(total_sectors / INSTALL_MIB_SECTORS),
                (unsigned long long)((esp_min + INSTALL_MIB_SECTORS - 1U) / INSTALL_MIB_SECTORS));
        goto done;
    }

    if (dry_run) {
        printf("STAGE 1 20 [DRY-RUN] GPT %llu MiB ESP (%llu..%llu) + ext2 (%llu..%llu) en %s\n",
               (unsigned long long)(lay.esp_sectors / INSTALL_MIB_SECTORS),
               (unsigned long long)lay.esp_start_lba,
               (unsigned long long)(lay.ext2_start_lba - 1U),
               (unsigned long long)lay.ext2_start_lba,
               (unsigned long long)(lay.ext2_start_lba + lay.ext2_sectors - 1U), target);
        printf("STAGE 2 45 [DRY-RUN] ESP FAT32 + kernel=%u B + initramfs=%u B\n",
               src->esp[ESP_KERNEL].size, src->esp[ESP_INITRAMFS].size);
        puts("STAGE 3 70 [DRY-RUN] Instalar cargador BIOS Limine");
        puts("STAGE 4 85 [DRY-RUN] Formatear ext2 persistente + /home/user/hello_sdk.c");
        puts("STAGE 5 100 [DRY-RUN] Verificar checksums y sincronizar");
        printf("[fips_install] DRY_RUN_OK target=%s size_mib=%llu\n",
               target, (unsigned long long)(total_sectors / INSTALL_MIB_SECTORS));
        rc = 0;
    } else if (!assume_yes && ask_confirmation(target, &lay) != 0) {
        rc = 2;
    } else {
        rc = run_install(target, &lay, src);
    }

done:
    for (size_t i = 0; i < ESP_SOURCE_COUNT; i++) {
        if (src->esp[i].fd >= 0) close(src->esp[i].fd);
    }
    free(src);
    return rc;
}
