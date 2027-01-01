/*
 * FipSOs - sh_builtins.c
 * Core Shell Built-in Commands, System Control & Network/Storage Tools
 */

#include "sh_builtins.h"
#include "sh_posix_cmds.h"
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <fcntl.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/mman.h>

#define VMO_RING_MAGIC 0x564D4F52
#define VMO_RING_QUEUE_DEPTH 32
#define VMO_RING_OP_ECHO 1
#define VMO_RING_OP_3D_TRANSFORM 2
#define VMO_RING_OP_MEM_CRC 4

struct VmoSqEntry {
    uint32_t opcode;
    uint32_t flags;
    uint64_t user_data;
    uint64_t buffer_offset;
    uint32_t len;
    uint32_t reserved;
};

struct VmoCqEntry {
    uint64_t user_data;
    int32_t  result;
    uint32_t flags;
};

struct VmoRingHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t queue_depth;
    uint32_t flags;
    uint32_t sq_head;
    uint32_t sq_tail;
    uint32_t cq_head;
    uint32_t cq_tail;
    uint32_t sq_dropped;
    uint32_t cq_overflow;
    uint32_t reserved[6];
};

#define VFS_IOCTL_LIST_PROCESSES      0xC0105001
#define VFS_IOCTL_HWMON_REPORT        0xC0105002
#define FIPSOS_IOCTL_MSR_GP_TEST      0xC0105306
#define NET_IOCTL_PING_GATEWAY        0xC0104E01
#define NET_IOCTL_HTTP_FETCH          0xC0104E02
#define NET_IOCTL_BROWSER_FETCH_SAVE  0xC0104E03
#define DISK_IOCTL_SAVE_NOTE          0xC0104401

static int cmd_pwd(void) {
    char cwd[256];
    if (getcwd(cwd, sizeof(cwd))) {
        printf("%s\n", cwd);
        return 0;
    }
    perror("getcwd");
    return 1;
}

static int cmd_cd(const char* path) {
    const char* target = (path && *path) ? path : "/";
    if (chdir(target) != 0) {
        fprintf(stderr, "cd: no se pudo acceder a '%s': No existe el directorio\n", target);
        return 1;
    }
    return 0;
}

static int cmd_ls(const char* path) {
    const char* target = (path && *path) ? path : ".";
    DIR* dir = opendir(target);
    if (!dir) {
        fprintf(stderr, "ls: no se puede abrir '%s': No es un directorio o no existe\n", target);
        return 1;
    }

    printf("\n\033[1;34mDirectorio: %s\033[0m\n", target);
    printf("  %-10s %-12s %s\n", "TIPO", "TAMANO", "NOMBRE");
    printf("  ----------------------------------------\n");

    struct dirent* entry;
    int count = 0;
    while ((entry = readdir(dir)) != NULL) {
        count++;
        const char* type_str = (entry->d_type == DT_DIR) ? "\033[1;34m[DIR]\033[0m " :
                              ((entry->d_type == DT_CHR) ? "\033[1;33m[DEV]\033[0m " : "\033[0;37m[FILE]\033[0m");

        char fullpath[512];
        if (strcmp(target, "/") == 0) snprintf(fullpath, sizeof(fullpath), "/%s", entry->d_name);
        else snprintf(fullpath, sizeof(fullpath), "%s/%s", target, entry->d_name);

        struct stat st;
        long size = (stat(fullpath, &st) == 0) ? (long)st.st_size : 0;

        if (entry->d_type == DT_DIR) {
            printf("  %s %8ld B   \033[1;34m%s/\033[0m\n", type_str, size, entry->d_name);
        } else if (entry->d_type == DT_CHR) {
            printf("  %s %8ld B   \033[1;33m%s\033[0m\n", type_str, size, entry->d_name);
        } else {
            printf("  %s %8ld B   %s\n", type_str, size, entry->d_name);
        }
    }
    closedir(dir);
    printf("  ----------------------------------------\n");
    printf("  Total: %d entradas.\n\n", count);
    return 0;
}

static int cmd_cat(int argc, char** argv) {
    char *from_stdin[] = {"cat", "-", NULL};
    if (argc < 2) { argc = 2; argv = from_stdin; }
    int rc = 0;
    for (int i = 1; i < argc; i++) {
        const char* path = argv[i];
        int use_stdin = (strcmp(path, "-") == 0);
        if (use_stdin) clearerr(stdin);
        FILE* fp = use_stdin ? stdin : fopen(path, "r");
        if (!fp) {
            fprintf(stderr, "cat: '%s': No existe el archivo o error de lectura\n", path);
            rc = 1;
            continue;
        }
        char buf[512];
        size_t n;
        while ((n = fread(buf, 1, sizeof(buf), fp)) > 0) {
            if (fwrite(buf, 1, n, stdout) != n) { rc = 1; break; }
        }
        if (ferror(fp)) rc = 1;
        if (!use_stdin) fclose(fp);
        else clearerr(stdin);
    }
    return rc;
}

static int cmd_kill(int argc, char** argv) {
    if (argc < 2) {
        printf("Uso: kill <pid> [sig]  o  kill -<sig> <pid>\n");
        return 1;
    }
    int sig = 9;
    pid_t target = 0;
    if (argv[1][0] == '-') {
        sig = atoi(&argv[1][1]);
        if (argc >= 3) target = (pid_t)atoi(argv[2]);
    } else {
        target = (pid_t)atoi(argv[1]);
        if (argc >= 3) sig = atoi(argv[2]);
    }
    if (target <= 0) {
        fprintf(stderr, "kill: PID invalido\n");
        return 1;
    }
    if (kill(target, sig) == 0) {
        printf("kill: senal %d enviada con exito al PID %d\n", sig, (int)target);
        return 0;
    }
    perror("kill");
    return 1;
}

static int cmd_touch(const char* path) {
    if (!path || !*path) {
        printf("Uso: touch <archivo>\n");
        return 1;
    }
    FILE* fp = fopen(path, "a");
    if (!fp) {
        fprintf(stderr, "touch: no se pudo crear '%s'\n", path);
        return 1;
    }
    fclose(fp);
    printf("touch: '%s' creado o actualizado correctamente.\n", path);
    return 0;
}

static int cmd_mkdir(const char* path) {
    if (!path || !*path) {
        printf("Uso: mkdir <directorio>\n");
        return 1;
    }
    if (mkdir(path, 0755) != 0) {
        fprintf(stderr, "mkdir: fallo al crear el directorio '%s'\n", path);
        return 1;
    }
    printf("mkdir: directorio '%s' creado.\n", path);
    return 0;
}

static int cmd_rmdir(const char* path) {
    if (!path || !*path) {
        printf("Uso: rmdir <directorio>\n");
        return 1;
    }
    if (rmdir(path) != 0) {
        fprintf(stderr, "rmdir: fallo al eliminar directorio '%s'\n", path);
        return 1;
    }
    printf("rmdir: directorio '%s' eliminado correctamente.\n", path);
    return 0;
}

static int cmd_rm(const char* path) {
    if (!path || !*path) {
        printf("Uso: rm <archivo>\n");
        return 1;
    }
    if (unlink(path) != 0) {
        if (rmdir(path) == 0) {
            printf("rm: directorio '%s' eliminado correctamente.\n", path);
            return 0;
        }
        fprintf(stderr, "rm: no se pudo eliminar '%s'\n", path);
        return 1;
    }
    printf("rm: '%s' eliminado correctamente.\n", path);
    return 0;
}

static int cmd_echo(int argc, char** argv) {
    int no_nl = 0;
    int start = 1;
    if (argc > 1 && strcmp(argv[1], "-n") == 0) {
        no_nl = 1;
        start = 2;
    }
    for (int i = start; i < argc; ++i) {
        printf("%s%s", argv[i], (i + 1 < argc) ? " " : "");
    }
    if (!no_nl) printf("\n");
    return 0;
}

static void cmd_uname(int release_only) {
    struct utsname un;
    if (uname(&un) != 0) perror("uname");
    else if (release_only) puts(un.release);
    else
        printf("%s %s %s %s %s\n", un.sysname, un.nodename, un.release, un.version, un.machine);
}

int sh_ctl_ioctl(unsigned long req, void *arg) {
    int fd = open("/dev/fipsos_ctl", O_RDONLY);
    if (fd < 0) {
        return -1;
    }
    int rc = ioctl(fd, req, arg);
    int saved_errno = errno;
    close(fd);
    errno = saved_errno;
    return rc;
}

static int cmd_ps(void) {
    if (sh_ctl_ioctl(VFS_IOCTL_LIST_PROCESSES, 0) >= 0) {
        return 0;
    }
    DIR* proc = opendir("/proc");
    if (!proc) {
        fprintf(stderr, "ps: no se puede consultar el planificador de procesos\n");
        return 1;
    }
    printf("%6s  %s\n", "PID", "CMD");
    struct dirent* ent;
    while ((ent = readdir(proc)) != NULL) {
        if (!isdigit((unsigned char)ent->d_name[0])) continue;
        char cpath[280], comm[64] = "?";
        snprintf(cpath, sizeof(cpath), "/proc/%s/comm", ent->d_name);
        FILE* fp = fopen(cpath, "r");
        if (fp) {
            if (fgets(comm, sizeof(comm), fp)) {
                size_t l = strlen(comm);
                while (l > 0 && (comm[l - 1] == '\n' || comm[l - 1] == '\r')) comm[--l] = '\0';
            }
            fclose(fp);
        }
        printf("%6s  %s\n", ent->d_name, comm);
    }
    closedir(proc);
    return 0;
}

static void cmd_msr_test(void) {
    uint64_t out[4] = {0, 0, 0, 0};
    long rc = sh_ctl_ioctl(FIPSOS_IOCTL_MSR_GP_TEST, out);
    if (rc >= 0) {
        printf("[MSR #GP SAFE TEST] rc=%ld before=%llu after=%llu (hwcr_ok=%llu therm_ok=%llu)\n",
               rc, (unsigned long long)out[0], (unsigned long long)out[1],
               (unsigned long long)out[2], (unsigned long long)out[3]);
    } else {
        printf("msrtest: no se puede abrir /dev/fipsos_ctl\n");
    }
}

static void cmd_sensors(void) {
    char report[4096];
    memset(report, 0, sizeof(report));
    if (sh_ctl_ioctl(VFS_IOCTL_HWMON_REPORT, report) >= 0) {
        printf("%s\n", report);
    } else {
        printf("sensors: no se puede consultar /dev/fipsos_ctl\n");
    }
}

static void cmd_net_ping(void) {
    int net_fd = open("/dev/net/eth0", O_RDWR);
    if (net_fd >= 0) {
        int rc = ioctl(net_fd, NET_IOCTL_PING_GATEWAY, 1);
        close(net_fd);
        if (rc >= 0) {
            printf("net: Ping ICMP/ARP a 10.0.2.2 completado con exito.\n");
        } else {
            printf("net: Ping ICMP/ARP timeout o sin enlace (%d).\n", rc);
        }
    } else {
        printf("net: no se puede abrir /dev/net/eth0\n");
    }
}

static void cmd_wget(const char* url) {
    int net_fd = open("/dev/net/eth0", O_RDWR);
    if (net_fd >= 0) {
        (void)url;
        ioctl(net_fd, NET_IOCTL_HTTP_FETCH, 1);
        close(net_fd);
        printf("wget: Descarga de fipsos_pkg.txt completada y montada en VFS /downloads/\n");
    } else {
        printf("wget: no se puede abrir /dev/net/eth0\n");
    }
}

static void cmd_curl(const char* url) {
    (void)url;
    if (sh_ctl_ioctl(NET_IOCTL_BROWSER_FETCH_SAVE, (void *)1UL) >= 0) {
        printf("curl: Descargado y guardado en SATA AHCI /disk/index.html\n");
    } else {
        printf("curl: no se puede abrir /dev/fipsos_ctl\n");
    }
}

static void cmd_sync(void) {
    if (syscall(SYS_sync) < 0) {
        perror("sync");
        return;
    }
    if (sh_ctl_ioctl(DISK_IOCTL_SAVE_NOTE, (void *)1UL) >= 0) {
        printf("sync: Cache de bloques LRU volcada y nota persistente guardada en disco.\n");
    } else {
        if (errno == EROFS) {
            printf("sync: Cache de bloques LRU volcada. /disk en RAM temporal.\n");
        } else {
            perror("sync: nota de DiskFS");
        }
    }
}

static int run_ringtest(int fd) {
    void* mem = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (mem == MAP_FAILED) { perror("[ringtest] mmap"); return 1; }

    volatile struct VmoRingHeader* hdr = (volatile struct VmoRingHeader*)mem;
    if (hdr->magic != VMO_RING_MAGIC) {
        fprintf(stderr, "[ringtest] Error: Magic invalido (0x%08X)\n", hdr->magic);
        munmap(mem, 65536);
        return 1;
    }

    volatile struct VmoSqEntry* sqes = (volatile struct VmoSqEntry*)((char*)mem + 64);
    volatile struct VmoCqEntry* cqes = (volatile struct VmoCqEntry*)((char*)mem + 64 + 32 * sizeof(struct VmoSqEntry));
    char* data_buf = (char*)mem + 2048;

    uint32_t tail = hdr->sq_tail;
    strcpy(data_buf, "ZERO_SYSCALL_TEST_DATA");
    uint32_t idx0 = tail % VMO_RING_QUEUE_DEPTH;
    sqes[idx0].opcode = VMO_RING_OP_ECHO; sqes[idx0].flags = 0; sqes[idx0].user_data = 0x101;
    sqes[idx0].buffer_offset = 0; sqes[idx0].len = (uint32_t)strlen(data_buf);
    tail++;

    float* vertices = (float*)(data_buf + 128);
    vertices[0] = 10.0f; vertices[1] = 20.0f; vertices[2] = 30.0f;
    uint32_t idx1 = tail % VMO_RING_QUEUE_DEPTH;
    sqes[idx1].opcode = VMO_RING_OP_3D_TRANSFORM; sqes[idx1].flags = 0; sqes[idx1].user_data = 0x102;
    sqes[idx1].buffer_offset = 128; sqes[idx1].len = 12;
    tail++;

    uint32_t idx2 = tail % VMO_RING_QUEUE_DEPTH;
    sqes[idx2].opcode = VMO_RING_OP_MEM_CRC; sqes[idx2].flags = 0; sqes[idx2].user_data = 0x103;
    sqes[idx2].buffer_offset = 0; sqes[idx2].len = (uint32_t)strlen(data_buf);
    tail++;

    __atomic_store_n(&hdr->sq_tail, tail, __ATOMIC_RELEASE);
    printf("[ringtest] 3 peticiones encoladas en SQ. Esperando resolucion en Core 1...\n");

    int completed = 0;
    uint32_t cq_head = hdr->cq_head;
    for (int retry = 0; retry < 100000 && completed < 3; retry++) {
        uint32_t cq_tail = __atomic_load_n(&hdr->cq_tail, __ATOMIC_ACQUIRE);
        while (cq_head != cq_tail && completed < 3) {
            uint32_t cidx = cq_head % VMO_RING_QUEUE_DEPTH;
            printf("[ringtest] CQE recibido: user_data=0x%lX, res=%d\n", (unsigned long)cqes[cidx].user_data, cqes[cidx].result);
            cq_head++;
            completed++;
        }
    }
    __atomic_store_n(&hdr->cq_head, cq_head, __ATOMIC_RELEASE);
    if (completed == 3) {
        printf("\033[1;32m[ringtest] Exito: 3 transacciones Zero-Syscall completadas!\033[0m\n");
    }
    return munmap(mem, 65536) != 0 || completed != 3;
}

static int cmd_ringtest(void) {
    printf("[ringtest] Abriendo canal IPC Zero-Syscall (/dev/shm/io_ring)...\n");
    int fd = open("/dev/shm/io_ring", O_RDWR);
    if (fd < 0) fd = open("/dev/ipc/ring0", O_RDWR);
    if (fd < 0) { perror("[ringtest] open"); return 1; }
    return run_ringtest(fd);
}

static void cmd_pkg(int argc, char** argv) {
    if (argc < 2) {
        printf("Uso: pkg install <url> | pkg fetch <url> | pkg <url>\n");
        return;
    }
    const char* raw_url = (strcmp(argv[1], "install") == 0 || strcmp(argv[1], "fetch") == 0) ? ((argc > 2) ? argv[2] : "") : argv[1];
    if (!raw_url || !*raw_url) { printf("Error: URL requerida.\n"); return; }

    char host[128] = "10.0.2.2";
    int port = 8080;
    char path[256] = "";
    const char* p = (strncmp(raw_url, "http://", 7) == 0) ? raw_url + 7 : raw_url;
    const char* slash = strchr(p, '/');
    if (strpbrk(p, "\r\n") || strlen(slash ? slash : p) >= sizeof(path) - 1) return;
    if (slash) {
        snprintf(path, sizeof(path), "%s", slash);
        char host_port[128];
        size_t hlen = slash - p;
        if (hlen >= sizeof(host_port)) return;
        strncpy(host_port, p, hlen);
        host_port[hlen] = '\0';
        char* colon = strchr(host_port, ':');
        if (colon) { *colon = '\0'; port = atoi(colon + 1); }
        if (host_port[0]) snprintf(host, sizeof(host), "%s", host_port);
    } else {
        snprintf(path, sizeof(path), "/%s", p);
    }

    const char* last_slash = strrchr(path, '/');
    const char* filename = last_slash ? (last_slash + 1) : path;
    if (!filename || !*filename) filename = "downloaded_pkg.elf";

    mkdir("/disk", 0755);
    mkdir("/disk/bin", 0755);
    char dest_path[256];
    if ((size_t)snprintf(dest_path, sizeof(dest_path), "/disk/bin/%s", filename) >= sizeof(dest_path)) return;

    printf("\033[1;36m[pkg]\033[0m Conectando a %s:%d para \"%s\"...\n", host, port, path);
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) { perror("[pkg] socket"); return; }

    struct sockaddr_in saddr;
    memset(&saddr, 0, sizeof(saddr));
    saddr.sin_family = AF_INET;
    saddr.sin_port = htons(port);
    inet_pton(AF_INET, host, &saddr.sin_addr);
    if (connect(sock, (struct sockaddr*)&saddr, sizeof(saddr)) < 0) {
        perror("[pkg] connect");
        close(sock);
        return;
    }

    char req[512];
    snprintf(req, sizeof(req), "GET %s HTTP/1.0\r\nHost: %s:%d\r\nConnection: close\r\n\r\n", path, host, port);
    send(sock, req, strlen(req), 0);

    char recv_buf[4096];
    size_t used = 0, body = 0;
    ssize_t n;
    while (!body && used < sizeof(recv_buf)) {
        n = recv(sock, recv_buf+used, sizeof(recv_buf)-used, 0);
        if (n <= 0) { close(sock); return; }
        used += (size_t)n;
        body = sh_http_body_offset(recv_buf, used);
    }
    if (!body) { close(sock); return; }

    int dest_fd = open(dest_path, O_CREAT | O_WRONLY | O_TRUNC, 0755);
    if (dest_fd < 0) { perror("[pkg] open"); close(sock); return; }

    size_t first_len = used - body;
    size_t total = 0;
    if (first_len > 0) {
        ssize_t w = write(dest_fd, recv_buf + body, first_len);
        if (w > 0) total += (size_t)w;
    }
    while ((n = recv(sock, recv_buf, sizeof(recv_buf), 0)) > 0) {
        ssize_t w = write(dest_fd, recv_buf, n);
        if (w > 0) total += (size_t)w;
    }
    close(dest_fd);
    close(sock);
    printf("\033[1;32m[pkg]\033[0m Paquete \"%s\" instalado en %s (%zu B).\n", filename, dest_path, total);
}

int handle_builtin(int argc, char** argv, int* exit_code) {
    int dummy = 0;
    if (!exit_code) exit_code = &dummy;
    *exit_code = 0;
    if (argc == 0 || !argv[0] || !*argv[0]) return 0;
    const char* cmd = argv[0];

    if (strcmp(cmd, "help") == 0) { cmd_help(); return 1; }
    if (strcmp(cmd, "pwd") == 0) { *exit_code = cmd_pwd(); return 1; }
    if (strcmp(cmd, "cd") == 0) { *exit_code = cmd_cd(argc > 1 ? argv[1] : "/"); return 1; }
    if (strcmp(cmd, "ls") == 0) { *exit_code = cmd_ls(argc > 1 ? argv[1] : "."); return 1; }
    if (strcmp(cmd, "cat") == 0) { *exit_code = cmd_cat(argc, argv); return 1; }
    if (strcmp(cmd, "touch") == 0) { *exit_code = cmd_touch(argc > 1 ? argv[1] : ""); return 1; }
    if (strcmp(cmd, "mkdir") == 0) { *exit_code = cmd_mkdir(argc > 1 ? argv[1] : ""); return 1; }
    if (strcmp(cmd, "rm") == 0) { *exit_code = cmd_rm(argc > 1 ? argv[1] : ""); return 1; }
    if (strcmp(cmd, "rmdir") == 0) { *exit_code = cmd_rmdir(argc > 1 ? argv[1] : ""); return 1; }
    if (strcmp(cmd, "echo") == 0) { *exit_code = cmd_echo(argc, argv); return 1; }
    if (strcmp(cmd, "uname") == 0) { cmd_uname(argc > 1 && strcmp(argv[1], "-r") == 0); return 1; }
    if (strcmp(cmd, "ps") == 0) { *exit_code = cmd_ps(); return 1; }
    if (strcmp(cmd, "kill") == 0) { *exit_code = cmd_kill(argc, argv); return 1; }
    if (strcmp(cmd, "grep") == 0) { *exit_code = sh_cmd_grep(argc, argv); return 1; }
    if (strcmp(cmd, "head") == 0) { *exit_code = sh_cmd_head(argc, argv); return 1; }
    if (strcmp(cmd, "tail") == 0) { *exit_code = sh_cmd_tail(argc, argv); return 1; }
    if (strcmp(cmd, "wc") == 0) { *exit_code = sh_cmd_wc(argc, argv); return 1; }
    if (strcmp(cmd, "find") == 0) { *exit_code = sh_cmd_find(argc, argv); return 1; }
    if (strcmp(cmd, "sort") == 0) { *exit_code = sh_cmd_sort(argc, argv); return 1; }
    if (strcmp(cmd, "cut") == 0) { *exit_code = sh_cmd_cut(argc, argv); return 1; }
    if (strcmp(cmd, "env") == 0) { *exit_code = sh_cmd_env(argc, argv); return 1; }
    if (strcmp(cmd, "export") == 0) { *exit_code = sh_cmd_export(argc, argv); return 1; }
    if (strcmp(cmd, "unset") == 0) { *exit_code = sh_cmd_unset(argc, argv); return 1; }
    if (strcmp(cmd, "which") == 0) { *exit_code = sh_cmd_which(argc, argv); return 1; }
    if (strcmp(cmd, "df") == 0) { *exit_code = sh_cmd_df(argc, argv); return 1; }
    if (strcmp(cmd, "free") == 0) { *exit_code = sh_cmd_free(argc, argv); return 1; }
    if (strcmp(cmd, "chmod") == 0) { *exit_code = sh_cmd_chmod(argc, argv); return 1; }
    if (strcmp(cmd, "true") == 0) { *exit_code = 0; return 1; }
    if (strcmp(cmd, "false") == 0) { *exit_code = 1; return 1; }
    if (strcmp(cmd, "mem") == 0 || strcmp(cmd, "sensors") == 0 || strcmp(cmd, "hwmon") == 0) { cmd_sensors(); return 1; }
    if (strcmp(cmd, "msrtest") == 0) { cmd_msr_test(); return 1; }
    if (strcmp(cmd, "webpanel") == 0) { cmd_webpanel(argc, argv); return 1; }
    if (strcmp(cmd, "netcfg") == 0) { cmd_netcfg(argc, argv); return 1; }
    if (strcmp(cmd, "bootcfg") == 0) { cmd_bootcfg(argc, argv); return 1; }
    if (strcmp(cmd, "fw") == 0) { cmd_fw(argc, argv); return 1; }
    if (strcmp(cmd, "dmesg") == 0) { cmd_dmesg(); return 1; }
    if (strcmp(cmd, "arp") == 0) { cmd_arp(); return 1; }
    if (strcmp(cmd, "ping") == 0) { if (argc > 1) cmd_ping(argc, argv); else cmd_net_ping(); return 1; }
    if (strcmp(cmd, "net") == 0) { cmd_net_ping(); return 1; }
    if (strcmp(cmd, "wget") == 0) { cmd_wget(argc > 1 ? argv[1] : NULL); return 1; }
    if (strcmp(cmd, "curl") == 0) { cmd_curl(argc > 1 ? argv[1] : NULL); return 1; }
    if (strcmp(cmd, "sync") == 0 || strcmp(cmd, "disk") == 0) { cmd_sync(); return 1; }
    if (strcmp(cmd, "pkg") == 0) { cmd_pkg(argc, argv); return 1; }
    if (strcmp(cmd, "lsblk") == 0) { char* a[] = { "cat", "/proc/partitions", NULL }; *exit_code = cmd_cat(2, a); return 1; }
    if (strcmp(cmd, "ringtest") == 0) { *exit_code = cmd_ringtest(); return 1; }
    if (strcmp(cmd, "clear") == 0) { printf("\033[2J\033[H"); return 1; }
    if (strcmp(cmd, "poweroff") == 0 || strcmp(cmd, "shutdown") == 0 || strcmp(cmd, "reboot") == 0) {
        const int restarting = cmd[0] == 'r';
        puts(restarting ? "Sincronizando discos y reiniciando..." :
                         "Sincronizando discos y apagando ACPI S5...");
        fflush(stdout);
        if (syscall(SYS_reboot, 0xFEE1DEADUL, 672274793UL,
                    restarting ? 0x01234567UL : 0x4321FEDCUL, 0) < 0) { perror(cmd); *exit_code = 1; }
        return 1;
    }
    if (strcmp(cmd, "exit") == 0) { printf("Saliendo de FipSOs Shell.\n"); exit(argc > 1 ? atoi(argv[1]) : 0); }

    return 0;
}
