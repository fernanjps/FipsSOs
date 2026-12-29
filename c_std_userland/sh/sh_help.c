#include "sh_builtins.h"
#include <unistd.h>

void print_banner(void) {
    static const char banner_msg[] =
        "\n\033[1;36m======================================================================\033[0m\n"
        "\033[1;32m  FipSOs v10.13.0 Framekernel (x86_64 SMP | Wayland Compositor | Direct FAT32 | CoW DiskFS | Cgroups | /proc)\033[0m\n"
        "\033[1;33m  Polyglot Kernel: ASM + C11 + Rust + C++20 | System V ABI | Modular Shell\033[0m\n"
        "\033[1;35m  Boot: UEFI/BIOS Hybrid Bare-Metal Ready\033[0m\n"
        "\033[1;36m======================================================================\033[0m\n"
        "Type '\033[1;37mhelp\033[0m' for available commands, '\033[1;37mls\033[0m' to list files, or '\033[1;37mgui\033[0m' for Desktop.\n\n";
    if (write(1, banner_msg, sizeof(banner_msg) - 1) < 0) {}
}

void cmd_help(void) {
    static const char help_msg[] =
        "\n\033[1;32mFipSOs Shell - Comandos Disponibles:\033[0m\n"
        "  \033[1;37mhelp\033[0m               - Muestra esta lista de ayuda\n"
        "  \033[1;37mpwd\033[0m                - Muestra el directorio de trabajo actual (CWD)\n"
        "  \033[1;37mcd <dir>\033[0m           - Cambia de directorio\n"
        "  \033[1;37mls [dir]\033[0m           - Lista el contenido del directorio con tipos y tamanos\n"
        "  \033[1;37mcat <file>\033[0m         - Muestra el contenido de un archivo de texto\n"
        "  \033[1;37mecho [text] [> f]\033[0m  - Imprime texto o redirige a un archivo nuevo/existente\n"
        "  \033[1;37mtouch <file>\033[0m       - Crea un archivo vacio en el VFS o en /disk/ (SATA)\n"
        "  \033[1;37mmkdir <dir>\033[0m        - Crea un nuevo directorio en el VFS o en /disk/\n"
        "  \033[1;37mrmdir <dir>\033[0m        - Elimina un subdirectorio vacio de /disk/ o VFS\n"
        "  \033[1;37mrm <file>\033[0m          - Elimina un archivo del VFS y de SATA AHCI\n"
        "  \033[1;37muname [-a]\033[0m         - Informacion del sistema operativo y arquitectura\n"
        "  \033[1;37mlsblk\033[0m              - Lista discos AHCI SATA y PCIe NVMe (/proc/partitions)\n"
        "  \033[1;37mnproc\033[0m              - Muestra el numero de procesadores/nucleos activos (SMP)\n"
        "  \033[1;37mps\033[0m                 - Lista procesos y tareas del planificador\n"
        "  \033[1;37mfree / mem / sensors\033[0m - Telemetria de memoria, temperatura, NVMe y hardware\n"
        "  \033[1;37mai [--guard ...]\033[0m   - Motor IA SSE2 (/bin/fips_ai)\n"
        "  \033[1;37mdocker <cmd>\033[0m       - Contenedores Kernel (images, run, ps, inspect, rm)\n"
        "  \033[1;37mclear\033[0m              - Limpia la pantalla de la consola\n"
        "  \033[1;37medit / kilo <file>\033[0m - Editor de texto modal a pantalla completa en C\n"
        "  \033[1;37mlua [script.lua]\033[0m   - Interprete nativo Lua 5.4 (REPL o archivo)\n"
        "  \033[1;37mtcc <src.c> -o bin\033[0m - Compilador C11 nativo (TinyCC -> ELF64 estatico)\n"
        "  \033[1;37mgui\033[0m                - Lanza el Compositor de Escritorio C++20\n"
        "  \033[1;37mbusybox [applet] [args]\033[0m - Binario multi-call BusyBox v1.35.0 estatico\n"
        "  \033[1;37mcmd1 | cmd2\033[0m        - Soporte de tuberias (pipes) con redireccion POSIX\n"
        "  \033[1;37mcapp\033[0m               - Ejecuta la aplicacion de prueba C standard (/bin/c_std_app.elf)\n"
        "  \033[1;37msimd / npu\033[0m         - Motor SSE2/AVX Engine (/bin/benchmark_simd.elf o npu_infer.elf)\n"
        "  \033[1;37mavatar\033[0m             - Ejecuta el avatar 3D interactivo C++20 (/bin/avatar_cpp.elf)\n"
        "  \033[1;37mfault\033[0m              - Prueba de supervivencia ante #PF en Anillo 3 (/bin/fault_test.elf)\n"
        "  \033[1;37mfips_sec_audit\033[0m     - Auditoria Blue Team (Live RO, W^X, Firewall, seccomp y crashes)\n"
        "  \033[1;37mwebpanel <cmd>\033[0m     - Panel Web Hibrido OPNsense (start [port] | stop | status | token)\n"
        "  \033[1;37mnet / ping\033[0m         - Envia ping ARP/ICMP a la puerta de enlace PCIe e1000\n"
        "  \033[1;37mwget [path]\033[0m        - Descarga paquete HTTP por DMA y lo guarda en VFS\n"
        "  \033[1;37mcurl <url>\033[0m         - Descarga URL y la persiste en disco SATA AHCI\n"
        "  \033[1;37mpkg <url>\033[0m          - Gestor de paquetes: descarga a /disk/bin y registra binario\n"
        "  \033[1;37mringtest\033[0m            - Prueba de canal IPC Zero-Syscall sobre /dev/shm/io_ring\n"
        "  \033[1;37msync\033[0m               - Persiste una nota con timestamp en sectores LBA de SATA\n"
        "  \033[1;37mpoweroff, shutdown\033[0m - Apagado seguro ACPI S5 del equipo\n"
        "  \033[1;37mreboot\033[0m             - Reinicio por hardware de la CPU\n"
        "  \033[1;37mexit\033[0m               - Sale del shell interactivo\n\n";
    if (write(1, help_msg, sizeof(help_msg) - 1) < 0) {}
}
