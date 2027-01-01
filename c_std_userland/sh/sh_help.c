#include "sh_builtins.h"
#include <unistd.h>

void print_banner(void) {
    static const char banner_msg[] =
        "\n\033[1;36m======================================================================\033[0m\n"
        "\033[1;32m  FipSOs v10.19.1 Framekernel (x86_64 SMP | Wayland Compositor | fips_pkg | POSIX Shell | /proc)\033[0m\n"
        "\033[1;33m  Polyglot Kernel: ASM + C11 + Rust + C++20 | System V ABI | Modular Shell\033[0m\n"
        "\033[1;35m  Boot: UEFI/BIOS Hybrid Bare-Metal Ready\033[0m\n"
        "\033[1;36m======================================================================\033[0m\n"
        "Type '\033[1;37mhelp\033[0m' for available commands, '\033[1;37mfips_pkg\033[0m' for apps, or '\033[1;37mgui\033[0m' for Desktop.\n\n";
    if (write(1, banner_msg, sizeof(banner_msg) - 1) < 0) {}
}

void cmd_help(void) {
    static const char help_msg[] =
        "\n\033[1;32mFipSOs Shell v10.19.1 - Comandos Disponibles:\033[0m\n"
        "  \033[1;37mhelp / clear / exit\033[0m  - Ayuda, limpiar consola o salir\n"
        "  \033[1;37mpwd / cd / ls / cat\033[0m  - Navegacion y lectura de archivos\n"
        "  \033[1;37mtouch / mkdir / rm / rmdir / chmod\033[0m - Gestion de archivos y permisos\n"
        "  \033[1;37mgrep [-invc] / head [-n] / tail [-n]\033[0m - Busqueda y recorte de texto\n"
        "  \033[1;37mwc [-lwc] / sort [-ru] / cut [-d -f]\033[0m - Conteo, ordenacion y columnas\n"
        "  \033[1;37mfind [ruta] [-name] [-type]\033[0m - Busqueda recursiva en el VFS\n"
        "  \033[1;37menv / export / unset / which\033[0m - Entorno, PATH y resolucion de binarios\n"
        "  \033[1;37mdf [-h] / free [-kmh] / ps / uname\033[0m - Discos, memoria y procesos\n"
        "  \033[1;37mfips_pkg <update|search|install|list|run|remove>\033[0m - Gestor .apk musl (USB RW / RAM)\n"
        "  \033[1;37mOperadores POSIX\033[0m     - Tuberias (a|b|c), redirecciones (<, >, >>, 2>), $?, &&, ||, ;\n"
        "  \033[1;37mecho [-n] [texto]\033[0m    - Imprime texto con expansion de $VAR y $?\n"
        "  \033[1;37mkill / lsblk / nproc / sensors / dmesg\033[0m - Control y telemetria de hardware\n"
        "  \033[1;37medit / kilo / lua / tcc / busybox\033[0m - Herramientas de desarrollo nativas\n"
        "  \033[1;37mgui / docker / ai / fips_sec_audit\033[0m - Escritorio Wayland, contenedores, IA y seguridad\n"
        "  \033[1;37mwebpanel / netcfg / bootcfg / fw / arp / ping\033[0m - Red, firewall y Panel Web\n"
        "  \033[1;37msync / poweroff / reboot\033[0m - Sincronizacion y gestion de energia ACPI\n\n";
    if (write(1, help_msg, sizeof(help_msg) - 1) < 0) {}
}
