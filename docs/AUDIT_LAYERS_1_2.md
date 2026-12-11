# Auditoría Técnica Profunda — Capas 1 y 2 (`linux_abi/` e Integración Userland / `kernel_main/`)

- **Proyecto:** FipSOs (Framekernel híbrido `x86_64`, `#![no_std]`, `#![forbid(unsafe_code)]` fuera de `ostd/`)
- **Checkpoint auditado:** `v9.6.1`
- **Alcance:** `linux_abi/src/` completo (`syscall/`, `vfs/`, `ext2/`, `fat32/`, `diskfs/`, `tarfs.rs`, `elf.rs`, `container*.rs`, `net_80211.rs`), integración con `kernel_main/src/` (`main.rs`, `process_launch.rs`, `boot_checks.rs`) y contratos ABI con `ostd/` sin duplicar los 34 hallazgos propios de Capa 0 documentados en `docs/AUDIT_LAYER0.md` (`L0-01`–`L0-34`).
- **Metodología:** Inspección estática directa y secuencial de todo el árbol de código fuente (modo solo lectura; sin compilación ni ejecución). Las referencias `L0-xx` señalan dependencias o interacciones documentadas en Capa 0.

---

## Resumen Ejecutivo

FipSOs `v9.6.1` dispone de una base notablemente funcional para un kernel `#![no_std]` escrito en Rust seguro (`#![forbid(unsafe_code)]`): cuenta con carga ELF64 dinámica, `ext2` lectura/escritura con page cache, FAT32 con LFN, `epoll`/`poll`/`select`, contenedores con cgroup de memoria y un WebPanel embebido. Sin embargo, al evaluar la capa POSIX/Linux ABI frente a cargas de trabajo reales de software externo de Alpine (`musl`, `apk`, `curl`, `git https`, `netsurf-fb`, `busybox`, compiladores), la auditoría identifica **33 hallazgos concretos** concentrados en cuatro ejes críticos:

1. **Seguridad y aislamiento rotos en fronteras de Ring 0 / contenedores / red:** `httpd_bg` expone lectura y escritura arbitraria en `/mnt/fat0` **sin autenticación** (`L12-23`); cualquier proceso confinado puede invocar ioctls de control del host sobre `stdin` o espiar FDs ajenos vía `ioctl`/`epoll` (`L12-02`); un contenedor RAM puede truncar a 0 bytes `/bin/busybox` y `/lib/ld-fipsos.so` del host (`L12-15`); y los ioctls de firewall, red, arranque y contenedores carecen de verificación de aislamiento o capacidades (`L12-25`).
2. **Integridad de disco y concurrencia en VFS/`ext2`/`FAT32`:** `OpenInode::drop` ejecuta E/S de disco síncrona bajo `PROCESS_FD_MAP` (`SpinLock` con `IF=0`, riesgo de deadlock SMP, `L12-12`); `mkfs_ext2` limita cualquier volumen recién formateado a **128 MiB y 2,038 inodos** y `Ext2Inode::encode` destruye metadatos de inodos Linux (`i_size_high`, `i_file_acl`, `i_generation`) sin comprobar `ro_compat` (`L12-13`); `stat()` devuelve inodos constantes y `getdents64()` salta la mitad de los archivos durante `rm -rf` (`L12-14`); `page_cache::overlay_read` es un no-op para `ext2` (`L12-17`); y FAT32 impide escribir archivos nuevos >64 KiB y rompe `flock()` (`L12-19`).
3. **Agotamiento sistémico y bloqueos en capa POSIX:** el asignador global de FDs nunca recicla descriptores y un solo `dup2(0, 1024)` inutiliza `select()` en todo el sistema (`L12-01`); los sockets `AF_UNIX` bloqueantes cuelgan la CPU en un bucle infinito (`L12-24`); y `poll_bg_httpd` ejecuta `ping` de 1.4 s, E/S `ext2` y `spawn_kernel_elf` desde el hook de red (`L12-26`).
4. **Incompatibilidades ABI que bloquean `apk`, `git https`, `curl` y `netsurf-fb`:** límites diminutos de `argv`/`envp` (64/32 y pila inicial de 16 KiB) y carga completa de ELF en heap del kernel (`L12-04`); `clone(CLONE_VM|CLONE_VFORK)` incompatible con `musl` `posix_spawn()` (`L12-05`); señales RT `32..=64` descartadas silenciosamente y máscara de señales por proceso en lugar de por hilo (`L12-06`); `mmap` `MAP_PRIVATE` ansioso (`L12-07`); `sendmsg`/`recvmsg` sin `msg_name`, `sendfile()` siempre en `-EBADF` hacia TCP y `EPOLLET` sin épocas (`L12-27`, `L12-28`).

### Conteo de Hallazgos por Severidad y Área

| Área Auditada | CRÍTICO | ALTO | MEDIO | BAJO | Total |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **1. Syscalls Linux, ELF/`musl`, Procesos y Concurrencia** (`L12-01`–`L12-11`) | 2 | 6 | 2 | 1 | **11** |
| **2. VFS, Page Cache, `ext2`, `FAT32`, `diskfs` y `tarfs`** (`L12-12`–`L12-22`) | 4 | 5 | 2 | 0 | **11** |
| **3. Red POSIX, Sockets, `epoll`, Contenedores y WebPanel** (`L12-23`–`L12-33`) | 3 | 5 | 2 | 1 | **11** |
| **TOTAL CAPAS 1–2** | **9** | **16** | **6** | **2** | **33** |

---

## Sección 1 — Tabla de Syscalls Linux, Cargador ELF/`musl`, Procesos y Concurrencia

### L12-01 — Asignador global monotónico de FDs sin reciclaje y DoS trivial sobre `select()`
- **Severidad:** `CRÍTICO`
- **Archivo:Líneas:** `linux_abi/src/vfs/fd_table.rs:150-176, 260-262`; `linux_abi/src/vfs/ops.rs:79-83`; `linux_abi/src/vfs/mount.rs:513`; `linux_abi/src/syscall/fd_ops.rs:159-160, 195, 259`; `linux_abi/src/syscall/epoll/select.rs:22`
- **Símbolo / Función:** `NEXT_UNIFIED_FD`, `alloc_unified_fd()`, `reserve_unified_fd()`, `replace_table_fd()`, `sys_dup()`, `sys_pipe2()`, `sys_eventfd2()`, `run_select()`
- **Problema verificado:** Todos los descriptores del sistema se asignan mediante un único contador atómico global `NEXT_UNIFIED_FD` que arranca en `10` (elevado a `~50+` durante el montaje inicial en `vfs/mount.rs:513`), **jamás recicla FDs** al cerrarse archivos ni al terminar procesos, y además `reserve_unified_fd(fd)` avanza el contador global hasta `fd + 1`. Un simple `dup2(0, 1024)` desplaza `NEXT_UNIFIED_FD` permanentemente a `1025` para **todos los procesos del SO**.
- **Impacto real:**
  - Viola la regla POSIX del descriptor libre más bajo: patrones estándar de `busybox`/`sh`/`git`/`apk` como `close(1); dup(pipe_wr)` no obtienen el FD `1`.
  - `select()` (`select.rs:22`) rechaza `nfds > 1024` (`-EINVAL`). Tras apenas ~950 aperturas acumuladas en todo el uptime del sistema (una sola ejecución de `apk add` o `git clone`), `select()` falla permanentemente en todo el SO para `curl`, `netsurf-fb`, `busybox` y `openssl`.
  - Habilita un DoS local trivial desde cualquier proceso no privilegiado llamando `dup2(0, 1024)`.
- **Corrección recomendada:** Separar completamente el **número de FD virtual por proceso** (tabla densa indexada `0..RLIMIT_NOFILE` con reciclaje del índice libre más bajo, estilo bitmap por `ProcessFdTable`) del **ID interno del objeto abierto** (`Arc<OpenFileDescription>`). Así `dup`/`dup2` comparten descripción de archivo con offsets y flags sincronizados, `close()` libera el índice local y un proceso no puede afectar los FDs de otro.

---

### L12-02 — Ioctls administrativos del host expuestos en cualquier FD (`stdin`) y fuga de FDs entre procesos/contenedores en `ioctl` y `epoll`
- **Severidad:** `CRÍTICO`
- **Archivo:Líneas:** `linux_abi/src/syscall/fs_ioctl.rs:190-193`; `linux_abi/src/vfs/ioctl.rs:11-314, 315-575`; `linux_abi/src/vfs/telemetry.rs:119-238`; `linux_abi/src/syscall/epoll.rs:113-148, 306-315`
- **Símbolo / Función:** `sys_ioctl()`, `CapabilityVfs::ioctl()`, `dispatch_live_telemetry_ioctl()`, `active_epoll_id()`, `fd_exists()`, `poll_fd_inner()`, `sys_epoll_ctl()`
- **Problema verificado:**
  1. `CapabilityVfs::ioctl` despacha ioctls privilegiados de host **antes de verificar el dispositivo asociado al `fd`**, por lo que cualquier proceso (incluso dentro de un contenedor o sin capacidades) puede pasar `fd = 0` (`stdin`) y ejecutar: `VFS_IOCTL_TASK_CONTROL` (mata demonios del kernel `PID 1035`/`1051` o lanza `bg_downloader`), `DISK_IOCTL_SAVE_NOTE` / `DISK_IOCTL_DELETE_FILE` (escritura/borrado arbitrario en SATA fuera de `chroot` y sin `CAP_FS_WRITE`), `NET_IOCTL_BROWSER_FETCH_SAVE` (descarga HTTP + escritura SATA sin `CAP_NET`), `WIFI_IOCTL_LOAD_FW`, `FIPSOS_IOCTL_RAM_RW_PROBE`, `FIPSOS_IOCTL_MSR_GP_TEST` y los ioctls de `telemetry.rs:119-238` (exponen direcciones físicas `CR3` y tabla completa de procesos del host).
  2. En `vfs/ioctl.rs:315-575`, la consulta usa `self.devices.get(&fd)` global ignorando las remapeos por proceso (`PROCESS_FD_MAP`), y ante cualquier comando `ioctl` desconocido sobre un FD respaldado por VMO devuelve **`Ok(vmo.koid().raw())` (entero positivo)** en vez de `-ENOTTY (-25)`.
  3. En `syscall/epoll.rs:113-148, 306-315`, `active_epoll_id`, `fd_exists` y `poll_fd_inner` hacen fallback a `GLOBAL_VFS.lock().get_node(fd)` cuando el FD no está en la tabla local del proceso, permitiendo a un proceso o contenedor registrar en `epoll`/`poll` sockets, pipes o archivos de otro proceso adivinando su número global.
- **Impacto real:**
  - Compromiso total de aislamiento entre procesos y contenedores (escape de sandbox, lectura de `CR3`, escritura/borrado en disco del host y cierre de servicios del sistema).
  - Software Linux estándar (`busybox`, `musl` `isatty()`, `git`, `curl`, `python`) que sondea `TCGETS`/`TIOCGWINSZ`/`FIONREAD` sobre archivos regulares recibe un `koid` positivo en lugar de `-ENOTTY`, interpretando archivos comunes como TTYs y corrompiendo flujos binarios.
- **Corrección recomendada:**
  - Eliminar por completo el fallback a `GLOBAL_VFS.devices` en `ioctl` y `epoll`; operar exclusivamente sobre la `ProcessFdTable` del slot activo.
  - Restringir los ioctls administrativos (`TASK_CONTROL`, `DISK_IOCTL_*`, `NET_IOCTL_*`, `WIFI_IOCTL_*`, `telemetry`, `RAM_RW_PROBE`, `MSR_GP_TEST`) a un dispositivo de control dedicado (p. ej. `/dev/fipsos_ctl`), validando `container_id == 0` y capacidades explícitas.
  - Devolver `-ENOTTY (-25)` para cualquier `ioctl` no reconocido en `vfs/ioctl.rs`.

---

### L12-03 — Stubs silenciosos y syscalls POSIX ausentes (`-ENOSYS`) que rompen software real
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `linux_abi/src/syscall/musl_compat.rs:131-148, 194-230`; `linux_abi/src/syscall/dispatch_ext.rs:55, 94-105`; `linux_abi/src/syscall/compat.rs:387-419`; `linux_abi/src/syscall/fd_ops.rs:280-299`; `linux_abi/src/syscall/fs_dir.rs:172-186`; `linux_abi/src/syscall/mod.rs:150-456`
- **Símbolo / Función:** `sys_madvise()`, `sys_faccessat()`, `sys_access()`, `sys_prctl()`, `sys_set_robust_list()`, `sys_prlimit64()`, `sys_fcntl()`, `dispatch_extended_syscall()`
- **Problema verificado:**
  - **Stubs que mienten devolviendo `0`:**
    - `sys_madvise` (`musl_compat.rs:194-199`) devuelve `0` sin actuar ni siquiera en `MADV_DONTNEED (4)`, incumpliendo la garantía Linux de poner a cero páginas anónimas privadas.
    - `SYS_SETITIMER` (`dispatch_ext.rs:55`) devuelve `0` sin programar temporizador (mientras `SYS_ALARM` devuelve `-ENOSYS`).
    - `sys_set_robust_list` (`compat.rs:387-392`) ignora el puntero y no libera mutexes robustos al morir hilos.
    - `sys_prlimit64` (`compat.rs:395-419`) ignora `pid` y descarta `new_rlim` silenciosamente, además de anunciar `RLIMIT_STACK = 8 MiB` cuando la pila de usuario fija en `ostd` es de 2 MiB.
    - `sys_access` (`fs_dir.rs:172-186`) y `sys_faccessat` (`musl_compat.rs:131-148`) ignoran por completo `mode` (`R_OK`/`W_OK`/`X_OK`), verificando solo existencia.
  - **Desconexiones y rechazos rígidos:**
    - `sys_prctl` (`musl_compat.rs:201-230`) escribe `PR_SET_NAME` en `ostd::scheduler::set_slot_name`, pero `PR_GET_NAME` lee `vfs::get_process_program_name` (fuentes distintas); `PR_SET_NO_NEW_PRIVS` devuelve `-EOPNOTSUPP`.
    - `SYS_SETUID`/`SYS_SETGID` (`dispatch_ext.rs:105`) devuelven `-EPERM` para cualquier UID/GID distinto de `0` incluso ejecutándose como `root`.
    - `SYS_RENAMEAT2` (`dispatch_ext.rs:94-98`) rechaza `RENAME_NOREPLACE` y `RENAME_EXCHANGE` con `-EINVAL`.
    - `sys_fcntl` (`fd_ops.rs:280-299`) carece de `F_GETLK`/`F_SETLK`/`F_SETLKW` (bloqueos por rango de bytes POSIX).
  - **Syscalls faltantes (`-ENOSYS`):** `mremap (25)`, `accept4 (288)`, `sigaltstack (131)`, `rt_sigsuspend (130)`, `rt_sigpending (127)`, `rt_sigtimedwait (128)`, `mknod`/`mknodat (133/259)`, `setrlimit (160)`, `setresuid`/`setresgid`/`setgroups`, `getrusage (98)`, `clock_getres (229)`, `timerfd_*`, `signalfd*`, `inotify_*`, `memfd_create (319)`, `copy_file_range (326)`, `splice (275)`, `fallocate (285)`, y variantes por ruta de xattrs (`getxattr`/`lgetxattr`/`setxattr`/`lsetxattr`, mientras solo `f*xattr` devuelven `-EOPNOTSUPP`).
- **Impacto real:**
  - `musl` `mallocng`, OpenSSL y compiladores dependen de `madvise(MADV_DONTNEED)` para reciclar páginas limpias y evitar fugas de secretos/corrupción de metadatos.
  - `busybox`/`sh`/`git` usan `access(path, X_OK)` al buscar ejecutables en `$PATH`: al ignorarse `X_OK`, tratan archivos no ejecutables (p. ej. README o datos) como comandos válidos y fallan con `-ENOEXEC`.
  - `apk` y `tar` invocan `mknodat` y `lsetxattr`/`getxattr` al extraer paquetes; `git` y `sqlite3` requieren `fcntl(F_SETLK)` y `mremap`; daemons/herramientas Alpine que bajan privilegios (`setuid(nobody)`/`setgroups`) fallan con `-EPERM`.
- **Corrección recomendada:** Implementar `MADV_DONTNEED` real (poner a cero páginas anónimas privadas), validar bits `R_OK`/`W_OK`/`X_OK` en `access`/`faccessat` contra el modo `ext2`/VFS, soportar `F_GETLK`/`F_SETLK`/`F_SETLKW` reutilizando la tabla de `flock`, añadir `mremap`, `accept4`, `sigaltstack`, `rt_sigsuspend`, `mknodat` (al menos FIFOs) y devolver `-EOPNOTSUPP` en `getxattr`/`setxattr`/`l*xattr`. Unificar `PR_SET_NAME`/`PR_GET_NAME` y alinear `RLIMIT_STACK` con la pila real.

---

### L12-04 — Defectos en el cargador ELF, `execve`, `argv`/`envp`, pila inicial y lanzamiento desde `kernel_main`
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `linux_abi/src/elf.rs:141-150, 195-196, 216-222, 340-342`; `linux_abi/src/syscall/mem.rs:35`; `linux_abi/src/syscall/exec_sys.rs:36-71, 93-135, 191-194, 343-366`; `linux_abi/src/syscall/spawn_sys.rs:111-118, 333`; `ostd/src/arch/x86_64/exec_stack.rs:12, 91-93`; `kernel_main/src/process_launch.rs:103-114`
- **Símbolo / Función:** `Elf64Loader::choose_pie_base()`, `Elf64Loader::load()`, `read_user_cstr_array()`, `sys_execve()`, `spawn_kernel_elf()`, `launch_system_processes()`
- **Problema verificado:**
  1. **Doble desplazamiento PIE y colisión con `brk`:** cuando `choose_pie_base` devuelve `0` para un `ET_DYN` con `lo >= 0x40_0000`, `Elf64Loader::load` (`elf.rs:195-196`) sobrescribe `0` con `DEFAULT_PIE_BASE (0x40_0000)`, desplazándolo dos veces sobre `USER_STACK (0x60_0000..0x80_4000)` y abortando con `-ENOEXEC`. Además, binarios PIE de 2–22 MiB cargados en `0x90_0000` colisionan con el heap `brk` fijado estáticamente en `0x0200_0000` (`mem.rs:35`), ya que `reset_user_brk()` nunca ubica el inicio del heap tras `main_elf.max_vaddr`.
  2. **`PT_PHDR` y `PT_GNU_RELRO`:** `elf.rs:340-342` usa `load_bias + e_phoff` como fallback de `AT_PHDR` aunque `e_phoff` no caiga dentro de ningún `PT_LOAD`; `PT_GNU_RELRO` se parsea (`216-222`) pero nunca se protege en solo lectura tras la relocalización.
  3. **Límites diminutos de `argv`/`envp` y pila inicial de 16 KiB:** `read_user_cstr_array` (`exec_sys.rs:36-71`) impone topes rígidos de **64 argumentos, 32 variables de entorno y 1,023 bytes por cadena** (en `spawn_sys.rs:111-118`: 32/16/511 B), rechaza bytes no-UTF-8 con `-EINVAL`, lee 1 byte por llamada con suma `u64` sin comprobar overflow, y `exec_stack.rs:12, 91-93` solo mapea **4 páginas (16 KiB)** de pila inicial, fallando con `-ENOMEM` si `argv + envp` supera ~15 KiB.
  4. **Carga completa en heap del kernel y rutas de `execve` rotas:** `exec_sys.rs:93-125` lee el binario ELF íntegro en un `Vec<u8>` del heap del kernel (pánico OOM con binarios grandes como `git`, `netsurf-fb`, `gcc`), no comprueba permiso `+x` ni `S_ISREG`, y busca indebidamente `/bin` y `/disk/bin` ante rutas relativas dentro del kernel.
  5. **Hilos y limpieza post-exec:** `exec_sys.rs:191-194` devuelve `-EAGAIN` en procesos multihilo en lugar de terminar los hilos hermanos (`de_thread`); la rama `SpawnChild` (`343-366`) omite `reset_sigactions_for_exec`, `set_user_fs_base(0)`, `set_active_clear_tid(0)` y `close_cloexec_fds` cuando `exec_slot == pre_exec_slot`. Por su parte, `spawn_kernel_elf` (`spawn_sys.rs:333`) y `kernel_main/src/process_launch.rs:104` rechazan cualquier binario dinámico (`PT_INTERP`) y arrancan el proceso inicial sin `envp`.
- **Impacto real:**
  - `gcc`/`clang`, `make`, `git` (`git-remote-https` con múltiples argumentos/env) y scripts `apk` superan habitualmente los 64 argumentos o 32 variables de entorno y fallan con `-E2BIG`/`-ENOMEM`.
  - Binarios grandes de Alpine (`netsurf-fb`, `git`, `python3`, `libcrypto`/`libssl`) agotan el heap del kernel al cargarse enteros en `Vec<u8>` o colisionan con el `brk` fijo en `0x0200_0000`.
- **Corrección recomendada:** Corregir la distinción `Option<u64>` en `load()` para respetar `base = 0`; posicionar `brk_base = align_up(max_vaddr, 4096)` (o `>= 0x1000_0000` si es PIE alto); ampliar límites de `argv`/`envp` a estándares POSIX (`>= 512` args, `128 KiB` combinados con `Vec<Vec<u8>>` sin exigir UTF-8) y mapear pila inicial dinámica acorde al tamaño; streamear segmentos `PT_LOAD` desde el VFS/ext2 en chunks sin `Vec<u8>` completo del archivo; unificar el soporte `PT_INTERP` en `spawn_kernel_elf` y completar la limpieza de estado en `SpawnChild`.

---

### L12-05 — `clone(CLONE_VM|CLONE_VFORK)` roto para `musl` `posix_spawn()`, omisión de herencia en hilos y `wait4` incompleto
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `linux_abi/src/syscall/process.rs:98-185, 190-232`
- **Símbolo / Función:** `sys_clone()`, `sys_wait4()`
- **Problema verificado:**
  1. `musl` implementa `posix_spawn()`, `system()` y `popen()` invocando `clone(CLONE_VM | CLONE_VFORK | SIGCHLD, child_stack, ...)`. En `process.rs:108-185`, la creación de hilo solo se activa si `CLONE_THREAD` está presente; al faltar `CLONE_THREAD`, `CLONE_VM | CLONE_VFORK` cae en la ruta `spawn_async_cow_child` (copia CoW sin memoria compartida y sin suspender al padre). Cuando el hijo falla en `execve` e intenta escribir `errno` en la estructura en la pila del padre, la escritura queda aislada en su copia CoW y el padre nunca recibe el error real.
  2. Los flags `CLONE_NEW*` (namespaces) se ignoran silenciosamente devolviendo éxito como si el aislamiento se hubiera creado.
  3. En la rama `is_thread == true` (`process.rs:156-162`), nunca se invoca `container::on_process_fork(cid, tid)` (descuadrando `pid_count` y saltándose señales `stopping` pendientes del contenedor) y si `!share_files` se omite `cap_sys::on_fork_slot`.
  4. `sys_wait4` (`process.rs:190-232`) ignora el puntero `rusage` (dejando basura en la memoria del llamador cuando pasa un puntero no nulo) e ignora `WUNTRACED`/`WCONTINUED` (necesarios para control de trabajos en `sh`/`busybox`).
- **Impacto real:** `git` (que lanza `git-remote-https`, `index-pack`, `unpack-objects` mediante `posix_spawn`/`vfork`), `apk` (ejecución de triggers y scripts de paquetes) y `busybox`/`make` reciben códigos de error erróneos o condiciones de carrera entre padre e hijo.
- **Corrección recomendada:** Implementar soporte real de `CLONE_VFORK` (bloquear al padre hasta `execve` o `_exit` del hijo) y propagar el espacio de direcciones compartido cuando `CLONE_VM` está activo, o al menos emular `vfork` bloqueando al padre y devolviendo `-EINVAL` en `CLONE_NEW*` no soportados. Invocar siempre `container::on_process_fork` y rellenar `struct rusage` con ceros cuando `rusage != 0`.

---

### L12-06 — Señales RT (`32..=64`) descartadas silenciosamente en `rt_sigaction` y máscara de señales por proceso en lugar de por hilo
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `linux_abi/src/syscall/futex_sig.rs:99-173, 188-208` *(complementa a `L0-18` en Capa 0 sin repetirlo)*
- **Símbolo / Función:** `sys_rt_sigaction()`, `sys_rt_sigprocmask()`, `sys_tkill()`, `sys_tgkill()`
- **Problema verificado:**
  1. `sys_rt_sigaction` (`futex_sig.rs:99-151`) acepta señales `32..=64` devolviendo `0` (éxito) pero **descarta silenciosamente** el handler (`oldact` devuelve ceros y el handler nunca se registra). Además no valida `sigsetsize == 8` y realiza una lectura fallback de 8 bytes que oculta punteros parcialmente inválidos (`-EFAULT`).
  2. `sys_rt_sigprocmask` (`futex_sig.rs:154-173`) lee y modifica la máscara de señales sobre `active_pid()` (ámbito de proceso completo) en lugar del hilo/slot actual (`active_slot()`/`tid`).
  3. Faltan `sigaltstack (131)`, `rt_sigsuspend (130)`, `rt_sigpending (127)` y `rt_sigtimedwait (128)`.
- **Impacto real:** `musl` utiliza internamente señales en tiempo real (`SIGTIMER = 32`, `SIGCANCEL = 33`, `SIGSYNCCALL = 34`) para `pthread_cancel`, `setuid` sincronizado y temporizadores POSIX. Al devolver `0` sin almacenar handlers y compartir la máscara entre todos los hilos, `pthread_sigmask` en un hilo bloquea señales de todo el proceso (afectando `curl`, `git`, `netsurf-fb` y runtimes con hilos).
- **Corrección recomendada:** Extender la tabla de acciones hasta 64 señales (coordinado con `L0-18`), mover la máscara de señales (`sigmask`) al nivel de hilo/slot para que `rt_sigprocmask` sea por hilo, validar estrictamente `sigsetsize == 8` y propagar `-EFAULT` si falla la lectura completa de `sigaction`.

---

### L12-07 — `mmap` de archivos `MAP_PRIVATE` ansioso, `MAP_SHARED|MAP_ANONYMOUS` roto tras `fork()` y huecos de `MAP_FIXED`/`mremap`
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `linux_abi/src/syscall/file_mmap.rs:56-101`; `linux_abi/src/vfs/mod.rs:154-162`; `linux_abi/src/syscall/mem.rs:66-74, 115-119`
- **Símbolo / Función:** `try_mmap_regular_file()`, `CapabilityVfs::mmap()`, `sys_mmap()`, `sys_mprotect()`
- **Problema verificado:**
  1. `try_mmap_regular_file` (`file_mmap.rs:56-101`) para `MAP_PRIVATE` asigna de forma ansiosa **todos los frames físicos** del rango `len` y copia el archivo entero en bloques de 4 KiB inmediatamente, incluso si el llamador pidió `PROT_NONE` (como hace `ld-musl` para reservar la ventana virtual completa de una `.so` antes de mapear segmentos con `MAP_FIXED`) o si mapea un packfile grande de `git`. Tampoco rechaza FDs abiertos con `O_PATH`.
  2. `CapabilityVfs::mmap` (`vfs/mod.rs:154-162`) trata `MAP_SHARED | MAP_ANONYMOUS` como memoria privada CoW, rompiendo la memoria compartida padre-hijo tras `fork()`. Además trata `fd == -1` sin `MAP_ANONYMOUS` como anónimo en vez de devolver `-EBADF`.
  3. `sys_mmap` (`mem.rs:66-74, 115-119`) y `file_mmap.rs:62-66` ignoran `MAP_FIXED_NOREPLACE` y al recibir `MAP_FIXED` solo desmapean rangos del `page_cache` compartido, omitiendo la limpieza previa de mapeos anónimos privados superpuestos.
  4. `mremap (25)` devuelve `-ENOSYS`.
- **Impacto real:**
  - `ld-musl` al cargar bibliotecas pesadas (`libcrypto.so`, `libssl.so`, `libcurl.so`, `libgtk`/SDL) desperdicia decenas de MiB en reservas `PROT_NONE` o falla con `-ENOMEM`.
  - `git` (que mapea índices y packfiles con `mmap(MAP_PRIVATE)`), `apk` y `musl` `realloc()` (que usa `mremap`) sufren picos extremos de RAM o degradación severa.
  - Procesos que usan `mmap(MAP_SHARED | MAP_ANONYMOUS)` para IPC entre padre e hijo pierden toda comunicación tras `fork()`.
- **Corrección recomendada:** En `try_mmap_regular_file`, no reservar frames físicos para `PROT_NONE` ni copiar más allá de `file_size`; implementar respaldo por VMO compartido real para `MAP_SHARED | MAP_ANONYMOUS`; desmapear rangos previos completos en `MAP_FIXED` y validar `MAP_FIXED_NOREPLACE`; implementar `sys_mremap` (al menos `MREMAP_MAYMOVE`).

---

### L12-08 — Anidación de `SpinLock` con copias a usuario/allocs masivos en `cap_sys`/`cap_ipc`, `VMO_MAPPINGS` desincronizado y pérdida de mensajes IPC
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `linux_abi/src/syscall/cap_sys.rs:259-285`; `linux_abi/src/syscall/cap_ipc.rs:126-385`
- **Símbolo / Función:** `sys_cap_syscall()`, `cmd_vmo_create()`, `cmd_map_vmo()`, `cmd_unmap_vmo()`, `cmd_chan_msg_recv()`, `cmd_svc_accept()`
- **Problema verificado:**
  1. `cap_sys.rs:259-285` y `cap_ipc.rs:126-385` mantienen retenido el `SpinLock` global `PROCESS_CAP_TABLES` (`IF=0`) mientras asignan buffers en heap de hasta 64 KiB (`vec![0u8; 65536]`), DMA de 4 MiB y ejecutan `read_user_bytes`/`write_user_bytes` (que pueden disparar fallos CoW tomando `COW_PAGE_LOCK`/`FRAME_LOCK`), creando inversión de locks y latencias largas con interrupciones deshabilitadas.
  2. `cmd_map_vmo` y `cmd_unmap_vmo` (`cap_ipc.rs:141-227`) nunca adquieren `page_cache::lock_vm_operations()`, omiten por completo la verificación de cuota cgroup del contenedor (`check_and_reserve_cgroup_pages`), y dejan entradas huérfanas en `VMO_MAPPINGS` si el proceso desmapea la dirección con `sys_munmap` o ejecuta `execve`.
  3. En `cmd_chan_msg_recv` y `cmd_svc_accept`, el mensaje/conexión se extrae de la cola **antes** de validar y copiar al buffer de usuario; si `write_user_bytes` falla (`-EFAULT`) o el buffer es pequeño (`-EMSGSIZE`), el mensaje y los handles adjuntos se pierden irremediablemente.
  4. `ServiceListener` registra nombres globales sin aislar por `container_id` ni exigir capacidad fuera de nombres GUI.
- **Impacto real:** Deadlock potencial en SMP bajo contención IPC/memoria, fuga de handles/VMOs al hacer `execve`, bypass de límites de RAM en contenedores y secuestro de nombres de servicio IPC desde contenedores.
- **Corrección recomendada:** Clonar el `Arc<dyn KernelObject>` bajo `PROCESS_CAP_TABLES`, soltar el lock antes de allocar o acceder a memoria de usuario; usar patrón *peek-copy-pop* en `recv`/`accept`; sincronizar `VMO_MAPPINGS` con `lock_vm_operations()`, `sys_munmap` y `execve`; aislar el namespace de `ServiceListener` por `container_id`.

---

### L12-09 — Reloj `CLOCK_REALTIME`/`gettimeofday` no monotónico con saltos hacia atrás y `sysinfo.procs` hardcodeado
- **Severidad:** `MEDIO`
- **Archivo:Líneas:** `linux_abi/src/syscall/sysinfo.rs:44-58, 70-98`; `linux_abi/src/syscall/musl_compat.rs:361-378`; `linux_abi/src/syscall/compat.rs:475-479`
- **Símbolo / Función:** `sys_clock_gettime()`, `sys_gettimeofday()`, `sys_clock_nanosleep()`, `sys_sysinfo()`
- **Problema verificado:** `sys_clock_gettime(CLOCK_REALTIME)` y `sys_gettimeofday` combinan los segundos leídos directamente del RTC CMOS con los centisegundos de un contador independiente (`timer_ticks() % 100`). Como el borde de cambio del segundo del RTC no está sincronizado con `timer_ticks() % 100 == 0`, el reloj sufre saltos hacia atrás de hasta **990 ms cada segundo** y mantiene una granularidad gruesa de 10 ms sin interpolación TSC. Adicionalmente, `sys_sysinfo` devuelve siempre `procs = 3` en lugar del conteo real de slots ocupados.
- **Impacto real:** OpenSSL/TLS (validación de certificados y timeouts de handshake), `curl`, `git` (timestamps de índice y `stat` cache) y `make` (comparación de mtimes sub-segundo) observan tiempo retrógrado y timeouts erráticos.
- **Corrección recomendada:** Calibrar una única base `BOOT_EPOCH_NS` en el arranque (RTC + TSC/ticks) y derivar `CLOCK_REALTIME = BOOT_EPOCH_NS + monotonic_ns()` interpolando sub-ticks con `read_tsc()`. Leer el número real de procesos desde `ostd::scheduler::occupied_slots_snapshot().len()` en `sys_sysinfo`.

---

### L12-10 — `pread64`/`pwrite64` con alloc de 4 MiB bajo `GLOBAL_VFS`, `writev` parcial corrupto, `lseek` bloqueado en FDs 0–2 y límites rígidos `PATH_MAX=255` / `truncate<=16 MiB`
- **Severidad:** `MEDIO`
- **Archivo:Líneas:** `linux_abi/src/syscall/file_pos_io.rs:61-62, 91-92`; `linux_abi/src/syscall/compat.rs:79-151`; `linux_abi/src/syscall/fs.rs:532-534`; `linux_abi/src/syscall/fs_dir.rs:330-352, 421, 452`
- **Símbolo / Función:** `sys_pread64()`, `sys_pwrite64()`, `sys_readv()`, `sys_writev()`, `sys_lseek()`, `read_user_cstr_path()`, `sys_ftruncate()`, `sys_truncate()`
- **Problema verificado:**
  1. `sys_pread64` y `sys_pwrite64` (`file_pos_io.rs:61-62, 91-92`) reservan `vec![0u8; take]` de hasta **4 MiB** en el heap del kernel mientras retienen `GLOBAL_VFS.lock()` (pánico OOM y contención prolongada).
  2. `sys_writev` (`compat.rs:116-151`) continúa iterando los `iovec` siguientes tras una escritura parcial en vez de retornar inmediatamente los bytes escritos, corrompiendo flujos en pipes y sockets; además calcula `iov_ptr + i*16` y suma `total` sin aritmética saturada/comprobada.
  3. `sys_lseek` (`fs.rs:532-534`) devuelve incondicionalmente `-ESPIPE` para `fd <= 2`, incluso si el shell redirigió `stdin`/`stdout`/`stderr` a un archivo regular mediante `dup2`.
  4. `read_user_cstr_path` (`fs_dir.rs:330-352`) fija **`PATH_MAX = 255`** (Linux: `4096`) y lee 1 byte por iteración; `sys_ftruncate`/`sys_truncate` (`421, 452`) imponen un tope artificial de **16 MiB** (`-EINVAL` por encima).
- **Impacto real:** Redirecciones de shell (`cmd < archivo` con `lseek`), repositorios `git` o árboles `apk`/contenedores con rutas >255 caracteres (`-ENAMETOOLONG`), archivos/bases de datos >16 MiB y peticiones HTTP/TLS grandes con `writev` (`musl` `stdio` usa `writev` sistemáticamente) fallan o corrompen datos.
- **Corrección recomendada:** Procesar `pread64`/`pwrite64` en chunks de 16–64 KiB; detener el bucle de `writev` en la primera escritura parcial o error y usar `checked_add`; comprobar en `sys_lseek` el tipo real del nodo en `PROCESS_FD_MAP` en vez de `fd <= 2`; elevar `PATH_MAX` a `4096` (leyendo por bloques de 64–256 B) y eliminar el tope de 16 MiB en `truncate`/`ftruncate`.

---

### L12-11 — Acoplamiento rígido a 32 slots en `linux_abi`, `umask` inoperante y spam de consola serial/FB en syscalls calientes
- **Severidad:** `BAJO`
- **Archivo:Líneas:** `linux_abi/src/syscall/tty_sys.rs:38, 41, 68`; `linux_abi/src/syscall/musl_compat.rs:45`; `linux_abi/src/syscall/fs.rs:319`; `linux_abi/src/syscall/process.rs:190-232`; `linux_abi/src/syscall/fs_dir.rs:203-204, 255-256`
- **Símbolo / Función:** `READ_START`, `SLOT_UMASKS`, `reclaim_dead_process_fds()`, `sys_unlink()`, `sys_rmdir()`, `sys_wait4()`
- **Problema verificado:** `tty_sys.rs` indexa `[AtomicU64; 32]` con el slot activo (pánico out-of-bounds en cuanto `L0-17` amplíe `MAX_PROCESS_SLOTS` más allá de 32), `musl_compat.rs` almacena `SLOT_UMASKS: [u16; 32]` pero nunca aplica `umask` al crear archivos/directorios, y `fs.rs:319` recorre `2..32u64`. Además, syscalls frecuentes (`unlink`, `rmdir`, `fork`, `wait4`, `brk`, `mmap`, `munmap`, `socket`, `getpid`) escriben `early_println!` (y `fb_println!` en `unlink`/`rmdir`), degradando severamente el rendimiento bajo cargas intensivas de `apk`/`git`.
- **Impacto real:** Pánico al escalar la tabla de procesos (`L0-17`), permisos por defecto incorrectos (0777/0666 sin enmascarar) y cuellos de botella de varios segundos por impresión UART/framebuffer durante instalaciones de paquetes o `git checkout`.
- **Corrección recomendada:** Importar `ostd::scheduler::MAX_PROCESS_SLOTS` en todos los arreglos por slot, aplicar `umask` en `open(O_CREAT)`/`mkdir`, y condicionar el logging de syscalls a un flag de depuración desactivado por defecto.

---

## Sección 2 — VFS, Page Cache, Sistemas de Archivos `ext2`, `FAT32`, `diskfs` y `tarfs`

### L12-12 — Deadlock / E/S de disco síncrona con `IF=0` por `OpenInode::drop` bajo `PROCESS_FD_MAP`
- **Severidad:** `CRÍTICO`
- **Archivo:Líneas:** `linux_abi/src/ext2/open_inode.rs:78-97`; `linux_abi/src/vfs/fd_table.rs:147, 253, 362-368, 392, 416-428`
- **Símbolo / Función:** `OpenInode::drop()`, `replace_table_fd()`, `clone_process_fds()`, `cleanup_process_fds()`
- **Problema verificado:** `OpenInode::drop` (`open_inode.rs:78-97`) toma `EXT2_FS.lock()` y ejecuta E/S de disco síncrona (`truncate_inode_blocks`, `free_inode`, `write_block`) cuando cae la última referencia `Arc<OpenInode>` de un archivo `ext2` previamente desenlazado (`unlink` de archivo abierto). Sin embargo, `vfs/fd_table.rs` elimina y destruye nodos `VfsDeviceNode` que contienen `Option<Arc<OpenInode>>` (explícitamente en `cleanup_process_fds` líneas 422–427, `replace_table_fd` línea 253 y `clone_process_fds` líneas 364–368) **mientras mantiene tomado el `SpinLock` `PROCESS_FD_MAP` (`IF=0`)**. Además, `cleanup_process_fds` puede invocarse desde el hook de salida en ISR de timer (`L0-13`).
- **Impacto real:** Cualquier programa Linux que use el patrón estándar *unlink-while-open* (`apk`, `git`, `curl`, `sqlite3`, compiladores para archivos temporales) dispara E/S AHCI/NVMe dentro de un `SpinLock` con interrupciones deshabilitadas, provocando deadlock en SMP o congelamiento total si el hilo interrumpido ya retenía `EXT2_FS`.
- **Corrección recomendada:** Extraer todos los `VfsDeviceNode` / `Arc<OpenInode>` a un `Vec` local bajo `PROCESS_FD_MAP`, soltar `PROCESS_FD_MAP` y solo entonces ejecutar `drop()` fuera de cualquier `SpinLock`. En contexto de salida en ISR (`L0-13`), diferir la liberación de `OpenInode` a una cola diferida drenada fuera de interrupción.

---

### L12-13 — Límites críticos de capacidad en `ext2` (`128 MiB / 2,038 inodos` en `mkfs`, `16 GiB` en GDT) y destrucción silenciosa de metadatos/bloques
- **Severidad:** `CRÍTICO`
- **Archivo:Líneas:** `linux_abi/src/ext2/superblock.rs:113-116, 249-253, 306-311`; `linux_abi/src/ext2/mod.rs:66, 226-255`; `linux_abi/src/ext2/inode.rs:59-77, 168-175, 191-230, 388-449`
- **Símbolo / Función:** `mkfs_ext2()`, `Ext2Superblock::parse()`, `Ext2Fs::mount()`, `Ext2Inode::encode()`, `Ext2Inode::block_of()`, `truncate_inode_blocks()`
- **Problema verificado:**
  1. **`mkfs_ext2` limitado a 1 solo grupo de bloques:** `superblock.rs:306, 311` limita `mkfs_ext2` a `1` grupo (`32,768` bloques de 4 KiB = **128 MiB máximo** de partición utilizable) y **`DEFAULT_INODES_PER_GROUP = 2048`** (**solo 2,038 inodos libres** tras los 10 reservados).
  2. **Límite de 16 GiB al montar volúmenes existentes:** `ext2/mod.rs:66` y `superblock.rs:249-253` leen una tabla de descriptores de grupo (GDT) de **un único bloque** (`groups_count <= 4096 / 32 = 128` grupos = 16 GiB máximo), rechazando discos reales modernos de 32–512 GiB.
  3. **Destrucción silenciosa de campos del inodo y falta de validación `ro_compat`:** `Ext2Inode::encode` (`inode.rs:59-77, 168-175`) ejecuta `b[..128].fill(0)` antes de serializar y nunca preserva `i_generation`, `i_file_acl` (filtrando permanentemente el bloque de xattrs/ACLs), `i_size_high` (truncando silenciosamente archivos >4 GiB) ni `i_osd2`. Peor aún, `superblock.rs:113-116` nunca comprueba `s_feature_ro_compat`, montando en lectura-escritura volúmenes `ext2` creados en Linux con `SPARSE_SUPER`, `LARGE_FILE` o `METADATA_CSUM` sin actualizar checksums ni copias de respaldo.
  4. **Sin indirección triple (`i_block[14]`):** `inode.rs:191-230, 388-449` ignora `i_block[14]`; al truncar o borrar archivos grandes creados en Linux se fugan todos sus bloques triplemente indirectos. Además, `Ext2Fs::mount` (`mod.rs:226-255`) nunca marca `s_state` como sucio al montar.
- **Impacto real:**
  - En un disco instalado con `mkfs_ext2`, **2,038 inodos se agotan de inmediato** durante `apk add git curl netsurf` o al clonar un repositorio mediano (un rootfs Alpine mínimo + `git` + headers/CA certs supera fácilmente 2,500–5,000 archivos), devolviendo `-ENOSPC` aunque sobre espacio en disco.
  - Montar una partición `ext2` formateada en Linux (>16 GiB o con inodos de 256 B / xattrs / `LARGE_FILE`) corrompe silenciosamente los metadatos del volumen.
- **Corrección recomendada:**
  - Implementar `mkfs_ext2` multigrupo dinámico escalando `groups_count` al tamaño real de la partición (y `inodes_per_group = 8192` o 1 inodo por cada 16 KiB).
  - Soportar GDT multibloque en `Ext2Fs::mount` y `sync_meta` para eliminar el techo de 16 GiB.
  - En `Ext2Inode::write_inode`, hacer *read-modify-write* preservando los bytes no tocados (tanto dentro de los 128 B como la extensión `128..inode_size` en inodos de 256 B), validar `s_feature_ro_compat` (rechazando o montando solo lectura features no soportadas) e implementar `i_block[14]` en lectura y `truncate_inode_blocks`.

---

### L12-14 — Inodos duplicados/falsos en `stat()` y omisión de la mitad de archivos en `rm -rf` por `getdents64()`
- **Severidad:** `CRÍTICO`
- **Archivo:Líneas:** `linux_abi/src/syscall/compat.rs:57, 276, 297, 308, 322, 335`; `linux_abi/src/syscall/musl_compat.rs:184-185`; `linux_abi/src/syscall/fs_dir.rs:112-165`
- **Símbolo / Función:** `fill_linux_stat()`, `sys_stat()`, `sys_lstat()`, `sys_fstat()`, `sys_newfstatat()`, `sys_getdents64()`
- **Problema verificado:**
  1. `st_dev` está hardcodeado a `1` en todos los sistemas de archivos (`RAM`, `ext2`, `FAT32`, `diskfs`), y `st_ino` devuelve constantes idénticas: `300` para **todos** los archivos/directorios de FAT32, `200` para todo `diskfs`, `2` para todos los directorios RAM y `150` para todos los symlinks RAM.
  2. `sys_getdents64` (`fs_dir.rs:112-165`) sintetiza un `d_ino = (offset + idx + 1) * 100` que no coincide con `stat()`, trunca nombres a 235 bytes (POSIX `NAME_MAX = 255`), y **re-enumera el directorio por índice numérico `offset` en cada chunk**. Cuando un proceso borra entradas mientras itera un directorio (`unlink` dentro de un bucle `readdir`), los elementos restantes se desplazan hacia la izquierda y el índice `offset` salta aproximadamente la mitad de las entradas.
- **Impacto real:**
  - `rm -rf`, `apk del`, `apk upgrade` y `git clean -fd` dejan archivos sin borrar y fallan en `rmdir()` con `-ENOTEMPTY`.
  - `cp` y `mv` comparan `(st_dev, st_ino)` y rechazan copiar/mover archivos en FAT32/RAM alegando `"are the same file"`.
  - `find` detecta falsos bucles de directorios en RAM/FAT32 y aborta el recorrido; `tar` trata archivos distintos en FAT32 como hardlinks entre sí.
- **Corrección recomendada:** Asignar `st_dev` único por punto de montaje/FS; usar el inodo real de `ext2`, el cluster inicial (o hash determinista de entrada de directorio) en FAT32 y un ID único persistente por entrada en RAM/DiskFS; en `getdents64`, usar la posición real de byte en disco en `ext2` o un cursor snapshot almacenado en el descriptor de directorio abierto para que `unlink` concurrente nunca salte entradas, soportando `NAME_MAX = 255`.

---

### L12-15 — Contenedor RAM puede truncar a 0 bytes binarios y librerías del host (`/bin/busybox`, `/lib/ld-fipsos.so`) mediante `open(..., O_TRUNC)`
- **Severidad:** `CRÍTICO`
- **Archivo:Líneas:** `linux_abi/src/vfs/ops.rs:69-79`; `linux_abi/src/vfs/links.rs:298-307`; `linux_abi/src/container_ctl.rs:225-229, 254-279`; `linux_abi/src/container_img.rs:183-187`
- **Símbolo / Función:** `CapabilityVfs::open_file()`, `sync_shared_handle_size()`, `share_vfs_file()`, `seed_container_images()`, `clone_vfs_rootfs_zerocopy()`
- **Problema verificado:** `seed_container_images` y `clone_vfs_rootfs_zerocopy` implementan el clonado "Zero-Copy" registrando exactamente el **mismo `HandleId` de VMO** del host (`/bin/busybox`, `/lib/ld-fipsos.so`, `/bin/fipsos_sh.elf`, `/bin/lua`, `/bin/fips_ai`, `/models/avatar_v1.bin`) bajo `/containers/base-rootfs/...` y `/containers/<clon>/...`. Al abrir cualquier archivo registrado con `O_TRUNC`, `CapabilityVfs::open_file` (`ops.rs:69-79`) **no verifica `O_WRONLY`/`O_RDWR` ni `Rights::WRITE`** en el handle, pone `file_size = 0` e invoca `sync_shared_handle_size(self, meta.handle, 0)` (`links.rs:298-307`), que pone a cero `meta.file_size` en **todas las rutas de `registered_files` que comparten ese `HandleId` en el host y en todos los demás contenedores**.
- **Impacto real:** Un solo comando desde dentro de un contenedor (`open("/bin/busybox", O_RDONLY | O_TRUNC)` o `> /lib/ld-fipsos.so`) deja inutilizable al instante el shell, `busybox` y el cargador dinámico del sistema host y de todos los contenedores en ejecución.
- **Corrección recomendada:** Rechazar `O_TRUNC` si no está activo `O_WRONLY`/`O_RDWR` o si el `HandleId` no posee `Rights::WRITE` (devolver `-EACCES`/`-EROFS`), otorgar solo `Rights::READ | Rights::MAP` a binarios compartidos de `tarfs`/imágenes base, e implementar *copy-on-write* al abrir para escritura un archivo compartido entre contenedores.

---

### L12-16 — Fugas permanentes de bloques en `ext2`, ventana no atómica en `rename()` y `truncate_ext2_inode` defectuoso
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `linux_abi/src/ext2/inode.rs:241-315, 348-386`; `linux_abi/src/ext2/alloc.rs:50-60`; `linux_abi/src/ext2/ops_dir.rs:219-230`; `linux_abi/src/ext2/dir.rs:124-195, 257`; `linux_abi/src/vfs/ext2_io.rs:205-213`
- **Símbolo / Función:** `write_inode_data()`, `get_or_alloc_data_block_raw()`, `alloc_block_raw()`, `rename()`, `add_dir_entry()`, `truncate_ext2_inode()`
- **Problema verificado:**
  1. Si `write_inode_data` falla a mitad de escritura (`-ENOSPC` o `-EIO`), retorna `Err` sin llamar a `write_inode` ni liberar los bloques de datos o bloques indirectos recién asignados en los bitmaps -> **fuga permanente de bloques en disco** hasta ejecutar `fsck`.
  2. `alloc_block_raw` (`alloc.rs:50-60`) ejecuta `fs.sync_meta()` en cada bloque individual de 4 KiB (amplificación de escritura 4× por bloque).
  3. `ext2::rename` (`ops_dir.rs:219-230`) inserta la nueva entrada de directorio antes de eliminar la anterior sin incrementar temporalmente `i_links_count`, dejando ante corte de energía dos entradas apuntando a un inodo con `i_links_count == 1`; tampoco actualiza `i_mtime`/`i_ctime` de los directorios en `dir.rs:124-195, 257`.
  4. `truncate_ext2_inode` (`vfs/ext2_io.rs:205-213`) asigna `vec![0u8; len]` en el heap del kernel al extender archivos (pánico OOM hasta 16 MiB) y pasa `n` (bytes escritos) en lugar de `len` (nuevo tamaño) a `page_cache::resize_ext2(inode, n)`. Además `read_ext2_node`/`write_ext2_node` nunca comprueban `O_RDONLY`/`O_WRONLY`.
- **Impacto real:** Corrupción silenciosa del disco ante `-ENOSPC` o reinicio durante `apk add`/`git pull` (ambos dependen de `rename()` atómico de `/lib/apk/db/installed` y `.git/index.lock` -> `.git/index`), rendimiento muy pobre en escrituras secuenciales y truncados erróneos en `page_cache`.
- **Corrección recomendada:** Hacer rollback de bloques asignados en error (o persistir el inodo parcial si se escribieron bytes), agrupar `sync_meta()` al final de cada `write_inode_data`, incrementar `i_links_count` antes de insertar el nuevo dirent en `rename` (y decrementarlo tras remover el viejo), actualizar `mtime`/`ctime` de directorios, usar escritura por chunks o archivo disperso en `truncate_ext2_inode` pasando `len` correcto a `resize_ext2`, y verificar `O_ACCMODE` en lectura/escritura.

---

### L12-17 — Incoherencia de `page_cache` en `ext2`, carrera `writeback` vs `write()` y fuga de `VmFrame` en cuarentena
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `linux_abi/src/vfs/page_cache/overlay.rs:6-10`; `linux_abi/src/vfs/page_cache/writeback.rs:50-68`; `linux_abi/src/vfs/page_cache.rs:94-106, 279, 314, 325-330`; `linux_abi/src/vfs/ext2_io.rs:196-198, 243`; `linux_abi/src/vfs/ops.rs:521`
- **Símbolo / Función:** `overlay_read()`, `flush_keys()`, `cleanup_process_mappings()`, `invalidate_or_quarantine()`, `fat_identity()`
- **Problema verificado:**
  1. `overlay_read` (`overlay.rs:6-10`) solo consulta `fat_identity(file_path)` y es un **no-op total para rutas `ext2`**. En consecuencia, `read_all_by_path` (`ops.rs:521`, usado por `execve`), `mmap_ext2_private` (`ext2_io.rs:243`) y `file_nodes.rs:187` leen datos obsoletos de disco ignorando páginas sucias en `page_cache` procedentes de un `mmap(MAP_SHARED)` en `ext2`.
  2. Carrera entre `flush_keys` (`writeback.rs:50-68`) y `write_ext2_node` (`ext2_io.rs:196-198`): `flush_keys` suelta el lock del caché antes de escribir en disco sin coordinar con `write()`, permitiendo que un writeback atrasado sobrescriba datos más recientes escritos por `sys_write`.
  3. En `page_cache.rs:279, 314`, las entradas marcadas `quarantined` nunca se purgan y **fugan permanentemente `VmFrame`** (violando `UsedFr delta = +0 frames`).
  4. `cleanup_process_mappings` (`page_cache.rs:325-330`) ejecuta `writeback` a disco directamente desde el hook de terminación de procesos de `ostd`, que según `L0-13` puede correr en contexto de ISR.
  5. En FAT32 (`page_cache.rs:94-106`), la clave del caché es un hash FNV-1a de la ruta: tras `unlink` + recreación o `rename`, páginas antiguas reaparecen en el nuevo archivo.
- **Impacto real:** Corrupción de bases de datos `sqlite3`/índices `git`/`apk` que combinan `mmap(MAP_SHARED)` y `read()`/`write()`, fugas de memoria física irrecuperables y riesgo de deadlock en cierre de procesos.
- **Corrección recomendada:** Extender `overlay_read` para consultar por `(DevId::Ext2, inode_num)`, serializar writeback y `write_ext2_node` con el mismo lock de coherencia por inodo, purgar entradas `quarantined` al caer su último mapeo (`refcount == 0`), mover el writeback de salida fuera de contexto ISR e invalidar/generacionar claves FAT32 en `unlink`/`rename`.

---

### L12-18 — Semántica VFS rota: reserva ansiosa de 512 KiB/1.5 MiB en RAM, `O_EXCL`/`O_RDONLY`/`O_DIRECTORY` ignorados, `vfs_rename` incompleto y VMO único de 4 KiB en `/proc` y `/sys`
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `linux_abi/src/vfs/ops.rs:66-130, 187-351`; `linux_abi/src/vfs/mount.rs:421`; `linux_abi/src/vfs/links.rs:15, 141-162, 310-367`; `linux_abi/src/syscall/fs_dir.rs:494-503`; `linux_abi/src/syscall/musl_compat.rs:317-324`
- **Símbolo / Función:** `CapabilityVfs::open_file()`, `CapabilityVfs::read_file()`, `CapabilityVfs::write_file()`, `resolve_path_follow()`, `vfs_rename()`, `sys_fchmod()`, `sys_fchown()`
- **Problema verificado:**
  1. **Desperdicio extremo de RAM:** cada `open(O_CREAT)` en RAM/tmpfs (`ops.rs:107-113`) asigna de inmediato un VMO fijo de **512 KiB** (128 frames), o **1.5 MiB** (384 frames) bajo `/containers/...`. Crear 100 archivos temporales de 10 bytes en `/tmp` consume 50 MiB de RAM física y provoca pánico OOM; además impone un tamaño máximo fijo de 512 KiB.
  2. **Violaciones POSIX en `open`/`read`/`write`:** `O_CREAT` crea automáticamente directorios padre inexistentes (`record_parent_dirs`, violando `-ENOENT`); `O_CREAT | O_EXCL` se ignora en RAM/DiskFS/FAT32 (rompe `mkstemp` y el bloqueo `.git/index.lock`); `O_DIRECTORY` y `O_WRONLY` sobre directorios se ignoran; `read_file`/`write_file` no verifican `O_RDONLY`/`O_WRONLY`.
  3. **Symlinks y `rename()`:** `MAX_SYMLINK_DEPTH = 8` (`links.rs:15`) frente al estándar Linux de 40 produce `-ELOOP` espurios; `..` colapsa componentes sin verificar que los directorios intermedios existan ni sean directorios (`links.rs:141-146`); `vfs_rename` (`links.rs:310-367`) **carece por completo de soporte FAT32** (`-ENOENT`), no persiste renombrados en `diskfs`, destruye hijos al renombrar directorios RAM, omite `-EXDEV` entre FAT32/RAM/DiskFS y borra un symlink destino **antes** de verificar que el origen exista.
  4. **VMO compartido de 4 KiB para `/proc/*` y `/sys/*`:** `mount.rs:421` y `ops.rs:88-100` reescriben un único VMO global de 4096 B al abrir `/proc/cpuinfo`, `/sys/fipsos/hwmon`, etc. Dos lectores concurrentes se pisan el contenido, y cualquier salida >4096 B (p. ej. `/proc/cpuinfo` con >6 CPUs o `/sys/fipsos/hwmon` extenso) falla con `-EIO`.
  5. **TOCTOU en `fchmod`/`fchown`:** `fs_dir.rs:494-503` y `musl_compat.rs:317-324` resuelven el FD de vuelta a `node.path` en vez de operar sobre `node.ext2_inode`, fallando en FDs desenlazados o renombrados.
- **Impacto real:** `git` falla al crear `.git/index.lock` con `O_EXCL` en `/tmp`/FAT32 o renombrar en FAT32; `apk` y compiladores agotan la RAM creando temporales en `/tmp`; scripts y utilidades que leen `/proc` bajo concurrencia ven datos truncados o corruptos.
- **Corrección recomendada:** Reemplazar la reserva fija de 512 KiB/1.5 MiB en RAM VFS por crecimiento dinámico por páginas (o `Vec<u8>`/VMO redimensionable desde 4 KiB); hacer cumplir `O_EXCL`, `O_DIRECTORY`, `O_ACCMODE` y exigir padres existentes en `O_CREAT`; generar snapshots por FD abierto (no VMO global) para `/proc` y `/sys`; elevar `MAX_SYMLINK_DEPTH` a 40; añadir soporte `rename` en FAT32/DiskFS y mover el borrado del destino tras validar el origen; operar `fchmod`/`fchown` directamente sobre `OpenInode`.

---

### L12-19 — Integridad y límites de FAT32: tope de escritura de +64 KiB, último cierre gana, `/mnt/nvme0`/`/mnt/usb0` rotos sin `/mnt/fat0`, `flock()` inoperante y corrupción LFN/8.3
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `linux_abi/src/vfs/file_nodes.rs:11-71, 174-223`; `linux_abi/src/vfs/flock.rs:25-33, 74-89`; `linux_abi/src/fat32/mod.rs:335-392`; `linux_abi/src/fat32/dir_ops.rs:302-346, 365-453`; `linux_abi/src/fat32/lfn.rs:112-128`; `linux_abi/src/fat32/fat_table.rs:78`
- **Símbolo / Función:** `open_backing_fs()`, `FileKey::from_node()`, `fat32::read_file()`, `write_slot_records()`, `generate_short_name()`, `read_cluster_chain()`
- **Problema verificado:**
  1. `open_backing_fs` (`file_nodes.rs:11-71`) carga el archivo FAT32 completo en un VMO nuevo por cada `open()` con un margen fijo de crecimiento de **+64 KiB**: resulta imposible crear o escribir un archivo nuevo >64 KiB en FAT32, y dos aperturas simultáneas del mismo archivo se sobrescriben al cerrarse (*last-close-wins*).
  2. `file_nodes.rs` comprueba `fat32::is_mounted()` (solo el volumen 0 `/mnt/fat0`), haciendo fallar `open()` sobre `/mnt/nvme0` o `/mnt/usb0` cuando `/mnt/fat0` no está montado.
  3. Como cada `open()` en FAT32 recibe un `HandleId` de VMO distinto, `flock.rs:25-33` (`FileKey::Vmo`) nunca coincide entre procesos -> **`flock()` jamás bloquea en FAT32**.
  4. En `fat32/mod.rs:335-392`, los lectores (`read_file`, `list_dir`, `stat_path`) no adquieren `FILE_MUTATIONS`, corriendo carreras contra escritores y `unlink`.
  5. `dir_ops.rs:365-453` fuga clusters en errores de escritura/creación; `write_slot_records` (`302-346`) gestiona mal el marcador de fin `0x00` y relee/reescribe el cluster hasta 21 veces para una entrada LFN; `lfn.rs:112-128` colapsa en `FIPS~99` tras 99 nombres similares (duplicados 8.3 corrompiendo el directorio) y graba timestamps en 0; `fat_table.rs:78` usa `chain.contains(&cur)` con complejidad $O(N^2)$ hasta 65,536 clusters.
- **Impacto real:** Imposibilidad de descargar o copiar paquetes/imágenes >64 KiB en particiones FAT32/USB/EFI, corrupción de volúmenes FAT32 con >99 archivos de prefijo común y bloqueos de concurrencia inútiles en medios extraíbles.
- **Corrección recomendada:** Leer/escribir FAT32 directamente por cluster (como `ext2_io`) eliminando el VMO temporal de +64 KiB; comprobar montaje por volumen específico; usar `(dev_id, first_cluster)` en `FileKey` para `flock`; proteger lectores/escritores con un `RwLock` o `Mutex` común; usar `BTreeSet`/bitmap para detección de ciclos en `fat_table.rs` y ampliar el generador 8.3 con sufijo hash hexadecimal único.

---

### L12-20 — Ausencia de `/proc/self/fd/*`, `/proc/self/maps`, `/proc/<pid>/*` y PTYs globales compartidos entre contenedores
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `linux_abi/src/vfs/procfs_extra.rs`; `linux_abi/src/vfs/devfs_sysfs.rs:1-69`; `linux_abi/src/syscall/link_sys.rs:122`; `linux_abi/src/vfs/pty.rs:79-126, 229-247`; `linux_abi/src/vfs/pty_ldisc.rs:325-352`
- **Símbolo / Función:** `sys_readlink()`, `PTY_TABLE`, `PtyLineDiscipline::push_input()`
- **Problema verificado:**
  1. Solo existe `/proc/self/exe` (caso especial en `link_sys.rs:122`) y `/proc/self/mounts`. Faltan por completo `/proc/self/fd/<N>`, `/proc/self/maps`, `/proc/self/status`, `/proc/self/cmdline`, `/proc/self/stat` y `/proc/<pid>/*`. Además `/proc/cpuinfo` hardcodea flags de CPU ficticios (`avx`, `aes`) independientemente del hardware real.
  2. `PTY_TABLE` (`pty.rs:79-126, 229-247`) es un espacio global único sin etiquetar por `container_id` ni restringir apertura de `/dev/pts/<N>` al propietario, permitiendo a cualquier proceso/contenedor leer o inyectar pulsaciones en PTYs de otros procesos o del host. `pty_ldisc.rs:325-352` ignora `VSUSP` (`Ctrl+Z`).
- **Impacto real:** `musl` implementa `ttyname_r()`, `ptsname_r()` y `fexecve()` leyendo `/proc/self/fd/<N>`; `busybox ps`/`top`/`killall`/`lsof` dependen de `/proc/<pid>/*`; depuradores, sanitizers y `apk`/`git` fallan al inspeccionar FDs o memoria; y la ausencia de aislamiento en PTYs constituye una fuga de credenciales/comandos entre contenedores.
- **Corrección recomendada:** Implementar generación dinámica por proceso en `procfs` para `/proc/self/fd/*`, `/proc/self/cmdline`, `/proc/self/status`, `/proc/self/maps` y `/proc/<pid>/*` filtrados por `container_id`; poblar `/proc/cpuinfo` desde CPUID real de `ostd`; asociar `owner_container_id` a cada slot de `PTY_TABLE` y manejar `VSUSP` enviando `SIGTSTP`.

---

### L12-21 — `diskfs` sin exclusión mutua, liberación prematura de sectores y pérdida silenciosa de archivos >64 KiB al reiniciar
- **Severidad:** `MEDIO`
- **Archivo:Líneas:** `linux_abi/src/diskfs/ops.rs:145-489`; `linux_abi/src/diskfs/mod.rs:115`; `linux_abi/src/syscall/fs_dir.rs:224`
- **Símbolo / Función:** `diskfs::save_file()`, `diskfs::delete_file()`, `diskfs::mount_and_restore()`
- **Problema verificado:** `diskfs/ops.rs` carece de mutex interno: `fs_dir.rs:224` invoca `diskfs::delete_file` **sin** retener `GLOBAL_VFS`, corriendo carreras contra `save_file` ejecutado bajo `GLOBAL_VFS`. Además, al sobrescribir un archivo, `save_file` libera los sectores antiguos en el bitmap antes de escribir los nuevos (pérdida total de datos ante error de E/S o corte de energía), trunca rutas a 103 bytes, y `diskfs/mod.rs:115` descarta silenciosamente cualquier archivo >64 KiB al montar tras un reinicio.
- **Impacto real:** Corrupción o desaparición silenciosa de archivos de configuración (`/disk/web_token`, `/disk/apps.conf`, notas) bajo accesos concurrentes o al superar 64 KiB.
- **Corrección recomendada:** Envolver las operaciones de `diskfs` con un `SpinLock` dedicado (nunca retenido sobre `GLOBAL_VFS`), usar asignación *copy-on-write* (escribir nuevos sectores y actualizar inodo antes de liberar los viejos), y rechazar en escritura tamaños mayores al límite soportado en montaje (o eliminar el tope de 64 KiB).

---

### L12-22 — Huecos en dispositivos de bloque y entrada (`evdev`, `/dev/sda`, `/dev/usb0*`)
- **Severidad:** `MEDIO`
- **Archivo:Líneas:** `linux_abi/src/vfs/input_dev.rs:251-254`; `linux_abi/src/vfs/block_dev.rs:189, 194, 243-289`
- **Símbolo / Función:** `is_evdev_ioctl()`, `resolve_block_target()`, `block_read()`, `block_write()`, `block_ioctl()`
- **Problema verificado:**
  1. `is_evdev_ioctl` (`input_dev.rs:251-254`) solo acepta ioctls con dirección `_IOR` (`req >> 30 == 2`), rechazando ioctls `_IOW` estándar como `EVIOCGRAB` (`0x40044590`) y `EVIOCSCLOCKID` (`0x400445A0`).
  2. `block_dev.rs:243-289` no valida `O_RDONLY`/`O_WRONLY` en lecturas/escrituras crudas a `/dev/sda` o `/dev/nvme0n1` (un proceso con apertura solo lectura puede escribir sectores crudos del disco), omite `/dev/usb0*` en `resolve_block_target`, y `BLKRRPART` no refresca los nodos `/dev/sda*` en el VFS.
  3. `block_dev.rs:189, 194` pasa `false` fijo como `nonblock_override` al despachar sockets `AF_UNIX`, ignorando `O_NONBLOCK`/`FIONBIO`.
- **Impacto real:** `netsurf-fb`, SDL2 y aplicaciones framebuffer que capturan teclado/ratón con `EVIOCGRAB` fallan o pierden entrada; herramientas de particionado (`fdisk`/`parted`) no ven nuevas particiones tras `BLKRRPART` ni dispositivos USB.
- **Corrección recomendada:** Ampliar `is_evdev_ioctl` para manejar `EVIOCGRAB` y `EVIOCSCLOCKID`; comprobar `O_ACCMODE` y capacidades antes de escribir en dispositivos de bloque; registrar `/dev/usb0*` y refrescar nodos de partición en `BLKRRPART`; propagar `(node.flags & O_NONBLOCK) != 0` en el despacho de `unix_sock`.

---

## Sección 3 — Capa de Red POSIX, Sockets, `epoll`/`poll`/`select`, Contenedores y WebPanel

### L12-23 — Lectura y escritura arbitraria de archivos en `/mnt/fat0` **sin autenticación** en `httpd_bg`
- **Severidad:** `CRÍTICO`
- **Archivo:Líneas:** `linux_abi/src/syscall/httpd_bg/request.rs:142, 154-203`
- **Símbolo / Función:** `request::dispatch()`, `request::upload()`
- **Problema verificado:** `httpd_bg` solo delega a `web_panel_api::handle_api_request` (donde reside `auth::is_authorized`) las rutas que comienzan por `/api/`. Para cualquier otra ruta:
  1. `GET /<ruta>` (`request.rs:154-164`) lee y sirve **cualquier archivo de `/mnt/fat0`** (excluyendo únicamente `fipsos.cfg`) **sin exigir token ni cabecera de autenticación**.
  2. **`POST /upload?file=<nombre>` (`request.rs:165, 174-203`) escribe o sobrescribe archivos arbitrarios directamente en `/mnt/fat0/<nombre>` con CERO autenticación.**
  3. Además, el filtro anti-traversal (`request.rs:142`) solo busca el literal `".."` sin decodificar secuencias URL percent-encoded (`%2e%2e`, `%2f`).
- **Impacto real:** Cualquier atacante no autenticado en la LAN puede leer secretos/modelos/archivos de `/mnt/fat0` y sobrescribir archivos críticos del disco de arranque (`fipsos_installed.cfg`, scripts Lua, modelos IA o binarios en la partición FAT32) o agotar el espacio del volumen con un simple `curl -X POST http://<ip>:8080/upload?file=fipsos_installed.cfg --data-binary @payload`.
- **Corrección recomendada:** Exigir `auth::is_authorized(headers)` obligatoriamente en **todo** `POST /upload` y `GET /<archivo>` (dejando públicos únicamente `/`, `/index.html` y `/favicon.ico`), decodificar percent-encoding antes de normalizar rutas y desactivar `/upload` por defecto en el perfil endurecido de nodo/appliance.

---

### L12-24 — Bloqueo infinito de CPU (`busy-wait`) en `AF_UNIX` bloqueante y ausencia de `AF_UNIX` con nombre
- **Severidad:** `CRÍTICO`
- **Archivo:Líneas:** `linux_abi/src/vfs/unix_sock.rs:130-160, 177-210`; `linux_abi/src/vfs/block_dev.rs:189, 194`; `linux_abi/src/syscall/net_sys.rs:58-62`
- **Símbolo / Función:** `UnixSocketEnd::write()`, `UnixSocketEnd::read()`, `sys_socket()`
- **Problema verificado:**
  1. En `unix_sock.rs:130-160, 177-210`, las operaciones bloqueantes sobre un `socketpair(AF_UNIX)` vacío/lleno giran en un bucle llamando a `ostd::scheduler::on_sys_sched_yield(0, 0)` (que **no realiza cambio de contexto real**), sin comprobar señales pendientes (`-EINTR`), sin `wake_io_waiters()` y sin dormir la tarea. Como además `block_dev.rs:189, 194` fuerza `nonblock_override = false`, incluso sockets `AF_UNIX` marcados con `O_NONBLOCK` caen en el bucle infinito y **cuelgan el núcleo por completo**.
  2. `sys_socket` (`net_sys.rs:58-62`) rechaza `AF_UNIX (1)` con `-EAFNOSUPPORT`, dejando operativo únicamente `socketpair(AF_UNIX)` sin soporte de `bind`/`listen`/`accept`/`connect` sobre rutas del VFS ni paso de descriptores (`SCM_RIGHTS`).
- **Impacto real:** Cualquier herramienta que use `socketpair` bloqueante (`git`, `curl`, `python`, `musl` IPC) congela la CPU indefinidamente; cualquier servicio que utilice sockets Unix con nombre (daemons Alpine, `ssh-agent`, `dbus`, `wayland`, `docker.sock`, proxies locales) falla inmediatamente al crear el socket.
- **Corrección recomendada:** Reemplazar el busy-wait de `unix_sock.rs` por espera cooperativa basada en `wait_io_event` + `wake_io_waiters()` con verificación de señales pendientes (`-EINTR`), propagar el flag `O_NONBLOCK` desde `block_dev.rs`, e implementar tabla de sockets `AF_UNIX` con nombre (`bind`/`listen`/`accept`/`connect` en VFS/abstract namespace) y `SCM_RIGHTS` básico.

---

### L12-25 — Controles privilegiados de red, firewall, arranque y contenedores sin aislamiento de contenedor ni capacidades
- **Severidad:** `CRÍTICO`
- **Archivo:Líneas:** `linux_abi/src/syscall/net_sys.rs:275-278`; `linux_abi/src/syscall/bootcfg_ctl.rs:285-329`; `linux_abi/src/syscall/netcfg_ctl.rs:41-102`; `linux_abi/src/syscall/firewall_ctl.rs:20-89`; `linux_abi/src/container_ctl.rs:54-62, 142-167`; `linux_abi/src/container_runtime.rs:309-341, 439-455`; `linux_abi/src/container_img.rs:154-189, 194-232`
- **Símbolo / Función:** `sys_setsockopt()` (`0x4648`), `dispatch_bootcfg_ioctl()`, `dispatch_netcfg_ioctl()`, `dispatch_firewall_ioctl()`, `dispatch_container_ioctl()`, `clone_vfs_rootfs_zerocopy()`, `dispatch_image_op()`
- **Problema verificado:**
  1. `bootcfg_ctl.rs`, `netcfg_ctl.rs` y `firewall_ctl.rs` **no comprueban `container_id == 0`**: cualquier contenedor con `CAP_NET` o `CAP_FS_RW` puede reconfigurar la IP/DHCP del host, vaciar o alterar el firewall Ring 0 del host (`FW_OP_RESET`) o sobrescribir `fipsos.cfg` (objetivo de arranque y autoarranque del WebPanel).
  2. `net_sys.rs:275-278` expone el comando propietario `setsockopt(fd, SOL_SOCKET, 0x4648, ...)` para arrancar/detener el servidor `httpd_bg` del host sin validar `container_id == 0`.
  3. `dispatch_container_ioctl` (`container_ctl.rs:54-62`) solo comprueba `root == "/" && cid == 0`, **sin exigir ninguna capacidad**: cualquier proceso host sandboxed (p. ej. sin `CAP_FS_WRITE`, `CAP_PROC_SPAWN` ni `CAP_NET`) puede crear contenedores, detener/eliminar cualquier contenedor activo (`CTR_OP_STOP`/`CTR_OP_REMOVE`), montar `/etc` o `/mnt/fat0` como bind-mount (`CTR_OP_ADD_BIND`), clonar `/` o `/etc` en `/containers/leak` (`clone_vfs_rootfs_zerocopy` no valida `src_root`) o registrar imágenes sin validar `reject_symlink_ancestors` ni `valid_image_tag` (`CTR_OP_IMAGE_REGISTER`).
- **Impacto real:** Compromiso directo del host (red, firewall, configuración de arranque y plano de control de contenedores) desde contenedores con capacidades mínimas o aplicaciones de usuario sandboxeadas.
- **Corrección recomendada:** Exigir obligatoriamente `container_id == 0 && root == "/"` y capacidades administrativas explícitas (`CAP_NET_ADMIN` / `CAP_SYS_ADMIN`) en `bootcfg_ctl`, `netcfg_ctl`, `firewall_ctl`, `setsockopt(0x4648)` y `dispatch_container_ioctl`; validar `src_root` con `is_allowed_container_root` y `reject_symlink_ancestors` en `container_img.rs`.

---

### L12-26 — E/S de disco `ext2`, `ping` síncrono de 1.4 s y `spawn_kernel_elf` ejecutados dentro del hook de red `poll_bg_httpd`
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `linux_abi/src/syscall/httpd_bg.rs:318-446`; `linux_abi/src/syscall/web_panel_api/exec.rs:128-139, 172-207`; `linux_abi/src/syscall/web_panel_api/containers.rs:34-60, 153-169, 270-289`
- **Símbolo / Función:** `poll_bg_httpd()`, `run_diagnostic_command()`, `read_log_nonblocking()`, `handle_container_action()`, `ContainerWebAction::execute()`
- **Problema verificado:** `poll_bg_httpd` corre dentro del hook global de red (`ostd::net::set_poll_hook`), invocado desde syscalls de red/espera arbitrarios del usuario. Desde ese hook:
  1. `POST /api/exec` con `ping <IP> 4` (`exec.rs:128-139`) bloquea en espera síncrona hasta `4 × 350 ms = 1,400 ms`, congelando el flujo de red del sistema.
  2. `read_log_nonblocking` (`containers.rs:158-162`) y `rm` (`containers.rs:274-279`) llaman a `crate::ext2::stat_path`, `ext2::read_file`, `ext2::unlink` y `ext2::rmdir` —adquiriendo `EXT2_FS.lock()` bloqueante y ejecutando DMA de disco síncrono— a pesar de su nombre "nonblocking".
  3. `ContainerWebAction::execute` (`containers.rs:34-60`, disparado en `httpd_bg.rs:411`) invoca `spawn_kernel_elf("/bin/docker", ...)` (adquiere `GLOBAL_VFS.lock()` y crea un proceso Ring 3 completo) y `cat` (`exec.rs:200`) realiza lecturas de disco bajo `GLOBAL_VFS.try_lock()`.
  4. Dentro del `SpinLock` `SERVER` (`httpd_bg.rs:335-408`), se efectúan múltiples asignaciones de heap (`Vec::new()`, `request::response`, `requests.push`).
- **Impacto real:** Inversión de locks / deadlock si un proceso entra en `poll_rx` reteniendo locks de VFS o memoria; congelamientos de >1.4 s del stack de red ante peticiones `/api/exec` o `/api/containers/action`; y riesgo de OOM en heap bajo `SERVER`.
- **Corrección recomendada:** Desacoplar `httpd_bg` del hook síncrono de `poll_rx()` trasladando el despacho de peticiones (`exec`, `containers`, `cat`, `upload`) a una tarea/hilo dedicado del kernel o demonio de servicio con cola acotada; eliminar cualquier `EXT2_FS.lock()`/`ping` bloqueante del poll hook.

---

### L12-27 — Brechas de sockets POSIX en `sendmsg`/`recvmsg`, `accept`/`bind`, `setsockopt`/`getsockopt` y fallo total de `sendfile()` hacia TCP (`-EBADF`)
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `linux_abi/src/syscall/sock_ipc.rs:55-76, 178-281`; `linux_abi/src/syscall/net_sys.rs:162, 206, 257-294, 332-357, 401, 422-451`; `linux_abi/src/vfs/node.rs:156-179`; `linux_abi/src/syscall/fd_ops.rs:76`; `ostd/src/net/tcp_client.rs:407-409`; `ostd/src/net/mod.rs:446-452`
- **Símbolo / Función:** `sys_sendmsg()`, `sys_recvmsg()`, `sys_accept()`, `sys_bind()`, `sys_setsockopt()`, `sys_getsockopt()`, `VfsDeviceNode::new_socket()`, `sys_sendfile()`, `tcp_client::poll_events()`
- **Problema verificado:**
  1. **`sendfile()` roto en TCP:** `VfsDeviceNode::new_socket` (`vfs/node.rs:156-179`) inicializa `flags: 0` (`O_RDONLY`), y `sys_sendfile` (`fd_ops.rs:76`) comprueba permiso de escritura en `out_fd`, haciendo que **todo `sendfile()` hacia un socket TCP falle siempre con `-EBADF (-9)`**.
  2. **`sendmsg`/`recvmsg`:** `sock_ipc.rs:55-76, 178-281` ignora completamente `msg_name` y `msg_namelen` (rompiendo UDP no conectado), ignora `MSG_WAITALL`/`MSG_NOSIGNAL`, omite `check_net_sandbox()` (bypass de `CAP_NET` en envío/recepción de sockets heredados) y reserva hasta 64 KiB de forma infalible en heap.
  3. **`accept` / `bind` / UDP:** `sys_accept` (`net_sys.rs:422-451`) ignora `addr`/`addrlen` (deja basura en la dirección del cliente), ignora `O_NONBLOCK` y falta `accept4 (288)`. `sys_bind` (`401`) descarta `sin_addr` en TCP (un `bind(127.0.0.1:p)` queda escuchando en `0.0.0.0:p`, exponiendo servicios locales a la LAN). `sendto`/`recvfrom` (`162, 206`) truncan silenciosamente a 16 KiB con alloc de heap por llamada.
  4. **`setsockopt`/`getsockopt` y `SO_ERROR`:** rechazan `AF_UNIX` con `-ENOTSOCK`; devuelven `-ENOPROTOOPT` en opciones habituales de `curl`/`openssl`/`git` (`SO_REUSEPORT`, `SO_LINGER`, `SO_BROADCAST`, `TCP_KEEPIDLE`/`INTVL`/`CNT`, `TCP_USER_TIMEOUT`, `IP_TOS`/`IP_TTL`); `SO_RCVTIMEO = {0, 0}` se mapea a 15 s en vez de infinito; `SO_SNDTIMEO`/`TCP_NODELAY`/`SO_KEEPALIVE` se descartan. Por el lado positivo, `connect()` no bloqueante devuelve `-EINPROGRESS (-115)` y `SO_ERROR` devuelve errno positivo en TCP externo, pero en `ostd/src/net/tcp_client.rs:407-409` un socket TCP sin conectar o cerrado devuelve `POLLOUT` en vez de `POLLHUP`/`POLLERR` y `socket_take_error` devuelve siempre `0` en loopback/UDP.
  5. **Fallback IPv6 y `AF_NETLINK`:** `net_sys.rs:58-62` devuelve correctamente `-EAFNOSUPPORT` para `AF_INET6` (permitiendo fallback limpio a IPv4 en `musl`/`curl`), pero también devuelve `-EAFNOSUPPORT` para `AF_NETLINK`, rompiendo `musl` `getifaddrs()`.
- **Impacto real:** `musl` DNS resolver (que usa `sendmmsg`/`recvmsg` UDP con `msg_name` en consultas paralelas), `libcurl` y `git https` (opciones `TCP_KEEP*`/`SO_RCVTIMEO=0`/`MSG_NOSIGNAL`), servidores HTTP locales (`bind(127.0.0.1)` expuesto a toda la red) y transferencias `sendfile()` fallan o se comportan de manera insegura.
- **Corrección recomendada:** Inicializar sockets con `flags = O_RDWR | nonblock/cloexec`; implementar `msg_name`/`msg_namelen`, `MSG_WAITALL`, `MSG_NOSIGNAL` y `check_net_sandbox()` en `sock_ipc.rs`; rellenar `addr`/`addrlen` y respetar `O_NONBLOCK` en `accept`/`accept4`; honrar `sin_addr` (`127.0.0.1` vs `0.0.0.0`) en `sys_bind`; aceptar y almacenar opciones `SO_*`/`TCP_*` estándar (`SO_RCVTIMEO=0` -> infinito) y corregir `poll_events` para sockets TCP no conectados/cerrados.

---

### L12-28 — Defectos en `epoll`/`poll`/`select`: `sigmask` ignorado, `EPOLLET` sin épocas, escritura en pipe rota y FDs huérfanos
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `linux_abi/src/syscall/epoll.rs:166-184, 318-327, 376-382, 424-445, 525-541`; `linux_abi/src/syscall/epoll/select.rs:132-134`
- **Símbolo / Función:** `poll_fd_inner()`, `sys_epoll_ctl()`, `scan_epoll()`, `sys_epoll_pwait()`, `sys_ppoll()`, `sys_pselect6()`
- **Problema verificado:**
  1. **`sigmask` ignorado:** `sys_epoll_pwait` (`525-541`), `sys_ppoll` (`376-382`) y `sys_pselect6` (`select.rs:132-134`) aceptan el puntero de máscara de señales pero nunca aplican ni restauran atómicamente la máscara del hilo durante la espera.
  2. **Escritura en pipe rota:** `poll_fd_inner` (`166-184`) marca un pipe como listo para escritura (`POLLOUT`) solo cuando `p.count < 4096` en lugar de `p.count <= PIPE_CAPACITY - 4096` (o `p.count < PIPE_CAPACITY`), reportando un pipe de 16 KiB como **no escribible cuando aún tiene 12 KiB libres**.
  3. **`EPOLLET` (edge-triggered) roto:** solo existe seguimiento de transiciones parcial; TCP, UDP, pipes, PTYs y `AF_UNIX` carecen de contadores de época de eventos, por lo que una lectura/escritura parcial seguida de nuevos datos pierde el flanco y **bloquea permanentemente el bucle de eventos**.
  4. **FDs huérfanos y starvation:** pipes, PTYs, `AF_UNIX` y `epoll` anidados se registran por número de FD crudo y nunca se eliminan de las instancias `epoll` al ejecutarse `close()` (si el número se recicla tras `L12-01`, `epoll` monitoreará el FD equivocado); `scan_epoll` siempre recorre desde el índice `0` sin rotación round-robin, provocando inanición en FDs altos; además `sys_poll`/`sys_epoll_wait` no drenan frames NIC en el bucle de espera al mismo ritmo que `run_select`.
- **Impacto real:** Bucles de eventos modernos (`libcurl` multi-interface, `netsurf-fb`, `libuv`, `git` multiplexing `sideband` por pipes) sufren deadlocks en `EPOLLET`, bloqueos falsos al escribir en pipes >4 KiB y pérdida de señales en `ppoll`/`pselect6`.
- **Corrección recomendada:** Aplicar/restaurar la máscara de señales por hilo en `epoll_pwait`/`ppoll`/`pselect6`; corregir la condición de `POLLOUT` en pipes a `p.count < PIPE_CAPACITY`; introducir un contador `event_epoch: AtomicU64` en cada objeto pollable para `EPOLLET` correcto; referenciar objetos abiertos (no FDs crudos) con limpieza en `close()` y añadir índice de rotación en `scan_epoll`.

---

### L12-29 — Evasión múltiple de cuota Memory Cgroup en contenedores, carrera TOCTOU y riesgo de deadlock en `CONTAINERS.lock()`
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `linux_abi/src/container.rs:184-218, 237-270`; `linux_abi/src/container_runtime.rs:174-180, 242-247, 258-276`; `linux_abi/src/syscall/file_mmap.rs:56-101`; `linux_abi/src/syscall/cap_ipc.rs:126-227`; `linux_abi/src/vfs/ops.rs:108-113`
- **Símbolo / Función:** `check_and_reserve_cgroup_pages()`, `on_process_exit()`, `refresh_all_containers()`, `signal_container()`
- **Problema verificado:**
  1. **Cuatro vías de evasión total de cuota de memoria (`--memory`):** `check_and_reserve_cgroup_pages` solo se invoca en `sys_brk` y `sys_mmap(MAP_ANONYMOUS)`. Nunca se verifica en: (a) `file_mmap.rs:56-101` (`mmap(MAP_PRIVATE)` sobre archivos, que asigna frames físicos ilimitados), (b) `cap_ipc.rs:126-227` (`VMO_CREATE`/`VMO_MAP`), (c) `fork()` + copias CoW (multiplicando la RAM física en fallos de escritura), ni (d) creación de archivos en RAM VFS (`/tmp` o `/containers/*`, 512 KiB–1.5 MiB cada uno en heap del kernel fuera del `CR3`).
  2. **TOCTOU en reserva:** `check_and_reserve_cgroup_pages` (`192-217`) suelta `CONTAINERS.lock()` durante `live_container_usage(cid)` y lo retoma luego, permitiendo que dos hilos del contenedor pasen la comprobación simultáneamente y excedan la cuota.
  3. **Inversión de locks y deadlock en ISR:** `on_process_exit` (`257-269`), `refresh_all_containers` (`174-180`) y `signal_container` (`242-247`) llaman a `live_container_usage` / `collect_container_slots` (`PROCESS_FD_MAP.lock()`) y `occupied_slots_snapshot` (`SCHEDULER.lock()`) **reteniendo `CONTAINERS.lock()`**, orden opuesto a `check_and_reserve_cgroup_pages` (`200-202`). Peor aún, `on_process_exit` se invoca desde el hook de salida de procesos (posible contexto ISR per `L0-13`) adquiriendo un `SpinLock` bloqueante (`CONTAINERS.lock()`).
- **Impacto real:** Un contenedor limitado a 16 MiB puede provocar OOM en todo el host creando archivos temporales o mapeando archivos/VMOs; y la finalización de un proceso de contenedor puede provocar deadlock SMP contra `sys_brk`/`WebPanel`.
- **Corrección recomendada:** Contabilizar cgroup mediante contadores atómicos por contenedor actualizados en `sys_brk`, `file_mmap`, `cap_ipc`, fallos CoW y creación de archivos RAM/tmpfs; establecer orden estricto de locks (nunca tomar `PROCESS_FD_MAP` ni `SCHEDULER` bajo `CONTAINERS.lock()`) y diferir el cierre de estado en `on_process_exit` fuera de ISR.

---

### L12-30 — Aislamiento incompleto de contenedores: `sys_chroot` sin privilegios, `CTR_OP_ATTACH_*` retiene recursos del host y faltan `/etc/resolv.conf` y `/dev/tty` en contenedores
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `linux_abi/src/container.rs:273-293`; `linux_abi/src/container_ctl.rs:142-167`; `linux_abi/src/container_runtime.rs:439-455`; `linux_abi/src/vfs/links.rs:155-158, 177-180`; `linux_abi/src/vfs/network_files.rs:66-98`
- **Símbolo / Función:** `sys_chroot()`, `dispatch_container_ioctl()` (`CTR_OP_ATTACH_SELF`), `dispatch_runtime_op()` (`CTR_OP_ATTACH_EXEC`), `resolve_path_follow()`, `sync_resolv_conf()`
- **Problema verificado:**
  1. `sys_chroot` (`container.rs:273-293`) carece de cualquier comprobación de privilegios o capacidades.
  2. `CTR_OP_ATTACH_SELF` (`container_ctl.rs:142-167`) y `CTR_OP_ATTACH_EXEC` (`container_runtime.rs:439-455`) asignan `container_id` **sin cerrar FDs abiertos del host, sin purgar la `CapTable` del proceso y sin fijar atómicamente `root` y `cwd` del contenedor** (`CTR_OP_ATTACH_EXEC` confía en que Ring 3 llame a `chroot()` después; cualquier FD de directorio del host retenido sigue accesible vía `openat`).
  3. En `vfs/links.rs:155-158, 177-180`, cualquier ruta que atraviese un bind-mount ejecuta `reject_symlink_ancestors(&bound)`, lo cual evita escapes por symlinks pero **rompe por completo todos los symlinks relativos legítimos dentro de volúmenes montados** (p. ej. repositorios `git`, `node_modules/.bin`, árboles Alpine montados con `-v`).
  4. `sync_resolv_conf` (`vfs/network_files.rs:66-98`) solo actualiza el archivo `/etc/resolv.conf` en RAM VFS del host, nunca dentro de `/mnt/ext2/containers/*/etc/resolv.conf`. Igualmente, dentro de un contenedor `ext2` solo funcionan por sufijo `/dev/{null,zero,urandom,random}` (`ops.rs:40`), pero no `/dev/tty`, `/dev/ptmx` ni `/proc/*`.
- **Impacto real:** Fuga de descriptores y capacidades del host hacia contenedores en `docker exec`/`run`; `apk`/`curl`/`git` dentro de contenedores Alpine no resuelven DNS tras DHCP y fallan al acceder a symlinks en volúmenes `-v` o a `/dev/tty`.
- **Corrección recomendada:** Exigir capacidad en `sys_chroot`; en `CTR_OP_ATTACH_SELF`/`CTR_OP_ATTACH_EXEC`, aplicar atómicamente `set_process_root` + `set_process_cwd`, cerrar FDs no heredados (`>2`) y limpiar `CapTable`; en bind-mounts, resolver symlinks relativos manteniéndolos confinados dentro de `host_path` en vez de rechazarlos globalmente; propagar `resolv.conf` (o bind-mount de solo lectura) y `/dev/tty` virtuales en contenedores.

---

### L12-31 — WebPanel sin limitación de tasa anti fuerza bruta, persistencia inconsistente de `set_runtime_token` y `firewall.policy` hardcodeado
- **Severidad:** `MEDIO`
- **Archivo:Líneas:** `linux_abi/src/syscall/web_panel_api/auth.rs:10-15, 50-147`; `linux_abi/src/syscall/web_panel_api.rs:147`
- **Símbolo / Función:** `is_authorized()`, `prepare_token()`, `set_runtime_token()`, `build_status_json()`
- **Problema verificado:**
  1. `auth::is_authorized` (`116-147`) implementa correctamente comparación en tiempo constante (`Token::matches`), pero carece por completo de limitación de tasa, backoff o bloqueo temporal tras múltiples fallos `401`. Combinado con `MIN_TOKEN_LEN = 6` (`auth.rs:10`) y transporte HTTP en claro, un atacante en la LAN puede realizar fuerza bruta a velocidad de enlace si el usuario configuró un token corto.
  2. `set_runtime_token` (`auth.rs:97-106`) persiste el nuevo token únicamente en `/disk/web_token` (`TOKEN_PATHS[2]`) ignorando silenciosamente errores (`let _ = ...`), pero `prepare_token` (`56-63`) lee primero `/etc/fipsos/web_token` y `/mnt/ext2/etc/fipsos/web_token` (`TOKEN_PATHS[0..1]`), por lo que tras reiniciar vuelve a activarse el token viejo.
  3. `build_status_json` (`web_panel_api.rs:147`) hardcodea `"firewall":{"policy":"ALLOW",...}` ignorando `fw.default_allow` (a diferencia de `firewall.rs:49`), mostrando información falsa de seguridad en el dashboard si la política es `DENY`.
- **Impacto real:** Debilitamiento de autenticación remota del panel administrativo, reversión silenciosa de rotación de credenciales tras reinicio y telemetría engañosa del firewall.
- **Corrección recomendada:** Añadir ventana deslizante / backoff exponencial tras N fallos `401`, elevar `MIN_TOKEN_LEN` a 16 caracteres, unificar la ruta canónica de persistencia en `set_runtime_token`/`prepare_token` propagando errores de escritura, y usar `if fw.default_allow { "ALLOW" } else { "DENY" }` en `build_status_json`.

---

### L12-32 — Saturación de slots de contenedores (`MAX_CONTAINERS=16`), `docker rm -f` devuelve `-EBUSY` y overflow en `CTR_OP_IMAGE_LIST`
- **Severidad:** `MEDIO`
- **Archivo:Líneas:** `linux_abi/src/container.rs:22`; `linux_abi/src/container_ctl.rs:94-112`; `linux_abi/src/container_runtime.rs:258-276`; `linux_abi/src/container_img.rs:242`
- **Símbolo / Función:** `MAX_CONTAINERS`, `remove_container()`, `dispatch_image_op()` (`CTR_OP_IMAGE_LIST`)
- **Problema verificado:**
  1. `remove_container` (`container_runtime.rs:258-276`) con `force = true` envía `SIGKILL` y comprueba de forma inmediata (en el mismo syscall, antes de que el scheduler entregue la señal y limpie el proceso) `c.status == CTR_STATUS_RUNNING || !collect_container_slots(cid).is_empty()`, devolviendo `-EBUSY (-16)` (`409 Conflict` en WebPanel) de forma habitual.
  2. Los contenedores detenidos/terminados permanecen ocupando uno de los `16` slots fijos hasta borrado manual, agotando la tabla con `-ENOMEM` tras 16 ejecuciones efímeras.
  3. `CTR_OP_IMAGE_LIST` (`container_img.rs:242`) calcula `data_ptr + (i * CTR_IMAGE_INFO_BYTES) as u64` sin `checked_add` (a diferencia de `CTR_OP_LIST_EXT`), permitiendo wraparound en direcciones cercanas a `u64::MAX`.
- **Impacto real:** Fallos intermitentes de `docker rm -f` y del botón `Rm` del WebPanel; imposibilidad de lanzar nuevos contenedores tras 16 ejecuciones breves; y riesgo de validación de puntero en `CTR_OP_IMAGE_LIST`.
- **Corrección recomendada:** Esperar brevemente con reap cooperativo tras `SIGKILL` en `remove_container(force=true)` (o marcar `pending_remove` para auto-limpieza en `on_process_exit`), añadir auto-poda de contenedores efímeros o ampliar la tabla dinámicamente, y usar `checked_add` en `CTR_OP_IMAGE_LIST`.

---

### L12-33 — Subsistema Wi-Fi (`net_80211.rs`) simulado sin `nl80211` y primitivas AES con tablas S-box vulnerables a timing
- **Severidad:** `BAJO`
- **Archivo:Líneas:** `linux_abi/src/net_80211.rs:9-425`; `linux_abi/src/syscall/net_sys.rs:58-62`
- **Símbolo / Función:** `SBOX`, `sha1()`, `hmac_sha1()`, `aes128_ccmp_*`, `sys_socket()`
- **Problema verificado:** `net_80211.rs` implementa en software SHA-1, PBKDF2-HMAC-SHA1 y AES-128-CCMP (con tabla `SBOX` indexada por bytes secretos, susceptible a ataques de canal lateral de caché) sobre una máquina de estados simulada en memoria sin interfaz `AF_NETLINK`/`nl80211` ni enlace con hardware Wi-Fi real. En `net_sys.rs:58-62`, `AF_NETLINK (16)` devuelve `-EAFNOSUPPORT`.
- **Impacto real:** Herramientas Linux estándar de red (`iw`, `wpa_supplicant`, `ip addr`, `musl` `getifaddrs()`) no pueden enumerar interfaces ni gestionar enlaces inalámbricos; en hardware futuro, la implementación AES por tabla S-box no será apta para WPA2/WPA3 en producción.
- **Corrección recomendada:** Documentar explícitamente `net_80211.rs` como prototipo hasta disponer de driver Wi-Fi en `ostd`, migrar AES a implementación en tiempo constante (bitsliced o AES-NI en `ostd`), y añadir un `AF_NETLINK` (`NETLINK_ROUTE`) mínimo para `RTM_GETLINK`/`RTM_GETADDR` requerido por `musl` `getifaddrs()`.

---

## Sección 4 — Módulos Cercanos a 600 Líneas y Mapa de Brechas hacia Software Externo

### 4.1 Archivos de `linux_abi/` más Cercanos al Techo de 600 Líneas

Conteo exacto de líneas físicas (medido directamente sobre el código fuente en `v9.6.1`) para todos los módulos de `linux_abi/` con **≥ 440 líneas**, ordenados descendentemente, con propuesta concreta de división para mantener la higiene modular (`< 450 L` objetivo):

| # | Archivo (`linux_abi/src/...`) | Líneas | Margen a 600 | Propuesta de División Modular |
| :-: | :--- | :-: | :-: | :--- |
| 1 | `vfs/ops.rs` | **582** | 18 | Dividir en `vfs/ops_open.rs` (`open_file`, `close`, creación RAM) y `vfs/ops_io.rs` (`read_file`, `write_file`, `read_all_by_path`). |
| 2 | `vfs/ioctl.rs` | **577** | 23 | Extraer ioctls de host/control a `vfs/ioctl_host.rs` (tras `/dev/fipsos_ctl`), DRM/NPU/FB a `vfs/ioctl_media.rs` y dejar `ioctl.rs` solo como router por dispositivo. |
| 3 | `syscall/fs.rs` | **575** | 25 | Extraer `open`/`openat` + helpers de flags a `syscall/fs_open.rs` y `reclaim_dead_process_fds`/lifecycle a `syscall/fs_lifecycle.rs`. |
| 4 | `vfs/devfs_sysfs.rs` | **561** | 39 | Separar constantes `PATH_*` e ioctls en `vfs/dev_consts.rs` y generadores `/proc` + `/sys` en `vfs/sysfs_gen.rs`. |
| 5 | `vfs/mount.rs` | **542** | 58 | Separar montaje de volúmenes de almacenamiento (`mount_ext2`/`fat32`/`diskfs`) en `vfs/mount_storage.rs` y creación de `/dev`/`/proc`/`/sys` en `vfs/mount_pseudo.rs`. |
| 6 | `syscall/epoll.rs` | **541** | 59 | Separar estado/evaluación de readiness (`poll_fd_inner`, épocas `EPOLLET`) en `syscall/epoll/readiness.rs` y `sys_poll`/`sys_ppoll` en `syscall/epoll/poll.rs`. |
| 7 | `syscall/fs_dir.rs` | **539** | 61 | Separar `getdents64`/`mkdir`/`rmdir`/`unlink` en `syscall/fs_entries.rs` y `truncate`/`chmod`/`chdir`/`read_user_cstr_path` en `syscall/fs_meta.rs`. |
| 8 | `syscall/web_panel_ui.rs` | **498** | 102 | Externalizar el HTML/CSS/JS embebido con `include_str!("web_panel_ui.html")` para sacar 490 líneas de texto literal fuera de Rust. |
| 9 | `syscall/web_panel_api.rs` | **496** | 104 | Extraer `build_status_json` y `build_apps_json`/`parse_apps_conf_into` a `web_panel_api/status.rs` y `web_panel_api/apps.rs`. |
| 10 | `syscall/compat.rs` | **493** | 107 | Extraer `stat`/`fstat`/`newfstatat`/`fill_linux_stat` a `syscall/stat_sys.rs` y `readv`/`writev` a `syscall/iovec_sys.rs`. |
| 11 | `diskfs/ops.rs` | **489** | 111 | Separar gestión de bitmap/bloques en `diskfs/alloc.rs` y operaciones de archivo/directorio en `diskfs/ops.rs`. |
| 12 | `ext2/inode.rs` | **486** | 114 | Separar codificación/decodificación de inodos (`ext2/inode_raw.rs`) del mapeo de bloques e indirección triple (`ext2/block_map.rs`). |
| 13 | `vfs/file_nodes.rs` | **479** | 121 | Al migrar FAT32 a E/S directa por cluster (`L12-19`), extraer `vfs/fat32_io.rs` espejo de `vfs/ext2_io.rs`. |
| 14 | `ext2/mod.rs` | **479** | 121 | Extraer el montaje/GDT multibloque (`L12-13`) a `ext2/mount.rs` y dejar `mod.rs` como fachada pública. |
| 15 | `fat32/dir_ops.rs` | **478** | 122 | Separar recorrido/resolución de directorios (`fat32/dir_walk.rs`) de mutaciones (`create`/`unlink`/`rename` en `fat32/dir_mut.rs`). |
| 16 | `vfs/pty_ldisc.rs` | **465** | 135 | Mantener bajo vigilancia; extraer tabla de señales/control `termios` si se añade soporte completo de job control (`VSUSP`/`SIGTTOU`). |
| 17 | `fat32/mod.rs` | **461** | 139 | Extraer tabla de volúmenes montados y locks (`L12-19`) a `fat32/volumes.rs`. |
| 18 | `container_runtime.rs` | **458** | 142 | Separar bind-mounts (`container_binds.rs`) del ciclo de vida (`stop`/`rm`/`attach` en `container_lifecycle.rs`). |
| 19 | `syscall/mod.rs` | **456** | 144 | Consolidar la tabla de números `SYS_*` en `syscall/numbers.rs` para mantener el dispatcher limpio. |
| 20 | `syscall/cap_ipc.rs` | **453** | 147 | Separar comandos de `Vmo` (`cap_vmo.rs`) de canales y servicios (`cap_chan.rs`). |
| 21 | `syscall/net_sys.rs` | **451** | 149 | Separar `setsockopt`/`getsockopt` a `syscall/sockopt.rs` al ampliar opciones POSIX (`L12-27`). |
| 22 | `syscall/httpd_bg.rs` | **446** | 154 | Al desacoplar el despacho del poll hook (`L12-26`), separar máquina de estados TCP en `httpd_bg/conn.rs`. |
| 23 | `elf.rs` | **442** | 158 | Extraer cálculo de layout PIE/`PT_PHDR`/`PT_GNU_RELRO` y carga en chunks (`L12-04`) a `elf/loader.rs` y `elf/parse.rs`. |

---

### 4.2 Matriz de Brechas Real hacia Software Externo en Disco Instalado

La siguiente matriz detalla exactamente qué falta en **Capas 1 y 2** (e indica entre paréntesis las dependencias previas de **Capa 0** ya auditadas en `docs/AUDIT_LAYER0.md`) para que tres objetivos concretos de software externo funcionen de forma fiable y reproducible sobre una instalación persistente en disco `ext2`:

#### (a) `apk update && apk add <paquete>` oficial por HTTPS

| Componente / Operación de `apk` | Estado Actual (`v9.6.1`) | Bloqueador en Capas 1–2 (y cruce Capa 0) | Requisito Mínimo para Fiabilidad |
| :--- | :--- | :--- | :--- |
| **Capacidad de volumen `ext2` e inodos** | `mkfs_ext2` crea 128 MiB y solo **2,038 inodos**; montaje limitado a 16 GiB. | `L12-13`, `L12-16` | `mkfs_ext2` multigrupo + GDT multibloque + rollback en `-ENOSPC` + `rename` seguro. |
| **Descarga TLS/HTTPS (`libssl`/`libcrypto`)** | `connect` no bloqueante + `SO_ERROR` existen, pero `CLOCK_REALTIME` salta 990 ms atrás, `madvise(MADV_DONTNEED)` es no-op y `setsockopt` rechaza opciones `TCP_KEEP*`/`SO_RCVTIMEO=0`. | `L12-03`, `L12-09`, `L12-27`, `L12-28` *(+ Capa 0: `L0-10` ventana/retransmisión TCP, `L0-26` DNS TCP/reintentos)* | Reloj monotónico real, `setsockopt` completo, `EPOLLET` con épocas, `MADV_DONTNEED` real. |
| **Extracción masiva de archivos, symlinks, hardlinks y limpieza** | FDs globales no se reciclan (rompe `select()` tras ~950 opens); `getdents64` salta archivos al borrar; `PATH_MAX=255`; `mknodat`/`getxattr` = `-ENOSYS`; `OpenInode::drop` bajo `SpinLock`. | `L12-01`, `L12-03`, `L12-10`, `L12-12`, `L12-14`, `L12-18` | FDs por proceso con reciclaje, `OpenInode::drop` fuera de lock, `getdents64` con cursor real, `PATH_MAX=4096`, `mknodat` + `xattr` `-EOPNOTSUPP`. |
| **Ejecución de scripts/triggers (`post-install`) y `chroot`** | `clone(CLONE_VM\|CLONE_VFORK)` roto en `musl` `posix_spawn`; `argv`/`envp` limitados a 64/32 y 16 KiB; `access(X_OK)` miente; `setuid`/`setgroups` en `-EPERM`. | `L12-03`, `L12-04`, `L12-05`, `L12-30` | `vfork`/`posix_spawn` funcionales, pila/args ampliados, `access(X_OK)` real, `resolv.conf` en contenedores. |

#### (b) `git clone https://...`

| Componente / Operación de `git` | Estado Actual (`v9.6.1`) | Bloqueador en Capas 1–2 (y cruce Capa 0) | Requisito Mínimo para Fiabilidad |
| :--- | :--- | :--- | :--- |
| **Subprocesos `git-remote-https` ↔ `git-index-pack`** | `posix_spawn` usa `CLONE_VM\|CLONE_VFORK` (roto); pipes reportan `POLLOUT` mal cuando `count >= 4096`; `AF_UNIX` bloqueante cuelga CPU; `wait4` ignora `rusage`. | `L12-05`, `L12-24`, `L12-28` | `CLONE_VFORK`, `POLLOUT` de pipe con `PIPE_CAPACITY`, `unix_sock` con `wait_io_event` (sin busy-wait). |
| **Transporte HTTPS (`libcurl` + `openssl` + `zlib`)** | `sendmsg`/`recvmsg` ignoran `msg_name`/`MSG_NOSIGNAL`; `setsockopt` rechaza `TCP_KEEP*`/`SO_LINGER`; `EPOLLET` pierde eventos; `rt_sigaction` descarta señales RT de pthreads. | `L12-06`, `L12-09`, `L12-27`, `L12-28` *(+ Capa 0: `L0-10` TCP retransmit/congestion, `L0-18` señales, `L0-26` DNS)* | `sendmsg`/`recvmsg` completos, opciones socket estándar, `EPOLLET` correcto, señales por hilo y RT 32..64. |
| **Índices, locks y packfiles (`.git/index.lock`, `mmap`)** | `mmap(MAP_PRIVATE)` copia todo el packfile ansiosamente a RAM; `page_cache` incoherente en `ext2`; `O_EXCL` ignorado en `/tmp`/FAT32; `truncate` limitado a 16 MiB; `fcntl(F_SETLK)` ausente. | `L12-03`, `L12-07`, `L12-10`, `L12-17`, `L12-18` | `mmap` perezoso/acotado a `file_size`, `overlay_read` en `ext2`, `O_EXCL` real, quitar tope de 16 MiB en `truncate`, `F_SETLK`. |
| **Checkout del árbol de trabajo y binarios grandes** | `execve` carga todo el binario `git` en heap `Vec<u8>` y puede colisionar con `brk` fijo (`0x0200_0000`); `PATH_MAX=255`; `MAX_SYMLINK_DEPTH=8`; `stat()`/timestamps imprecisos. | `L12-04`, `L12-10`, `L12-14`, `L12-18`, `L12-09` | Carga ELF por chunks + `brk` dinámico tras `max_vaddr`, `PATH_MAX=4096`, `MAX_SYMLINK_DEPTH=40`, `st_dev`/`st_ino` únicos. |

#### (c) `netsurf-fb` y Futuras Apps Linux Gráficas / CLI (Compiladores, Python, BusyBox)

| Componente / Operación | Estado Actual (`v9.6.1`) | Bloqueador en Capas 1–2 (y cruce Capa 0) | Requisito Mínimo para Fiabilidad |
| :--- | :--- | :--- | :--- |
| **Carga de binarios grandes y múltiples `.so` (`ld-musl`)** | `execve` carga ELF completo en heap; doble desplazamiento PIE; `mmap(PROT_NONE)` asigna RAM física real; `mremap` = `-ENOSYS`. | `L12-04`, `L12-07`, `L12-03` | Carga ELF por streaming, fix `choose_pie_base` + `brk` dinámico, `PROT_NONE` sin frames físicos, `mremap`. |
| **Framebuffer `/dev/fb0` y entrada `/dev/input/event*`** | `evdev` ignora ioctls `_IOW` (`EVIOCGRAB`, `EVIOCSCLOCKID`); `ioctl` desconocido devuelve `koid` positivo en vez de `-ENOTTY`; PTYs sin `VSUSP` y sin aislamiento. | `L12-02`, `L12-20`, `L12-22` | Soportar `EVIOCGRAB`/`EVIOCSCLOCKID`, devolver `-ENOTTY` por defecto, añadir `VSUSP` (`SIGTSTP`). |
| **Bucle de red + UI + hilos (`select`/`poll`/`epoll` + `pthreads`)** | FDs globales rompen `select()` tras ~950 opens; `rt_sigprocmask` es por proceso y señales RT se descartan; `CLOCK_REALTIME` retrocede; `AF_UNIX` bloqueante cuelga CPU. | `L12-01`, `L12-06`, `L12-09`, `L12-24`, `L12-28` *(+ Capa 0: `L0-17` límite de 32 slots)* | FDs por proceso reciclados, señales por hilo + RT 32..64, reloj monotónico con TSC, `AF_UNIX` con nombre y sin busy-wait. |
| **Compiladores (`gcc`/`clang`), `python3`, `busybox`** | Topes `argv=64`/`envp=32`/pila 16 KiB; `/tmp` consume 512 KiB por archivo pequeño; `/proc/self/fd/*`, `/proc/<pid>/*`, `sigaltstack`, `getrusage` ausentes; `tty_sys` acoplado a 32 slots. | `L12-03`, `L12-04`, `L12-11`, `L12-18`, `L12-20` | `argv`/`envp`/pila POSIX, tmpfs dinámico por páginas, `/proc/self/fd/*` y `/proc/<pid>/*`, `sigaltstack`, eliminar arrays `[..; 32]`. |

---

## Plan Priorizado Top 10 para Capas 1 y 2 (`v9.7` / `v9.8`)

Ordenado por impacto real en **seguridad**, **integridad de disco (`ext2`/FAT32)** y **desbloqueo efectivo de software externo de Alpine (`apk`, `git https`, `netsurf-fb`)**, respetando `#![forbid(unsafe_code)]`, `UsedFr delta = +0 frames` y el ciclo `v9.x` (implementación) → `v9.x.1` (auditoría Ring 0 y pulido):

| Prioridad | Hito / Objetivo | Hallazgos Cubiertos | Archivos Clave y División Modular (<600 L) | Criterio de Verificación |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **Blindaje de Seguridad Crítica: WebPanel, Ioctls de Host, Contenedores y Truncado Zero-Copy** | `L12-23`, `L12-02`, `L12-15`, `L12-25`, `L12-31` | `httpd_bg/request.rs`, `vfs/ioctl.rs` (**dividir** en `ioctl.rs` + `ioctl_host.rs` + `ioctl_media.rs`), `vfs/ops.rs` (**dividir** en `ops_open.rs` + `ops_io.rs`), `bootcfg_ctl.rs`, `netcfg_ctl.rs`, `firewall_ctl.rs`, `container_ctl.rs`, `web_panel_api/auth.rs` | `POST /upload` y `GET /<file>` sin token devuelven `401`; contenedor no puede ejecutar ioctls de host en `fd=0`, alterar firewall/netcfg ni truncar `/bin/busybox` del host; `ioctl` desconocido devuelve `-ENOTTY`. |
| **2** | **Tabla de FDs por Proceso con Reciclaje + Fix de Deadlock `OpenInode::drop`** | `L12-01`, `L12-12`, `L12-02` (epoll) | `vfs/fd_table.rs`, `syscall/fs.rs` (**dividir** en `fs_open.rs` + `fs_lifecycle.rs`), `syscall/fd_ops.rs`, `ext2/open_inode.rs`, `syscall/epoll.rs` (**dividir** en `epoll.rs` + `epoll/readiness.rs` + `epoll/poll.rs`) | `close(1); dup(fd)` devuelve `1`; bucle de 5,000 `open`/`close` mantiene FDs `< 20` y `select()` operativo; `dup2(0, 1024)` no afecta a otros procesos; `unlink` de archivo `ext2` abierto cierra sin E/S bajo `SpinLock` y con `UsedFr delta = +0`. |
| **3** | **Integridad y Escalabilidad de `ext2` (`mkfs` Multigrupo, GDT >16 GiB, Inodos 128/256 B y Coherencia `page_cache`)** | `L12-13`, `L12-16`, `L12-17` | `ext2/superblock.rs`, `ext2/mod.rs` (**extraer** `ext2/mount.rs`), `ext2/inode.rs` (**dividir** en `inode_raw.rs` + `block_map.rs`), `ext2/ops_dir.rs`, `vfs/ext2_io.rs`, `vfs/page_cache/*` | Disco de 2 GiB formateado con `mkfs_ext2` expone >60,000 inodos y espacio completo; `ext2` Linux de 32 GiB con inodos de 256 B conserva `i_size_high`/`i_file_acl` intactos; escritura tras `mmap(MAP_SHARED)` es visible en `read()`/`execve`; sin fugas de bloques ante `-ENOSPC` ni `VmFrame` en cuarentena. |
| **4** | **Semántica POSIX de Directorios, `stat()`, `getdents64()`, `rename()` y RAM/tmpfs Dinámico** | `L12-14`, `L12-18`, `L12-10` | `syscall/compat.rs` (**extraer** `stat_sys.rs` + `iovec_sys.rs`), `syscall/fs_dir.rs` (**dividir** en `fs_entries.rs` + `fs_meta.rs`), `vfs/links.rs`, `vfs/ops_open.rs`, `vfs/mount.rs` (**dividir** en `mount_storage.rs` + `mount_pseudo.rs`) | `rm -rf` sobre directorio con 500 archivos borra el 100% en la primera pasada; `cp`/`find`/`tar` operan sin falsos duplicados de `(st_dev, st_ino)`; crear 500 archivos en `/tmp` consume `< 4 MiB`; `PATH_MAX = 4096`; `truncate` funciona >64 MiB; `O_EXCL` y `rename` atómico pasan pruebas de `git`/`apk`. |
| **5** | **Motor `AF_UNIX` Real + Sockets POSIX Completos + `epoll`/`poll`/`select` Correctos** | `L12-24`, `L12-27`, `L12-28` | `vfs/unix_sock.rs`, `vfs/block_dev.rs`, `syscall/net_sys.rs` (**extraer** `syscall/sockopt.rs`), `syscall/sock_ipc.rs`, `syscall/epoll/readiness.rs`, `syscall/fd_ops.rs` (`sendfile`) | `socketpair` bloqueante no cuelga CPU y respeta `O_NONBLOCK` y `EINTR`; `socket(AF_UNIX)` con `bind`/`connect`/`accept` operativo; `sendfile()` a TCP funciona; `sendmsg`/`recvmsg` honran `msg_name`; `POLLOUT` en pipes funciona >4 KiB; `EPOLLET` supera prueba de estrés `libcurl`/HTTP concurrente. |
| **6** | **Cargador ELF, `execve`, `argv`/`envp` POSIX, `mmap` Perezoso y `mremap`** | `L12-04`, `L12-07`, `L12-03` (`mremap`, `madvise`) | `elf.rs` (**dividir** en `elf/parse.rs` + `elf/loader.rs`), `syscall/exec_sys.rs`, `syscall/spawn_sys.rs`, `syscall/file_mmap.rs`, `syscall/mem.rs`, `ostd/src/arch/x86_64/exec_stack.rs` | Carga binarios dinámicos Alpine >10 MiB sin allocar el archivo completo en heap; `brk` arranca tras `max_vaddr`; `execve` soporta 512 args / 128 KiB env; `mmap(PROT_NONE)` reserva 0 frames físicos; `MAP_SHARED\|MAP_ANONYMOUS` comparte datos tras `fork()`; `MADV_DONTNEED` limpia páginas. |
| **7** | **Concurrencia POSIX Real: `clone(CLONE_VFORK)`, Señales RT `32..=64` por Hilo, Reloj Monotónico y `sys_fcntl` Locks** | `L12-05`, `L12-06`, `L12-09`, `L12-03` (`access`, `fcntl`, `prctl`, `mknodat`), `L12-11` | `syscall/process.rs`, `syscall/futex_sig.rs`, `syscall/sysinfo.rs`, `syscall/musl_compat.rs`, `syscall/fd_ops.rs`, `syscall/tty_sys.rs` | `musl` `posix_spawn()` propaga `ENOENT`/`EACCES` del hijo al padre; `pthread_sigmask` es por hilo y señales 32..64 ejecutan handler; `CLOCK_REALTIME` nunca retrocede en 10,000 lecturas consecutivas; `fcntl(F_SETLK)` y `access(X_OK)` funcionan; cero arrays `[..; 32]`. |
| **8** | **Desacoplamiento de `httpd_bg` / WebPanel del Poll Hook de Red** | `L12-26`, `L12-31` | `syscall/httpd_bg.rs` (**extraer** `httpd_bg/conn.rs`), `syscall/web_panel_api.rs` (**extraer** `status.rs` + `apps.rs`), `syscall/web_panel_ui.rs` (`include_str!`), `web_panel_api/exec.rs`, `web_panel_api/containers.rs` | `POST /api/exec` (`ping`) y `/api/containers/action` (`rm`/`run`/`logs`) nunca bloquean `poll_rx()` ni adquieren `EXT2_FS.lock()` desde el poll hook; tasa de `401` limitada con backoff; `firewall.policy` refleja `default_allow`. |
| **9** | **Endurecimiento Integral de Contenedores y Cgroups + `/proc` y PTY Aislados** | `L12-29`, `L12-30`, `L12-20`, `L12-32`, `L12-08` | `container.rs`, `container_runtime.rs` (**dividir** en `container_binds.rs` + `container_lifecycle.rs`), `vfs/devfs_sysfs.rs` (**dividir** en `dev_consts.rs` + `sysfs_gen.rs`), `vfs/procfs_extra.rs`, `vfs/pty.rs`, `syscall/cap_ipc.rs` (**dividir** en `cap_vmo.rs` + `cap_chan.rs`) | Contenedor con `--memory 16M` no puede exceder cuota mediante `file_mmap`, `VMO`, `fork` ni `/tmp`; `docker exec` limpia FDs/handles host y confina symlinks en `-v`; `/proc/self/fd/*`, `/proc/<pid>/*` y `/etc/resolv.conf` funcionan dentro de contenedores; `docker rm -f` completa en 1 intento. |
| **10** | **Reescritura de E/S Directa de FAT32, Exclusión Mutua de `diskfs` y Pulido de Dispositivos (`evdev`/bloque)** | `L12-19`, `L12-21`, `L12-22`, `L12-33` | `vfs/file_nodes.rs` (**extraer** `vfs/fat32_io.rs`), `fat32/mod.rs` (**extraer** `fat32/volumes.rs`), `fat32/dir_ops.rs` (**dividir** en `dir_walk.rs` + `dir_mut.rs`), `fat32/lfn.rs`, `diskfs/ops.rs` (**extraer** `diskfs/alloc.rs`), `vfs/input_dev.rs`, `vfs/block_dev.rs` | Escritura y lectura de archivos >10 MiB en `/mnt/fat0`, `/mnt/nvme0` y `/mnt/usb0` sin `/mnt/fat0` montado; 200 archivos LFN similares sin colisión `FIPS~99`; `flock()` funcional en FAT32; `EVIOCGRAB` operativo para `netsurf-fb`; `diskfs` libre de carreras bajo estrés concurrente. |

---

*Fin de la auditoría de Capas 1 y 2 (`v9.6.1`). Ningún archivo de código fuente, compilación o prueba fue modificado durante este análisis.*
