# Auditoría de FipSOs v9.11.1

La revisión parte de `git diff v9.10.1..HEAD` sobre `11ebd92`. Los cambios de cierre están en el árbol de trabajo. Para reproducir la validación en Linux x86_64 con las herramientas del proyecto se ejecuta `bash tools/run_qa.sh --v9111`. El modo `--v9111-matrix` reutiliza la imagen completa y el disco de NetSurf.

## Concurrencia y ciclo de vida

- `slot_bits.rs` acota el índice antes del desplazamiento. El bit local es `slot & 63` y la palabra es `slot >> 6`. La reclamación reserva el slot en `CLEANING_SLOTS` mientras se limpian los FD, la umask y las capacidades. Un hilo que conserva la tabla del líder impide reclamarla. El reinicio borra acciones, señales pendientes, repeticiones RT, señal fatal y `clear_child_tid`.
- Un `Process` vinculado deja la destrucción al planificador. En la salida se separa el CR3 bajo `SCHEDULER_LOCK` y se libera fuera del bloqueo solo al desaparecer el último usuario. El token también comprueba la generación. `ThreadState` conserva los 32 bits del código de salida bajo una etiqueta en los 32 altos.
- En `futex.rs` se retiene una referencia física al resolver la palabra. Se toman los buckets en orden creciente, una sola vez si coinciden. Se vuelve a consultar la PTE bajo `COW_PAGE_LOCK` antes de comparar y publicar. Una traducción ausente falla con `EFAULT` y un marco distinto con `EAGAIN`. El traslado actualiza el índice del slot y los contadores de espera con plazo. El vencimiento en IRQ difiere la liberación y conserva el waiter si se llena la cola de retiro.
- En `CLONE_VM | CLONE_VFORK` se verifica la identidad del hijo al aparcar al padre. Esto cubre la salida anterior al bloqueo. El éxito de `execve` instala la nueva VM antes de despertar al padre. Si falla, el hijo recibe el errno y conserva el espacio compartido hasta salir o completar otro `execve`. Esto permite que `posix_spawn` comunique `ENOENT`. La salida normal y las señales fatales llegan a `mark_slot_exit_wait_status`.

## Señales y ABI

- La entrada común de excepciones reserva 832 bytes, redondea RSP hacia abajo a un múltiplo de 64 y limpia el área antes de guardar. La restauración usa el puntero conservado en R12.
- El desplazamiento de `siginfo_t` es 304 bytes desde el inicio de `ucontext` en Linux x86_64. La prueba de host mide el desplazamiento y la alineación de `fpstate`. El invitado usa el mismo contrato. `rt_sigreturn` valida RIP y RSP de usuario, fuerza CS y SS de Ring 3 y filtra RFLAGS. El encabezado XSAVE admite solo componentes activos y formato estándar. La máscara MXCSR procede del procesador.
- Las señales 32 a 64 guardan la multiplicidad por hilo para `kill` y `tgkill`. Un bit y un contador de ocho bits permiten 256 entregas pendientes por número. No se implementa una cola de cargas útiles de `sigqueue`.
- La pila alternativa deshabilitada permite el uso de la pila ordinaria. El límite inferior también se comprueba en manejadores anidados. `SA_RESETHAND` restaura la disposición del grupo. `SA_RESTART` distingue las esperas de E/S de las familias poll y select. La escritura en un pipe sin lectores genera `SIGPIPE` en el hilo escritor.

## ELF y memoria

- El parser comprueba tamaños, extremos, orden de los intervalos y solapamiento de bytes, incluida la BSS. El cargador preserva el contenido de la página de frontera, combina permisos compatibles y rechaza W+X. La cola BSS se pone a cero. RELRO estático propaga errores de protección y las imágenes con relocaciones quedan a cargo del CRT o intérprete.
- Los fallos parciales de carga y pila restauran el espacio anterior y destruyen la VM provisional en `exec_sys.rs` y `spawn_sys.rs`. Los vectores de argumentos y entorno comparten un límite de 128 KiB de cadenas. El cálculo de `brk` respeta el máximo del ELF y el mínimo del heap de la plataforma.
- La reserva anónima privada `PROT_NONE` solo registra un intervalo. `mprotect` materializa páginas inaccesibles antes de conceder permisos. El diario de PTE restaura los cambios en orden inverso si falla una asignación. Una hoja ausente dentro de una tabla existente sigue siendo una reserva sin marco.
- `mremap` valida la extensión de origen y el solapamiento antes de tocar el destino. El traslado conserva el marco y los atributos CoW, la protección y la identidad de las páginas anónimas compartidas. Un fallo revierte ambas zonas. La retirada espera las invalidaciones de TLB de origen y destino o usa cuarentena. `MADV_DONTNEED` omite memoria compartida y MMIO y retira las sustituciones previas incluso ante falta de memoria.
- `access(X_OK)` comprueba los bits de ejecución. `F_SETLK` valida tipo, modo del descriptor y rango. Las pruebas sobre ext2 incluyen el conflicto entre procesos y la consulta mediante `F_GETLK`.

## Alcance de la evidencia

La sonda cruza el límite de 64 slots con 68 procesos. Los índices hasta 255 se ejercitan en host. Se revisaron en código el rollback por OOM, las rutas de pérdida de ACK y el desbordamiento de la pila alternativa. La matriz ordinaria no fuerza esos fallos. La prueba de `PROT_NONE` usa memoria anónima privada. La reserva perezosa inicial no retiene metadatos de archivo ni un objeto compartido para un `mprotect` posterior. La prueba compartida parte de páginas ya materializadas.

## Resultado del cierre del 14 de diciembre de 2026

Pasaron las 14 suites de `make qa-fast`, los dos perfiles de `cargo check` con `-D warnings`, la auditoría estática y las dos compilaciones release de C11 y C++20 con `-Werror`. El initramfs reducido contiene 82 entradas y cero sondas. El completo contiene 110 entradas y 23 sondas.

La prueba de lectura bloqueada detectó que el inicio de la espera de una TTY se interpretaba como un plazo de sondeo. El planificador ahora conserva explícitamente si la llamada admite reinicio. La prueba de `SA_RESTART` y `SA_RESETHAND` pasó junto con el reemplazo de imagen desde un hilo secundario.

La matriz final arrancó QEMU con dos CPU. Los valores corresponden a los intervalos medidos por los scripts. Los registros se generan en `build/v9111_qemu_<versión>.log`.

| Prueba | Delta de UsedFr en marcos | QuarantinedFr |
| --- | ---: | ---: |
| `test_v911_linux_concurrency_elf.py` | +0 | 0 |
| `test_v910_net_tcp_posix.py` | +0 | 0 |
| `test_v99_storage_vfs_posix.py` | +0 | 0 |
| `test_v98_mm_fd_hardening.py` | +0 | 0 |
| `test_v97_security_ring0_hardening.py` | +0 | 0 |
| `test_v96_alpine_netsurf.py` | +0 | 0 |
| `test_v88_git_posix_compat.py` | +0 | 0 |
| `test_v85_desktop_pty_hda.py` | +0 | 0 |
| `test_v84_pty_termios_interactive.py` | +0 | 0 |
