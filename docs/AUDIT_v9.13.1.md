# Auditoría de FipSOs v9.13.1

La revisión compara `v9.12.1` (`21d1ed5`) con `4cb952e` y añade las correcciones del árbol de trabajo. El balance histórico es de **34/34** en [Capa 0](AUDIT_LAYER0.md) y **32/33** en [Capas 1 y 2](AUDIT_LAYERS_1_2.md). El driver Wi-Fi físico y el trabajo asociado de **L12-33** siguen pendientes.

## Hallazgos y decisiones

| Área | Resultado de la revisión |
| --- | --- |
| WebPanel | El sondeo avanza TCP y entrega las peticiones al worker. El worker se ejecuta fuera de IRQ y de los spinlocks del llamador. Se reserva espacio para la acción diferida antes de confirmar la respuesta. Si se llena la cola de peticiones o de acciones, el panel devuelve HTTP 503. Los pings pendientes reutilizan su vector y las conexiones en despacho tienen plazo de cierre. |
| Credenciales | Se serializó la rotación. El arranque consulta primero `/disk/web_token`, después ext2 y finalmente la configuración anterior. La copia de ext2 se prepara en un archivo temporal antes del renombrado. Si DiskFS ya confirmó la escritura y el renombrado secundario falla, se devuelve un error y sigue vigente el token nuevo de DiskFS. |
| IPC | Extraer el mensaje antes de la copia liberaba cuota y permitía adelantar al primer receptor. El mensaje permanece en la cola, visible para la detección de ciclos, hasta que la entrega termina. Los identificadores provisionales no se pueden usar, cerrar ni heredar. La misma reserva de cabecera protege las conexiones pendientes de cada listener. El emisor reserva espacio antes de bloquear su tabla y la libera antes de encolar. Si falla el envío recupera los mismos identificadores y permisos. |
| VMO y memoria | La tabla global de procesos se sustituyó por tablas por propietario. Las copias de usuario y la asignación del VMO se hacen fuera del bloqueo. El árbol interno de cada tabla aún puede asignar nodos durante la inserción o la clonación bajo su bloqueo local. La desasignación parcial conserva los fragmentos. La sustitución del espacio al ejecutar otro programa purga los registros del propietario. |
| Cgroups | La cuota de RAM sigue al respaldo compartido y registra quién pagó cada intervalo. El truncado devuelve lo liberado. El cierre de la última referencia devuelve el resto, incluso tras unlink o sustitución por rename. El recuento de varios espacios descuenta marcos compartidos de fork. Si el CAS falla durante el recuento se repite la medición. |
| Contenedores y procfs | El attach rechaza recursos compartidos incompatibles, cierra descriptores superiores a 2 y purga capacidades antes de soltar el bloqueo de VM. La baja forzada mantiene la identidad hasta el último proceso. Los enlaces absolutos de un bind se rechazan y los relativos se procesan componente a componente. Procfs comprueba de nuevo la identidad tras leer datos del slot y oculta el PID padre ajeno. Los datos de caché, línea de vaciado, ancho de direcciones e identificador APIC proceden de CPUID y de la topología detectada. |
| PTY y evdev | Los nodos pts se filtran por contenedor. La apertura de tty exige una sesión controladora. VSUSP depende de ISIG. EVIOCGRAB identifica al lector de cada evento y se libera al cerrar la última referencia. EVIOCSCLOCKID selecciona tiempo real o monotónico. BOOTTIME coincide con MONOTONIC en ausencia de suspensión. |
| FAT32 | La promoción y el retorno a clúster cero actualizan las claves de flock y fcntl junto con los descriptores. El truncado conserva el prefijo de páginas compartidas. Las escrituras de FAT guardan las copias originales y las entradas LFN conservan el marcador final 0x00 si queda espacio. La detección de ciclos usa un conjunto hash y los nombres cortos comprueban colisiones. |
| DiskFS y bloque | El orden anidado es GLOBAL_VFS → DISKFS_LOCK. El backend no adquiere GLOBAL_VFS. Un inodo de 128 bytes se confirma en un solo sector antes de liberar los sectores previos. El acceso de bloque se comprueba por modo y capacidad. BLKRRPART vuelve a enumerar las particiones y reconstruye los nodos del dispositivo, incluido USB. |

## Resultados del 15 de diciembre de 2026

- `make qa-fast` pasó los dos perfiles de Rust, la auditoría estática y las 18 suites de host. La suite Rust v9.13 incluye diez pruebas.
- `make -j4 PROFILE=release usb-slim` produjo 82 entradas en el initramfs y cero sondas. La reconstrucción con `usb` produjo 112 entradas, incluida `bin/v913_abi_closure_probe.elf`. Los manifiestos se guardaron en `build/v9131_slim_entries.log` y `build/v9131_full_entries.log`.
- En QEMU SMP, `uname -r` devolvió `9.13.1-FipSOs`. Durante un ping, la petición concurrente a `/api/status` obtuvo HTTP 200 en 11,9 ms. Es una observación puntual. Tras rotar la credencial, el token anterior devolvió 401 y el nuevo 200. Se comprobó el contenido de `/disk/web_token`.

La matriz `PROFILE=release` pasó **9/9** en QEMU SMP. El resumen está en `build/v9131_final.log`. Los registros de la tabla están en `build/`.

| Suite | UsedFr delta (marcos) | QuarantinedFr | Registro |
| --- | ---: | ---: | --- |
| `test_v913_layers12_closure.py` | +0 | 0 | `v9131_qemu_v913.log` |
| `test_v912_baremetal_hda_ipc.py` | +0 | 0 | `v9131_qemu_v912.log` |
| `test_v911_linux_concurrency_elf.py` | +0 | 0 | `v9131_qemu_v911.log` |
| `test_v910_net_tcp_posix.py` | +0 | 0 | `v9131_qemu_v910.log` |
| `test_v99_storage_vfs_posix.py` | +0 | 0 | `v9131_qemu_v99.log` |
| `test_v96_alpine_netsurf.py` | +0 | 0 | `v9131_qemu_v96.log` |
| `test_v88_git_posix_compat.py` | +0 | 0 | `v9131_qemu_v88.log` |
| `test_v87_docker_firewall_panel.py` | +0 | 0 | `v9131_qemu_v87.log` |
| `test_v84_pty_termios_interactive.py` | +0 | 0 | `v9131_qemu_v84.log` |

## Reproducción y alcance

Ejecutar `make qa-fast` para los dos perfiles Rust con `-D warnings`, la auditoría estática y las pruebas de host. La suite `v9131_host_san` compila el parser real del panel en C11 con ASan y UBSan. La suite Rust usa los módulos de producción con adaptadores de host e inyección de fallos de sector. En Ring 3 se prueban la promoción de flock, la coherencia de MAP_SHARED, el desmontaje parcial de un VMO y la relectura del mensaje tras EMSGSIZE y EFAULT.

El comando `bash tools/run_qa.sh --v9131` añade la construcción de las dos imágenes y las nueve suites QEMU. Con la imagen completa ya preparada, `bash tools/run_qa.sh --v9131-matrix` repite solo la matriz. Los logs de esta versión se guardan en `build/v9131_*.log`.

Los errores simulados cubren un fallo transitorio de escritura y falta de espacio. Persisten los límites de FAT32 y DiskFS ante una segunda avería durante la recuperación o un corte de energía. Los resultados de QEMU se refieren a los dispositivos emulados y a los intervalos de memoria medidos por cada suite. No se ensayó hardware físico.
