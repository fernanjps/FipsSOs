# Auditoría de FipSOs v9.12.1

La revisión parte de `git diff v9.11.1..HEAD` entre `9d14391` y `cb7a8f0`. El cierre incluye las correcciones del árbol de trabajo. La versión de usuario es `9.12.1-FipSOs`.

## Hallazgos corregidos

| Ruta | Hallazgo | Corrección |
| --- | --- | --- |
| Intel HDA | El firmware podía dejar Bus Master activo. Tras un timeout quedaban registros de la BDL programados. Un NID largo podía truncarse. | Desactivar DMA antes del reset. Desvincular y limpiar la BDL tras confirmar RUN=0. Rechazar conexiones inválidas, limitar el recorrido y comprobar la capacidad EAPD. |
| xHCI | El tamaño de BAR0 se redondeaba incluso ante una apertura inválida. Las esperas síncronas podían consumir eventos ajenos y la enumeración esperaba dentro del sondeo de entrada. | Validar tamaño, alineación, suma y ventanas de registros. Conservar los eventos de puerto y transferencia en una cola preasignada. Enumerar en segundo plano y aislar los recursos de un slot que no confirma su baja. |
| PCIe, ECAM y MSI-X | Un puente profundo consumía pila. Varias ventanas del mismo segmento podían recorrer el mismo bus. La reserva de memoria del mapeo podía fallar durante la modificación de tablas. | Recorrer en profundidad con 256 posiciones por segmento. Cachear por ventana y bus. Reservar el registro de reversión antes de escribir PTE. MSI conserva los bits de DMA elegidos por el controlador. |
| AHCI y red | AHCI ignoraba errores al detener puertos. La transmisión fallida de una NIC creaba estado de retorno. | Comprobar GHC.HR y la parada de cada puerto antes de habilitar DMA. Registrar únicamente tramas aceptadas. Evitar coincidencias ICMP sin identificador y rotar los empates de antigüedad. |
| SMP | Una asignación parcial de pilas perdía memoria. Un APIC ID alto se truncaba al programar el destino físico. | Publicar las cuatro pilas de un AP después de reservarlas todas. Rechazar duplicados y evitar la difusión o truncamiento en IOAPIC y MSI. |
| DHCP | La renovación podía competir con la negociación manual, omitir T2 en concesiones cortas o perder opciones vigentes. | Serializar el traspaso del receptor, adelantar la primera retransmisión de T2 y conservar DNS y puerta de enlace si se omiten en la renovación compatible. |
| IPC y VMO | La validación de un envío solo detectaba el par inmediato. El ejecutor podía exceder su presupuesto en la última ronda. | Serializar la comprobación y publicación de transferencias entre canales y listeners. Reservar los resultados antes de retirar un paquete. Descontar los sondeos previos y usar reservas falibles en las copias de usuario. |

## Regresiones de la primera pasada

La primera imagen de prueba no detectó el disco SATA tras introducir el reset del HBA. Las suites de concurrencia y almacenamiento fallaron al comprobar ext2 y la GPT de respaldo. Se corrigió la inicialización de cada puerto para programar su memoria y habilitar la recepción de FIS antes de consultar la firma. Los puertos descartados deben detenerse antes de reutilizar el buffer.

La sonda de audio también devolvió `ETIMEDOUT`. Se corrigió la condición de finalización para aceptar BCIS en el descriptor con IOC aunque LPIB haya vuelto a cero, se amplió el margen de espera en 100 ms y se añadió un diagnóstico para futuros timeouts. El contador `MSI_IRQs` de `/sys/fipsos/hwmon` permite comprobar que se ejecutó la ISR. La primera traza no distinguía entre latencia de emulación y vuelta a cero de LPIB.

En la siguiente ejecución, el calentamiento registró nueve interrupciones y la repetición devolvió una posición de cero. Para separar la finalización del audio de la vuelta del contador, el primer descriptor de reproducción contiene los datos y solicita la interrupción al terminar. El segundo apunta a 8192 bytes de silencio reservados al iniciar el dispositivo. El contador de frames reproducidos solo incluye el audio solicitado. La captura conserva su interrupción al final del segundo descriptor.

## Invariantes revisadas en el código

- La ISR de HDA en `0x47` actualiza contadores y época mediante atómicos y envía EOI. Las seis reservas de DMA de HDA usan un límite exclusivo de 4 GiB cuando se borra `GCAP.64OK`. Si el hardware no confirma la parada, el controlador conserva la propiedad de la memoria.
- El Event Ring lee el bit de ciclo y ejecuta `fence(Acquire)` antes de leer el resto del TRB. Las esperas observan la época MSI y un plazo TSC. El código MSC valida el tamaño del buffer, la suma de LBA y la capacidad antes de dividir una operación. El CDB selecciona la anchura por el último bloque incluido.
- BAR5 rechaza el formato de 64 bits antes de acceder a la parte alta. AHCI, NVMe, e1000, r8169, RTL8139, HDA y xHCI comprueban la salida del reset o el estado inactivo antes de habilitar Bus Master. MSI-X enmascara las entradas secundarias antes de habilitar la primera.
- MADT conserva los ID x2APIC de 32 bits. El ICR usa una escritura de 64 bits y el EOI usa el MSR `0x80B`. La pila de cada AP termina en un límite de página y `call` deja `RSP % 16 == 8`. Los AP excedentes quedan sin arrancar. La calibración del temporizador utiliza aritmética saturada. La exclusión de `EXECUTOR_POLL` usa una operación atómica de comparación e intercambio.
- ARP se procesa antes del filtro IPv4. DHCP verifica puerto, MAC, transacción y selección antes de aceptar una respuesta. El tráfico local de loopback se entrega dentro del núcleo. Al expirar una concesión sin respuesta se detienen los reintentos y se conserva la configuración de enlace.
- Los VMO paginados limitan su tamaño a la mitad de la RAM, con cotas de 16 y 256 MiB. Las copias DMA alinean la dirección volátil byte a byte, procesan palabras completas de ocho bytes y copian el resto. Los caminos de lectura y descarte descuentan la cuota de los mensajes una sola vez.

## Reproducción

Ejecutar `bash tools/run_qa.sh --v9121` desde la raíz con las dependencias de compilación y QEMU disponibles. Para repetir solo la matriz sobre una imagen completa y el disco NetSurf preparado, usar `bash tools/run_qa.sh --v9121-matrix`. Los registros locales llevan el prefijo `build/v9121_`.

## Resultados del cierre

`make qa-fast` pasó las 16 suites de host y los dos `cargo check` con `-D warnings`. La auditoría estática respetó los dos límites estrictos de líneas y la primera línea de las raíces Rust. Los seis avisos de tamaño en `ostd` son informativos. Se compiló C11 y C++20 con `-Werror`.

La nueva suite `v9121_host_san` ejercita con ASan y UBSan el analizador del firewall y la interfaz de 32 reglas. Los 16 casos de `test_v912_host.rs` cubren, entre otros, la evicción y expiración de flujos, T1/T2, el descarte de mensajes pendientes, los envíos concurrentes, la vuelta del contador de handles, los puentes cíclicos y BAR5.

| Compilación release | Tamaño de `initramfs.tar` | Sondas | Tamaño de la imagen |
| --- | ---: | ---: | ---: |
| `usb-slim` con `WITH_PROBES=0` | 22 865 920 B | 0 | 29 925 376 B |
| `usb` | 44 605 440 B | 24 | 51 664 896 B |

Ambos objetivos escriben en la misma ruta. La imagen que queda en `build/fipsos-baremetal-usb.img` es la completa. Su SHA-256 es `0e6f1e76afb672aea9cd8f4937645c91fd004e2d0b1e93749c4ece6b9bef453d`. Los inventarios se guardaron en `build/v9121_slim_final_entries.log` y `build/v9121_full_final_entries.log`.

### Matriz QEMU SMP

Las siete suites pasaron con `PROFILE=release` y dos CPU. Los registros se encuentran bajo `build/`. Las columnas indican el cambio de frames en uso tras el calentamiento y el recuento de frames en cuarentena.

| Suite | UsedFr delta | QuarantinedFr | Registro |
| --- | ---: | ---: | --- |
| `test_v912_baremetal_hda_ipc.py` | +0 | 0 | `v9121_qemu_v912.log` |
| `test_v911_linux_concurrency_elf.py` | +0 | 0 | `v9121_qemu_v911.log` |
| `test_v910_net_tcp_posix.py` | +0 | 0 | `v9121_qemu_v910.log` |
| `test_v99_storage_vfs_posix.py` | +0 | 0 | `v9121_qemu_v99.log` |
| `test_v96_alpine_netsurf.py` | +0 | 0 | `v9121_qemu_v96.log` |
| `test_v87_docker_firewall_panel.py` | +0 | 0 | `v9121_qemu_v87.log` |
| `test_v85_desktop_pty_hda.py` | +0 | 0 | `v9121_qemu_v85.log` |

La suite v9.12 registró diez interrupciones HDA en `0x47` y comprobó la recuperación y reutilización de tres frames DMA al desconectar y reconectar el ratón USB. La suite v9.9 pasó en las dos fases, incluida NVMe 4Kn. La v8.7 comprobó por separado el ciclo de vida de Docker y las operaciones del Panel Web.

## Límites de la evidencia

La matriz de dos CPU no simula más de 64 CPU, destinos físicos x2APIC altos, agotamiento de memoria, ausencia forzada de MSI, códecs malformados ni un controlador que nunca confirme Disable Slot. Los destinos físicos que requieren remapeo de interrupciones quedan fuera del soporte directo de MSI. Las ventanas ECAM adicionales se pueden consultar por segmento, pero los controladores que usan `PciDevice` siguen enlazando dispositivos del segmento cero. El ensayo de CDB cubre direcciones altas sin requerir un disco físico de más de 2 TiB.
