# Auditoría Técnica Profunda de Capa 0 (`ostd/` y `kernel_objects/`) — FipSOs `v9.6.1`

- **Alcance:** Auditoría estática en modo solo lectura de la Capa 0 de FipSOs (`ostd/` y `kernel_objects/`), sobre el checkpoint `v9.6.1`.
- **Criterios evaluados:** Seguridad de memoria y soundness en la frontera `unsafe` del Framekernel (`#![forbid(unsafe_code)]` fuera de `ostd/`), estabilidad SMP real, compatibilidad en hardware bare-metal `x86_64`, integridad de la regla `UsedFr delta = +0 frames`, compatibilidad ABI Linux/POSIX para ejecutar software externo (`musl`, `apk`, `curl`, `git https`, runtimes multihilo) y salud estructural de módulos próximos al techo de 600 líneas.

---

## Resumen Ejecutivo

Se inspeccionaron sistemáticamente todos los módulos críticos de `ostd/` y `kernel_objects/`. Se documentan **34 hallazgos verificados** (`L0-01` a `L0-34`) con trazabilidad exacta a archivo, líneas y símbolos:

| Área Auditada | CRÍTICO | ALTO | MEDIO | BAJO | Total |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **1. Memoria Física, Virtual y VMO** (`ostd/src/mm/`, `kernel_objects/src/vmo.rs`) | 5 | 4 | 1 | 0 | **10** |
| **2. Planificador, SMP, Sync e Interrupciones** (`ostd/src/scheduler/`, `sync.rs`, `arch/x86_64/`) | 4 | 5 | 0 | 0 | **9** |
| **3. Drivers de Almacenamiento, Red, USB, Audio y Bus** (`storage/`, `net/`, `bus/`, `acpi_tables*`) | 3 | 4 | 1 | 1 | **9** |
| **4. Objetos del Kernel, Capacidades y Frontera `unsafe`** (`kernel_objects/`, frontera `ostd/`) | 2 | 2 | 1 | 1 | **6** |
| **TOTAL CAPA 0** | **14** | **15** | **3** | **2** | **34** |

### Diagnóstico de Alto Nivel
1. **Riesgos inmediatos de corrupción Ring 0 y estabilidad SMP:** Cuatro defectos de arquitectura en la frontera `syscall`/excepciones/ISRs (`L0-11`, `L0-12`, `L0-13`, `L0-14`) y dos escapes de soundness en la API segura pública de `ostd` (`L0-29`, `L0-30`) permiten corrupción de memoria de kernel desde Ring 3, deadlocks deterministas en ISRs y `#GP` en los APs. Además, las carreras CoW/TLB (`L0-01`, `L0-02`, `L0-03`, `L0-06`) y las fugas en `FrameAllocator`/`quarantine_frame` (`L0-04`, `L0-06`, `L0-07`) comprometen el aislamiento entre procesos y el invariante `UsedFr delta = +0 frames`.
2. **Bloqueadores para bare-metal real:** NVMe sobre unidades 4Kn causa corrupción DMA de 32 KiB sobre un buffer de 4 KiB (`L0-20`); PCIe trunca el escaneo en el bus 3, lee CardBus CIS `0x28` como `BAR5` alto y activa Bus Master antes del reset (`L0-23`); SMP falla por encima de 16 CPUs o con x2APIC (`L0-19`); `map_kernel_range` no propaga MMIO ni hace shootdown tras dividir páginas de 2 MiB (`L0-05`); y `intel_hda_pcm.rs` sostiene un `SpinLock` con `IF=0` durante segundos de audio (`L0-21`).
3. **Bloqueadores para software real de Linux (`musl`/`apk`/`curl`/`git https`):** La pila TCP carece de retransmisión, cola Out-of-Order, control de congestión y opciones MSS/Window Scale (`L0-22`); `mprotect` no soporta `PROT_NONE` (`L0-03`); el límite global de 32 slots (~26 dinámicos) y 64 waiters `futex` (`L0-17`) estrangula cargas concurrentes; las señales rechazan RT `32..64` (rompiendo `musl` pthreads) y no usan `ucontext_t` estándar (`L0-18`); y `#GP` se traduce erróneamente a `SIGPIPE` (`-13`) en `panic_decoder.c` (`L0-31`).

### Módulos de Capa 0 Próximos al Techo de 600 Líneas (Candidatos a Modularización)

| Archivo | Líneas | Riesgo de acoplamiento / mantenibilidad |
| :--- | :---: | :--- |
| `ostd/src/storage/ahci.rs` | **590** | Al límite exacto; mezcla descubrimiento, handoff/init, DMA FIS, IRQ/polling y recuperación de errores. |
| `ostd/src/bus/pcie.rs` | **578** | Concentra escaneo, decodificación BAR, fallback MMIO, clasificación de dispositivos y activación temprana de drivers. |
| `ostd/src/scheduler/preempt.rs` | **571** | Mezcla lógica de ISR de reloj, cambios de contexto, teardown fatal y `sleep::finish()` dentro de interrupción. |
| `ostd/src/scheduler/slots.rs` | **567** | Tabla fija de 32 slots acoplada a bitmasks `u32`, `CR3`, credenciales, TTY y estados de salida. |
| `ostd/src/mm/vm_space/mod.rs` | **565** | Mezcla registro global de espacios VM, `brk`, copias de usuario, trampolín y resolución física. |
| `ostd/src/storage/cache.rs` | **555** | Caché global con `BTreeMap` bajo `SpinLock` e I/O acoplado entre todos los dispositivos (`Sata0`/`Nvme0n1`/`Usb0`). |
| `ostd/src/scheduler/mod.rs` | **546** | Orquesta runqueue, `PARENT_SLOT_DEPTH`, estadísticas y hooks de syscall/exit. |
| `kernel_objects/src/process.rs` | **546** | Duplica estado con `ostd::scheduler` mediante `SCHEDULER_REGISTRY` y rutas legacy hardcodeadas. |
| `ostd/src/storage/gpt.rs` | **543** | Parser, escritor y formateador GPT en un solo archivo; sin respaldo de Backup GPT. |
| `ostd/src/arch/x86_64/syscall.rs` | **540** | Configura MSRs, despacha syscalls, controla contexto de procesos hijos y manipula `FS_BASE`. |

---

## Sección 1 — Memoria Física y Virtual (`ostd/src/mm/` y `kernel_objects/src/vmo.rs`)

### L0-01 — Carrera CoW SMP que produce `SIGSEGV` espurio y pérdida de bits `PTE_CAP_NX`/caché
- **Severidad:** `CRÍTICO`
- **Archivo:Líneas:** `ostd/src/mm/vm_space/cow_fault.rs:71-128`
- **Símbolo / Función:** `resolve_cow_page_locked`, `try_resolve_cow_write`
- **Problema verificado:** Cuando dos hilos del mismo proceso (mismo `CR3`) provocan un `#PF` de escritura simultáneo sobre una misma página marcada `PTE_COW`, CPU 0 adquiere `COW_PAGE_LOCK`, promueve o copia el marco, fija `PTE_WRITABLE` y limpia `PTE_COW`. Acto seguido entra CPU 1, observa `PTE_COW == 0`, devuelve `Some(CowChange::Unchanged)` y `try_resolve_cow_write` ejecuta el brazo `_ => false` sin invalidar su TLB local ni comprobar si la PTE ya es escribible. Adicionalmente, en las líneas 88 y 100 la nueva PTE se reconstruye como `frame | PTE_PRESENT | PTE_WRITABLE | PTE_USER | nx_bit`, descartando `PTE_CAP_NX` (bit 11) y cualquier atributo de caché (`PWT`/`PCD`/`PAT`).
- **Impacto real:** Cualquier proceso multihilo (pthreads en `musl`, compiladores, navegadores/runtimes) tras un `fork()` o acceso concurrente a páginas CoW en SMP sufre abortos espurios por `SIGSEGV`, y páginas con `PTE_CAP_NX` pierden su restricción W^X.
- **Corrección recomendada:** En `resolve_cow_page_locked`, si `(leaf & (PTE_PRESENT | PTE_USER | PTE_WRITABLE)) == (PTE_PRESENT | PTE_USER | PTE_WRITABLE)` y `(leaf & PTE_COW) == 0`, ejecutar `tlb::flush_local_page(page_vaddr)` y devolver una variante `CowChange::AlreadyWritable` mapeada a `true` en `try_resolve_cow_write`. Al construir la nueva PTE, preservar `(leaf & (PTE_NO_EXECUTE | PTE_CAP_NX | PTE_WRITE_THROUGH | PTE_CACHE_DISABLE | PTE_PAT))`.

### L0-02 — Ventana SMP de corrupción de memoria CoW durante `fork()` y sobreescritura no atómica de PTEs
- **Severidad:** `CRÍTICO`
- **Archivo:Líneas:** `ostd/src/mm/vm_space/cloning.rs:204-323`
- **Símbolo / Función:** `clone_user_vm_space`
- **Problema verificado:** `clone_user_vm_space` modifica las PTEs escribibles del padre a solo lectura + `PTE_COW` usando `write_volatile` no atómico (línea 295, sobrescribiendo concurrentemente los bits hardware Accessed/Dirty) y **libera `COW_PAGE_LOCK` en la línea 310 antes de invocar `tlb::shootdown_tlb(parent_cr3, 0, 1024)` en la línea 313**. Entre la línea 295 y el término del shootdown en la línea 313, cualquier hilo hermano del padre en otro núcleo que conserve la entrada escribible en su TLB continúa escribiendo directamente en el marco físico ya compartido con el hijo.
- **Impacto real:** Corrupción silenciosa del espacio de direcciones del proceso hijo tras `fork()` en programas multihilo bajo SMP (estado de pila/heap/TLS corrupto sin aviso).
- **Corrección recomendada:** Actualizar las PTEs del padre con operaciones atómicas (`AtomicU64::fetch_and` / `compare_exchange` manteniendo bits A/D), ejecutar el TLB shootdown del padre antes de que el hijo sea planificable (manteniendo serializado el `ProcessVmSpace` padre o bloqueando la publicación del hijo hasta confirmar el shootdown completo; si el shootdown falla, no compartir el marco sino copiarlo eagerly).

### L0-03 — Ruptura TOCTOU de aislamiento CoW en `mprotect(RW)` y ausencia total de `PROT_NONE`
- **Severidad:** `CRÍTICO`
- **Archivo:Líneas:** `ostd/src/mm/vm_space/mapping.rs:412-435`; `ostd/src/mm/vm_space/page_table.rs:105-127`; `ostd/src/mm/vm_space/mod.rs:83-88`
- **Símbolo / Función:** `protect_user_segment`, `protect_user_4k_page`, `UserVmRegion`
- **Problema verificado:**
  1. `protect_user_segment` rompe CoW llamando a `ensure_writable_user_range` (línea 413), libera `COW_PAGE_LOCK` y lo vuelve a adquirir en la línea 418. Si un `fork()` concurrente se ejecuta en esa ventana y marca las páginas como `PTE_COW` (`refcount >= 2`), `protect_user_4k_page` (línea 117) elimina `PTE_COW` y activa `PTE_WRITABLE` directamente sobre el marco compartido sin copiarlo.
  2. Ni `protect_user_segment` (que solo recibe `writable: bool, executable: bool`) ni `UserVmRegion` (`mod.rs:83-88`) modelan el permiso `readable`. `protect_user_4k_page` siempre preserva `PTE_PRESENT | PTE_USER`, por lo que `PROT_NONE` nunca revoca lecturas ni escrituras.
  3. Si `tlb::shootdown_tlb` falla (línea 430), las PTEs en hardware ya fueron alteradas pero `register_user_region` se omite, dejando metadatos y tablas desincronizados.
- **Impacto real:** Fuga y corrupción de memoria entre padre e hijo bajo `fork()` + `mprotect()`; fallo silencioso de guard pages de pila en `musl` pthreads, Go, V8 y `jemalloc`, convirtiendo desbordamientos de pila en corrupción silenciosa de memoria adyacente.
- **Corrección recomendada:** Resolver CoW y actualizar PTEs en una sola sección crítica atómica bajo `COW_PAGE_LOCK` (o validar `refcount == 1` dentro de `protect_user_4k_page` cuando `PTE_COW` esté activo). Añadir `readable: bool` a `UserVmRegion` y a `protect_user_segment`, representando `PROT_NONE` con `PTE_PRESENT = 0` + un bit software `PTE_PROT_NONE` (ej. bit 10) para conservar el marco físico mapeado y poder restaurarlo con `mprotect(PROT_READ)` y liberarlo en `munmap`/exit sin fugas.

### L0-04 — Liberación silenciosa de marcos reservados/kernel (`refcount == 0`), overflow de `AtomicU16` y tope físico de 32 GiB
- **Severidad:** `CRÍTICO`
- **Archivo:Líneas:** `ostd/src/mm/frame.rs:7, 137-204, 274-306`
- **Símbolo / Función:** `MAX_TRACKED_PHYS_ADDR`, `FrameAllocator::init_from_memory_map`, `FrameAllocator::deallocate_contiguous`, `FrameAllocator::inc_ref`
- **Problema verificado:**
  1. Tras `init_from_memory_map`, todos los marcos no usables (kernel `.text`/`.data`, tablas ACPI, framebuffer, MMIO y los propios metadatos del asignador) quedan marcados como ocupados en el bitmap (`1`) con `refcounts[idx] == 0`. En `deallocate_contiguous` (líneas 278-288), la condición `cur <= 1` trata `cur == 0` igual que `cur == 1`: borra el bit del bitmap y suma el marco a `free_frames`, entregando memoria del kernel o MMIO al pool de asignaciones futuras y haciendo crecer `free_frames` por encima de `total_usable_frames`.
  2. `inc_ref` (líneas 298-306) ejecuta `fetch_add(1)` sobre `AtomicU16`, lo que **desborda silenciosamente de `65535` a `0`** pese a devolver `saturating_add(1)`. La siguiente liberación ve `cur == 0 <= 1` y libera un marco con 65 536 referencias activas (Use-After-Free).
  3. `MAX_TRACKED_PHYS_ADDR = 32 GiB` (línea 7) descarta toda la RAM por encima de 32 GiB en bare-metal; además el fallback `min_base = PAGE_SIZE` (línea 137) puede ubicar bitmap/refcounts sobre el área BIOS/trampolín SMP `0x8000` si una región usable inicia baja, y `entry.base` sin alinear a página no se redondea hacia arriba antes de calcular `meta_phys_base`.
- **Impacto real:** Cualquier doble liberación o `deallocate` accidental sobre un marco kernel/MMIO corrompe el núcleo en vivo; compartir una página de biblioteca/cero en >65 535 mapeos provoca UAF físico; equipos bare-metal con >32 GiB de RAM pierden memoria o colisionan con el trampolín SMP en arranque.
- **Corrección recomendada:** En `deallocate_contiguous`, rechazar y registrar error/panic defensivo si `cur == 0` (jamás limpiar el bitmap para `cur == 0`). Reemplazar `fetch_add` en `inc_ref` por un bucle CAS `compare_exchange` sobre `AtomicU32` (o saturación explícita que falle `Err` en `u16::MAX` antes de hacer wrap). Alinear `entry.base` hacia arriba a `PAGE_SIZE`, excluir explícitamente `< 1 MiB` para metadatos y calcular el tamaño del bitmap dinámicamente a partir del mapa de memoria Limine (sin tope fijo de 32 GiB).

### L0-05 — Mapeos MMIO Higher-Half locales a `active_cr3()`, sin TLB shootdown SMP y con pérdida del bit `PAT`
- **Severidad:** `CRÍTICO`
- **Archivo:Líneas:** `ostd/src/mm/vm_space/mmio.rs:55-212`
- **Símbolo / Función:** `map_kernel_range`
- **Problema verificado:**
  1. `map_kernel_range` modifica únicamente las tablas del `active_cr3()` actual en lugar de actualizar `MASTER_KERNEL_PML4` y propagar las nuevas entradas PML4 (índices `256..512`) a todos los `ProcessVmSpace` existentes. Cualquier mapeo MMIO tardío (ej. buses ECAM perezosos en `ecam.rs:81` o drivers inicializados tras crear procesos) produce `#PF` en Ring 0 al cambiar de proceso.
  2. Al dividir páginas grandes de 1 GiB o 2 MiB en páginas de 4 KiB con atributos `PWT | PCD` (líneas 124-185), solo ejecuta `invlpg` local (línea 207) sin emitir TLB shootdown SMP.
  3. Al dividir una página de 2 MiB (líneas 171-179), se descarta el bit 12 (`PAT` en PDE de 2 MiB) en lugar de trasladarlo al bit 7 (`PAT` en PTE de 4 KiB). Si ocurre OOM a mitad del bucle, los marcos de tablas intermedias ya asignados se fugan.
- **Impacto real:** En hardware real Intel/AMD SMP, mantener una entrada TLB Write-Back de 2 MiB en otro núcleo mientras un núcleo remapea la misma dirección física como Uncacheable (`PCD`) viola las reglas de coherencia de memoria del SDM y puede desencadenar Machine Check Exceptions (`#MC`) o corrupción de registros MMIO; además, cualquier acceso MMIO perezoso desde otro proceso paniquea el kernel.
- **Corrección recomendada:** Proteger la mutación Higher-Half con un lock de tablas de kernel, instalar nuevas entradas PML4 en `MASTER_KERNEL_PML4` y sincronizarlas en `PROCESS_VM_SPACES`, traducir correctamente el bit `PAT` (`bit 12 -> bit 7`) al dividir 2 MiB, hacer rollback de tablas intermedias ante OOM y emitir `tlb::shootdown_tlb` global tras dividir páginas grandes o cambiar atributos de caché.

### L0-06 — Fallos en cascada en `shootdown_tlb` y fuga permanente de marcos en `quarantine_frame`
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `ostd/src/mm/vm_space/tlb.rs:58-165`
- **Símbolo / Función:** `shootdown_tlb`, `quarantine_frame`, `on_tlb_shootdown_ipi`
- **Problema verificado:** `shootdown_tlb` falla inmediatamente si `current_cpu_spinlock_depth() != 0` (líneas 76-78). En el bucle de espera de 500 ms (líneas 109-118) no drena peticiones de shootdown entrantes ni puede despertar CPUs remotas que estén ejecutando syscalls con `IF=0` (ver `L0-12`) o reteniendo spinlocks largos (`L0-21`, `L0-25`). Cuando expira el timeout, el llamador invoca `quarantine_frame` (línea 130), que **únicamente incrementa un contador y jamás registra ni recupera el marco físico**, convirtiendo cada timeout en una fuga permanente. Además, sobrescribir `GENERATION` tras un timeout abre una carrera ABA donde el núcleo rezagado acusa recibo de una generación posterior sin haber invalidado la anterior.
- **Impacto real:** Ruptura directa del invariante `UsedFr delta = +0 frames` bajo carga SMP; bajo contención sostenida, los marcos en cuarentena agotan progresivamente la RAM física disponible.
- **Corrección recomendada:** Habilitar `IF=1` en syscalls (`L0-12`), eliminar esperas activas bajo `SpinLock`, sondear/atender IPIs pendientes durante la espera si es necesario, guardar los marcos en cuarentena en una cola acotada que se drena y libera tras el siguiente shootdown exitoso en todas las CPUs, y usar una generación monótona de 64 bits por CPU (`ack_gen[cpu] >= req_gen`) para eliminar el problema ABA.

### L0-07 — Fuga de marcos en OOM parcial, colisión `next_mmap_vaddr` vs `MAP_FIXED` y VA no recuperable
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `ostd/src/mm/vm_space/mapping.rs:48-77, 131-194, 240-261`; `ostd/src/mm/vm_space/shared_map.rs:47-69, 176-193`
- **Símbolo / Función:** `map_user_pages_with_preserve`, `map_vmo_to_user_at`, `map_anonymous_user_memory_at`, `map_shared_frames_to_user`, `install_shared_pages`
- **Problema verificado:**
  1. En `map_user_pages_with_preserve` (líneas 133-191), si la asignación de la página `k` falla por OOM, las páginas `0..k` quedan mapeadas en hardware sin rollback y sin registrarse en `space.regions`, fugándose hasta la destrucción total del proceso.
  2. `map_anonymous_user_memory_at` (línea 253), `map_vmo_to_user_at` (línea 59) y `map_shared_frames_to_user` (línea 48) avanzan `next_mmap_vaddr` de forma estrictamente monótona sin consultar `space.regions` para evitar colisiones con mapeos `MAP_FIXED` previos, y `munmap` jamás devuelve huecos al asignador virtual.
  3. `install_shared_pages` (`shared_map.rs:176-193`) sobrescribe PTEs existentes sin decrementar el `refcount` del marco anterior ni emitir TLB shootdown, fugando los marcos reemplazados.
- **Impacto real:** Cargadores dinámicos (`musl ld-musl`, `dlopen`) y procesos de larga vida que hacen `mmap`/`munmap` en bucle (compiladores, servidores, `apk`) colisionan con segmentos `MAP_FIXED`, sobrescriben bibliotecas en memoria, agotan el rango virtual o fugan marcos físicos violando `UsedFr delta = +0`.
- **Corrección recomendada:** Implementar rollback completo (`0..k`) ante cualquier fallo en `map_user_pages_with_preserve`; introducir un buscador de huecos libres (first-fit / árbol de intervalos sobre `space.regions`) para `mmap` sin `MAP_FIXED`; y hacer que todo mapeo `MAP_FIXED` o `install_shared_pages` desmapee formalmente el rango previo (decrementando `refcount` + shootdown) antes de instalar nuevas PTEs.

### L0-08 — Fuga permanente de colas de 8 B en el heap del kernel y crecimiento rígido de 2 MiB contiguos
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `ostd/src/mm/heap.rs:99-135, 143-195, 250-277`
- **Símbolo / Función:** `FreeListHeap::allocate`, `FreeListHeap::deallocate`, `LockedHeap::alloc`
- **Problema verificado:**
  1. `MIN_BLOCK_SIZE = 16` con granularidad de alineación de 8 bytes. Cuando al dividir un bloque libre queda un residuo trasero `remaining_back == 8` (`< 16`), `allocate` (líneas 120-132) no enlaza ese fragmento en la lista libre ni ajusta el tamaño entregado al llamador; en `deallocate`, el llamador devuelve únicamente `layout.size()`, perdiendo permanentemente 8 bytes en cada división y bloqueando la coalescencia con el bloque siguiente.
  2. `LockedHeap::alloc` (líneas 258-260) exige crecer el heap en bloques de al menos `2 MiB` (512 marcos **físicamente contiguos**), sin fallback a fragmentos más pequeños (ej. 64 KiB / 4 KiB).
  3. El bloqueo manual con `AtomicBool` (sin guarda RAII `Drop`) queda permanentemente bloqueado si ocurre un `panic!` dentro del asignador, provocando deadlock durante el formateo del pánico.
- **Impacto real:** Fragmentación física tras varias ejecuciones impide crecer el heap (OOM prematuro con decenas de MiB libres no contiguos); fuga silenciosa de memoria del heap en sesiones largas de nodo/servidor.
- **Corrección recomendada:** Cuando `remaining_back < MIN_BLOCK_SIZE`, extender el tamaño real del bloque asignado (o usar un encabezado con tamaño real del chunk) para recuperarlo íntegramente en `deallocate`. En `LockedHeap::alloc`, intentar crecimiento descendente (`2 MiB -> 256 KiB -> 64 KiB -> max(4 KiB, needed)`). Encapsular el lock del heap en un guard RAII con liberación garantizada en `Drop`.

### L0-09 — Contención global de `COW_PAGE_LOCK`, lectura sin lock en `resolve_user_phys_addr`, carreras en `brk`/pila/trampolín y fuga de `ProcessVmSpace` en teardown
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `ostd/src/mm/vm_space/mod.rs:408-565`; `ostd/src/mm/vm_space/cow_fault.rs:138-190`; `ostd/src/mm/vm_space/cloning.rs:35-139`
- **Símbolo / Función:** `copy_user_pages`, `write_user_bytes`, `resolve_user_phys_addr`, `expand_user_brk`, `try_grow_user_stack`, `ensure_user_exec_trampoline`, `destroy_registered_space`
- **Problema verificado:**
  1. `copy_user_pages` (`mod.rs:434-452`) retiene el `COW_PAGE_LOCK` global (con `IF=0`) durante copias byte-a-byte volátiles; `write_user_bytes` (`mod.rs:421-423`) sufre TOCTOU con `fork()` concurrente.
  2. `resolve_user_phys_addr` (`mod.rs:516-555`) recorre las tablas de páginas sin adquirir `COW_PAGE_LOCK`, exponiendo un UAF/PTE obsoleta si otro hilo hace `munmap` o CoW.
  3. `expand_user_brk` (`mod.rs:469-498`) tiene carrera TOCTOU sobre `mapped_brk_end` y nunca desmapea páginas cuando `brk` retrocede.
  4. `try_grow_user_stack` (`cow_fault.rs:138-190`) está fijada a una ventana estática de 2 MiB (`0x60_0000..0x80_4000`), falla ante marcos de pila >64 KiB (`alloca`/VLAs) y no soporta pilas `mmap` de pthreads; además tiene carrera sobre `cur_stack_low`.
  5. `ensure_user_exec_trampoline` (`mod.rs:558-565`) mapea RW, escribe código y luego protege RX sin exclusión mutua entre hilos, dejando una ventana donde un segundo hilo salta a un trampolín aún sin escribir o RW.
  6. `destroy_registered_space` (`cloning.rs:55-58, 84-102`) devuelve `Err` si otra CPU aún tiene cargado ese `CR3`, y sus llamadores (`slots.rs:232`, `preempt.rs:491`) hacen `let _ =`, **fugando el PML4 completo y todas las páginas del proceso**; además solo libera 1 marco si existen páginas grandes.
- **Impacto real:** Latencia severa de I/O en SMP, caídas en aplicaciones con pilas grandes o `brk` dinámico, y fugas masivas de RAM física al destruir procesos en SMP.
- **Corrección recomendada:** Sustituir `COW_PAGE_LOCK` global por un lock por `ProcessVmSpace`; usar `copy_nonoverlapping` por página dentro de una referencia con refcount retenido (sin `IF=0` prolongado); proteger `resolve_user_phys_addr`, `brk`, crecimiento de pila y trampolín bajo el lock del espacio VM; en `destroy_registered_space`, encolar los espacios aún activos en otra CPU en una lista de destrucción diferida (drenada al cambiar de `CR3` o desde el reaper).

### L0-10 — Límite rígido de 8 MiB en VMO paginado, pánico OOM en `vec!` y copias DMA byte-a-byte
- **Severidad:** `MEDIO`
- **Archivo:Líneas:** `kernel_objects/src/vmo.rs:156, 194-208, 290-311`; `ostd/src/mm/dma.rs:73-101, 188-216`
- **Símbolo / Función:** `MAX_PAGED_VMO_BYTES`, `Vmo::new`, `Vmo::phys_addr`, `DmaBuffer::read_bytes`, `DmaBuffer::write_bytes`
- **Problema verificado:** `MAX_PAGED_VMO_BYTES = 8 MiB` (`vmo.rs:156`) limita severamente VMOs de archivos grandes/modelos IA; `Vmo::new` exige `DmaBuffer` físicamente contiguo para `ProcessMemory`/`ZeroCopyAccel`/`SharedRing` y usa `vec![0u8; len]` (`vmo.rs:198`, pánico en OOM) para `InitramfsFile`. `phys_addr()`/`virt_addr()` sobre `PagedFrames` devuelven silenciosamente solo la dirección del marco 0 (peligro de corrupción si el llamador asume contigüidad), y sobre `Paged` devuelven un puntero crudo al `Vec` fuera del lock. En `dma.rs:73-101, 188-216`, las lecturas y escrituras se hacen byte a byte con `read_volatile`/`write_volatile`.
- **Impacto real:** Rendimiento muy degradado en transferencias de bloques/buffers grandes, imposibilidad de alojar modelos/datos >8 MiB en VMOs paginados y riesgo de kernel panic ante presión de memoria.
- **Corrección recomendada:** Elevar/configurar el límite de VMO paginado dinámicamente según RAM física disponible, reemplazar `vec!` por `try_reserve_exact`, devolver `None` en `phys_addr()` para VMOs no contiguos (exponiendo `frame_phys(page_idx)`), y vectorizar copias en `dma.rs` en bloques alineados de `u64` / `copy_nonoverlapping` con vallas `fence(Acquire/Release)`.

---

## Sección 2 — Planificador, SMP, Concurrencia e Interrupciones (`ostd/src/scheduler/`, `sync.rs`, `arch/x86_64/`)

### L0-11 — Falta máscara `DF` en `IA32_FMASK` y falta `cld` en entradas `syscall` y excepciones
- **Severidad:** `CRÍTICO`
- **Archivo:Líneas:** `ostd/src/arch/x86_64/syscall.rs:34`; `ostd/src/arch/x86_64/trap.s:4-40`; `ostd/src/arch/x86_64/idt.rs:108-140`
- **Símbolo / Función:** `SYSCALL_RFLAGS_MASK`, `__fipsos_syscall_entry`, `__isr_common_exception`
- **Problema verificado:** `SYSCALL_RFLAGS_MASK = 0x0004_0300` limpia `TF` (bit 8), `IF` (bit 9) y `AC` (bit 18), pero **omite `DF` (Direction Flag, bit 10 = `0x0400`)**. Tampoco existe ninguna instrucción `cld` en `__fipsos_syscall_entry` (`trap.s:4-40`) ni en `__isr_common_exception` (`idt.rs:108-140`). La ABI SysV AMD64 asume `DF == 0` en la entrada a toda función Rust/C.
- **Impacto real:** Cualquier programa Ring 3 no privilegiado que ejecute `std; syscall` (o `std; ud2` / provoque `#PF` con `DF=1`) entra en el kernel con `DF=1`. Toda operación `memcpy`/`memset`/`rep movsb` generada por LLVM o C en Ring 0 copiará **hacia atrás**, corrompiendo la pila del kernel, el heap y estructuras críticas (elevación de privilegios trivial o pánico inmediato).
- **Corrección recomendada:** Cambiar `SYSCALL_RFLAGS_MASK` a `0x0004_0700` (añadiendo `DF = 0x0400`; recomendable incluir también `NT = 0x4000` -> `0x0004_4700`) e insertar `cld` al principio de `__fipsos_syscall_entry`, `__isr_common_exception` y todos los stubs de interrupción en `idt.rs`/`trap.s`.

### L0-12 — `sysretq` vulnerable a `RIP` no canónico (CVE-2012-0217) y syscalls ejecutadas íntegramente con `IF=0`
- **Severidad:** `CRÍTICO`
- **Archivo:Líneas:** `ostd/src/arch/x86_64/trap.s:4-73`; `ostd/src/arch/x86_64/syscall.rs:34`
- **Símbolo / Función:** `__fipsos_syscall_entry` (`sysretq`)
- **Problema verificado:**
  1. Al retornar en `trap.s:67-73`, se restauran `rcx` (user RIP), `r11` (user RFLAGS) y `rsp`, se ejecuta `swapgs` y luego `sysretq` sin comprobar que `rcx` sea una dirección canónica de usuario (`rcx < 0x0000_8000_0000_0000`) ni sanear `r11` (`IOPL`, bits reservados). En CPUs Intel, `sysretq` con `rcx` no canónico dispara `#GP` **en Ring 0** cuando `GS` y `RSP` ya apuntan a Ring 3.
  2. Como `IA32_FMASK` limpia `IF` en la entrada y `trap.s` nunca ejecuta `sti` tras cambiar a la pila del kernel y hacer `swapgs`, **todas las llamadas al sistema (incluyendo I/O de disco, red, `futex`, `waitpid`, `execve`) se ejecutan con interrupciones deshabilitadas (`IF=0`)**.
- **Impacto real:** Vulnerabilidad clásica de escape/pánico `#DF` en hardware Intel (CVE-2012-0217); además, ejecutar syscalls con `IF=0` impide que el núcleo atienda el vector `TLB_SHOOTDOWN_VECTOR (0x45)` (causando timeouts de 500 ms y fugas permanentes vía `quarantine_frame`, `L0-06`), congela los ticks `IRQ0` en BSP y retrasa indefinidamente MSIs de disco/red/USB.
- **Corrección recomendada:** En `trap.s`, habilitar `sti` inmediatamente después de `swapgs` y conmutar a la pila de kernel (y hacer `cli` justo antes de restaurar el frame de retorno); antes de `sysretq`, validar `(rcx >> 47) == 0` y forzar `(r11 & 0x003C_CFFF) | 0x0202` (o retornar vía `iretq` siempre que `rcx`/`r11` hayan sido alterados por señales/exec/ptrace).

### L0-13 — Adquisición de spinlocks bloqueantes (`.lock()`) y `tlb::shootdown_tlb` dentro de ISRs de Timer e IPI
- **Severidad:** `CRÍTICO`
- **Archivo:Líneas:** `ostd/src/scheduler/preempt.rs:309-371`; `ostd/src/scheduler/sleep.rs:166-216`; `ostd/src/arch/x86_64/sigframe.rs:225-240`; `ostd/src/scheduler/futex.rs:290-328`; `ostd/src/arch/x86_64/irq.rs:274-280`
- **Símbolo / Función:** `on_timer_preempt_ring3`, `sleep::finish`, `deliver_signal_on_irq_frame`, `futex::wake_expired_waiters`, `__rust_resched_ipi_handler`
- **Problema verificado:**
  1. `on_timer_preempt_ring3` intenta ser no bloqueante usando `try_lock()` sobre `SCHEDULER_LOCK`/`SLOT_CONTEXTS`, pero **manteniendo `SCHEDULER_LOCK` retenido** llama a `switch_cr3()` (línea 355), que adquiere `PROCESS_VM_SPACES.lock()` de forma bloqueante (y puede entrar en `.expect()` panic dentro de la ISR). Acto seguido llama a `sleep::finish()` (línea 360) y `exit_if_fatal()` (líneas 312, 359), que adquieren de manera bloqueante `PROCESS_VM_SPACES`, `COW_PAGE_LOCK`, `SCHEDULER_LOCK`, `POLL_RETRIES`, `FUTEX_WAITERS`, `FRAME_LOCK` e invocan `tlb::shootdown_tlb` (espera de hasta 500 ms con `IF=0`) dentro de la ISR `0x20`/`0x40`.
  2. `deliver_signal_on_irq_frame` (`sigframe.rs:225-240`), invocada desde las ISRs de timer de BSP y AP, llama a `setup_sigframe` -> `write_user_bytes` / `ensure_user_exec_trampoline` / `restore_sigprocmask_for_slot`, adquiriendo locks bloqueantes y ejecutando TLB shootdowns en contexto de interrupción.
  3. `futex::wake_expired_waiters` (`futex.rs:290-328`, ejecutado en `IRQ0`) deja caer valores `FutexWord` (disparando `deallocate_frame` -> `FRAME_LOCK.lock()`) mientras sostiene 3 spinlocks en la ISR.
  4. `__rust_resched_ipi_handler` (`irq.rs:274-279`) llama a `exit_if_fatal` -> `terminate_current_user` (`-> !`), abandonando el handler de IPI sin retornar al frame interrumpido.
- **Impacto real:** Deadlock SMP determinista bajo cualquier carga concurrente (p. ej. CPU 0 mantiene `PROCESS_VM_SPACES` o `FRAME_LOCK` y recibe timer/IPI o espera shootdown de CPU 1, mientras CPU 1 se bloquea dentro de `IRQ0`/`0x40` esperando ese mismo lock).
- **Corrección recomendada:** Reducir las ISRs de timer e IPI estrictamente a `try_lock()`, actualización de ticks, cambio de registro `CR3` usando el campo `cr3_phys` pre-almacenado en el slot (sin tocar `PROCESS_VM_SPACES`), y marcado de flags `NEED_RESCHED` / `PENDING_SIGNAL` / `PENDING_EXIT`. Diferir toda entrega de señales (`setup_sigframe`), destrucción de procesos (`exit_if_fatal`) y liberación de `FutexWord` al retorno seguro a Ring 3 o a un hilo reaper de kernel con `IF=1`.

### L0-14 — Desalineación sistemática de 8 bytes en el `RSP` de entrada de todos los APs
- **Severidad:** `CRÍTICO`
- **Archivo:Líneas:** `ostd/src/arch/x86_64/smp.rs:132-150`
- **Símbolo / Función:** `ap_entry`, `ap_startup_continue`
- **Problema verificado:** `stack_top` está alineado a 16 bytes. El stub de entrada `ap_entry` ejecuta `mov rsp, stack_top; push 0; call ap_startup_continue`. El `push 0` deja `rsp % 16 == 8`, y la instrucción `call` empuja la dirección de retorno de 8 bytes dejando **`rsp % 16 == 0`** a la entrada de `ap_startup_continue`, violando el invariante SysV AMD64 (`rsp % 16 == 8` en entrada a función).
- **Impacto real:** En cuanto el compilador genere una instrucción SSE alineada (`movaps [rsp + offset], xmmN`) en cualquier función ejecutada sobre la pila de un AP (optimizaciones `-O2`/`release` o uso de SIMD/FPU), la CPU dispara un `#GP` inmediato en Ring 0 y cuelga o paniquea el AP.
- **Corrección recomendada:** Eliminar el `push 0` previo a `call ap_startup_continue` (o sustituirlo por `xor rbp, rbp; jmp ap_startup_continue` si no retorna, garantizando `rsp % 16 == 8` al entrar a funciones Rust `extern "C"`).

### L0-15 — Restauración prematura de `IF` en drops no-LIFO de `SpinLock`, `force_unlock` y `IoMutex` sin protección IRQ
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `ostd/src/sync.rs:19, 74-91, 119-121, 148-154`
- **Símbolo / Función:** `SpinLock::lock`, `SpinLockGuard::drop`, `SpinLock::force_unlock`, `IoMutex`
- **Problema verificado:**
  1. `SpinLock` guarda el bit `IF` individual en cada `SpinLockGuard`. Si un código adquiere lock A (`IF: 1 -> 0`), adquiere lock B (`IF: 0 -> 0`) y suelta A antes que B (orden no-LIFO), `Drop` de A ejecuta `sti` **mientras B sigue retenido** (`SPINLOCK_DEPTH == 1`).
  2. `force_unlock()` (líneas 119-121) libera el `AtomicBool` sin decrementar `SPINLOCK_DEPTH`, dejando el contador permanentemente `> 0` en esa CPU (bloqueando futuros TLB shootdowns según `L0-06`).
  3. `IoMutex` usa `IRQ_SAVE = false` (líneas 148-154), sin deshabilitar IRQs ni actualizar `SPINLOCK_DEPTH`; cualquier ISR que toque el mismo `IoMutex` produce auto-deadlock instantáneo.
- **Impacto real:** Ventana de re-entrada de interrupción con spinlocks aún retenidos (deadlock en el mismo núcleo) y desactivación permanente de TLB shootdowns tras cualquier ruta de recuperación que use `force_unlock`.
- **Corrección recomendada:** Almacenar el estado `IF` inicial a nivel de `CpuLocal` (guardado solo en la transición `depth: 0 -> 1` y restaurado únicamente en `depth: 1 -> 0`), eliminar `force_unlock()` de la API pública segura (o marcarlo `unsafe` y restringirlo a ruta terminal de pánico), y documentar/verificar con `debug_assert!` que `IoMutex` jamás se adquiera desde contexto IRQ.

### L0-16 — Gestión incompleta de FPU/SSE/AVX y fugas de estado/memoria en `trap.s` y `syscall.rs`
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `ostd/src/arch/x86_64/idt.rs:107-166`; `ostd/src/arch/x86_64/trap.s:158-254`; `ostd/src/arch/x86_64/syscall.rs:211-225, 384`; `ostd/src/arch/x86_64/sigframe.rs:188-196`
- **Símbolo / Función:** `__isr_common_exception`, `__fipsos_enter_ring3`, `__fipsos_resume_from_fault`, `setup_sigframe`, `handle_syscall_dispatch` (`SpawnChild`)
- **Problema verificado:**
  1. `__isr_common_exception` (`idt.rs:107-166`) no salva ni restaura FPU/SSE/AVX (a diferencia de `IRQ_STUB`), arriesgando corrupción de registros `XMM` de usuario durante el manejo de `#PF` CoW o decodificación de fallos.
  2. `__fipsos_enter_ring3` (`trap.s:158-201`), `SpawnChild` (`syscall.rs:384`) y `setup_sigframe` (`sigframe.rs:188-196`) no inicializan un estado limpio `fninit`/`ldmxcsr 0x1F80` ni limpian `XMM`/`YMM`, filtrando registros de punto flotante del padre/kernel hacia hijos y manejadores de señal (y corrompiendo el estado FPU del hilo al retornar de una señal que use SSE).
  3. `__fipsos_resume_from_fault` (`trap.s:222-254`) deja punteros de kernel en `rcx`/`r11` (infoleak a Ring 3) y no sanea `user_rflags` (`IF`/`IOPL`).
  4. En `syscall.rs:211-225`, el salto divergente `-> !` al terminar un hijo en primer plano tras un fallo omite el `Drop` de `parent_ctx: Box<SavedParentContext>`, fugando ~1 KiB de heap del kernel en cada fallo.
- **Impacto real:** Corrupción silenciosa de cálculos AVX2/SSE en cargas de IA local y bibliotecas matemáticas (`libm`/`musl`), fuga de direcciones Higher-Half (derrota KASLR futuro) y fuga progresiva del heap del kernel ante procesos con fallos.
- **Corrección recomendada:** Unificar salvado/restauración `XSAVE`/`FXSAVE` en excepciones y señales (incluyendo `fpstate` en el `rt_sigframe`), limpiar registros XMM/YMM/x87 al iniciar un proceso nuevo o señal, sanear `rcx`/`r11`/`rflags` en `__fipsos_resume_from_fault` y liberar explícitamente `parent_ctx` antes de la llamada divergente.

### L0-17 — Límites rígidos de 32 slots globales de tareas y 64 waiters `futex` con alta contención
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `ostd/src/scheduler/slots.rs:16`; `ostd/src/scheduler/telemetry.rs:18-19, 100-105`; `ostd/src/scheduler/futex.rs:24, 149-287`; `ostd/src/scheduler/signals.rs:132, 310`
- **Símbolo / Función:** `MAX_PROCESSES`, `RECLAIMED_SLOTS_MASK`, `CLEANING_SLOTS`, `MAX_FUTEX_WAITERS`, `futex_prepare_wait`
- **Problema verificado:**
  1. `MAX_PROCESSES = 32` (con slots 0, 1 y 5 reservados -> solo 26 a 29 tareas dinámicas en todo el sistema) está hardcodeado en máscaras de bits `u32` (`RECLAIMED_SLOTS_MASK`, `CLEANING_SLOTS`), `MAX_FS_SLOTS = 32` y tablas de señales.
  2. `MAX_FUTEX_WAITERS = 64` reside tras un único `SpinLock` global escaneado linealmente y anida hasta 5 spinlocks (`FUTEX_WAITERS` -> `PROCESS_VM_SPACES` / `COW_PAGE_LOCK` / `FRAME_LOCK` -> `SCHEDULER_LOCK` -> `SLOT_CONTEXTS`).
  3. `futex_prepare_wait` (línea 151) lee la palabra de usuario con ordenamiento `Relaxed` en lugar de `Acquire`, y los timeouts de `futex` dependen del tick de 100 Hz (granularidad de 10 ms).
- **Impacto real:** Cualquier herramienta real (`apk` con subprocesos, compilaciones paralelas, `git`, servidores con pool de hilos o navegadores/runtimes) agota los 26 slots de proceso o los 64 waiters de `futex` devolviendo `-EAGAIN`/`-ENOMEM`, y la latencia de `pthread_mutex`/`condvar` colapsa bajo contención SMP.
- **Corrección recomendada:** Migrar la tabla de slots a un almacenamiento escalable (al menos 256–1024 slots con bitsets `[AtomicU64; N]` o `Vec` preasignado) desacoplando `slots.rs` de `u32`. Particionar la tabla de `futex` en buckets hash por dirección física `(phys_frame, offset)` con lista enlazada/vec por bucket, resolver la dirección física antes de tomar `FUTEX_WAITERS` (rompiendo el anidamiento de 5 locks) y usar `Ordering::Acquire` + temporizadores TSC de precisión sub-milisegundo.

### L0-18 — Incompatibilidad ABI Linux de señales (sin RT `32..64`, `ucontext_t` no estándar y señales fatales ignoradas)
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `ostd/src/scheduler/signals.rs:19, 145, 191, 213, 228-232`; `ostd/src/arch/x86_64/sigframe.rs:124-197, 225-240`
- **Símbolo / Función:** `dispatch_pending_signal`, `FipsosRtSigFrame`, `setup_sigframe`, `deliver_signal_on_irq_frame`
- **Problema verificado:**
  1. Señales `>= 32` devuelven `-EINVAL` (`signals.rs:19, 191`), bloqueando las señales internas de `musl` (`32 = SIGTIMER`, `33 = SIGCANCEL`, `34 = SIGSYNCCALL`, usadas por `pthread_cancel` y `setuid`/`setgid` multihilo).
  2. `FipsosRtSigFrame` (`sigframe.rs:124-155`) define un layout propietario incompatible con `struct rt_sigframe` / `ucontext_t` / `gregset_t` de Linux x86_64, y faltan flags `SA_RESTART`, `SA_ONSTACK` (`sigaltstack`) y `SA_RESETHAND`.
  3. `signals.rs:145` únicamente trata como fatales por defecto (`SIG_DFL`) las señales `1, 2, 3, 9, 15`: **`SIGABRT (6)`, `SIGBUS (7)`, `SIGFPE (8)`, `SIGSEGV (11)`, `SIGPIPE (13)`, `SIGALRM (14)` e `SIGILL (4)` con `SIG_DFL` no terminan el proceso**.
  4. Si `setup_sigframe` falla (p. ej. por desbordamiento de pila de usuario en `sigframe.rs:235-239`), la señal simplemente se descarta en lugar de forzar `SIGSEGV` fatal.
- **Impacto real:** `abort()`, `assert()`, tuberías rotas (`SIGPIPE` en `curl`/`tar | gzip`), `alarm()`, `pthread_cancel` de `musl` y los manejadores `SA_SIGINFO` de Go, Python `faulthandler`, V8 o `libunwind` fallan o se comportan de forma no conforme a POSIX.
- **Corrección recomendada:** Ampliar máscaras de señales a `u64` (señales `1..=64`), adoptar la tabla completa de acciones por defecto POSIX, alinear `rt_sigframe` con el ABI Linux x86_64 (`siginfo_t` + `ucontext_t` + `fpstate`), implementar `SA_RESTART`/`SA_ONSTACK`/`SA_RESETHAND` y forzar terminación por `SIGSEGV` si falla la escritura del frame de señal.

### L0-19 — Fragilidad SMP bare-metal (>16 CPUs, falta x2APIC, LAPIC AP sin calibrar, AP con `IF=0` y `EXECUTOR_POLL` muerto en SMP)
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `ostd/src/arch/x86_64/smp.rs:21, 56-102, 135, 222, 261-265, 327-338`; `ostd/src/arch/x86_64/gdt.rs:149`; `ostd/src/arch/x86_64/ioapic.rs:189-235`; `ostd/src/scheduler/smp_idle.rs:25-48, 170-223`; `ostd/src/scheduler/mod.rs:333-341`; `ostd/src/scheduler/slots.rs:420`; `ostd/src/scheduler/daemon.rs:163`
- **Símbolo / Función:** `MAX_CPUS`, `ap_entry`, `configure_ap_lapic_timer`, `on_ap_timer_irq`, `ap_worker_loop`, `on_exit_child`, `mark_slot_exit_wait_status`, `switch_to_daemon_once`
- **Problema verificado:**
  1. `MAX_CPUS = 16` con clamping `.min(15)` en `smp.rs:135` y `gdt.rs:149`: en hardware bare-metal con >16 hilos (Ryzen 9 / Core i7-i9 / Xeon), todos los CPUs con `id >= 15` comparten la misma pila de kernel, TSS, GDT y `CpuLocal` -> `#DF` inmediato.
  2. Solo existe soporte xAPIC MMIO (sin x2APIC MSR `0x800..0x83F`), solo se inicializa `ioapics[0]`, el timer LAPIC de AP usa la constante sin calibrar `0x0008_0000` (`smp.rs:336`), el arranque AP usa un bucle ocupado de 2M iteraciones sin tiempo real (`smp.rs:262`), y `on_ap_timer_irq` escanea linealmente `lapic_id` cayendo a `cpu_idx = 1` como fallback (`smp_idle.rs:30-36`).
  3. `ap_worker_loop` (`smp_idle.rs:170-223`) ejecuta `poll_network_and_remote_console()` con `IF=0`, abriendo `sti; pause; cli` durante una sola instrucción.
  4. `on_exit_child` (`scheduler/mod.rs:333-336`) realiza RMW no atómico sobre `PARENT_SLOT_DEPTH`; `mark_slot_exit_wait_status` (`slots.rs:420`) borra `cr3_phys` sin encolar su liberación; y `daemon.rs:163` desactiva `switch_to_daemon_once()` cuando `online_cpu_count() > 1`, por lo que **`EXECUTOR_POLL` jamás se ejecuta en SMP**.
- **Impacto real:** Arranque imposible en workstations/servidores modernos (>16 hilos o firmware en modo x2APIC), frecuencias de planificación erráticas en APs, tareas asíncronas del `Executor` de Ring 0 permanentemente estancadas en SMP y fuga de `CR3`.
- **Corrección recomendada:** Ignorar/aparcar de forma segura CPUs con `id >= MAX_CPUS` (y elevar `MAX_CPUS` a 64 o asignarlo dinámicamente) en lugar de hacer `.min(15)`; detectar y soportar x2APIC (`CPUID.01H:ECX[21]` + `IA32_APIC_BASE[10]`); calibrar el LAPIC timer contra TSC/PIT/ACPI PM timer; obtener `cpu_idx` en O(1) vía `GS_BASE` (`CpuLocal`); ejecutar `ap_worker_loop` con `IF=1` (usando `sti; hlt`); y conducir `EXECUTOR_POLL` desde un worker dedicado compatible con SMP.

---

## Sección 3 — Drivers de Almacenamiento, Red, USB, Audio y Bus (`storage/`, `net/`, `bus/`, `acpi_tables*`)

### L0-20 — Corrupción DMA en SSDs NVMe 4Kn (`lbads=12`), sin verificación de `CQE.CID` y sin `NVM FLUSH`
- **Severidad:** `CRÍTICO`
- **Archivo:Líneas:** `ostd/src/storage/nvme.rs:116-128, 162-177, 203, 234-237, 369-371`; `ostd/src/storage/nvme_queue.rs:153-168`
- **Símbolo / Función:** `NvmeController::init`, `transfer_sectors_internal`, `submit_cmd_raw`
- **Problema verificado:**
  1. En `init()` (`nvme.rs:234-237`), `total_sectors` se escala por `mult = 1 << (lbads - 9)` para exponer sectores lógicos de 512 B, pero `transfer_sectors_internal` (`nvme.rs:369-371`) envía `cur_lba` y `chunk_sectors` en unidades de 512 B directamente en `CDW10..12`. En un NVMe 4Kn (`lbads = 12`), solicitar 8 sectores (4 KiB) ordena al controlador DMA **8 bloques de 4 KiB = 32 KiB** sobre un `bounce_frame` de solo 4 KiB (con `PRP2 = 0`).
  2. `submit_cmd_raw` (`nvme_queue.rs:153-168`) consume cualquier CQE con el bit de fase invertido sin verificar `CQE.CID == cid` (`dw3 & 0xFFFF`). Tras un timeout, el comando siguiente consume el CQE atrasado del comando previo y devuelve datos erróneos como `Ok`.
  3. Se ignora `CAP.MQES` al dimensionar colas (`nvme.rs:116, 162, 203`), se ignora `CAP.TO` al esperar `CSTS.RDY` (`nvme.rs:128, 177`), se fija `NSID = 1` sin enumerar namespaces activos, falta el comando `NVM FLUSH (0x00)` y cada comando se limita a 4 KiB sin usar `PRP2`/listas PRP.
- **Impacto real:** Corrupción física de memoria de kernel (DMA fuera de límites) y corrupción del sistema de archivos en discos NVMe reales formateados a 4Kn; en errores transitorios de E/S, devolución silenciosa de bloques de otro archivo/sector; y fallo de arranque en controladores NVMe con `MQES < 64` o namespace distinto de 1.
- **Corrección recomendada:** Almacenar `lba_shift = lbads` y convertir `(lba512, count512)` a bloques nativos de disco (con read-modify-write para escrituras parciales en 4Kn); validar `(dw3 & 0xFFFF) as u16 == cid` en `submit_cmd_raw` y reiniciar la cola ante timeout; respetar `CAP.MQES` y `CAP.TO` (en múltiplos de 500 ms); consultar `Identify Active Namespace ID List (CNS=0x02)`; e implementar `NVM FLUSH` + `PRP2` para transferencias multi-página.

### L0-21 — Retención de `HDA.lock()` (`SpinLock`, `IF=0`) durante segundos de audio y fallos bare-metal HDA
- **Severidad:** `CRÍTICO`
- **Archivo:Líneas:** `ostd/src/bus/intel_hda_pcm.rs:141-149, 205-271, 276-301`; `ostd/src/bus/intel_hda.rs:189-249, 275-315, 329-339`
- **Símbolo / Función:** `play_pcm_stats`, `play_test_tone`, `read_pcm`, `send_verb`, `IntelHda::init`
- **Problema verificado:**
  1. `play_pcm_stats`, `play_test_tone` y `read_pcm` adquieren `HDA.lock()` (`SpinLock` con `IF=0`) y lo mantienen durante todo el bucle bloqueante de reproducción/captura DMA (200 ms a >1000 ms).
  2. En `intel_hda.rs`: no comprueba `GCAP.64OK` (puede pasar direcciones DMA >4 GiB a controladores HDA de 32 bits), escribe `CORBSIZE`/`RIRBSIZE = 0x02` (256 entradas) sin verificar las capacidades `CORBSZCAP`/`RIRBSZCAP`, `send_verb` (líneas 240-246) no filtra respuestas no solicitadas (`RIRB` bit 4 de `resp_ex`) desincronizando respuestas de códec, y se omite el recorrido del grafo de widgets (`Connection List` + `Pin Default` + `EAPD 0x70C02`).
- **Impacto real:** Reproducir o grabar audio congela el núcleo actual con `IF=0`, provoca timeouts de 500 ms en todos los TLB shootdowns SMP (fugando marcos vía `quarantine_frame`), detiene el reloj y pierde paquetes de red; en laptops/placas reales, el audio permanece mudo (sin `EAPD`) o falla en CORB/RIRB por tamaño no soportado.
- **Corrección recomendada:** Cambiar `HDA` a un lock no-IRQ (o copiar muestras a un ring buffer BDL y esperar interrupciones IOC / `sleep` fuera del lock con `IF=1`); validar `GCAP.64OK` (usando asignador DMA `< 4 GiB` si es 0), negociar `CORBSIZE`/`RIRBSIZE` según los bits de capacidad, descartar entradas RIRB no solicitadas en `send_verb` y añadir recorrido de widgets DAC -> Mixer -> Pin + activación de `EAPD`.

### L0-22 — Pila TCP sin retransmisión, sin cola Out-of-Order, sin control de congestión ni opciones MSS/Window Scale
- **Severidad:** `CRÍTICO`
- **Archivo:Líneas:** `ostd/src/net/tcp_tx.rs:46-63`; `ostd/src/net/tcp_rx.rs:49-86`; `ostd/src/net/tcp_client.rs:1-447`; `ostd/src/net/tcp_connect.rs:77`; `ostd/src/net/tcp_server.rs:204`; `ostd/src/net/arp_ipv4.rs:245, 274`; `ostd/src/net/mod.rs:304`
- **Símbolo / Función:** `send_segment_windowed`, `receive_segment`, `close_transport`, `build_tcp_frame`, `http_fetch_url`
- **Problema verificado:**
  1. `send_segment_windowed` (`tcp_tx.rs:46-63`) transmite cada segmento una sola vez y descarta el payload: **no existe cola de retransmisión, ni estimación RTT/RTO (RFC 6298), ni Fast Retransmit, ni ventana de congestión (`cwnd`)**. Una sola pérdida de paquete en TX bloquea la conexión permanentemente hasta el timeout de 15 s (`-EAGAIN`).
  2. `receive_segment` (`tcp_rx.rs:49-86`) descarta todo segmento fuera de orden (`overlap` hace wrap ~4 GiB y `payload.get(overlap..)` retorna `None`).
  3. `build_tcp_frame` (`arp_ipv4.rs:245`) no envía opciones TCP: sin MSS el peer cae a 536 B, y sin Window Scale la ventana queda limitada a 64 KiB.
  4. Solo existen 4 estados (`Closed`, `SynSent`, `Established`, `CloseWait`): `close_transport` borra el socket tras enviar un único `FIN` sin `FIN_WAIT_1`/`FIN_WAIT_2`/`TIME_WAIT`, provocando `RST` al recibir el ACK/FIN final del servidor.
  5. El número de secuencia inicial (`ISN`) deriva de `RDTSC ^ const` (`tcp_connect.rs:77`, `tcp_server.rs:204`), predecible (viola RFC 6528). Además `arp_ipv4.rs:274` descarta cualquier datagrama IPv4 fragmentado y `http_fetch_url` (`net/mod.rs:304`) trunca descargas en 64 KiB.
- **Impacto real:** Sobre redes reales con pérdida o reordenamiento mínimo de paquetes (Wi-Fi/WAN/Internet), descargas HTTPS con `apk`, `curl` o `git clone` se atascan, corrompen el handshake TLS o fallan con `-EAGAIN` tras 15 s.
- **Corrección recomendada:** Implementar una máquina de estados TCP RFC 9293 completa (o encapsular `smoltcp` en `no_std` dentro de `ostd/src/net/`) con cola de retransmisión + backoff exponencial RTO, buffer de reordenamiento Out-of-Order, control de congestión básico (Slow Start + AIMD), negociación de opciones MSS (1460) + Window Scale + SACK opcional y generación criptográfica de ISN (SipHash/ChaCha con semilla RDRAND/TSC).

### L0-23 — Escaneo PCIe truncado a buses `0..=3`, error de `BAR5`, Bus Master prematuro y lagunas ACPI/MSI-X
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `ostd/src/bus/pcie.rs:122, 257-323, 432-536` (578 L); `ostd/src/bus/ecam.rs:41, 81`; `ostd/src/bus/msi.rs:100-163`; `ostd/src/arch/x86_64/acpi_tables.rs:87, 194, 252, 276-290`
- **Símbolo / Función:** `scan_pci_bus`, `decode_bar`, `enable_msi_or_msix`, `parse_madt`, `parse_mcfg`, `parse_fadt`
- **Problema verificado:**
  1. `pcie.rs:122` solo recorre buses `0..=3`, omitiendo cualquier NVMe, GPU, NIC o xHCI detrás de puentes PCIe en placas modernas (donde frecuentemente residen en buses `0x04..0x60`).
  2. `pcie.rs:265` lee el desplazamiento `0x28` (**CardBus CIS Pointer**) como los 32 bits altos de un `BAR5` de 64 bits.
  3. `pcie.rs:284-300` escribe direcciones MMIO arbitrarias hardcodeadas (`0xFEB8_0000..0xFEBC_0000`) si un BAR es 0, sin dimensionar el BAR ni comprobar colisiones con RAM/MMIO.
  4. `pcie.rs:306-310` asigna **todo** controlador Ethernet Intel (`0x8086`, incluyendo `igb`/`igc`/`ixgbe`/`i40e`) al driver `e1000`, y habilita `PCI_COMMAND_BUS_MASTER` **antes** de que los drivers AHCI/NVMe/e1000/HDA/xHCI reinicien el hardware (un DMA residual del firmware UEFI puede sobreescribir memoria del kernel).
  5. `msi.rs:100-136` paniquea en OOM MMIO, deja desenmascaradas las entradas MSI-X `1..N`, solo soporta APIC IDs de 8 bits y tope de 8 enlaces.
  6. `acpi_tables.rs` ignora MADT Type 9 (x2APIC), limita `local_apic_ids` a 16, solo lee el primer segmento MCFG y trunca tablas DSDT en 512 KiB (insuficiente en UEFI modernos, rompiendo `_S5` poweroff).
- **Impacto real:** Hardware invisible en bare-metal (NVMe/NIC/USB detrás de switches PCIe), corrupción silenciosa por DMA pre-reset del firmware, pánico al intentar operar tarjetas Intel modernas con registros `e1000` y fallo de apagado ACPI.
- **Corrección recomendada:** Modularizar `pcie.rs` (`scan.rs`, `bar.rs`, `ids.rs`), recorrer recursivamente puentes PCI-to-PCI (`0x00..=0xFF`, usando todos los segmentos MCFG), prohibir `BAR5` de 64 bits, usar tabla explícita de Device IDs soportados para `e1000`, mover `enable_bus_master()` al interior de cada driver tras su reset de hardware, enmascarar todas las entradas MSI-X salvo la configurada y soportar MADT x2APIC + DSDT de tamaño dinámico en `acpi_tables.rs`.

### L0-24 — Fragilidad de `ahci.rs` (590 L), omisiones bare-metal SATA y acoplamiento/bloqueo en `cache.rs` (555 L)
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `ostd/src/storage/ahci.rs:190, 342, 585` (590 L); `ostd/src/storage/cache.rs:239, 525` (555 L); `ostd/src/storage/block.rs:255-264`; `ostd/src/storage/gpt.rs:309-320` (543 L)
- **Símbolo / Función:** `AhciController::init`, `issue_ata_command`, `ensure_slot_and_insert`, `discard_usb_cache`, `write_device_sectors_cached`, `find_disk_by_guid`
- **Problema verificado:**
  1. `ahci.rs` roza el límite de 600 líneas y carece de salvaguardas bare-metal esenciales: asigna buffers DMA sin comprobar `CAP.S64A` (falla en AHCI de 32 bits con RAM >4 GiB), omite el protocolo BIOS/OS Handoff (`CAP2.BOH`/`BOHC`), aborta la detección tras el primer disco ATA (`break` en línea 190), no emite `ATA FLUSH CACHE EXT (0xEA)` en `sync`, exige `PRDBC == transfer_bytes` de forma estricta (línea 585, que falla en controladores reales con errata PRDBC en escrituras), y ante timeout/TFES deja `PxCI` bit 0 bloqueado permanentemente sin ejecutar reset de puerto/COMRESET (línea 342).
  2. En `cache.rs:239`, `ensure_slot_and_insert` invoca `flush_filter(None, Some(128))?`: si un `Usb0` desconectado tiene un único sector sucio que falla al vaciarse, **bloquea toda nueva asignación de caché para `Sata0` y `Nvme0n1`**. Además, `discard_usb_cache` (`cache.rs:525`) no adquiere `CACHE_IO` (carrera con flushes concurrentes), `BLOCK_CACHE` asigna nodos `BTreeMap` bajo `SpinLock` con `IF=0`, y `write_device_sectors_cached` (`block.rs:255-264`) dispara una operación DMA de 1 solo sector por cada 512 B en modo write-through.
  3. `gpt.rs` usa GUIDs estáticos hardcodeados (líneas 309-320), no tiene fallback al Backup GPT, rechaza tablas con `num_entries > 128` o `entry_size != 128` y `find_disk_by_guid` ignora `Usb0`.
- **Impacto real:** Pérdida de datos ante apagado sin `FLUSH CACHE EXT`, congelamiento permanente del disco tras un error SATA recuperable, caída del almacenamiento principal al desconectar un pendrive USB y bajo rendimiento de escritura en disco.
- **Corrección recomendada:** Dividir `ahci.rs` en `init.rs`, `cmd.rs` y `recovery.rs` añadiendo `BOHC` handoff, comprobación `CAP.S64A`, soporte multi-puerto, `ATA FLUSH CACHE EXT` y secuencia de recuperación `ST=0 -> COMRESET -> ST=1`. En `cache.rs`, dividir `flush_filter` por dispositivo (aislando errores de `Usb0`), adquirir `CACHE_IO` en `discard_usb_cache`, sustituir `BTreeMap` por tabla hash fija sin asignaciones bajo `SpinLock` y agrupar escrituras contiguas en `block.rs`.

### L0-25 — `SpinLock` (`IF=0`) retenido 70 ms por paquete en `e1000`, modo promiscuo en `r8169` y estado de enlace congelado
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `ostd/src/net/e1000/tx_rx.rs:12-83, 116-118`; `ostd/src/net/rx_dispatch.rs:64-94`; `ostd/src/net/r8169.rs:195-234, 268-303`; `ostd/src/net/rtl8139.rs:166, 256`; `ostd/src/net/route.rs:92-109`; `ostd/src/net/udp.rs:47-79, 222-238`
- **Símbolo / Función:** `E1000::transmit_frame`, `drain_nic_frames`, `R8169::init`, `Rtl8139`, `resolve_route_at`, `udp::create_socket`/`bind`
- **Problema verificado:**
  1. `e1000::transmit_frame` hace espera activa hasta 20 ms + 50 ms (**70 ms**) por trama reteniendo `NET_STACK` (y en cascada `RX_DISPATCH`/`TCP_REGISTRY`) con `IF=0`, y copia paquetes byte-a-byte con accesos volátiles.
  2. `rx_dispatch::drain_nic_frames` sostiene `RX_DISPATCH` (`SpinLock`, `IF=0`) durante el procesado de hasta 64 tramas, asignaciones en heap y respuestas TX síncronas (de hasta 70 ms cada una).
  3. `r8169.rs` deja `IMR = 0` (sin MSI/IRQs), fija `RCR = 0xE70F` activando **modo promiscuo (`AAP` bit 0)**, y tanto `r8169` como `rtl8139` leen `link_up` una sola vez en el arranque sin refrescarlo jamás ante conexión/desconexión del cable.
  4. `route.rs:92-109` bloquea hasta 900 ms resolviendo ARP en bucle activo; `udp.rs:49-53` asigna puertos efímeros sin comprobar colisiones con puertos ya enlazados y `udp.rs:70` rechaza `bind` en el mismo puerto aunque las IPs locales difieran.
- **Impacto real:** En tráfico de red intenso, `IF=0` prolongado dispara timeouts de TLB shootdown (`L0-06`) y stutter del planificador; en redes LAN reales, `r8169` en modo promiscuo satura el ring RX con tráfico ajeno y conectar el cable tras el arranque deja el sistema permanentemente "sin enlace".
- **Corrección recomendada:** Eliminar el bucle de espera de finalización TX en `e1000::transmit_frame` (encolar en el ring TX y reclamar descriptores completados `DD` de forma asíncrona, usando `copy_nonoverlapping` + `fence(Release)`), sacar el despacho de capa superior y las respuestas TX fuera de `RX_DISPATCH`, desactivar `AAP` en `r8169` (`RCR` sin bit 0), habilitar IRQs y actualizar `link_up` dinámicamente desde el registro de estado PHY/MAC.

### L0-26 — xHCI limitado a 64 KiB MMIO, sin hot-plug ni USB Hubs, busy-spin de 1.5 s y parada global ante fallo de slot
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `ostd/src/bus/usb/xhci_regs.rs:6`; `ostd/src/bus/usb/xhci_init.rs:114`; `ostd/src/bus/usb/xhci.rs:75-77, 231, 248-259`; `ostd/src/bus/usb/xhci_enum.rs:177, 354, 363`; `ostd/src/bus/usb/msc/bot.rs:108`; `ostd/src/bus/usb/msc/scsi.rs:45`
- **Símbolo / Función:** `XHCI_MMIO_SIZE`, `on_msi_irq`, `poll_events`, `wait_event`, `wait_transfer`, `scsi_read_capacity`
- **Problema verificado:**
  1. `XHCI_MMIO_SIZE = 0x10000` (64 KiB) es rígido; controladores xHCI reales cuyos offsets `RTSOFF`, `DBOFF` o `xECP` superen 64 KiB provocan `#PF` en Ring 0.
  2. `on_msi_irq` (`xhci.rs:75-77`) solo incrementa un contador: `wait_event` (`xhci_enum.rs:177`) y `wait_transfer` (`msc/bot.rs:108`) realizan busy-spin puro de 150 ms hasta 1500 ms.
  3. No existe soporte para hot-plug (`Port Status Change Event`, tipo 34, ignorado en `xhci.rs:231`) ni para USB Hubs (`bDeviceClass == 0x09`); solo se admite 1 dispositivo de almacenamiento masivo (`dma.msc: Option`) con `READ(10)`/`WRITE(10)` de 32 bits y 512 B (`msc/scsi.rs:45` rechaza discos >2 TiB o 4Kn).
  4. Cualquier error en `Disable Slot` detiene permanentemente todo el controlador xHCI (`xhci.rs:248-259`), y `xhci_enum.rs:354, 363` crea slices `&[u8]` sobre memoria DMA viva sin `fence(Acquire)`.
- **Impacto real:** En hardware real (donde teclados/ratones y puertos frontales suelen colgar de hubs internos o conectarse en caliente), los periféricos USB no funcionan tras el arranque o no se detectan en absoluto; un pendrive defectuoso deja inoperativo el teclado USB.
- **Corrección recomendada:** Dimensionar el mapeo MMIO a partir del tamaño real del BAR0 PCIe, usar el evento MSI para despertar tareas en lugar de busy-spin prolongado, añadir `fence(Acquire)` tras leer eventos DMA, aislar errores por puerto/slot sin detener el HC entero, manejar eventos tipo 34 (hot-plug) y planificar soporte de USB Hub + `READ(16)`/`WRITE(16)`.

### L0-27 — Firewall sin política `default_deny` ni estado y DHCP sin renovación de concesión (`T1`/`T2`)
- **Severidad:** `MEDIO`
- **Archivo:Líneas:** `ostd/src/net/firewall.rs:9, 234, 249-264`; `ostd/src/net/dhcp.rs`
- **Símbolo / Función:** `FirewallTable`, `FwSnapshot`, `evaluate_ipv4_rx`, `dhcp`
- **Problema verificado:** `firewall.rs` mantiene `default_allow: true` hardcodeado (línea 234), carece de seguimiento de estado (`ESTABLISHED`/`RELATED`), solo inspecciona tráfico entrante (`evaluate_ipv4_rx`) y limita a 32 reglas escaneadas bajo `SpinLock`. Por su parte, `dhcp.rs` obtiene la concesión inicial pero no registra ni ejecuta temporizadores de renovación (`T1` al 50 % y `T2` al 87.5 % del `lease_time`).
- **Impacto real:** Limita el "Modo Nodo / Intermediario Endurecido estilo OPNsense" (imposible imponer política de denegación por defecto sin cortar el tráfico de respuesta saliente) y provoca pérdida de IP tras expirar el lease DHCP en sesiones largas de red.
- **Corrección recomendada:** Añadir política por defecto configurable (`Allow`/`Deny`), tabla acotada de flujos salientes (`conntrack` de 5-tupla sin heap) para permitir respuestas automáticamente y filtro de salida; programar renovación automática `DHCPREQUEST` en `T1`/`T2`.

### L0-28 — Decodificador USB HID Boot limitado a ratones de 3–4 bytes y teclado US básico
- **Severidad:** `BAJO`
- **Archivo:Líneas:** `ostd/src/bus/usb/hid.rs:19-26, 30-70`
- **Símbolo / Función:** `parse_hid_mouse_report`, `hid_keycode_to_ascii`
- **Problema verificado:** `parse_hid_mouse_report` descarta cualquier reporte de longitud distinta de 3 o 4 bytes (`_ => return None`), y `hid_keycode_to_ascii` solo soporta layout US sin seguimiento de `CapsLock`, `NumLock` ni `AltGr`.
- **Impacto real:** Ratones USB modernos que entregan reportes de 5–8 bytes quedan completamente inoperativos, y teclados no-US o el bloqueo de mayúsculas no responden como espera el usuario.
- **Corrección recomendada:** Aceptar reportes de ratón de `>= 3` bytes tomando los 3 primeros bytes (y el 4.º como rueda si existe) según el protocolo Boot HID, y añadir estado de `CapsLock`/`NumLock` en `XhciHidSlot`.

---

## Sección 4 — Objetos del Kernel, Capacidades y Frontera `unsafe` (`kernel_objects/` y frontera `ostd/`)

### L0-29 — Escape Ring 0, lectura/escritura OOB en HHDM y DoS infinito desde Ring 3 en `ostd::ipc`
- **Severidad:** `CRÍTICO`
- **Archivo:Líneas:** `ostd/src/ipc.rs:76-184`
- **Símbolo / Función:** `register_shared_ring`, `poll_active_rings`
- **Problema verificado:**
  1. `register_shared_ring(phys, virt)` (`líneas 76-86`) es una **`pub fn` segura** que acepta una `VirtAddr` cruda sin validar límites HHDM, sin retener propiedad (`Arc<DmaBuffer>`), sin registrar el tamaño real del VMO y sin mecanismo de desregistro -> UAF o dereferencia de dirección arbitraria desde código `#![forbid(unsafe_code)]`.
  2. `poll_active_rings` (`líneas 91-184`) sostiene `REGISTERED_RINGS.lock()` (`SpinLock`, `IF=0`) durante todo el bucle y ejecuta `while sq_head != sq_tail` (`línea 119`) **sin cota máxima de iteraciones**: un proceso Ring 3 malicioso puede escribir `sq_tail = sq_head.wrapping_sub(1)` congelando la CPU durante $2^{32}$ iteraciones con `IF=0`.
  3. En `VMO_RING_OP_3D_TRANSFORM` (`líneas 129-144`) y `VMO_RING_OP_MEM_CRC` (`líneas 148-164`), solo se comprueba `sqe.buffer_offset < 60 * 1024` sin validar el tamaño real del VMO. Sumando `data_base = base_ptr.add(2048)` (`línea 117`) más hasta `256 * 12 = 3072 B` (3D) o `4096 B` (CRC), se accede hasta el byte **67 583 (~66 KiB)**: si el VMO es menor (p. ej. 4 KiB o 16 KiB), Ring 3 **lee y sobreescribe marcos físicos adyacentes en el HHDM** (heap del kernel, tablas de páginas u otros procesos).
  4. Además, existe UB por data race (`&VmoRingHeaderRaw` con `magic: u32` no atómico y `core::slice::from_raw_parts` sobre memoria mutable desde Ring 3), UB por dereferencia `*mut f32` no alineada si `buffer_offset % 4 != 0`, aritmética `f32` (`* 1.05`) en Ring 0 sin salvar estado FPU, y anidamiento de `NET_STACK.lock()` bajo `REGISTERED_RINGS` en `VMO_RING_OP_NET_POLL`.
- **Impacto real:** Compromiso completo de la frontera de aislamiento Ring 3 -> Ring 0 (lectura/escritura arbitraria de memoria física contigua y denegación de servicio instantánea del núcleo) además de violar la regla del Framekernel en `AGENTS.md`.
- **Corrección recomendada:** Cambiar `register_shared_ring` para recibir un handle propietario `Arc<DmaBuffer>` (guardando su tamaño real `len` y ofreciendo `unregister_shared_ring`), acotar cada llamada a `poll_active_rings` a un máximo de `VMO_RING_QUEUE_DEPTH` (32) entradas, usar exclusivamente lecturas/escrituras volátiles o atómicas (sin `&T` ni `&[u8]` sobre memoria compartida), validar `2048 + offset + byte_len <= ring.len` con aritmética `checked_add`, usar `read_unaligned`/`write_unaligned` (o aritmética entera/salvar `FpuState`) y soltar `REGISTERED_RINGS` antes de consultar `net::snapshot()`.

### L0-30 — Rupturas de soundness en la frontera pública segura de `ostd` (`msr`, `user`, `vm_space`, `syscall`)
- **Severidad:** `CRÍTICO`
- **Archivo:Líneas:** `ostd/src/arch/x86_64/msr.rs:143-166`; `ostd/src/user.rs:50-178`; `ostd/src/mm/vm_space/mod.rs:366`; `ostd/src/arch/x86_64/syscall.rs:528-532`
- **Símbolo / Función:** `wrmsr_safe`, `render_zero_copy_rgb32_widget`, `sys_open`/`sys_execve`/`sys_*`, `register_user_region`, `set_user_fs_base`
- **Problema verificado:** Múltiples funciones marcadas como **`pub fn` seguras** dentro de `ostd` permiten provocar UB o comprometer Ring 0 desde crates con `#![forbid(unsafe_code)]`:
  1. `ostd::arch::x86_64::msr::wrmsr_safe(msr, val)` (`msr.rs:143`) permite escribir cualquier MSR privilegiado (`IA32_LSTAR`, `IA32_EFER`, `IA32_GS_BASE`, `IA32_APIC_BASE`) desde código seguro.
  2. `ostd::user::render_zero_copy_rgb32_widget(user_mmap_vaddr, ...)` (`user.rs:151-178`) escribe directamente sobre cualquier dirección entera `u64` en `0x1000_0000..0x4000_0000` mediante `write_volatile` sin verificar `is_ring3_cpl()` ni que la memoria esté mapeada; igualmente `sys_open`/`sys_execve` (`user.rs:103, 137`) pasan `path_cstr.as_ptr()` sin exigir terminador `\0`, y `ostd::user::sys_*` está expuesto públicamente en el mismo crate `ostd` que enlazan los crates Ring 0 (invocar `syscall` en Ring 0 corrompe `GS`/pila).
  3. `ostd::mm::vm_space::register_user_region` (`mod.rs:366`) es `pub fn`, permitiendo registrar rangos falsos como escribibles sin mapeo PTE correspondiente (rompiendo `validate_user_buffer`).
  4. `set_user_fs_base(addr)` (`syscall.rs:528`) es `pub fn` y escribe en `IA32_FS_BASE` sin validar canonicidad (provocando `#GP` en Ring 0), existiendo ya `set_user_fs_base_checked` justo debajo (`línea 534`).
- **Impacto real:** Debilita el contrato de seguridad del Framekernel (`AGENTS.md` §3.2): errores lógicos en `linux_abi` o `kernel_objects` pueden transformarse directamente en fallos de seguridad de memoria o `#GP` en Ring 0.
- **Corrección recomendada:** Restringir `wrmsr_safe` a `pub(crate)` (o exponer solo una enum cerrada de MSRs de diagnóstico permitidos); separar `ostd::user` tras una feature `userland` (no habilitada en el kernel), exigir un slice `&mut [u32]` seguro en lugar de un `u64` crudo en `render_zero_copy_rgb32_widget` y verificar terminador `\0` en `sys_open`/`sys_execve`; cambiar `register_user_region` y `set_user_fs_base` a `pub(crate)` dejando únicamente `set_user_fs_base_checked` como API pública.

### L0-31 — `#GP` (vector 13) mapeado erróneamente a `SIGPIPE` (`-13`) en lugar de `SIGSEGV` (`-11`)
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `ostd/c_src/panic_decoder.c:31`
- **Símbolo / Función:** `EXCEPTION_TABLE[13]`, `c_lookup_posix_signal`
- **Problema verificado:** La entrada 13 de `EXCEPTION_TABLE` contiene `{13, "#GP", "General Protection Fault", -13}, /* SIGSEGV */`. El comentario indica `SIGSEGV`, pero el valor numérico `-13` corresponde a **`SIGPIPE`** (`SIGSEGV` es `-11`).
- **Impacto real:** Cualquier proceso Ring 3 que cause un `#GP` (instrucción privilegiada, acceso a dirección no canónica, `movaps` desalineado) muere reportando `SIGPIPE` (o es ignorado si el proceso hizo `signal(SIGPIPE, SIG_IGN)`, típico en daemons de red y `curl`/`git`).
- **Corrección recomendada:** Corregir `-13` a `-11` en `ostd/c_src/panic_decoder.c:31` y añadir una prueba unitaria/estática que verifique la correspondencia de los 32 vectores con las constantes POSIX.

### L0-32 — Doble fuente de verdad en `Process`, pánico en OOM, fuga de `VmSpaceToken` y desincronización de capacidades
- **Severidad:** `ALTO`
- **Archivo:Líneas:** `kernel_objects/src/process.rs:54-56, 148-151, 193-353` (546 L); `kernel_objects/src/capability.rs:22-23, 44`
- **Símbolo / Función:** `Process::new`, `SCHEDULER_REGISTRY`, `resolve_child_slot`, `CapabilityFlags::from_raw`
- **Problema verificado:**
  1. `Process::new` (`process.rs:56`) llama a `.expect(...)` al crear el espacio VM, provocando kernel panic en OOM en lugar de retornar `Result`.
  2. `Process` no implementa `Drop` para destruir su `VmSpaceToken`, dependiendo de limpieza manual externa.
  3. `SCHEDULER_REGISTRY` solo registra el shell inicial y el `bg_downloader` legacy (ignora procesos creados dinámicamente por `fork`/`clone`/`spawn_smp_exec_task`), y `resolve_child_slot` hardcodea 3 rutas legacy (`desktop_ui`, `avatar_cpp`, `SLOT_CHILD_RUST`).
  4. `Process::capabilities` (`AtomicU64`) está desconectado de `ostd::scheduler::slots::narrow_slot_capabilities`, y `CapabilityFlags::from_raw` (`capability.rs:44`) aplica `mask & CAP_ALL` (`0x3F`), **eliminando silenciosamente `ostd::scheduler::CAP_SYS_BOOT` (`1 << 6`)**.
- **Impacto real:** Fuga de espacios de direcciones en rutas de error, pánico ante escasez de memoria, incoherencia entre `ps`/telemetría de `kernel_objects` y los procesos reales en `ostd`, y pérdida silenciosa de permisos al cruzar la frontera de capacidades.
- **Corrección recomendada:** Convertir `Process::new` a falible (`Result<Arc<Self>, ...>`), implementar `Drop` para liberar el `VmSpaceToken`, eliminar la tabla duplicada `SCHEDULER_REGISTRY` unificando la fuente de verdad con el planificador (extrayendo los helpers legacy de `process.rs` para bajar de 546 L), y definir una única bitmask compartida de capacidades incluyendo `CAP_SYS_BOOT`.

### L0-33 — Tablas sin tope en `HandleTable`/`ServiceListener`, ciclos `Arc` en `Channel` y duplicación en `Executor`
- **Severidad:** `MEDIO`
- **Archivo:Líneas:** `kernel_objects/src/handle.rs:194-205, 269-285`; `kernel_objects/src/channel.rs:198-224, 299-318`; `kernel_objects/src/executor.rs:76-78, 154-160`; `kernel_objects/src/service.rs:38-95`
- **Símbolo / Función:** `HandleTable::insert`, `HandleTable::clone_for_fork`, `Channel::write`, `Executor::wake`/`run_until_idle`, `ServiceListener::register`
- **Problema verificado:**
  1. `HandleTable::insert` (`handle.rs:194-205`) no impone límite máximo de handles y `next_id += 1` puede desbordar a `HandleId(0)` (`null`) o colisionar con handles activos; `clone_for_fork` (`líneas 269-285`) duplica todos los handles ignorando `Rights::DUPLICATE`.
  2. `Channel` (`channel.rs:198-224, 299-318`) permite acumular hasta 8 MiB por canal en el heap del kernel usando `VecDeque::push_back` (pánico en OOM), permite enviar un `Arc<Channel>` a través de sí mismo creando un ciclo de referencias permanente (fuga irreparable), y conserva el campo legacy `handles: Vec<HandleId>` sin validar junto a `transferred`.
  3. `Executor` (`executor.rs:76-78, 154-160`) inserta `TaskId` duplicados en `ready_queue` en cada `wake()` sin bit `queued` (crecimiento sin cota de heap) y `run_until_idle` puede caer en livelock infinito; además, por `L0-19` (`daemon.rs:163`), no corre en SMP.
  4. `ServiceListener::register` (`service.rs:38-95`) inserta en `SERVICE_REGISTRY` global sin tope de entradas ni verificación de capacidades (cualquier proceso puede secuestrar nombres de servicios del sistema o agotar memoria).
- **Impacto real:** Agotamiento del heap del kernel (OOM panic) desde espacio de usuario, evasión de restricciones `Rights::DUPLICATE` en `fork()`, fugas por ciclos `Arc` y secuestro de servicios IPC.
- **Corrección recomendada:** Fijar tope por tabla (`MAX_HANDLES_PER_PROCESS`, p. ej. 1024), evitar `HandleId(0)` y colisiones en wrap, respetar `Rights::DUPLICATE` en `clone_for_fork`; usar `try_reserve` + límite global de bytes en `Channel` y prohibir transferir el propio `Koid` de canal; añadir flag atómico `is_queued` y cota de iteraciones por ronda en `Executor`; y exigir capacidad explícita + cuota en `SERVICE_REGISTRY`.

### L0-34 — `Thread` desconectado del ciclo de vida real de slots y nota sobre `FfiJail` / `aarch64`
- **Severidad:** `BAJO`
- **Archivo:Líneas:** `kernel_objects/src/thread.rs:40-161`; `ostd/src/ffi_jail.rs:1-26`; `ostd/src/arch/aarch64/mod.rs`
- **Símbolo / Función:** `Thread`, `FfiJail::run_tensor_mac`
- **Problema verificado:** `kernel_objects::thread::Thread` es mayoritariamente un contenedor pasivo de metadatos (`state: SpinLock<ThreadState>`, `last_rip`, `user_rsp`) sin vínculo directo con el slot del planificador, afinidad de CPU ni bloque TLS (`FS_BASE`), y adquiere un `SpinLock` con `IF=0` solo para leer `ThreadState` (que cabe en un `AtomicU64`). Paralelamente, `ostd/src/arch/aarch64/mod.rs` sigue en estado base sin paridad de SMP/MM/syscalls respecto a `x86_64`. *(Verificación positiva: `ostd/src/ffi_jail.rs:12-22` sí implementa correctamente el salvado/restauración de `FpuState` y confina el acceso C a un préstamo exclusivo alineado `&mut TensorMacBuffer` de 256 bytes.)*
- **Impacto real:** Dificulta la introspección coherente de hilos reales (`clone(CLONE_THREAD)`) y añade sobrecoste innecesario al consultar estados de hilo.
- **Corrección recomendada:** Al refactorizar `slots.rs` (`L0-17`) y `process.rs` (`L0-32`), enlazar cada `Thread` con su descriptor de tarea/slot y reemplazar `SpinLock<ThreadState>` por representación atómica lock-free.

---

## Plan Priorizado Top 10 para `v9.7` (Capa 0)

Ordenado estrictamente por impacto real en **estabilidad SMP**, **operación segura en hardware bare-metal** y **capacidad para ejecutar software externo de Linux sin caídas**, respetando el ciclo `v9.7` (implementación) -> `v9.7.1` (auditoría/pulido Ring 0) y manteniendo todos los archivos claramente por debajo de 600 líneas.

| Prioridad | Objetivo `v9.7` | Hallazgos cubiertos | Archivos clave y modularización recomendada (< 600 L) | Criterio de verificación (`v9.7` / `v9.7.1`) |
| :---: | :--- | :--- | :--- | :--- |
| **1** | **Endurecer entrada/salida `syscall`, excepciones y frontera `unsafe` de `ostd`** | `L0-11`, `L0-12`, `L0-29`, `L0-30`, `L0-31` | `arch/x86_64/trap.s`, `idt.rs`, `syscall.rs` *(540 L -> extraer `fs_base`/contexto a `user_ctx.rs`)*, `msr.rs`, `ipc.rs`, `user.rs`, `c_src/panic_decoder.c` | `DF=0` forzado en `FMASK`+`cld`; `IF=1` dentro de syscalls; `sysretq` canónico; `ipc.rs` acotado y sin OOB; `#GP` devuelve `-11` (`SIGSEGV`); sin `wrmsr_safe`/escrituras raw públicas. |
| **2** | **Eliminar locks bloqueantes, `shootdown_tlb` y desalineación AP en ISRs / SMP** | `L0-13`, `L0-14`, `L0-15`, `L0-16` | `scheduler/preempt.rs` *(571 L -> dividir en `preempt.rs` ISR pura + `reap.rs` diferido)*, `arch/x86_64/smp.rs`, `irq.rs`, `sigframe.rs`, `sync.rs`, `sleep.rs` | Cero `.lock()` bloqueantes ni `shootdown_tlb` en ISRs `0x20`/`0x40`/IPI; `RSP % 16 == 8` en APs; `IF` por `CpuLocal`; FPU limpio en `exec`/señales/excepciones; test de estrés SMP 2–4 CPUs sin deadlocks. |
| **3** | **Cerrar carreras CoW/TLB, `PROT_NONE` y fugas de marcos (`UsedFr delta = +0`)** | `L0-01`, `L0-02`, `L0-03`, `L0-04`, `L0-06`, `L0-07`, `L0-09` | `mm/frame.rs`, `mm/vm_space/mod.rs` *(565 L -> extraer `brk.rs` y `uaccess.rs`)*, `cow_fault.rs`, `cloning.rs`, `mapping.rs`, `page_table.rs`, `tlb.rs` | Cero `SIGSEGV` espurios en CoW multihilo; `mprotect(PROT_NONE)` genera `#PF` real y restaura sin fugas; `deallocate` rechaza `refcount == 0`; `AtomicU32` refcounts; cuarentena TLB drenable; rollback OOM y `UsedFr delta = +0` verificado. |
| **4** | **Corregir NVMe 4Kn, `CID` y `FLUSH` + modularizar `ahci.rs` y `cache.rs`** | `L0-20`, `L0-24` | `storage/nvme.rs`, `nvme_queue.rs`, `storage/ahci.rs` *(590 L -> dividir en `ahci/init.rs`, `ahci/cmd.rs`, `ahci/recovery.rs`)*, `storage/cache.rs` *(555 L -> separar `cache/store.rs` y `cache/flush.rs`)*, `block.rs`, `gpt.rs` *(543 L -> separar `gpt/format.rs`)* | Pruebas sobre imagen NVMe 4Kn (`logical_block_size=4096`) sin corrupción; validación `CQE.CID`; `BOHC` + `CAP.S64A` + `FLUSH` + COMRESET en AHCI; aislamiento de errores `Usb0` en caché. |
| **5** | **Habilitar TCP real (retransmisión, OOO, MSS/WScale, congestión) y NICs sin `IF=0` largo** | `L0-22`, `L0-25`, `L0-27` | `net/tcp_tx.rs`, `tcp_rx.rs`, `tcp_connect.rs`, `arp_ipv4.rs`, `e1000/tx_rx.rs`, `rx_dispatch.rs`, `r8169.rs`, `rtl8139.rs`, `firewall.rs`, `dhcp.rs` | `apk update`/`curl`/`git clone https` completan con 2–5 % de pérdida/reordenamiento inducido en red; TX asíncrono sin spin de 70 ms bajo `IF=0`; `r8169` sin modo promiscuo y `link_up` dinámico; firewall con `default_deny` opcional. |
| **6** | **Arreglar mapeo MMIO SMP, enumeración PCIe completa y soporte ACPI/x2APIC >16 CPUs** | `L0-05`, `L0-19`, `L0-23` | `mm/vm_space/mmio.rs`, `bus/pcie.rs` *(578 L -> dividir en `pcie/scan.rs`, `pcie/bar.rs`, `pcie/ids.rs`)*, `ecam.rs`, `msi.rs`, `arch/x86_64/acpi_tables.rs`, `smp.rs`, `ioapic.rs` | Propagación Higher-Half MMIO + shootdown SMP + bit `PAT`; escaneo recursivo `0..=255`; Bus Master tras reset; `BAR5` correcto; x2APIC + `MAX_CPUS >= 64` sin clamping `.min(15)`; calibración real de LAPIC timer. |
| **7** | **Escalar tabla de tareas (>32 slots), `futex` hash-bucket y unificar `Process`** | `L0-17`, `L0-32`, `L0-34` | `scheduler/slots.rs` *(567 L -> dividir en `slots/table.rs` y `slots/lifecycle.rs`)*, `scheduler/mod.rs` *(546 L -> separar `runqueue.rs`)*, `futex.rs`, `kernel_objects/src/process.rs` *(546 L -> eliminar `SCHEDULER_REGISTRY` y legacy)*, `capability.rs` | >=256 procesos/hilos simultáneos sin bitmasks `u32`; `futex` sin límite global de 64 ni anidamiento de 5 locks; `Process::new` falible con `Drop` y `CAP_SYS_BOOT` preservado. |
| **8** | **Completar compatibilidad ABI Linux de señales (RT `32..64`, `ucontext_t`, `SIG_DFL`)** | `L0-18` | `scheduler/signals.rs`, `arch/x86_64/sigframe.rs` | `musl` `pthread_cancel` (RT 32–34), `SIGABRT`/`SIGPIPE`/`SIGALRM` fatales por defecto, `SA_RESTART`/`SA_ONSTACK` y `rt_sigframe` Linux x86_64 validados con suite POSIX. |
| **9** | **Desbloquear audio HDA y endurecer pila USB xHCI para bare-metal** | `L0-21`, `L0-26`, `L0-28` | `bus/intel_hda.rs`, `intel_hda_pcm.rs`, `bus/usb/xhci*.rs`, `msc/*.rs`, `hid.rs` | Reproducción/captura HDA sin `IF=0` prolongado + `EAPD`/`GCAP.64OK`; xHCI mapeado al tamaño real de BAR0, hot-plug (tipo 34), USB Hub, `READ(16)` y errores aislados por slot. |
| **10** | **Eliminar fugas del heap/VMO y endurecer objetos IPC (`HandleTable`, `Channel`, `Executor`)** | `L0-08`, `L0-10`, `L0-33`, `L0-19` (`daemon.rs`) | `mm/heap.rs`, `mm/dma.rs`, `kernel_objects/src/vmo.rs`, `handle.rs`, `channel.rs`, `executor.rs`, `service.rs`, `scheduler/daemon.rs` | Cero fuga de colas de 8 B y crecimiento adaptable en `heap.rs`; VMO sin límite rígido de 8 MiB ni `vec!` con pánico; `HandleTable` acotada con `Rights::DUPLICATE`; `Channel` sin ciclos `Arc`; `Executor` deduplicado y activo en SMP. |
