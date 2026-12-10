# FipSOs Native SDK (`v9.6.0`)

El **FipSOs SDK** agrupa librerías estáticas modulares en C11/C++20 bajo `libs/` compiladas con `-Wall -Wextra -Werror`:

1. **`libfips_c` (`build/libfips_c.a`, headers en `libs/libfips_c/`):**
   - `fips_sys.h`: reloj monotónico (`fips_monotonic_ms`), `fips_sleep_ms`, `fips_getrandom`, E/S de archivos (`fips_read_file`/`fips_write_file`), `fips_tcp_connect_ipv4` no bloqueante con timeout, `fips_poll_fd`, `fips_mmap_anon`/`fips_munmap`, `fips_path_join`.
   - `fips_str.h`: `fips_strlcpy`, `fips_strlcat`, `fips_streq_nocase`, `fips_buf_t` acotado, `fips_parse_u64`/`i64`/`hex_u32`.
   - `fips_thread.h`: `fips_thread_spawn`/`fips_thread_join` sobre `CLONE_THREAD`, `clear_child_tid` y `futex`. Cada callback usa el bloque TLS del SDK. Mantén el objeto del hilo vivo hasta que `join` libere su pila.

2. **`libfips_tls` (`build/libfips_tls.a`, headers en `libs/libfips_tls/`):**
   - Cliente TLS 1.3 (RFC 8446) en C11 puro: `TLS_CHACHA20_POLY1305_SHA256`, X25519, RSA-PSS/PKCS#1 v1.5 y validación X.509 (CA/SAN/vigencia).

3. **`libfips_net` (`build/libfips_net.a`, headers en `libs/libfips_net/`):**
   - `fips_http.h`: cliente HTTP/1.1 y HTTPS con `fips_http_request` y `fips_http_stream`. Admite `GET`/`POST`, `Content-Length` y `Transfer-Encoding: chunked`. Las cabeceras personalizadas se pasan como campos completos terminados en CRLF, con valores de una sola línea. El cliente gestiona `Host`, `Content-Length`, `Transfer-Encoding` y `Connection`. HTTPS verifica la CA y el SAN por defecto.
   - `fips_json.h`: parser de tokens acotado (sin heap, profundidad máxima `16`) y escritor JSON seguro (`fips_json_w_*`).

4. **`libfips_gfx` (`build/libfips_gfx.a`, headers en `libs/libfips_gfx/`):**
   - Compilada en modo *freestanding* (`-ffreestanding`), apta tanto para binarios libc C11 como para aplicaciones gráficas `-nostdlib` en C++20.
   - `fips_inflate.h`: descompresor zlib/DEFLATE RFC 1950/1951 con verificación Adler-32.
   - `fips_png.h`: decodificador PNG (RGB/RGBA 8 bpc, verificación CRC32 por chunk, 5 filtros) y BMP 24/32-bit.
   - `fips_surface.h`: superficies ARGB32 con *alpha blending*, rectángulo redondeado suavizado, sombra difusa, bisel 2.5D y escalado bilineal. El `stride` se expresa en píxeles y debe ser al menos igual al ancho. El búfer debe abarcar todas las filas declaradas.

5. **`libfips_web` (`build/libfips_web.a`, headers en `libs/libfips_web/`):**
   - `web_url.h`: parser y resolvedor de URLs (`http://`, `https://`, `file://`, `about:`), normalización de rutas relativas y codificación `web_url_encode`.
   - `web_html.h`: tokenizador y árbol DOM acotado (`WEB_MAX_NODES = 1024`), decodificación de entidades HTML y filtrado de `<script>` / comentarios.
   - `web_css.h`: parser CSS compacto para `<style>` e inline `style="..."` (etiquetas, `.clase`, `#id`).
   - `web_layout.h`: motor de flujo vertical/en línea con *display list* (`WEB_MAX_BOXES = 1024`) y altura de scroll.

6. **`libfips_net` DNS y Redirecciones (`fips_dns.h`, `fips_http.h`):**
   - `fips_dns_resolve`: resolución IPv4 literal, `localhost` -> `127.0.0.1` y consultas DNS UDP/53 (registro A) leyendo `/etc/resolv.conf` o `/sys/fipsos/net` con fallback `10.0.2.3`.
   - `fips_http_stream` / `fips_http_request`: seguimiento automático de redirecciones HTTP `301`/`302`/`303`/`307`/`308` (hasta 5 saltos) preservando validación TLS CA/SAN.

7. **`libfipsos` (`libs/libfipsos/fipsos_wm.h`, `fipsos_wm.hpp`):**
   - Cliente del servidor de ventanas VMO (`fips_win_create`, `fips_win_framebuffer`, `fips_win_commit`, `fips_win_poll_event`, `fips_win_resize`).
   - Portapapeles IPC global acotado a **16 KiB** (`FIPS_WM_CLIP_MAX = 16384U`, opcodes `FIPS_IPC_CLIPBOARD_SET` / `FIPS_IPC_CLIPBOARD_GET`) con API C (`fips_clipboard_set(win, text, len)` / `fips_clipboard_get(win, buf, cap)`) y sobrecarga C++20 directa (`fips_clipboard_set(text, len)` / `fips_clipboard_get(out, cap)`), compartida entre Editor (`Ctrl+C`/`V`), Terminal PTY (`Ctrl+Shift+C`/`V`, manteniendo `Ctrl+C`=`SIGINT`) y `FipSBrowser` (`Ctrl+C`/`V`).

8. **Puente Gráfico y Entrada Estándar Linux (`/dev/fb0` + `/dev/input/event0..1`, `v9.5`):**
   - `/dev/fb0`: `FBIOGET_VSCREENINFO` (`0x4600`, `160 B`), `FBIOGET_FSCREENINFO` (`0x4602`, `80 B`, `id="FipSOs-FB"`), `read`/`write`/`lseek` acotados y `mmap(MAP_SHARED)` directo sobre VRAM MMIO marcado `PTE_MMIO` (`UsedFr delta = +0 frames` en `munmap` / exit). Los compositores internos reservan su VMO de doble búfer mediante `FB_IOCTL_MAP_BACKBUF`. Los clientes FipSOs que usaban `FB_IOCTL_GET_INFO` con un búfer de `64 B` deben recompilar con el SDK actualizado para usar `0xC0104600`.
   - `/dev/input/event0` (teclado) y `/dev/input/event1` (ratón): cola circular *heap-free* con códigos Linux `KEY_*` reales en pulsación (`value=1`), repetición (`value=2`) y liberación (`value=0`) + `EV_SYN/SYN_REPORT`, `EV_REL`/`BTN_*`, registros exactos `struct input_event` (`24 B`), `O_NONBLOCK` (`-EAGAIN`), `poll`/`epoll` (`POLLIN`) e ioctls `EVIOCGVERSION`, `EVIOCGID`, `EVIOCGNAME` y `EVIOCGBIT`.

## Ejemplo de Compilación

- **Aplicación CLI/Red (C11 con libc):**
  ```sh
  gcc -std=c11 -D_DEFAULT_SOURCE -static -O2 -fno-stack-protector -no-pie -Werror \
      -Ilibs/libfips_c -Ilibs/libfips_net -Ilibs/libfips_tls -Ilibs/libfips_gfx \
      mi_app.c build/libfips_net.a build/libfips_tls.a build/libfips_gfx.a build/libfips_c.a -o mi_app.elf
  ```
- **Aplicación Gráfica GUI (C++20 `-nostdlib`):**
  ```sh
  g++ -std=c++20 -ffreestanding -fno-exceptions -fno-rtti -fno-stack-protector -mno-red-zone \
      -msse2 -mfpmath=sse -fno-pic -fno-pie -no-pie -nostdlib -O2 -Werror \
      -Ilibs/libfipsos -Ilibs/libfips_gfx -T cpp_userland/linker_cpp_user.ld \
      mi_gui.cpp build/libfipsos_wm.o build/libfips_gfx.a -o mi_gui.elf
  ```

## Pruebas en WSL

`make sdk_host_san` compila y ejecuta el arnés C11 con AddressSanitizer, LeakSanitizer y UndefinedBehaviorSanitizer. Usa Python 3 y OpenSSL para crear servidores TLS 1.3 en loopback y probar una CA válida y un SAN discordante.
