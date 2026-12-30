#!/usr/bin/env python3
"""
FipSOs - Fase v4.0 Automated Test Suite (test_v40_fat32_gpt.py)
Validates:
1. GPT Partition Table Parser & /mnt/fat0 Real Read/Write FAT32 Driver:
   - Builds a compliant 64 MiB GPT + FAT32 disk image on host with LFN file `desde_host.txt`.
   - Boots FipSOs v4.0 in QEMU, verifies anti-wipe shield preserves LBA 0/GPT while
     FAT32 mounts /mnt/fat0 automatically.
   - Executes `ls /mnt/fat0`, `cat /mnt/fat0/desde_host.txt`, `mkdir /mnt/fat0/fipsos_out`,
     `echo ... > /mnt/fat0/fipsos_out/desde_fipsos.txt`, `cat /proc/mounts`, and `ps`.
   - Verifies TCP :2222 FipSOs v4.0 Remote Shell banner.
   - After QEMU shutdown, inspects raw GPT+FAT32 disk image on host: verifies GPT CRC32s
     intact, FAT1 == FAT2 bit-for-bit, valid LFN+8.3 directory entries (`.` / `..`),
     and exact `desde_fipsos.txt` file payload.
2. MBR (0x0C FAT32 LBA) Partition Parser Test:
   - Boots with an MBR-partitioned FAT32 disk and verifies `/mnt/fat0/desde_mbr.txt`.
"""

import json
import os
import re
import socket
import struct
import subprocess
import time
import zlib

from v40_fat32_disk import create_gpt_fat32_disk, create_mbr_fat32_disk, verify_gpt_fat32_image_on_host
from test_v51_layer3_suite import BUILD_DIR, ISO_PATH as ISO_IMG

SCRATCH_DIR = ARTIFACT_DIR = BUILD_DIR
GPT_FAT32_IMG = os.path.join(BUILD_DIR, "fipsos_gpt_fat32_v40.img")
MBR_FAT32_IMG = os.path.join(BUILD_DIR, "fipsos_mbr_fat32_v40.img")

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")


def strip_ansi(s: str) -> str:
    return ANSI_ESCAPE_RE.sub("", s)


def ppm_to_png(ppm_path: str, png_path: str) -> None:
    with open(ppm_path, "rb") as f:
        magic = f.readline().strip()
        assert magic == b"P6", f"Unexpected PPM magic: {magic}"
        dims = f.readline().strip()
        while dims.startswith(b"#"):
            dims = f.readline().strip()
        w, h = map(int, dims.split())
        maxv = int(f.readline().strip())
        assert maxv == 255
        rgb = f.read(w * h * 3)

    raw_rows = bytearray()
    stride = w * 3
    for y in range(h):
        raw_rows.append(0)
        raw_rows.extend(rgb[y * stride : (y + 1) * stride])

    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    png = bytearray(b"\x89PNG\r\n\x1a\n")
    png.extend(chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)))
    png.extend(chunk(b"IDAT", zlib.compress(bytes(raw_rows), 6)))
    png.extend(chunk(b"IEND", b""))
    with open(png_path, "wb") as out:
        out.write(png)


class QmpClient:
    def __init__(self, sock_path: str):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        for _ in range(60):
            try:
                self.sock.connect(sock_path)
                break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError(f"No se pudo conectar al socket QMP {sock_path}")
        self._read_json()
        self._send_json({"execute": "qmp_capabilities"})
        resp = self._read_json()
        if "return" not in resp:
            raise RuntimeError(f"Error negociando capacidades QMP: {resp}")

    def _read_json(self):
        buf = b""
        while True:
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            buf += chunk
            if b"\r\n" in buf:
                for line in buf.split(b"\r\n"):
                    line = line.strip()
                    if line:
                        try:
                            return json.loads(line.decode("utf-8"))
                        except Exception:
                            continue
        return {}

    def _send_json(self, cmd):
        self.sock.sendall((json.dumps(cmd) + "\r\n").encode("utf-8"))

    def send_key(self, key_name: str):
        self._send_json(
            {"execute": "send-key", "arguments": {"keys": [{"type": "qcode", "data": key_name}]}}
        )
        self._read_json()

    def type_string(self, text: str, delay: float = 0.035):
        key_map = {
            " ": "spc",
            "\n": "ret",
            "-": "minus",
            ".": "dot",
            "/": "slash",
            "_": "shift-minus",
            ">": "shift-dot",
            "|": "shift-backslash",
            ":": "shift-semicolon",
            ";": "semicolon",
            '"': "shift-apostrophe",
            "=": "equal",
            "+": "shift-equal",
        }
        for ch in text:
            if ch in key_map:
                qcode = key_map[ch]
                if "-" in qcode:
                    parts = qcode.split("-")
                    self._send_json(
                        {
                            "execute": "send-key",
                            "arguments": {"keys": [{"type": "qcode", "data": p} for p in parts]},
                        }
                    )
                    self._read_json()
                else:
                    self.send_key(qcode)
            elif ch.isdigit():
                self.send_key(ch)
            elif ch.isupper():
                self._send_json(
                    {
                        "execute": "send-key",
                        "arguments": {
                            "keys": [
                                {"type": "qcode", "data": "shift"},
                                {"type": "qcode", "data": ch.lower()},
                            ]
                        },
                    }
                )
                self._read_json()
            elif ch.isalpha():
                self.send_key(ch.lower())
            time.sleep(delay)

    def screendump(self, out_ppm_path: str):
        self._send_json({"execute": "screendump", "arguments": {"filename": out_ppm_path}})
        return self._read_json()

    def quit(self):
        try:
            self._send_json({"execute": "quit"})
            self._read_json()
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass


def read_serial(log_path: str) -> str:
    if not os.path.exists(log_path):
        return ""
    with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
        return f.read()


def wait_for_serial(log_path: str, needle: str, timeout_s: float) -> str:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        text = strip_ansi(read_serial(log_path))
        if needle in text:
            return text
        time.sleep(0.2)
    raise AssertionError(f"Timeout ({timeout_s}s) esperando en serial: {needle!r}")


def test_gpt_fat32_roundtrip_and_ps() -> None:
    print("\n--- [TEST 1] GPT + FAT32 R/W Roundtrip + Escudo Anti-Borrado + ps Limpio + v4.0 Sync ---")
    serial_log = f"{SCRATCH_DIR}/serial_v40_gpt.log"
    qmp_sock = "/tmp/fipsos_v40_gpt_qmp.sock"
    for f in (serial_log, qmp_sock):
        if os.path.exists(f):
            os.remove(f)

    host_payload = b"Mensaje original creado en el Host Windows/Linux GPT+FAT32 (v4.0)!\n"
    fipsos_payload = b"Hola_desde_FipSOs_v40_FAT32\n"
    orig_lba0_1, orig_entries = create_gpt_fat32_disk(GPT_FAT32_IMG, host_payload)

    qemu_cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "max",
        "-smp", "2",
        "-m", "512M",
        "-no-reboot", "-no-shutdown",
        "-serial", f"file:{serial_log}",
        "-qmp", f"unix:{qmp_sock},server,nowait",
        "-drive", f"id=satadisk,file={GPT_FAT32_IMG},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-device", "qemu-xhci,id=xhci0",
        "-device", "usb-kbd,bus=xhci0.0",
        "-device", "usb-mouse,bus=xhci0.0",
        "-netdev", "user,id=net0,hostfwd=tcp::2222-:2222",
        "-device", "e1000e,netdev=net0",
        "-boot", "d",
        "-cdrom", ISO_IMG,
    ]
    proc = subprocess.Popen(qemu_cmd)
    qmp = None
    try:
        serial = wait_for_serial(serial_log, "for available commands", 22.0)

        assert "[FipSOs] Framekernel FipSOs v4.0 activo" in serial, "Falta banner kernel FipSOs v4.0"
        assert "Tabla GPT/MBR externa detectada - Modo Protegido (Sin formateo)" in serial, (
            "Falta Escudo Anti-Borrado GPT/MBR Modo Protegido"
        )
        assert "[FAT32] Particion GPT" in serial and "montada en /mnt/fat0" in serial, (
            "Falta montaje automatico FAT32 GPT en /mnt/fat0"
        )
        assert "FIPSOS_DISKFS_V2" not in serial and "Formateando disco" not in serial, (
            "Se intento formatear disco GPT FAT32!"
        )
        print("[OK] Kernel v4.0 + Escudo GPT + Auto-montaje /mnt/fat0 verificados en serial.")

        qmp = QmpClient(qmp_sock)
        time.sleep(0.4)
        ppm1 = f"{SCRATCH_DIR}/shot1_v40_boot.ppm"
        qmp.screendump(ppm1)
        ppm_to_png(ppm1, f"{ARTIFACT_DIR}/shot1_v40_boot_mount.png")

        # 1. Read host file from FAT32
        qmp.type_string("ls /mnt/fat0\n", delay=0.03)
        serial = wait_for_serial(serial_log, "desde_host.txt", 8.0)

        qmp.type_string("cat /mnt/fat0/desde_host.txt\n", delay=0.03)
        serial = wait_for_serial(serial_log, "Mensaje original creado en el Host Windows/Linux GPT+FAT32 (v4.0)!", 8.0)

        # 2. Create directory & write file from FipSOs to FAT32
        qmp.type_string("mkdir /mnt/fat0/fipsos_out\n", delay=0.05)
        wait_for_serial(serial_log, "creado", 8.0)
        qmp.type_string("echo Hola_desde_FipSOs_v40_FAT32 > /mnt/fat0/fipsos_out/desde_fipsos.txt\n", delay=0.05)
        wait_for_serial(serial_log, "escrito en '/mnt/fat0/fipsos_out/desde_fipsos.txt'", 8.0)
        qmp.type_string("ls /mnt/fat0/fipsos_out\n", delay=0.05)
        wait_for_serial(serial_log, "28 B", 8.0)
        qmp.type_string("cat /mnt/fat0/fipsos_out/desde_fipsos.txt\n", delay=0.05)
        serial = wait_for_serial(serial_log, "cat /mnt/fat0/fipsos_out/desde_fipsos.txt", 8.0)
        after_cat = serial[serial.rfind("cat /mnt/fat0/fipsos_out/desde_fipsos.txt") :]
        deadline = time.time() + 6.0
        while "Hola_desde_FipSOs_v40_FAT32" not in after_cat.splitlines()[1:]:
            if time.time() > deadline:
                raise AssertionError(f"cat no mostro contenido desde FAT32:\n{after_cat}")
            time.sleep(0.2)
            serial = strip_ansi(read_serial(serial_log))
            after_cat = serial[serial.rfind("cat /mnt/fat0/fipsos_out/desde_fipsos.txt") :]

        time.sleep(0.4)
        ppm2 = f"{SCRATCH_DIR}/shot2_v40_fat32.ppm"
        qmp.screendump(ppm2)
        ppm_to_png(ppm2, f"{ARTIFACT_DIR}/shot2_v40_fat32_ops.png")

        # 3. Verify /proc/mounts, child execution roundtrip (goose_mon), and clean `ps`
        qmp.type_string("cat /proc/mounts\n", delay=0.05)
        serial = wait_for_serial(serial_log, "/dev/block0 /mnt/fat0 vfat rw 0 0", 8.0)

        qmp.type_string("goose_mon\n", delay=0.05)
        wait_for_serial(serial_log, "GOOSE CAPA 3 MONITOR (FipSOs v4.0", 8.0)

        qmp.type_string("ps\n", delay=0.05)
        serial = wait_for_serial(serial_log, "npu-telemetryd", 8.0)
        ps_idx = serial.rfind("[Scheduler::ps]")
        ps_block = serial[ps_idx:] if ps_idx != -1 else serial[-500:]
        assert "fipsos_sh" in ps_block and "Running" in ps_block, f"fipsos_sh debe seguir Running:\n{ps_block}"
        assert "npu-telemetryd" in ps_block, f"Falta npu-telemetryd en salida ps:\n{ps_block}"
        assert "goose_mon" not in ps_block, f"Residuo de proceso hijo terminado en ps:\n{ps_block}"
        assert "PID=2000" not in ps_block and "SLOT=6" not in ps_block, (
            f"Slot hijo forkeado huerfano en ps:\n{ps_block}"
        )
        assert "fipsos_sh.elf" not in ps_block and "npu-telemetryd.sh" not in ps_block, (
            f"Residuo de nombre antiguo en ps:\n{ps_block}"
        )

        # Verify TCP :2222 v4.0 banner
        sock = socket.create_connection(("127.0.0.1", 2222), timeout=5.0)
        banner = sock.recv(512).decode("utf-8", errors="ignore")
        sock.close()
        assert "FipSOs v4.0 Remote Shell (TCP :2222)" in banner, f"Banner remoto incorrecto: {banner!r}"

        time.sleep(0.4)
        ppm3 = f"{SCRATCH_DIR}/shot3_v40_ps.ppm"
        qmp.screendump(ppm3)
        ppm_to_png(ppm3, f"{ARTIFACT_DIR}/shot3_v40_ps_clean.png")
        print("[OK] R/W FAT32 en /mnt/fat0, /proc/mounts, ps limpio y TCP :2222 v4.0 verificados.")

    finally:
        if qmp is not None:
            qmp.quit()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()

    verify_gpt_fat32_image_on_host(GPT_FAT32_IMG, orig_lba0_1, orig_entries, host_payload, fipsos_payload)


def test_mbr_fat32_mount_read() -> None:
    print("\n--- [TEST 2] Parser de Particion MBR (Tipo 0x0C FAT32 LBA) en /mnt/fat0 ---")
    serial_log = f"{SCRATCH_DIR}/serial_v40_mbr.log"
    qmp_sock = "/tmp/fipsos_v40_mbr_qmp.sock"
    for f in (serial_log, qmp_sock):
        if os.path.exists(f):
            os.remove(f)

    mbr_payload = b"Leido desde particion MBR Tipo 0x0C en FipSOs v4.0!\n"
    create_mbr_fat32_disk(MBR_FAT32_IMG, mbr_payload)

    qemu_cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "max",
        "-smp", "2",
        "-m", "512M",
        "-no-reboot", "-no-shutdown",
        "-serial", f"file:{serial_log}",
        "-qmp", f"unix:{qmp_sock},server,nowait",
        "-drive", f"id=satadisk,file={MBR_FAT32_IMG},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-boot", "d",
        "-cdrom", ISO_IMG,
    ]
    proc = subprocess.Popen(qemu_cmd)
    qmp = None
    try:
        serial = wait_for_serial(serial_log, "for available commands", 20.0)
        assert "[FAT32] Particion MBR" in serial and "montada en /mnt/fat0" in serial, (
            "Falta deteccion/montaje MBR 0x0C en /mnt/fat0"
        )
        assert "Tabla GPT/MBR externa detectada - Modo Protegido (Sin formateo)" in serial, (
            "Falta Modo Protegido ante tabla MBR!"
        )

        qmp = QmpClient(qmp_sock)
        qmp.type_string("cat /mnt/fat0/desde_mbr.txt\n", delay=0.03)
        wait_for_serial(serial_log, "Leido desde particion MBR Tipo 0x0C en FipSOs v4.0!", 8.0)
        print("[OK] Deteccion MBR 0x0C y lectura /mnt/fat0/desde_mbr.txt verificadas.")
    finally:
        if qmp is not None:
            qmp.quit()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


if __name__ == "__main__":
    test_gpt_fat32_roundtrip_and_ps()
    test_mbr_fat32_mount_read()
    print("\n=== TODAS LAS PRUEBAS FASE v4.0 (GPT/MBR + FAT32 R/W + ps + Sync) SUPERADAS CON EXITO ===")
