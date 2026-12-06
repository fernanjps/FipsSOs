#!/usr/bin/env python3
"""
FipSOs v8.9 End-to-End Verification Suite (Native SDK: libfips_c, libfips_net, libfips_gfx):
  1. Verifies uname -r >= (8, 9, 1) and FipSOs v8.9.1 banners in QEMU SMP (PROFILE=release).
  2. Runs /bin/v89_sdk_probe.elf against a real host OpenSSL TLS 1.3 server (10.0.2.2):
     - libfips_c: 4 SMP CLONE_THREAD workers + spurious futex wake + monotonic clock
     - libfips_net: HTTPS GET/POST JSON, Bearer auth, CA rejection, malformed/deep JSON rejection
     - libfips_gfx: HTTPS PNG download + decode + alpha/shadow/bevel/bilinear scale + CRC/truncation rejection
     - UsedFr delta == +0 frames
  3. Launches FipSOs desktop (`gui`) + /bin/fips_sdk_demo.elf --auto-exit:
     - Verifies IPC VMO window creation, libfips_gfx PNG decode & surface render, clean close,
       clean return to TTY, and UsedFr delta == +0 frames.
"""

import http.server
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib

import test_v51_layer3_suite as base
import test_v73_alpine_musl_container as v73
import test_v86_pthreads_nonblock_tls13 as v86

REPO_DIR = base.REPO_DIR
BUILD_DIR = os.path.join(REPO_DIR, "build")
SATA_IMG = os.path.join(BUILD_DIR, "v89_test_sata.img")
LOG_PREFIX = os.path.join(BUILD_DIR, os.environ.get("FIPSOS_V89_LOG_PREFIX", "v89_e2e"))
SERIAL_LOG = f"{LOG_PREFIX}_serial.log"
QEMU_LOG = f"{LOG_PREFIX}_qemu.log"
QMP_PORT = 4529
MIN_VERSION = (8, 9, 1)


def make_test_png_16x16() -> bytes:
    """Generates a valid 16x16 RGBA PNG (color_type=6, bit_depth=8) matching v89_sdk_probe expectations."""
    w, h = 16, 16
    raw = bytearray()
    for y in range(h):
        raw.append(0)  # Filter None
        for x in range(w):
            if 4 <= x < 12 and 4 <= y < 12:
                raw.extend((0x38, 0xBD, 0xF8, 0xFF))  # Cyan center (8,8) == 0xFF38BDF8
            else:
                raw.extend((0xF5, 0x9E, 0x0B, 0xFF))  # Amber border (0,0) == 0xFFF59E0B

    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=6)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


PNG_BYTES = make_test_png_16x16()


class SdkHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/info":
            payload = json.dumps({
                "sdk": "FipSOs",
                "version": 89,
                "ok": True,
                "libs": ["libfips_c", "libfips_net", "libfips_gfx"],
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        elif self.path == "/icon.png":
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(PNG_BYTES)))
            self.end_headers()
            self.wfile.write(PNG_BYTES)
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    def do_POST(self):
        if self.path == "/api/echo":
            if self.headers.get("Authorization") != "Bearer v89tok":
                self.send_response(401)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            clen = int(self.headers.get("Content-Length", "0"))
            req_json = json.loads(self.rfile.read(clen).decode())
            resp = json.dumps({"echo_action": req_json.get("action", ""), "ok": True}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    def log_message(self, format, *args):
        pass


def launch_qemu_v89() -> subprocess.Popen:
    for p in (SERIAL_LOG, QEMU_LOG):
        if os.path.exists(p):
            os.remove(p)
    cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "EPYC,+hypervisor,+avx2",
        "-smp", "2",
        "-m", "512M",
        "-boot", "order=d",
        "-no-reboot",
        "-no-shutdown",
        "-cdrom", base.ISO_PATH,
        "-drive", f"id=satadisk,file={SATA_IMG},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-netdev", "user,id=net0",
        "-device", "e1000e,netdev=net0",
        "-serial", f"file:{SERIAL_LOG}",
        "-qmp", f"tcp:127.0.0.1:{QMP_PORT},server,nowait",
        "-display", "none",
    ]
    with open(QEMU_LOG, "wb") as log_fh:
        proc = subprocess.Popen(cmd, stdout=log_fh, stderr=subprocess.STDOUT)
    time.sleep(1.5)
    return proc


def main() -> int:
    print("=== FipSOs v8.9 E2E Suite: Native SDK (libfips_c, libfips_net, libfips_gfx) ===")
    v73.DISK_PATH = SATA_IMG
    v73.SERIAL_LOG = SERIAL_LOG
    v73.QMP_PORT = QMP_PORT
    base.SERIAL_LOG = SERIAL_LOG

    with tempfile.TemporaryDirectory() as cert_dir:
        ca_cert, srv_cert, srv_key, _, _, _ = v86.generate_test_certs(cert_dir)
        with open(ca_cert, "rb") as f:
            ca_pem = f.read()
        v86.create_fat32_sata_with_ca(SATA_IMG, ca_pem)

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=srv_cert, keyfile=srv_key)
        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SdkHandler)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        print(f"[PASS] Host TLS 1.3 SDK server ready on 127.0.0.1:{port}")

        proc = launch_qemu_v89()
        qmp = None
        try:
            qmp = base.QmpClient(QMP_PORT)
            ok, _ = base.wait_for_serial("fipsos:/#", timeout=55.0)
            assert ok, f"Boot failed:\n{base.read_serial()[-1500:]}"

            boot_log = base.strip_ansi(base.read_serial())
            banner_ver = v86.parse_banner_version(boot_log)
            assert banner_ver >= MIN_VERSION, f"Expected FipSOs banner >= {MIN_VERSION}, got {banner_ver}"

            uname_out = v73.run_cli_cmd(qmp, "uname -r", "-FipSOs")
            ver = v86.parse_version_tuple(uname_out)
            assert ver >= MIN_VERSION, f"Expected version >= {MIN_VERSION}, got {ver}"
            print(f"[PASS] uname -r = {ver[0]}.{ver[1]}.{ver[2]}-FipSOs (banner >= v8.9.1)")

            # 1. Run /bin/v89_sdk_probe.elf + UsedFr delta == +0
            used_before_probe = v73.parse_used_frames(qmp)
            probe_out = v73.run_cli_cmd(
                qmp,
                f"/bin/v89_sdk_probe.elf --port {port} --ca /mnt/fat0/ca.pem",
                "V89_SDK_PROBE_ALL_PASS",
                timeout=45.0,
            )
            for marker in (
                "FIPS_C_THREAD_OK",
                "FIPS_NET_JSON_OK",
                "FIPS_GFX_PNG_SURFACE_OK",
                "V89_SDK_PROBE_ALL_PASS",
            ):
                assert marker in probe_out, f"Missing {marker} in:\n{probe_out}"
            used_after_probe = v73.parse_used_frames(qmp)
            delta_probe = used_after_probe - used_before_probe
            print(f"[INFO] UsedFr across v89_sdk_probe: {used_before_probe} -> {used_after_probe} (delta={delta_probe:+d})")
            assert delta_probe == 0, f"Frame leak in v89_sdk_probe! delta={delta_probe}"
            print("[PASS] /bin/v89_sdk_probe.elf passed all SDK checks (UsedFr delta = +0)")

            used_before_ipc = v73.parse_used_frames(qmp)
            v73.run_cli_cmd(qmp, "/bin/fips_sdk_demo.elf", "Error conectando con servidor de ventanas")
            used_after_ipc = v73.parse_used_frames(qmp)
            assert used_after_ipc == used_before_ipc, (used_before_ipc, used_after_ipc)
            print(f"[PASS] Demo sin servidor de ventanas, UsedFr delta = +0 frames ({used_before_ipc} -> {used_after_ipc})")

            # Launch the desktop and verify the demo renders and closes without leaking frames.
            used_before_gui = v73.parse_used_frames(qmp)
            qmp.send_text("/bin/fips_sdk_demo.elf --auto-exit ")
            qmp.cmd("send-key", {"keys": [{"type": "qcode", "data": "shift"}, {"type": "qcode", "data": "7"}]})
            qmp.send_text("\n")
            time.sleep(0.4)
            qmp.send_text("gui\n")

            ok_render, _ = base.wait_for_serial("SDK_DEMO_RENDER_OK", timeout=20.0)
            assert ok_render, f"fips_sdk_demo did not render:\n{base.read_serial()[-1500:]}"
            ok_close, _ = base.wait_for_serial("SDK_DEMO_CLOSED_OK", timeout=15.0)
            assert ok_close, f"fips_sdk_demo did not close:\n{base.read_serial()[-1500:]}"
            print("[PASS] /bin/fips_sdk_demo.elf rendered PNG + surface and closed cleanly")

            time.sleep(0.5)
            qmp.cmd("send-key", {"keys": [{"type": "qcode", "data": "q"}]})
            ok_tty, _ = base.wait_for_serial("Sesion grafica finalizada limpiamente", timeout=20.0)
            assert ok_tty, f"Desktop did not return to TTY:\n{base.read_serial()[-1500:]}"
            time.sleep(1.0)

            used_after_gui = v73.parse_used_frames(qmp)
            delta_gui = used_after_gui - used_before_gui
            print(f"[INFO] UsedFr across gui + fips_sdk_demo: {used_before_gui} -> {used_after_gui} (delta={delta_gui:+d})")
            assert delta_gui == 0, f"Frame leak in gui + fips_sdk_demo! delta={delta_gui}"
            print("[PASS] ALL FipSOs v8.9.1 E2E CHECKS PASSED (UsedFr delta = +0 frames)")
            return 0
        finally:
            httpd.shutdown()
            httpd.server_close()
            if qmp is not None:
                try:
                    qmp.close()
                except Exception:
                    pass
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    sys.exit(main())
