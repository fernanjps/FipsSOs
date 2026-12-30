#!/usr/bin/env python3
"""
FipSOs v9.0 End-to-End Verification Suite (Native Web Browser FipSBrowser + libfips_web):
  1. Verifies uname -r >= (9, 0, 1) and the release banner in QEMU SMP (PROFILE=release).
  2. Runs /bin/v90_web_probe.elf against host HTTP + HTTPS TLS 1.3 + untrusted-CA TLS 1.3 servers:
     - web_url_parse / web_url_resolve, fips_dns_resolve (IPv4 + localhost -> 127.0.0.1)
     - HTTP 302 redirect (/go -> /page2.html)
     - HTML/CSS/Layout (title, entities, <script> stripped, links, images, forms)
     - HTTPS TLS 1.3 page + PNG download + untrusted CA rejection
     - UsedFr delta == +0 frames
  3. Launches FipSOs desktop (`gui`) + /bin/fips_browser.elf --auto-test:
     - Verifies IPC window creation, about:home, HTTPS load, inline PNG decode, form submit,
       bookmark save, new tab + HTTP 302 redirect, TLS error page, clean close,
       clean return to TTY, and UsedFr delta == +0 frames.
  4. Boots without a disk and verifies session bookmarks, /tmp downloads,
     tab closure and UsedFr delta == +0 frames.
"""

import http.server
import os
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import zlib

import test_v51_layer3_suite as base
import test_v73_alpine_musl_container as v73
import test_v86_pthreads_nonblock_tls13 as v86

REPO_DIR = base.REPO_DIR
BUILD_DIR = os.path.join(REPO_DIR, "build")
SATA_IMG = os.path.join(BUILD_DIR, "v90_test_sata.img")
LOG_PREFIX = os.path.join(BUILD_DIR, os.environ.get("FIPSOS_V90_LOG_PREFIX", "v90_e2e"))
SERIAL_LOG = f"{LOG_PREFIX}_serial.log"
QEMU_LOG = f"{LOG_PREFIX}_qemu.log"
QMP_PORT = 4530
MIN_VERSION = (9, 0, 1)


def make_test_png_16x16() -> bytes:
    w, h = 16, 16
    raw = bytearray()
    for y in range(h):
        raw.append(0)
        for x in range(w):
            if 4 <= x < 12 and 4 <= y < 12:
                raw.extend((0x38, 0xBD, 0xF8, 0xFF))
            else:
                raw.extend((0xF5, 0x9E, 0x0B, 0xFF))

    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=6)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


PNG_BYTES = make_test_png_16x16()


class WebHandler(http.server.BaseHTTPRequestHandler):
    def send_html(self, code: int, html: str) -> None:
        data = html.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/":
            self.send_html(
                200,
                "<html><head><title>FipSOs Web Test</title>"
                "<style>body{background-color:#F8FAFC;} h1{color:#1E3A8A;}</style></head>"
                "<body><h1>FipSOs &amp; Web v9.0</h1>"
                "<script>var x='EVIL_SCRIPT';</script>"
                "<p><a href=\"/page2.html\">Ir a Pagina 2</a></p>"
                "<img src=\"/logo.png\" alt=\"Logo\">"
                "<form action=\"/search\" method=\"GET\">"
                "<input type=\"text\" name=\"q\" value=\"\">"
                "<button type=\"submit\">Buscar</button>"
                "</form></body></html>",
            )
        elif parsed.path == "/page2.html":
            self.send_html(200, "<html><head><title>Pagina 2</title></head><body><h1>Pagina 2 OK</h1></body></html>")
        elif parsed.path == "/go":
            self.send_response(302)
            self.send_header("Location", "/page2.html")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif parsed.path == "/search":
            qs = urllib.parse.parse_qs(parsed.query)
            qval = qs.get("q", [""])[0]
            self.send_html(200, f"<html><head><title>Busqueda: {qval}</title></head><body><h1>Resultado: {qval}</h1></body></html>")
        elif parsed.path == "/logo.png":
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(PNG_BYTES)))
            self.end_headers()
            self.wfile.write(PNG_BYTES)
        elif parsed.path == "/download.bin":
            payload = b"FIPSOS_BIN_PAYLOAD_V90"
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        else:
            self.send_html(404, "<html><head><title>404</title></head><body>Not Found</body></html>")

    def log_message(self, format, *args):
        pass


def start_https_server(cert_file: str, key_file: str) -> http.server.ThreadingHTTPServer:
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), WebHandler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def launch_qemu(serial_log=SERIAL_LOG, qemu_log=QEMU_LOG, with_disk=True) -> subprocess.Popen:
    for p in (serial_log, qemu_log):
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
        "-netdev", "user,id=net0",
        "-device", "e1000e,netdev=net0",
        "-serial", f"file:{serial_log}",
        "-qmp", f"tcp:127.0.0.1:{QMP_PORT},server,nowait",
        "-display", "none",
    ]
    if with_disk:
        cmd += ["-drive", f"id=satadisk,file={SATA_IMG},format=raw,if=none",
                "-device", "ide-hd,drive=satadisk,bus=ide.0"]
    with open(qemu_log, "wb") as log_fh:
        proc = subprocess.Popen(cmd, stdout=log_fh, stderr=subprocess.STDOUT)
    time.sleep(1.5)
    return proc


def stop_qemu(proc, qmp):
    try:
        if qmp is not None:
            qmp.close()
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def check_diskless(http_port):
    serial_log = f"{LOG_PREFIX}_diskless_serial.log"
    base.SERIAL_LOG = serial_log
    v73.SERIAL_LOG = serial_log
    proc = launch_qemu(serial_log, f"{LOG_PREFIX}_diskless_qemu.log", with_disk=False)
    qmp = None
    try:
        qmp = base.QmpClient(QMP_PORT)
        booted, _ = base.wait_for_serial("fipsos:/#", timeout=55.0)
        assert booted, base.read_serial()[-1500:]
        used_before = v73.parse_used_frames(qmp)
        qmp.send_text(f"/bin/fips_browser.elf --auto-test --url http://10.0.2.2:{http_port}/download.bin ")
        qmp.cmd("send-key", {"keys": [{"type": "qcode", "data": "shift"}, {"type": "qcode", "data": "7"}]})
        qmp.send_text("\n")
        time.sleep(0.4)
        qmp.send_text("gui\n")
        for marker in ("download=/tmp/download.bin", "storage=session", "BROWSER_CLOSED_OK"):
            seen, _ = base.wait_for_serial(marker, timeout=30.0)
            assert seen, f"Diskless browser missing {marker}:\n{base.read_serial()[-2000:]}"
        time.sleep(0.5)
        offset = len(base.read_serial())
        qmp.cmd("send-key", {"keys": [{"type": "qcode", "data": "q"}]})
        returned, _ = base.wait_for_serial("fipsos:/#", timeout=20.0, offset=offset)
        assert returned, base.read_serial()[-1500:]
        v73.run_cli_cmd(qmp, "cat /tmp/download.bin", "FIPSOS_BIN_PAYLOAD_V90")
        v73.run_cli_cmd(qmp, "rm /tmp/download.bin")
        used_after = v73.parse_used_frames(qmp)
        assert used_after == used_before, f"Diskless browser UsedFr leak: {used_before} -> {used_after}"
        print(f"[PASS] Diskless browser download and session bookmark, UsedFr delta = +0 frames ({used_before} -> {used_after})")
    finally:
        stop_qemu(proc, qmp)


def main() -> int:
    print("=== FipSOs v9.0 E2E Suite: FipSBrowser + libfips_web + DNS + HTTP 3xx ===")
    v73.DISK_PATH = SATA_IMG
    v73.SERIAL_LOG = SERIAL_LOG
    v73.QMP_PORT = QMP_PORT
    base.SERIAL_LOG = SERIAL_LOG

    with tempfile.TemporaryDirectory() as tmp:
        d_good = os.path.join(tmp, "good")
        d_bad = os.path.join(tmp, "bad")
        os.makedirs(d_good)
        os.makedirs(d_bad)
        ca_cert, srv_cert, srv_key, _, _, _ = v86.generate_test_certs(d_good)
        _, bad_cert, bad_key, _, _, _ = v86.generate_test_certs(d_bad)
        with open(ca_cert, "rb") as f:
            v86.create_fat32_sata_with_ca(SATA_IMG, f.read())

        https_srv = start_https_server(srv_cert, srv_key)
        bad_srv = start_https_server(bad_cert, bad_key)
        http_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), WebHandler)
        threading.Thread(target=http_srv.serve_forever, daemon=True).start()

        https_port = https_srv.server_address[1]
        bad_port = bad_srv.server_address[1]
        http_port = http_srv.server_address[1]
        print(f"[PASS] Host servers ready: https={https_port}, http={http_port}, bad_tls={bad_port}")

        proc = launch_qemu()
        qmp = None
        try:
            qmp = base.QmpClient(QMP_PORT)
            ok, _ = base.wait_for_serial("fipsos:/#", timeout=55.0)
            assert ok, f"Boot failed:\n{base.read_serial()[-1500:]}"

            boot_log = base.strip_ansi(base.read_serial())
            assert v86.parse_banner_version(boot_log) >= MIN_VERSION, "Banner < 9.0.1"
            uname_out = v73.run_cli_cmd(qmp, "uname -r", "-FipSOs")
            ver = v86.parse_version_tuple(uname_out)
            assert ver >= MIN_VERSION, f"Expected >= {MIN_VERSION}, got {ver}"
            print(f"[PASS] uname -r = {ver[0]}.{ver[1]}.{ver[2]}-FipSOs")

            # 1. Run /bin/v90_web_probe.elf + UsedFr delta == +0
            used_before = v73.parse_used_frames(qmp)
            probe_out = v73.run_cli_cmd(
                qmp,
                f"/bin/v90_web_probe.elf --port {https_port} --http-port {http_port} --bad-port {bad_port} --ca /mnt/fat0/ca.pem",
                "V90_WEB_PROBE_ALL_PASS",
                timeout=45.0,
            )
            for m in ("V90_URL_DNS_OK", "V90_REDIRECT_OK", "V90_HTML_CSS_LAYOUT_OK", "V90_HTTPS_TLS_OK", "V90_WEB_PROBE_ALL_PASS"):
                assert m in probe_out, f"Missing {m} in:\n{probe_out}"
            used_after = v73.parse_used_frames(qmp)
            assert used_after == used_before, f"Probe UsedFr leak: {used_before} -> {used_after}"
            print(f"[PASS] /bin/v90_web_probe.elf passed (UsedFr delta = +0 frames)")

            # 2. Launch gui + /bin/fips_browser.elf --auto-test
            used_gui0 = v73.parse_used_frames(qmp)
            qmp.send_text(
                f"/bin/fips_browser.elf --auto-test --url https://10.0.2.2:{https_port}/ "
                f"--redir-url http://10.0.2.2:{http_port}/go "
                f"--bad-tls-url https://10.0.2.2:{bad_port}/ --ca /mnt/fat0/ca.pem "
            )
            qmp.cmd("send-key", {"keys": [{"type": "qcode", "data": "shift"}, {"type": "qcode", "data": "7"}]})
            qmp.send_text("\n")
            time.sleep(0.4)
            qmp.send_text("gui\n")

            for marker in (
                "[fips_browser] load=about:home",
                "[fips_browser] img_ok=16x16",
                "[fips_browser] form_submit=",
                "[fips_browser] bookmark=",
                "[fips_browser] redirect=",
                "[fips_browser] tab=close:1",
                "[fips_browser] tls_error=",
                "[fips_browser] BROWSER_AUTOTEST_PASS",
                "[fips_browser] BROWSER_CLOSED_OK",
            ):
                ok_m, _ = base.wait_for_serial(marker, timeout=30.0)
                assert ok_m, f"Missing {marker} in:\n{base.read_serial()[-2000:]}"
            print("[PASS] /bin/fips_browser.elf --auto-test verified HTTPS, PNG, form, bookmark, redirect, TLS error, and close")

            time.sleep(0.5)
            qmp.cmd("send-key", {"keys": [{"type": "qcode", "data": "q"}]})
            ok_tty, _ = base.wait_for_serial("Sesion grafica finalizada limpiamente", timeout=20.0)
            assert ok_tty, f"Desktop did not return to TTY:\n{base.read_serial()[-1500:]}"
            time.sleep(1.0)

            used_gui1 = v73.parse_used_frames(qmp)
            assert used_gui1 == used_gui0, f"GUI UsedFr leak: {used_gui0} -> {used_gui1}"
            stop_qemu(proc, qmp)
            qmp = None
            check_diskless(http_port)
            print("[PASS] ALL FipSOs v9.0.1 E2E CHECKS PASSED (UsedFr delta = +0 frames)")
            return 0
        finally:
            for srv in (https_srv, bad_srv, http_srv):
                srv.shutdown()
                srv.server_close()
            stop_qemu(proc, qmp)


if __name__ == "__main__":
    sys.exit(main())
