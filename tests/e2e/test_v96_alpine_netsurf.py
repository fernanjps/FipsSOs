#!/usr/bin/env python3
"""
FipSOs v9.6 End-to-End Verification Suite (Unmodified Alpine Linux netsurf-framebuffer):
  1. Verifies uname -r >= (9, 6, 1)-FipSOs, /dev/input/mice, and version banners in QEMU SMP.
  2. Serves HTTPS (ECDSA P-384 + SAN IP:10.0.2.2) with HTML5/CSS + real PNG from the host.
  3. Phase 1 (TTY -> NetSurf -> TTY): runs /bin/fips_netsurf.elf mounting build/v96_netsurf_disk.img,
     verifies User-Agent NetSurf/3.11 fetched both /index.html and /logo.png over HTTPS,
     validates real pixels on /dev/fb0 via QMP screendump, sends mouse motion + F10 to exit,
     and verifies UsedFr delta = +0 frames.
  4. Phase 2 (Desktop -> NetSurf Linux -> Desktop + No-disk): launches gui, opens NetSurf (Linux)
     from unified launcher, verifies compositor handover ([ui_fb_handover] Pausing/Restored compositor),
     renders HTTPS page, restores desktop intact with UsedFr delta = +0 frames, plus clean error
     exit when no NetSurf ext2 disk is attached.
"""

from __future__ import annotations

import http.server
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
from test_v73_alpine_musl_container import send_text_ext

REPO_DIR = base.REPO_DIR
BUILD_DIR = os.path.join(REPO_DIR, "build")
ISO_PATH = os.path.join(BUILD_DIR, "fipsos-baremetal-usb.img")
NETSURF_DISK = os.path.join(BUILD_DIR, "v96_netsurf_disk.img")
LOG_PREFIX = os.environ.get("FIPSOS_V96_LOG_PREFIX", "v961_v96")
MIN_VERSION = (9, 6, 1)


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def read_log(path: str) -> str:
    if not os.path.exists(path):
        return ""
    with open(path, "r", errors="replace") as f:
        return base.strip_ansi(f.read())


def wait_log(path: str, needle: str, timeout: float = 45.0, start_pos: int = 0) -> int:
    deadline = time.time() + timeout
    while time.time() < deadline:
        txt = read_log(path)
        idx = txt.find(needle, start_pos)
        if idx != -1:
            return idx + len(needle)
        time.sleep(0.2)
    raise TimeoutError(f"Timeout waiting for '{needle}' in {path}.\nTail:\n{read_log(path)[-2200:]}")


def parse_version_tuple(text: str) -> tuple[int, int, int]:
    m = re.search(r"\b(\d+)\.(\d+)(?:\.(\d+))?-FipSOs\b", text)
    assert m is not None, f"Could not parse version in:\n{text}"
    return tuple(int(g or "0") for g in m.groups())


def query_used_frames(qmp: base.QmpClient, serial_log: str, tag: str) -> int:
    pos = len(read_log(serial_log))
    qmp.send_text("cat /proc/meminfo\n")
    time.sleep(0.4)
    qmp.send_text(f"echo {tag}\n")
    end_pos = wait_log(serial_log, tag, timeout=20.0, start_pos=pos)
    snippet = read_log(serial_log)[pos:end_pos]
    m_tot = re.search(r"MemTotal:\s+(\d+)\s+kB", snippet)
    m_free = re.search(r"MemFree:\s+(\d+)\s+kB", snippet)
    quarantine = re.search(r"QuarantinedFr:\s+(\d+)", snippet)
    assert quarantine and int(quarantine.group(1)) == 0, f"Invalid quarantine for {tag}:\n{snippet}"
    print(f"[PASS] {tag} QuarantinedFr = 0")
    assert m_tot and m_free, f"Missing MemTotal/MemFree for {tag}:\n{snippet}"
    return (int(m_tot.group(1)) - int(m_free.group(1))) // 4


def make_test_png(width: int = 160, height: int = 160) -> bytes:
    """Builds a valid 24-bit RGB PNG with vivid orange (#FF5500) + cyan (#00E5FF) blocks."""
    rows = bytearray()
    for y in range(height):
        rows.append(0)
        for x in range(width):
            if (x // 40 + y // 40) % 2 == 0:
                rows.extend(b"\xFF\x55\x00")
            else:
                rows.extend(b"\x00\xE5\xFF")

    def chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(rows), 6)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def generate_ecdsa_p384_certs(cert_dir: str) -> tuple[str, str, str]:
    ca_key = os.path.join(cert_dir, "ca.key")
    ca_crt = os.path.join(cert_dir, "ca.pem")
    srv_key = os.path.join(cert_dir, "srv.key")
    srv_csr = os.path.join(cert_dir, "srv.csr")
    srv_crt = os.path.join(cert_dir, "srv.pem")
    openssl_cnf = os.path.join(cert_dir, "openssl.cnf")
    with open(openssl_cnf, "w") as f:
        f.write(
            "[req]\ndistinguished_name=dn\n[dn]\n"
            "[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n"
            "[v3_srv]\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:10.0.2.2,DNS:10.0.2.2,DNS:localhost\n"
        )
    subprocess.run(["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", ca_key], check=True)
    subprocess.run(
        ["openssl", "req", "-x509", "-new", "-sha384", "-key", ca_key, "-days", "30",
         "-subj", "/CN=FipSOs-v96-Test-CA", "-extensions", "v3_ca", "-config", openssl_cnf, "-out", ca_crt],
        check=True,
    )
    subprocess.run(["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", srv_key], check=True)
    subprocess.run(
        ["openssl", "req", "-new", "-sha384", "-key", srv_key, "-subj", "/CN=10.0.2.2", "-config", openssl_cnf, "-out", srv_csr],
        check=True,
    )
    subprocess.run(
        ["openssl", "x509", "-req", "-in", srv_csr, "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial",
         "-days", "30", "-sha384", "-extfile", openssl_cnf, "-extensions", "v3_srv", "-out", srv_crt],
        check=True, stderr=subprocess.DEVNULL,
    )
    return ca_crt, srv_crt, srv_key


def start_http_ca_server(ca_pem_bytes: bytes) -> tuple[http.server.ThreadingHTTPServer, int]:
    class CaHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/ca.pem":
                self.send_response(200)
                self.send_header("Content-Length", str(len(ca_pem_bytes)))
                self.end_headers()
                self.wfile.write(ca_pem_bytes)
            else:
                self.send_error(404)

        def log_message(self, fmt: str, *args: object) -> None:
            pass

    port = pick_free_port()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), CaHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


def start_https_server(srv_crt: str, srv_key: str) -> tuple[http.server.ThreadingHTTPServer, int, list[tuple[str, str]]]:
    png_bytes = make_test_png()
    html_bytes = (
        "<!DOCTYPE html><html><head><title>FipSOs v9.6 HTTPS</title>"
        "<style>"
        "html,body{background:#102a43;color:#f0f4f8;margin:0;padding:24px;}"
        ".banner{background:#00e5ff;color:#0b192c;padding:20px;border:6px solid #ff5500;font-size:22px;}"
        "</style></head><body>"
        "<div class='banner'><b>FipSOs v9.6 Alpine NetSurf ECDSA-P384 HTTPS</b></div>"
        "<p>Live CSS + libpng test page rendered inside FipSOs:</p>"
        "<img src='/logo.png' width='160' height='160' alt='logo'>"
        "</body></html>"
    ).encode("utf-8")
    requests_log: list[tuple[str, str]] = []
    lock = threading.Lock()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            ua = self.headers.get("User-Agent", "")
            with lock:
                requests_log.append((self.path, ua))
            if self.path in ("/", "/index.html"):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html_bytes)))
                self.end_headers()
                self.wfile.write(html_bytes)
            elif self.path == "/logo.png":
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.send_header("Content-Length", str(len(png_bytes)))
                self.end_headers()
                self.wfile.write(png_bytes)
            else:
                self.send_error(404)

        def log_message(self, fmt: str, *args: object) -> None:
            pass

    port = pick_free_port()
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=srv_crt, keyfile=srv_key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, port, requests_log


def inspect_ppm(ppm_path: str) -> tuple[int, int, set[tuple[int, int, int]], bytes]:
    with open(ppm_path, "rb") as f:
        raw = f.read()
    assert raw.startswith(b"P6\n") or raw.startswith(b"P6 "), f"Unexpected PPM header in {ppm_path}"
    tokens: list[bytes] = []
    idx = 0
    while len(tokens) < 4:
        while idx < len(raw) and raw[idx] in b" \t\r\n":
            idx += 1
        if raw[idx] == ord("#"):
            while idx < len(raw) and raw[idx] != ord("\n"):
                idx += 1
            continue
        start = idx
        while idx < len(raw) and raw[idx] not in b" \t\r\n":
            idx += 1
        tokens.append(raw[start:idx])
    idx += 1
    w, h, maxv = int(tokens[1]), int(tokens[2]), int(tokens[3])
    assert maxv == 255 and len(raw) - idx >= w * h * 3
    pixels = raw[idx : idx + w * h * 3]
    sampled: set[tuple[int, int, int]] = set()
    for y in range(0, h, 8):
        row_off = y * w * 3
        for x in range(0, w, 8):
            off = row_off + x * 3
            sampled.add((pixels[off], pixels[off + 1], pixels[off + 2]))
    return w, h, sampled, pixels


def wait_for_netsurf_render(
    qmp: base.QmpClient, ppm_path: str, timeout: float = 20.0
) -> tuple[int, int, set[tuple[int, int, int]], bytes]:
    deadline = time.monotonic() + timeout
    while True:
        qmp.cmd("screendump", {"filename": ppm_path})
        w, h, colors, pixels = inspect_ppm(ppm_path)
        has_cyan = any(g > 180 and b > 180 and r < 80 for r, g, b in colors)
        has_orange = any(r > 180 and 40 <= g <= 130 and b < 60 for r, g, b in colors)
        has_navy = any(r < 40 and 20 <= g <= 70 and 40 <= b <= 110 for r, g, b in colors)
        if len(colors) >= 8 and has_navy and (has_cyan or has_orange):
            return w, h, colors, pixels
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Expected rendered HTML5/CSS/PNG colors on {w}x{h} fb0; sample={sorted(colors)[:15]}"
            )
        time.sleep(0.5)


def wait_for_https_requests(log_list: list[tuple[str, str]], start_len: int, timeout: float = 45.0) -> list[tuple[str, str]]:
    deadline = time.time() + timeout
    while time.time() < deadline:
        recent = log_list[start_len:]
        paths = {p for p, _ in recent}
        if "/index.html" in paths and "/logo.png" in paths:
            return recent
        time.sleep(0.2)
    raise AssertionError(f"NetSurf did not fetch both /index.html and /logo.png via HTTPS; got {log_list[start_len:]}")


def write_guest_file_lines(qmp: base.QmpClient, serial_log: str, guest_path: str, text: str, tag: str) -> None:
    lines = text.strip().splitlines()
    for i, line in enumerate(lines):
        op = ">" if i == 0 else ">>"
        lpos = len(read_log(serial_log))
        qmp.send_text(f"echo '{line}' {op} {guest_path}\n", delay=0.04)
        wait_log(serial_log, "fipsos:/#", timeout=15.0, start_pos=lpos)
    pos = len(read_log(serial_log))
    qmp.send_text(f"echo {tag}\n", delay=0.04)
    wait_log(serial_log, tag, timeout=15.0, start_pos=pos)


def launch_qemu(serial_log: str, qemu_log: str, qmp_port: int, with_disk: bool) -> subprocess.Popen:
    for p in (serial_log, qemu_log):
        if os.path.exists(p):
            os.remove(p)
    cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "max",
        "-smp", "2",
        "-m", "512M",
        "-display", "none",
        "-no-reboot",
        "-no-shutdown",
        "-boot", "d",
        "-cdrom", ISO_PATH,
        "-device", "qemu-xhci,id=xhci",
        "-device", "usb-kbd,bus=xhci.0",
        "-device", "usb-mouse,bus=xhci.0",
        "-netdev", "user,id=net0",
        "-device", "e1000e,netdev=net0",
        "-serial", f"file:{serial_log}",
        "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
    ]
    if with_disk:
        cmd.extend([
            "-drive", f"id=nvmedisk,file={NETSURF_DISK},format=raw,if=none,snapshot=on",
            "-device", "nvme,drive=nvmedisk,serial=FIPSOSNVME96",
        ])
    fh = open(qemu_log, "wb")
    return subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT)


def run_suite() -> None:
    assert os.path.exists(ISO_PATH), f"Missing USB image: {ISO_PATH}"
    assert os.path.exists(NETSURF_DISK), f"Missing NetSurf disk image: {NETSURF_DISK}"

    with tempfile.TemporaryDirectory() as tmpdir:
        ca_crt, srv_crt, srv_key = generate_ecdsa_p384_certs(tmpdir)
        with open(ca_crt, "rb") as cf:
            ca_pem_bytes = cf.read()

        ca_srv, ca_port = start_http_ca_server(ca_pem_bytes)
        httpd, port, req_log = start_https_server(srv_crt, srv_key)
        print(f"[v9.6 E2E] Host ECDSA-P384 HTTPS server listening on 127.0.0.1:{port} (guest https://10.0.2.2:{port}/index.html)")

        serial_log = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_serial.log")
        qemu_log = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_qemu.log")
        qmp_port = pick_free_port()
        proc = launch_qemu(serial_log, qemu_log, qmp_port, with_disk=True)
        try:
            qmp = base.QmpClient(qmp_port)
            wait_log(serial_log, "fipsos:/#", timeout=60.0)
            boot_txt = read_log(serial_log)
            # Check uname and the boot banner against the same release.
            pos = len(read_log(serial_log))
            qmp.send_text("uname -r\n")
            wait_log(serial_log, "-FipSOs", timeout=15.0, start_pos=pos)
            ver = parse_version_tuple(read_log(serial_log)[pos:])
            assert ver >= MIN_VERSION, f"Expected >= {MIN_VERSION}, got {ver}"
            version = ".".join(str(part) for part in ver)
            assert f"FipSOs v{version}" in boot_txt, f"Missing v{version} banner in:\n{boot_txt[:2000]}"
            pos2 = len(read_log(serial_log))
            qmp.send_text("ls /dev/input\n")
            wait_log(serial_log, "mice", timeout=15.0, start_pos=pos2)
            print(f"[PASS] uname -r = {ver[0]}.{ver[1]}.{ver[2]}-FipSOs and /dev/input/mice present")

            rootfs = "/mnt/ext2/containers/alpine_netsurf-rootfs"
            for option, checks, marker in (
                ("", "test ! -e /dev/fb0 && test ! -e /dev/input/mice", "V961_FB_HIDDEN"),
                ("--fb ", "test -r /dev/fb0 && test -r /dev/input/mice", "V961_FB_VISIBLE"),
            ):
                pos = len(read_log(serial_log))
                send_text_ext(qmp, f'docker run {option}{rootfs} /bin/sh -c "{checks} && echo {marker}"\n')
                wait_log(serial_log, f"\n{marker}\n", timeout=25.0, start_pos=pos)
                wait_log(serial_log, "fipsos:/#", timeout=15.0, start_pos=pos)
            print("[PASS] Container hides framebuffer and mouse by default and exposes them with --fb")

            cpos = len(read_log(serial_log))
            qmp.send_text(f"/bin/fips_fetch.elf http://10.0.2.2:{ca_port}/ca.pem > /tmp/v96_ca.pem\n", delay=0.04)
            wait_log(serial_log, "fipsos:/#", timeout=25.0, start_pos=cpos)
            _ = query_used_frames(qmp, serial_log, "V96_WARMUP")
            used_tty_before = query_used_frames(qmp, serial_log, "V96_TTY_BEFORE")

            # Phase 1: Real NetSurf over HTTPS in TTY mode
            url = f"https://10.0.2.2:{port}/index.html"
            req_start = len(req_log)
            p1_pos = len(read_log(serial_log))
            qmp.send_text(f"/bin/fips_netsurf.elf --ca /tmp/v96_ca.pem {url}\n")
            recent = wait_for_https_requests(req_log, req_start, timeout=50.0)
            for req_path, ua in recent:
                assert "NetSurf/3.11" in ua, f"Unexpected User-Agent for {req_path}: {ua!r}"
            print(f"[PASS] Phase 1 HTTPS requests received with real NetSurf UA: {recent}")

            ppm1 = os.path.join(BUILD_DIR, "v96_phase1_netsurf.ppm")
            w, h, colors1, _ = wait_for_netsurf_render(qmp, ppm1)
            print(f"[PASS] Phase 1 /dev/fb0 screendump verified ({w}x{h}, {len(colors1)} sampled colors)")

            # Exercise /dev/input/mice movement and exit NetSurf via F10
            qmp.cmd("input-send-event", {"events": [{"type": "rel", "data": {"axis": "x", "value": 40}}, {"type": "rel", "data": {"axis": "y", "value": -20}}]})
            time.sleep(0.2)
            qmp.send_key("f10")
            wait_log(serial_log, "fipsos:/#", timeout=25.0, start_pos=p1_pos)
            time.sleep(0.4)
            used_tty_after = query_used_frames(qmp, serial_log, "V96_TTY_AFTER")
            assert used_tty_after == used_tty_before, f"Phase 1 frame leak: {used_tty_before} -> {used_tty_after}"
            print(f"[PASS] Phase 1 clean exit -> TTY with UsedFr delta = +0 frames ({used_tty_before})")

            # Phase 2: Desktop <-> /dev/fb0 handover
            write_guest_file_lines(qmp, serial_log, "/tmp/fips_netsurf.conf", f"url={url}\nca=/tmp/v96_ca.pem\n", "V96_CONF_OK")
            used_gui_before = query_used_frames(qmp, serial_log, "V96_GUI_BEFORE")
            gpos = len(read_log(serial_log))
            qmp.send_text("gui\n")
            wait_log(serial_log, f"[desktop_ui.elf] FipSOs v{version} Split Dock", timeout=25.0, start_pos=gpos)
            time.sleep(0.6)

            ppm_desk = os.path.join(BUILD_DIR, "v96_phase2_desktop.ppm")
            qmp.cmd("screendump", {"filename": ppm_desk})
            time.sleep(0.2)
            _, _, _, desk_bytes = inspect_ppm(ppm_desk)

            # Open launcher, filter "netsurf", press Enter
            req_start2 = len(req_log)
            hpos = len(read_log(serial_log))
            qmp.send_key("meta_l")
            time.sleep(0.35)
            qmp.send_text("netsurf\n", delay=0.08)
            wait_log(serial_log, "[ui_fb_handover] Pausing compositor for /bin/fips_netsurf.elf", timeout=20.0, start_pos=hpos)
            recent2 = wait_for_https_requests(req_log, req_start2, timeout=50.0)
            assert all("NetSurf/3.11" in ua for _, ua in recent2), f"Unexpected Phase 2 UA: {recent2}"
            ppm_ns2 = os.path.join(BUILD_DIR, "v96_phase2_netsurf.ppm")
            _, _, _, ns2_bytes = wait_for_netsurf_render(qmp, ppm_ns2)
            assert ns2_bytes != desk_bytes, "Phase 2 NetSurf framebuffer did not update over desktop!"
            print("[PASS] Phase 2 Desktop paused cleanly and NetSurf rendered over /dev/fb0")

            # Send mouse move + F10 to return to desktop
            qmp.cmd("input-send-event", {"events": [{"type": "rel", "data": {"axis": "x", "value": 24}}, {"type": "rel", "data": {"axis": "y", "value": 24}}]})
            time.sleep(0.2)
            qmp.send_key("f10")
            wait_log(serial_log, "[ui_fb_handover] Restored compositor", timeout=25.0, start_pos=hpos)
            time.sleep(0.5)

            ppm_rest = os.path.join(BUILD_DIR, "v96_phase2_restored.ppm")
            qmp.cmd("screendump", {"filename": ppm_rest})
            time.sleep(0.2)
            _, _, _, rest_bytes = inspect_ppm(ppm_rest)
            assert rest_bytes != ns2_bytes, "Desktop compositor did not redraw over NetSurf framebuffer!"

            xpos = len(read_log(serial_log))
            qmp.send_combo(["meta_l", "q"])
            wait_log(serial_log, "Retornando a TTY", timeout=25.0, start_pos=xpos)
            wait_log(serial_log, "fipsos:/#", timeout=20.0, start_pos=xpos)
            used_gui_after = query_used_frames(qmp, serial_log, "V96_GUI_AFTER")
            assert used_gui_after == used_gui_before, f"Phase 2 frame leak: {used_gui_before} -> {used_gui_after}"
            print(f"[PASS] Phase 2 Desktop restored cleanly + UsedFr delta = +0 frames ({used_gui_before})")

            qmp.cmd("quit")
            proc.wait(timeout=15.0)
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5.0)

        # Phase 2b: Missing NetSurf ext2 disk error message & UsedFr delta = +0
        nodisk_serial = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_nodisk_serial.log")
        nodisk_qemu = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_nodisk_qemu.log")
        qmp_port2 = pick_free_port()
        proc2 = launch_qemu(nodisk_serial, nodisk_qemu, qmp_port2, with_disk=False)
        try:
            qmp2 = base.QmpClient(qmp_port2)
            wait_log(nodisk_serial, "fipsos:/#", timeout=60.0)
            _ = query_used_frames(qmp2, nodisk_serial, "V96_ND_WARMUP")
            nd_before = query_used_frames(qmp2, nodisk_serial, "V96_ND_BEFORE")
            npos = len(read_log(nodisk_serial))
            qmp2.send_text("/bin/fips_netsurf.elf\n")
            wait_log(nodisk_serial, "RootFS Alpine NetSurf no encontrado", timeout=20.0, start_pos=npos)
            wait_log(nodisk_serial, "fipsos:/#", timeout=20.0, start_pos=npos)
            nd_after = query_used_frames(qmp2, nodisk_serial, "V96_ND_AFTER")
            assert nd_after == nd_before, f"No-disk frame leak: {nd_before} -> {nd_after}"
            print(f"[PASS] No-disk missing rootfs guidance + UsedFr delta = +0 frames ({nd_before})")
            qmp2.cmd("quit")
            proc2.wait(timeout=15.0)
        finally:
            if proc2.poll() is None:
                proc2.terminate()
                proc2.wait(timeout=5.0)
        httpd.shutdown()
        ca_srv.shutdown()
    print(f"[SUCCESS] ALL FipSOs v{version} ALPINE NETSURF E2E CHECKS PASSED")


if __name__ == "__main__":
    run_suite()
