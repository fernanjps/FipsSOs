#!/usr/bin/env python3
"""
FipSOs v7.8.0+ End-to-End Verification Suite: Hybrid Node Hardened TCP Server & OPNsense-Style Web Panel.

Verifies over real QEMU SLIRP host->guest port forwarding (hostfwd=tcp:127.0.0.1:<free_port>-:8080):
  1. `GET /` returns `200 OK` with the complete self-contained HTML/CSS/JS panel (> 3 KiB, multi-segment TCP
     verified without truncation, zero external CDNs) and `GET /favicon.ico` responds cleanly.
  2. Security: `GET /api/status` and `POST /api/exec` without token (or invalid token) return `401 Unauthorized`,
     and `GET /api/exec` returns `405 Method Not Allowed`.
  3. Authenticated API: `GET /api/status`, `GET /api/caps`, and `GET /api/apps` return valid JSON reflecting
     release >= 7.8.0, live `UsedFr`, `/sys/fipsos/caps`, and `/etc/fipsos/apps.conf` profiles.
  4. `POST /api/exec` executes real system diagnostics (`uname -a` and `cat /sys/fipsos/hwmon`) safely.
  5. Concurrent burst: 4 simultaneous parallel Python threads complete cleanly without deadlocks, and
     stopping the service with idle and partial-request sockets via `webpanel stop` preserves `UsedFr delta = +0 frames`.
"""

import concurrent.futures
import http.client
import http.server
import json
import os
import re
import socket
import struct
import subprocess
import threading
import time

import test_v51_layer3_suite as base

REPO_DIR = base.REPO_DIR
ISO_PATH = base.ISO_PATH
DISK_PATH = os.path.join(REPO_DIR, "build", "v78_test_sata.img")
SERIAL_LOG = os.path.join(REPO_DIR, "build", "v782_web_legacy_serial.log")
QMP_PORT = 4520
MINIMUM_VERSION = (7, 8, 0)


def _version_at_least(text: str, pattern: str, minimum: tuple[int, int, int]) -> bool:
    match = re.search(pattern, text)
    if match is None:
        return False
    major, minor, patch = (int(value or "0") for value in match.groups())
    return (major, minor, patch) >= minimum


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def create_blank_disk(path: str, size_mib: int = 32) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.truncate(size_mib * 1024 * 1024)


def read_serial() -> str:
    if not os.path.exists(SERIAL_LOG):
        return ""
    with open(SERIAL_LOG, "r", errors="replace") as f:
        return base.strip_ansi(f.read())


def wait_serial(needle: str, timeout: float = 40.0, start_pos: int = 0) -> int:
    deadline = time.time() + timeout
    while time.time() < deadline:
        txt = read_serial()
        idx = txt.find(needle, start_pos)
        if idx != -1:
            return idx + len(needle)
        time.sleep(0.25)
    tail = read_serial()[-1200:]
    raise TimeoutError(f"Timeout waiting for '{needle}' in serial log.\nTail:\n{tail}")


def query_used_frames(qmp: base.QmpClient, tag: str) -> int:
    pos = len(read_serial())
    qmp.send_text("cat /proc/meminfo\n")
    time.sleep(0.8)
    qmp.send_text(f"echo {tag}\n")
    end_pos = wait_serial(tag, timeout=20.0, start_pos=pos)
    snippet = read_serial()[pos:end_pos]
    m_tot = re.search(r"MemTotal:\s+(\d+)\s+kB", snippet)
    m_free = re.search(r"MemFree:\s+(\d+)\s+kB", snippet)
    assert m_tot and m_free, f"MemTotal/MemFree not found for {tag} in:\n{snippet}"
    return (int(m_tot.group(1)) - int(m_free.group(1))) // 4


def http_req(
    port: int,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 15.0,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        hdrs = dict(headers or {})
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_hdrs, data
    finally:
        conn.close()


def wire_response(sock: socket.socket) -> tuple[int, bytes]:
    with http.client.HTTPResponse(sock) as response:
        response.begin()
        return response.status, response.read()


def check_split_post(port: int, token: str) -> None:
    command = 'unknown"\\\\\x01\n\r\t final'
    body = json.dumps({"cmd": command}).encode("ascii")
    head = (
        "POST /api/exec HTTP/1.1\r\nhost: localhost\r\n"
        f"authorization: bEaReR {token}\r\ncontent-type: application/json\r\n"
        f"content-length: {len(body)}\r\n\r\n"
    ).encode("ascii")
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.sendall(head)
        sock.settimeout(0.3)
        try:
            early = sock.recv(1, socket.MSG_PEEK)
        except TimeoutError:
            pass
        else:
            raise AssertionError(f"POST completed before its body arrived: {early!r}")
        sock.settimeout(10)
        sock.sendall(body)
        sock.shutdown(socket.SHUT_WR)
        status, payload = wire_response(sock)
    assert status == 200, (status, payload)
    result = json.loads(payload)
    assert result["cmd"] == command and not result["ok"], result
    assert 'unknown"\\\\\x01' in result["output"], result

    for length, expected in [("4097", 413), ("9" * 48, 413), ("+12", 400), ("no", 400)]:
        with socket.create_connection(("127.0.0.1", port), timeout=8) as sock:
            sock.sendall(
                f"POST /api/exec HTTP/1.1\r\nhost: localhost\r\nx-fipsos-token: {token}\r\n"
                f"content-length: {length}\r\n\r\n".encode("ascii")
            )
            status, _ = wire_response(sock)
            assert status == expected, (length, status, expected)
    print("[v7.9.1] Framing PASS: split POST, lowercase headers, half-close, JSON controls, 400/413.")


def check_idle_and_reset(port: int) -> None:
    sockets = []
    try:
        for _ in range(16):
            sockets.append(socket.create_connection(("127.0.0.1", port), timeout=8))
        for sock in sockets:
            assert sock.recv(1) == b"", "Idle preconnect did not close cleanly"
        with socket.create_connection(("127.0.0.1", port), timeout=8) as sock:
            sock.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n")
            linger = "HH" if os.name == "nt" else "ii"
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack(linger, 1, 0))
        assert http_req(port, "GET", "/")[0] == 200
    finally:
        for sock in sockets:
            sock.close()
    print("[v7.9.1] Lifecycle PASS: 16 idle browser preconnects expired and service recovered after RST.")


def check_tcp_coexistence(qmp: base.QmpClient, inbound_port: int, shell_port: int) -> None:
    entered = threading.Event()
    release = threading.Event()
    payload = b"FIPSOS_V781_OUTBOUND_TCP_OK\n"

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            entered.set()
            if release.wait(12):
                header = f"HTTP/1.0 200 OK\r\nContent-Length: {len(payload)}\r\n\r\n"
                self.wfile.write(header.encode("ascii") + payload)

        def log_message(self, *args: object) -> None:
            pass

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            pos = len(read_serial())
            qmp.send_text(f"pkg fetch http://10.0.2.2:{server.server_port}/v781.txt\n")
            assert entered.wait(12), "The outbound guest HTTP client did not connect"
            with socket.create_connection(("127.0.0.1", shell_port), timeout=8) as remote:
                banner = bytearray()
                while b"Remote Shell" not in banner:
                    chunk = remote.recv(1024)
                    assert chunk, "Remote shell closed before its banner"
                    banner.extend(chunk)
                assert http_req(inbound_port, "GET", "/favicon.ico")[0] == 200
            release.set()
            wait_serial(f"({len(payload)} B).", timeout=15, start_pos=pos)
            pos = len(read_serial())
            qmp.send_text("cat /disk/bin/v781.txt\n")
            wait_serial(payload.decode().strip(), timeout=15, start_pos=pos)
        finally:
            release.set()
            server.shutdown()
            thread.join(timeout=5)
    print("[v7.9.1] TCP coexistence PASS: outbound pkg, remote shell and inbound panel.")


def run_panel(legacy_usb: bool) -> None:
    global SERIAL_LOG
    usb_case = "legacy" if legacy_usb else "xhci"
    SERIAL_LOG = os.path.join(REPO_DIR, "build", f"v782_web_{usb_case}_serial.log")
    usb_devices = ["-device", "pci-ohci", "-device", "usb-ehci"] if legacy_usb else ["-device", "qemu-xhci"]
    assert os.path.exists(ISO_PATH), f"Missing ISO: {ISO_PATH}"
    create_blank_disk(DISK_PATH, 32)
    if os.path.exists(SERIAL_LOG):
        os.remove(SERIAL_LOG)

    host_port = pick_free_port()
    shell_port = pick_free_port()
    while shell_port == host_port:
        shell_port = pick_free_port()
    qemu_cmd = [
        "qemu-system-x86_64",
        "-M", "q35,usb=off",
        *usb_devices,
        "-cpu", "max",
        "-smp", "2",
        "-m", "512M",
        "-cdrom", ISO_PATH,
        "-boot", "d",
        "-drive", f"id=satadisk,file={DISK_PATH},if=none,format=raw",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{host_port}-:8080,hostfwd=tcp:127.0.0.1:{shell_port}-:2222",
        "-device", "e1000e,netdev=net0",
        "-serial", f"file:{SERIAL_LOG}",
        "-qmp", f"tcp:127.0.0.1:{QMP_PORT},server,nowait",
        "-display", "none",
        "-no-reboot",
    ]
    print(f"[v7.9.1] Launching QEMU USB={usb_case} (hostfwd 127.0.0.1:{host_port} -> guest :8080)...")
    with open(os.path.join(REPO_DIR, "build", f"v782_web_{usb_case}_qemu.log"), "w") as qemu_log:
        proc = subprocess.Popen(qemu_cmd, stdout=qemu_log, stderr=subprocess.STDOUT)

    try:
        qmp = base.QmpClient(QMP_PORT, timeout=25.0)
        wait_serial("Framekernel", timeout=45.0)
        wait_serial("fipsos:/#", timeout=30.0)
        boot_log = read_serial()
        assert _version_at_least(
            boot_log,
            r"FipSOs v(\d+)\.(\d+)(?:\.(\d+))? Framekernel",
            MINIMUM_VERSION,
        ), f"Missing FipSOs v7.8.0+ Framekernel banner:\n{boot_log[-2500:]}"
        print("[v7.9.1] Boot OK at or above the suite minimum.")

        # Check uname -a
        pos = len(read_serial())
        qmp.send_text("uname -a\n")
        uname_end = wait_serial("-FipSOs", timeout=15.0, start_pos=pos)
        uname_out = read_serial()[pos:uname_end]
        uname_pattern = r"\b(\d+)\.(\d+)(?:\.(\d+))?-FipSOs\b"
        assert _version_at_least(uname_out, uname_pattern, MINIMUM_VERSION), (
            f"Unexpected uname release:\n{uname_out}"
        )
        print(f"[v7.9.1] uname -a verified: {uname_out.strip()}")

        # Warm up meminfo once, then measure baseline UsedFr
        _ = query_used_frames(qmp, "V78_WARMUP")
        used_before = query_used_frames(qmp, "V78_BEFORE")
        print(f"[v7.9.1] Baseline UsedFr (before webpanel): {used_before}")

        # Start webpanel
        pos = len(read_serial())
        qmp.send_text("webpanel start\n")
        panel_end = wait_serial(" ACTIVO", timeout=15.0, start_pos=pos)
        panel_log = read_serial()[pos:panel_end]
        panel_pattern = r"Panel Web Hibrido FipSOs v(\d+)\.(\d+)(?:\.(\d+))? ACTIVO"
        assert _version_at_least(panel_log, panel_pattern, MINIMUM_VERSION), (
            f"Unexpected web panel version:\n{panel_log}"
        )
        token_end = wait_serial("Token activo: ", timeout=15, start_pos=pos)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            token_line, newline, _ = read_serial()[token_end:].partition("\n")
            if newline:
                break
            time.sleep(0.05)
        token = token_line.strip()
        assert re.fullmatch(r"[a-f0-9]{48}", token), "Fresh guest did not generate a token"

        headers = {"x-fipsos-token": token}
        status, _, data = http_req(host_port, "GET", "/api/status", headers=headers)
        assert status == 200
        drivers = json.loads(data)["drivers"]
        expected = {"xhci": not legacy_usb, "ohci": legacy_usb, "ehci": legacy_usb}
        assert {key: drivers.get(key) for key in expected} == expected, drivers
        status, _, data = http_req(
            host_port, "POST", "/api/exec", headers=headers,
            body=b'{"cmd":"cat /sys/fipsos/hwmon"}',
        )
        assert status == 200
        usb_line = next(line for line in json.loads(data)["output"].splitlines() if "[USB]" in line)
        for controller, detected in expected.items():
            assert (controller.lower() in usb_line.lower()) == detected, usb_line
        print(f"[v7.9.1] USB {usb_case} PASS: {expected}, hwmon matches.")

        if not legacy_usb:
            pos = len(read_serial())
            qmp.send_text("webpanel stop\n")
            wait_serial("Panel Web detenido limpiamente", start_pos=pos)
            used_after = query_used_frames(qmp, "V782_XHCI_AFTER")
            delta = used_after - used_before
            print(f"[v7.9.1] xHCI UsedFr before={used_before}, after={used_after}, delta={delta:+d} frames")
            assert delta == 0
            return

        # 1. GET / (multi-segment HTML > 3 KiB, 100% offline) & GET /favicon.ico
        st, hdrs, html_bytes = http_req(host_port, "GET", "/")
        assert st == 200, f"GET / status={st}"
        clen = int(hdrs.get("content-length", "0"))
        assert clen == len(html_bytes), f"Content-Length mismatch: hdr={clen} actual={len(html_bytes)}"
        assert len(html_bytes) > 3072, f"HTML too small ({len(html_bytes)} B), expected > 3 KiB"
        html_text = html_bytes.decode("utf-8")
        html_banner_pattern = r"FipSOs v(\d+)\.(\d+)(?:\.(\d+))? Hybrid Node"
        assert _version_at_least(html_text, html_banner_pattern, MINIMUM_VERSION), (
            "Missing minimum-version banner in HTML"
        )
        assert "</html>" in html_text, "HTML truncated before </html>"
        assert "http://" not in html_text and "https://" not in html_text, "External CDN URL found in offline HTML!"
        print(f"[v7.9.1] Test 1a PASS: GET / -> 200 OK ({len(html_bytes)} B multi-segment HTML, 100% offline)")

        st, hdrs, fav_bytes = http_req(host_port, "GET", "/favicon.ico")
        assert st in (200, 204), f"GET /favicon.ico status={st}"
        if st == 200:
            assert b"<svg" in fav_bytes, "Unexpected favicon payload"
        print(f"[v7.9.1] Test 1b PASS: GET /favicon.ico -> {st} ({len(fav_bytes)} B)")

        # 2. Security: 401 without token or with wrong token, 405 on GET /api/exec
        st, _, _ = http_req(host_port, "GET", "/api/status")
        assert st == 401, f"Expected 401 on unauth GET /api/status, got {st}"
        st, _, _ = http_req(host_port, "POST", "/api/exec", body=b'{"cmd":"uname -a"}')
        assert st == 401, f"Expected 401 on unauth POST /api/exec, got {st}"
        st, _, _ = http_req(host_port, "GET", "/api/status", headers={"X-FipSOs-Token": "wrong-token"})
        assert st == 401, f"Expected 401 on wrong token, got {st}"
        st, _, _ = http_req(host_port, "GET", "/api/exec", headers={"X-FipSOs-Token": token})
        assert st == 405, f"Expected 405 on GET /api/exec, got {st}"
        for path in ("/api/status?view=full", "//api//status/", "/api", "/api/unknown/"):
            assert http_req(host_port, "GET", path)[0] == 401, path
        assert http_req(host_port, "GET", "/api/status", {"x-fipsos-token": ""})[0] == 401
        assert http_req(host_port, "GET", "//api//status/?view=full", {"x-fipsos-token": token})[0] == 200
        print("[v7.9.1] Test 2 PASS: Auth & method enforcement (401 / 405) verified.")

        # 3. Authenticated REST API (/api/status, /api/caps, /api/apps)
        auth_bearer = {"Authorization": f"Bearer {token}"}
        auth_hdr = {"X-FipSOs-Token": token}

        st, _, data = http_req(host_port, "GET", "/api/status", headers=auth_bearer)
        assert st == 200, f"GET /api/status status={st}"
        status_json = json.loads(data.decode("utf-8"))
        status_version = status_json.get("version")
        api_release_pattern = r"^(\d+)\.(\d+)(?:\.(\d+))?-FipSOs$"
        assert isinstance(status_version, str) and _version_at_least(
            status_version, api_release_pattern, MINIMUM_VERSION
        ), f"Unexpected version: {status_json}"
        assert status_json["memory"]["used_frames"] > 0, f"Invalid memory: {status_json}"
        assert status_json["drivers"]["e1000e"] is True, f"e1000e not up: {status_json}"
        print(f"[v7.9.1] Test 3a PASS: GET /api/status -> version={status_json['version']}, UsedFr={status_json['memory']['used_frames']}, mode={status_json['mode']}")

        st, _, data = http_req(host_port, "GET", "/api/caps", headers=auth_hdr)
        assert st == 200, f"GET /api/caps status={st}"
        caps_json = json.loads(data.decode("utf-8"))
        assert isinstance(caps_json.get("entries"), list) and len(caps_json["entries"]) >= 1
        assert all("pid" in e and "caps_hex" in e and "caps" in e for e in caps_json["entries"])
        print(f"[v7.9.1] Test 3b PASS: GET /api/caps -> {len(caps_json['entries'])} live process entries")

        st, _, data = http_req(host_port, "GET", "/api/apps", headers=auth_hdr)
        assert st == 200, f"GET /api/apps status={st}"
        apps_json = json.loads(data.decode("utf-8"))
        apps_by_exec = {a["exec"]: a for a in apps_json.get("apps", [])}
        assert "/bin/fips_calc.elf" in apps_by_exec and apps_by_exec["/bin/fips_calc.elf"]["caps"] == "gui"
        assert "/bin/fips_editor.elf" in apps_by_exec and "fs_rw" in apps_by_exec["/bin/fips_editor.elf"]["caps"]
        print(f"[v7.9.1] Test 3c PASS: GET /api/apps -> {len(apps_by_exec)} apps from apps.conf")

        # 4. POST /api/exec
        st, _, data = http_req(
            host_port,
            "POST",
            "/api/exec",
            headers={**auth_hdr, "Content-Type": "application/json"},
            body=b'{"cmd":"uname -a"}',
        )
        assert st == 200, f"POST /api/exec uname status={st}"
        exec1 = json.loads(data.decode("utf-8"))
        assert exec1["ok"] is True and isinstance(exec1.get("output"), str) and _version_at_least(
            exec1["output"], uname_pattern, MINIMUM_VERSION
        ), f"Unexpected exec1: {exec1}"

        st, _, data = http_req(
            host_port,
            "POST",
            "/api/exec",
            headers={**auth_bearer, "Content-Type": "application/json"},
            body=b'{"cmd":"cat /sys/fipsos/hwmon"}',
        )
        assert st == 200, f"POST /api/exec hwmon status={st}"
        exec2 = json.loads(data.decode("utf-8"))
        hwmon_banner_pattern = r"\[HWMON\]\s*FipSOs v(\d+)\.(\d+)(?:\.(\d+))?"
        assert exec2["ok"] is True and isinstance(exec2.get("output"), str) and _version_at_least(
            exec2["output"], hwmon_banner_pattern, MINIMUM_VERSION
        ), f"Unexpected exec2: {exec2}"
        print("[v7.9.1] Test 4 PASS: POST /api/exec verified (`uname -a` & `cat /sys/fipsos/hwmon`).")

        check_split_post(host_port, token)
        check_idle_and_reset(host_port)

        # 5. Concurrent burst: 4 simultaneous parallel Python threads
        def worker(idx: int) -> tuple[int, int, int]:
            if idx == 0:
                s, _, b = http_req(host_port, "GET", "/")
                assert b"</html>" in b
                return idx, s, len(b)
            if idx == 1:
                s, _, b = http_req(host_port, "GET", "/favicon.ico")
                return idx, s, len(b)
            if idx == 2:
                s, _, b = http_req(host_port, "GET", "/api/status", headers=auth_bearer)
                version = json.loads(b.decode("utf-8")).get("version")
                assert isinstance(version, str) and _version_at_least(
                    version, api_release_pattern, MINIMUM_VERSION
                )
                return idx, s, len(b)
            s, _, b = http_req(host_port, "GET", "/api/caps", headers=auth_hdr)
            assert len(json.loads(b.decode("utf-8"))["entries"]) >= 1
            return idx, s, len(b)

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            futs = [pool.submit(worker, i) for i in range(4)]
            results = [f.result(timeout=20.0) for f in futs]
        assert all(r[1] == 200 for r in results), f"Concurrent burst failure: {results}"
        print(f"[v7.9.1] Test 5a PASS: 4 parallel browser-style requests succeeded: {results}")

        # Check webpanel status & stop -> verify UsedFr delta == 0
        pos = len(read_serial())
        qmp.send_text("webpanel status\n")
        wait_serial("Estado: ACTIVO", timeout=15.0, start_pos=pos)

        with socket.create_connection(("127.0.0.1", host_port), timeout=4) as idle:
            with socket.create_connection(("127.0.0.1", host_port), timeout=4) as partial:
                partial.sendall(b"POST /api/exec HTTP/1.1\r\nHost: localhost\r\n")
                pos = len(read_serial())
                qmp.send_text("webpanel stop\n")
                wait_serial("Panel Web detenido limpiamente", timeout=15.0, start_pos=pos)
                assert idle.recv(1) == partial.recv(1) == b""
        time.sleep(0.5)

        used_after = query_used_frames(qmp, "V78_AFTER")
        delta = used_after - used_before
        print(f"[v7.9.1] Test 5b: UsedFr before={used_before}, after={used_after}, delta={delta:+d} frames")
        assert delta == 0, f"Memory leak detected! UsedFr delta = {delta:+d} frames"

        # Exercise outgoing Ring 3 networking after the panel's frame audit, which
        # measures the web service lifecycle independently of process startup.
        pos = len(read_serial())
        qmp.send_text("webpanel start\n")
        panel_end = wait_serial(" ACTIVO", start_pos=pos)
        panel_log = read_serial()[pos:panel_end]
        assert _version_at_least(panel_log, panel_pattern, MINIMUM_VERSION), (
            f"Unexpected web panel version:\n{panel_log}"
        )
        check_tcp_coexistence(qmp, host_port, shell_port)
        rotated = "test-v781-rotation"
        pos = len(read_serial())
        qmp.send_text(f"webpanel token {rotated}\n")
        wait_serial("Token rotado correctamente", start_pos=pos)
        assert http_req(host_port, "GET", "/api/status", auth_hdr)[0] == 401
        new_auth = {"x-fipsos-token": rotated}
        assert http_req(host_port, "GET", "/api/status", new_auth)[0] == 200
        for invalid in ('"bad token"', 'a' * 128):
            pos = len(read_serial())
            qmp.send_text(f"webpanel token {invalid}\n")
            wait_serial("Token invalido", start_pos=pos)
            assert http_req(host_port, "GET", "/api/status", new_auth)[0] == 200
        print("[v7.9.1] Token PASS: rotation, rejection of old token, spaces and oversized input.")
        pos = len(read_serial())
        qmp.send_text("webpanel stop\n")
        wait_serial("Panel Web detenido limpiamente", start_pos=pos)

    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    run_panel(legacy_usb=True)
    run_panel(legacy_usb=False)
    print("\n=== ALL FipSOs v7.9.1 HYBRID NODE WEB PANEL E2E TESTS PASSED (UsedFr delta = +0 frames) ===")
