#!/usr/bin/env python3
"""
FipSOs v7.8 End-to-End Verification Suite: Hybrid Node Hardened TCP Server & OPNsense-Style Web Panel.

Verifies over real QEMU SLIRP host->guest port forwarding (hostfwd=tcp:127.0.0.1:<free_port>-:8080):
  1. `GET /` returns `200 OK` with the complete self-contained HTML/CSS/JS panel (> 3 KiB, multi-segment TCP
     verified without truncation, zero external CDNs) and `GET /favicon.ico` responds cleanly.
  2. Security: `GET /api/status` and `POST /api/exec` without token (or invalid token) return `401 Unauthorized`,
     and `GET /api/exec` returns `405 Method Not Allowed`.
  3. Authenticated API: `GET /api/status`, `GET /api/caps`, and `GET /api/apps` return valid JSON reflecting
     `7.8.0-FipSOs`, live `UsedFr`, `/sys/fipsos/caps`, and `/etc/fipsos/apps.conf` profiles.
  4. `POST /api/exec` executes real system diagnostics (`uname -a` and `cat /sys/fipsos/hwmon`) safely.
  5. Concurrent burst: 4 simultaneous parallel Python threads complete cleanly without deadlocks, and
     stopping the service via `webpanel stop` preserves `UsedFr delta = +0 frames`.
"""

import concurrent.futures
import http.client
import json
import os
import re
import socket
import subprocess
import sys
import time

import test_v51_layer3_suite as base

REPO_DIR = base.REPO_DIR
ISO_PATH = base.ISO_PATH
DISK_PATH = os.path.join(REPO_DIR, "build", "v78_test_sata.img")
SERIAL_LOG = os.path.join(REPO_DIR, "build", "v78_qemu.log")
QMP_PORT = 4520
DEFAULT_TOKEN = "fipsos-v78-node-token"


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


def main() -> None:
    assert os.path.exists(ISO_PATH), f"Missing ISO: {ISO_PATH}"
    create_blank_disk(DISK_PATH, 32)
    if os.path.exists(SERIAL_LOG):
        os.remove(SERIAL_LOG)

    host_port = pick_free_port()
    qemu_cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "max",
        "-smp", "2",
        "-m", "512M",
        "-cdrom", ISO_PATH,
        "-boot", "d",
        "-drive", f"id=satadisk,file={DISK_PATH},if=none,format=raw",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{host_port}-:8080",
        "-device", "e1000e,netdev=net0",
        "-serial", f"file:{SERIAL_LOG}",
        "-qmp", f"tcp:127.0.0.1:{QMP_PORT},server,nowait",
        "-display", "none",
        "-no-reboot",
    ]
    print(f"[v7.8] Launching QEMU (hostfwd 127.0.0.1:{host_port} -> guest :8080)...")
    proc = subprocess.Popen(qemu_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    try:
        qmp = base.QmpClient(QMP_PORT, timeout=25.0)
        wait_serial("FipSOs v7.8 Framekernel", timeout=45.0)
        wait_serial("fipsos:/#", timeout=30.0)
        print("[v7.8] Boot OK -> FipSOs v7.8 shell ready.")

        # Check uname -a
        pos = len(read_serial())
        qmp.send_text("uname -a\n")
        wait_serial("7.8.0-FipSOs", timeout=15.0, start_pos=pos)
        print("[v7.8] uname -a verified: 7.8.0-FipSOs")

        # Warm up meminfo once, then measure baseline UsedFr
        _ = query_used_frames(qmp, "V78_WARMUP")
        used_before = query_used_frames(qmp, "V78_BEFORE")
        print(f"[v7.8] Baseline UsedFr (before webpanel): {used_before}")

        # Start webpanel
        pos = len(read_serial())
        qmp.send_text("webpanel start\n")
        wait_serial("Panel Web Hibrido FipSOs v7.8 ACTIVO", timeout=15.0, start_pos=pos)
        time.sleep(0.5)

        # 1. GET / (multi-segment HTML > 3 KiB, 100% offline) & GET /favicon.ico
        st, hdrs, html_bytes = http_req(host_port, "GET", "/")
        assert st == 200, f"GET / status={st}"
        clen = int(hdrs.get("content-length", "0"))
        assert clen == len(html_bytes), f"Content-Length mismatch: hdr={clen} actual={len(html_bytes)}"
        assert len(html_bytes) > 3072, f"HTML too small ({len(html_bytes)} B), expected > 3 KiB"
        html_text = html_bytes.decode("utf-8")
        assert "FipSOs v7.8 Hybrid Node" in html_text, "Missing banner in HTML"
        assert "</html>" in html_text, "HTML truncated before </html>"
        assert "http://" not in html_text and "https://" not in html_text, "External CDN URL found in offline HTML!"
        print(f"[v7.8] Test 1a PASS: GET / -> 200 OK ({len(html_bytes)} B multi-segment HTML, 100% offline)")

        st, hdrs, fav_bytes = http_req(host_port, "GET", "/favicon.ico")
        assert st in (200, 204), f"GET /favicon.ico status={st}"
        if st == 200:
            assert b"<svg" in fav_bytes, "Unexpected favicon payload"
        print(f"[v7.8] Test 1b PASS: GET /favicon.ico -> {st} ({len(fav_bytes)} B)")

        # 2. Security: 401 without token or with wrong token, 405 on GET /api/exec
        st, _, _ = http_req(host_port, "GET", "/api/status")
        assert st == 401, f"Expected 401 on unauth GET /api/status, got {st}"
        st, _, _ = http_req(host_port, "POST", "/api/exec", body=b'{"cmd":"uname -a"}')
        assert st == 401, f"Expected 401 on unauth POST /api/exec, got {st}"
        st, _, _ = http_req(host_port, "GET", "/api/status", headers={"X-FipSOs-Token": "wrong-token"})
        assert st == 401, f"Expected 401 on wrong token, got {st}"
        st, _, _ = http_req(host_port, "GET", "/api/exec", headers={"X-FipSOs-Token": DEFAULT_TOKEN})
        assert st == 405, f"Expected 405 on GET /api/exec, got {st}"
        print("[v7.8] Test 2 PASS: Auth & method enforcement (401 / 405) verified.")

        # 3. Authenticated REST API (/api/status, /api/caps, /api/apps)
        auth_bearer = {"Authorization": f"Bearer {DEFAULT_TOKEN}"}
        auth_hdr = {"X-FipSOs-Token": DEFAULT_TOKEN}

        st, _, data = http_req(host_port, "GET", "/api/status", headers=auth_bearer)
        assert st == 200, f"GET /api/status status={st}"
        status_json = json.loads(data.decode("utf-8"))
        assert status_json["version"] == "7.8.0-FipSOs", f"Unexpected version: {status_json}"
        assert status_json["memory"]["used_frames"] > 0, f"Invalid memory: {status_json}"
        assert status_json["drivers"]["e1000e"] is True, f"e1000e not up: {status_json}"
        print(f"[v7.8] Test 3a PASS: GET /api/status -> version={status_json['version']}, UsedFr={status_json['memory']['used_frames']}, mode={status_json['mode']}")

        st, _, data = http_req(host_port, "GET", "/api/caps", headers=auth_hdr)
        assert st == 200, f"GET /api/caps status={st}"
        caps_json = json.loads(data.decode("utf-8"))
        assert isinstance(caps_json.get("entries"), list) and len(caps_json["entries"]) >= 1
        assert all("pid" in e and "caps_hex" in e and "caps" in e for e in caps_json["entries"])
        print(f"[v7.8] Test 3b PASS: GET /api/caps -> {len(caps_json['entries'])} live process entries")

        st, _, data = http_req(host_port, "GET", "/api/apps", headers=auth_hdr)
        assert st == 200, f"GET /api/apps status={st}"
        apps_json = json.loads(data.decode("utf-8"))
        apps_by_exec = {a["exec"]: a for a in apps_json.get("apps", [])}
        assert "/bin/fips_calc.elf" in apps_by_exec and apps_by_exec["/bin/fips_calc.elf"]["caps"] == "gui"
        assert "/bin/fips_editor.elf" in apps_by_exec and "fs_rw" in apps_by_exec["/bin/fips_editor.elf"]["caps"]
        print(f"[v7.8] Test 3c PASS: GET /api/apps -> {len(apps_by_exec)} apps from apps.conf")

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
        assert exec1["ok"] is True and "7.8.0-FipSOs" in exec1["output"], f"Unexpected exec1: {exec1}"

        st, _, data = http_req(
            host_port,
            "POST",
            "/api/exec",
            headers={**auth_bearer, "Content-Type": "application/json"},
            body=b'{"cmd":"cat /sys/fipsos/hwmon"}',
        )
        assert st == 200, f"POST /api/exec hwmon status={st}"
        exec2 = json.loads(data.decode("utf-8"))
        assert exec2["ok"] is True and "[HWMON] FipSOs v7.8" in exec2["output"], f"Unexpected exec2: {exec2}"
        print("[v7.8] Test 4 PASS: POST /api/exec verified (`uname -a` & `cat /sys/fipsos/hwmon`).")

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
                assert json.loads(b.decode("utf-8"))["version"] == "7.8.0-FipSOs"
                return idx, s, len(b)
            s, _, b = http_req(host_port, "GET", "/api/caps", headers=auth_hdr)
            assert len(json.loads(b.decode("utf-8"))["entries"]) >= 1
            return idx, s, len(b)

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            futs = [pool.submit(worker, i) for i in range(4)]
            results = [f.result(timeout=20.0) for f in futs]
        assert all(r[1] == 200 for r in results), f"Concurrent burst failure: {results}"
        print(f"[v7.8] Test 5a PASS: 4 parallel browser-style requests succeeded: {results}")

        # Check webpanel status & stop -> verify UsedFr delta == 0
        pos = len(read_serial())
        qmp.send_text("webpanel status\n")
        wait_serial("Estado: ACTIVO", timeout=15.0, start_pos=pos)

        pos = len(read_serial())
        qmp.send_text("webpanel stop\n")
        wait_serial("Panel Web detenido limpiamente", timeout=15.0, start_pos=pos)
        time.sleep(0.5)

        used_after = query_used_frames(qmp, "V78_AFTER")
        delta = used_after - used_before
        print(f"[v7.8] Test 5b: UsedFr before={used_before}, after={used_after}, delta={delta:+d} frames")
        assert delta == 0, f"Memory leak detected! UsedFr delta = {delta:+d} frames"

        print("\n=== ALL FipSOs v7.8 HYBRID NODE WEB PANEL E2E TESTS PASSED (UsedFr delta = +0 frames) ===")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    main()
