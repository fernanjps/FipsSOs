#!/usr/bin/env python3
"""
FipSOs v8.3 End-to-End Verification Suite (Bare-Metal OS Experience):
  Phase 1 (ICMP ping + arp + dmesg + disk persistence):
    - Boots QEMU with raw FAT32 USB stick (/mnt/usb0) and LAN 192.168.76.0/24.
    - Verifies numeric version >= (8, 3, 0).
    - Verifies `ping 192.168.76.2 3` (real ICMP Echo Replies with RTT), `arp` (192.168.76.2), and `dmesg`.
    - Runs `webpanel token persist-v83-tok`, `webpanel autostart on`, `webpanel save`,
      `bootcfg splash on`, `bootcfg save`, and shuts down cleanly via ACPI `poweroff`.
  Phase 2 (Real cold reboot on the same persistent disk):
    - Reboots QEMU with the same USB stick image.
    - Without running `webpanel start` or `webpanel token`, verifies `GET /api/status` returns 200 OK
      with `Authorization: Bearer persist-v83-tok`.
    - Verifies `bootcfg status` reflects `Splash=on`, `WebPanelAutostart=on`, `loaded=yes`,
      and confirms `UsedFr delta = +0 frames`.
  Phase 3 (COM1 absent — `-serial none`):
    - Boots QEMU with `-serial none` and the same persistent disk.
    - Verifies fast boot without serial timeout hangs, Web Panel 200 OK, `bootcfg status` reports
      `COM1=absent`, `dmesg` preserves boot logs (`COM1=OFF`), and `UsedFr delta = +0 frames`.
"""

import http.client
import json
import os
import re
import socket
import subprocess
import time

import test_v51_layer3_suite as base
import test_v80_usb_storage_r8169 as v80

REPO_DIR = base.REPO_DIR
ISO_PATH = base.ISO_PATH
SATA_DISK = os.path.join(REPO_DIR, "build", "v83_test_sata.img")
USB_DISK = os.path.join(REPO_DIR, "build", "v83_persist_usb.img")
SERIAL_LOG_P1 = os.path.join(REPO_DIR, "build", "v83_p1_serial.log")
SERIAL_LOG_P2 = os.path.join(REPO_DIR, "build", "v83_p2_serial.log")
QEMU_LOG = os.path.join(REPO_DIR, "build", "v83_qemu.log")

MIN_VERSION = (8, 3, 0)
PERSIST_TOKEN = "persist-v83-tok"
EXPECTED_GW = "192.168.76.2"
EXPECTED_IP = "192.168.76.50"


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
    tail = read_log(path)[-1400:]
    raise TimeoutError(f"Timeout waiting for '{needle}' in {path}.\nTail:\n{tail}")


def run_shell_cmd(qmp: base.QmpClient, log_path: str, cmd: str, tag: str, timeout: float = 25.0) -> str:
    pos = len(read_log(log_path))
    qmp.send_text(f"{cmd}\n")
    prompt_pos = wait_log(log_path, "fipsos:/#", timeout=timeout, start_pos=pos)
    qmp.send_text(f"echo {tag}\n")
    end_pos = wait_log(log_path, tag, timeout=timeout, start_pos=prompt_pos)
    return read_log(log_path)[pos:end_pos]


def query_used_frames(qmp: base.QmpClient, log_path: str, tag: str) -> int:
    snippet = run_shell_cmd(qmp, log_path, "cat /proc/meminfo", tag, timeout=20.0)
    m_tot = re.search(r"MemTotal:\s+(\d+)\s+kB", snippet)
    m_free = re.search(r"MemFree:\s+(\d+)\s+kB", snippet)
    assert m_tot and m_free, f"MemTotal/MemFree not found for {tag} in:\n{snippet}"
    return (int(m_tot.group(1)) - int(m_free.group(1))) // 4


def parse_version_tuple(text: str) -> tuple[int, int, int]:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)-FipSOs", text)
    assert m, f"Could not parse FipSOs version from:\n{text}"
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def http_req(
    port: int, method: str, path: str, headers: dict[str, str] | None = None, body: bytes | None = None
) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15.0)
    try:
        conn.request(method, path, body=body, headers=dict(headers or {}))
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def wait_http_status(port: int, headers: dict[str, str], timeout: float = 40.0) -> dict:
    deadline = time.time() + timeout
    last_err = None
    while time.time() < deadline:
        try:
            code, data = http_req(port, "GET", "/api/status", headers=headers)
            if code == 200:
                return json.loads(data.decode("utf-8"))
            last_err = f"HTTP {code}"
        except Exception as exc:
            last_err = str(exc)
        time.sleep(0.4)
    raise TimeoutError(f"Timeout waiting for HTTP 200 on 127.0.0.1:{port} (last: {last_err})")


def build_qemu_cmd(qmp_port: int, host_port: int, serial_log: str | None) -> list[str]:
    cmd = [
        "qemu-system-x86_64",
        "-M", "q35,usb=off",
        "-device", "qemu-xhci,id=xhci",
        "-device", "usb-kbd,bus=xhci.0",
        "-drive", f"id=usbstick,file={USB_DISK},format=raw,if=none",
        "-device", "usb-storage,bus=xhci.0,drive=usbstick",
        "-cpu", "max",
        "-smp", "2",
        "-m", "512M",
        "-cdrom", ISO_PATH,
        "-boot", "d",
        "-drive", f"id=satadisk,file={SATA_DISK},if=none,format=raw",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-netdev", (
            f"user,id=net0,net=192.168.76.0/24,dhcpstart={EXPECTED_IP},"
            f"hostfwd=tcp:127.0.0.1:{host_port}-:8080"
        ),
        "-device", "e1000e,netdev=net0",
        "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
        "-display", "none",
        "-no-reboot",
    ]
    if serial_log is not None:
        cmd.extend(["-serial", f"file:{serial_log}"])
    else:
        cmd.extend(["-serial", "none"])
    return cmd


def phase1() -> None:
    if os.path.exists(SERIAL_LOG_P1):
        os.remove(SERIAL_LOG_P1)
    qmp_port = pick_free_port()
    host_port = pick_free_port()
    while host_port == qmp_port:
        host_port = pick_free_port()

    print(f"[v8.3] Phase 1: Booting QEMU (LAN 192.168.76.0/24, USB persist, hostfwd :{host_port})...")
    with open(QEMU_LOG, "w") as qlog:
        proc = subprocess.Popen(build_qemu_cmd(qmp_port, host_port, SERIAL_LOG_P1), stdout=qlog, stderr=subprocess.STDOUT)

    try:
        qmp = base.QmpClient(qmp_port, timeout=25.0)
        wait_log(SERIAL_LOG_P1, "fipsos:/#", timeout=45.0)

        uname_out = run_shell_cmd(qmp, SERIAL_LOG_P1, "uname -a", "V83_UNAME_END")
        ver = parse_version_tuple(uname_out)
        assert ver >= MIN_VERSION, f"Version {ver} < {MIN_VERSION}"
        print(f"[v8.3] Phase 1 uname -a PASS: {ver[0]}.{ver[1]}.{ver[2]}-FipSOs")

        # Real ICMP ping
        ping_out = run_shell_cmd(qmp, SERIAL_LOG_P1, f"ping {EXPECTED_GW} 3", "V83_PING_END", timeout=30.0)
        assert f"64 bytes from {EXPECTED_GW}: icmp_seq=1" in ping_out, f"Ping seq 1 failed:\n{ping_out}"
        assert "3 packets transmitted, 3 received" in ping_out, f"Ping did not receive 3/3:\n{ping_out}"
        assert "time=" in ping_out and "ms" in ping_out, f"Missing RTT in ping output:\n{ping_out}"
        print(f"[v8.3] Phase 1 ICMP ping {EXPECTED_GW} (3/3) PASS")

        # Real ARP table
        arp_out = run_shell_cmd(qmp, SERIAL_LOG_P1, "arp", "V83_ARP_END")
        assert EXPECTED_GW in arp_out and "REACHABLE" in arp_out, f"Missing {EXPECTED_GW} in arp:\n{arp_out}"
        print(f"[v8.3] Phase 1 arp PASS ({EXPECTED_GW} REACHABLE)")

        # dmesg ring
        dmesg_out = run_shell_cmd(qmp, SERIAL_LOG_P1, "dmesg", "V83_DMESG_END")
        assert "Limine Higher-Half OK" in dmesg_out and "COM1=ON" in dmesg_out, f"Bad dmesg:\n{dmesg_out[:600]}"
        print("[v8.3] Phase 1 dmesg PASS (COM1=ON, zero-heap ring intact)")

        # Persist webpanel + bootcfg settings to disk
        tok_out = run_shell_cmd(qmp, SERIAL_LOG_P1, f"webpanel token {PERSIST_TOKEN}", "V83_TOK_END")
        assert f"Token rotado correctamente: {PERSIST_TOKEN}" in tok_out, f"Token set failed:\n{tok_out}"
        auto_out = run_shell_cmd(qmp, SERIAL_LOG_P1, "webpanel autostart on", "V83_AUTO_END")
        assert "Autostart configurado en: on" in auto_out, f"Autostart failed:\n{auto_out}"
        save_wp = run_shell_cmd(qmp, SERIAL_LOG_P1, "webpanel save", "V83_WPSAVE_END")
        assert "Configuracion guardada y sincronizada en /mnt/" in save_wp and "fipsos.cfg" in save_wp, (
            f"webpanel save failed:\n{save_wp}"
        )

        sp_out = run_shell_cmd(qmp, SERIAL_LOG_P1, "bootcfg splash on", "V83_SPLASH_END")
        assert "Splash=on" in sp_out, f"bootcfg splash failed:\n{sp_out}"
        save_bc = run_shell_cmd(qmp, SERIAL_LOG_P1, "bootcfg save", "V83_BCSAVE_END")
        assert "Configuracion guardada y sincronizada en /mnt/" in save_bc and "fipsos.cfg" in save_bc, (
            f"bootcfg save failed:\n{save_bc}"
        )
        print("[v8.3] Phase 1 Persistence Save PASS (fipsos.cfg synced to persistent disk)")

        # Clean ACPI poweroff
        qmp.send_text("poweroff\n")
        rc = proc.wait(timeout=30.0)
        assert rc == 0, f"Expected clean ACPI poweroff exit 0, got {rc}"
        print("[v8.3] Phase 1 Clean ACPI poweroff PASS (exit=0)")
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


def phase2() -> None:
    if os.path.exists(SERIAL_LOG_P2):
        os.remove(SERIAL_LOG_P2)
    qmp_port = pick_free_port()
    host_port = pick_free_port()
    while host_port == qmp_port:
        host_port = pick_free_port()

    print(f"[v8.3] Phase 2: Cold reboot on SAME persistent disk (hostfwd :{host_port})...")
    with open(QEMU_LOG, "a") as qlog:
        proc = subprocess.Popen(build_qemu_cmd(qmp_port, host_port, SERIAL_LOG_P2), stdout=qlog, stderr=subprocess.STDOUT)

    try:
        qmp = base.QmpClient(qmp_port, timeout=25.0)
        wait_log(SERIAL_LOG_P2, "fipsos:/#", timeout=45.0)

        # Without running webpanel start or webpanel token, verify auto-started Web Panel with saved token!
        headers = {"Authorization": f"Bearer {PERSIST_TOKEN}"}
        st = wait_http_status(host_port, headers, timeout=20.0)
        assert parse_version_tuple(st["version"]) >= MIN_VERSION
        assert st["drivers"]["ip"] == EXPECTED_IP, f"Unexpected IP: {st['drivers']}"
        print(f"[v8.3] Phase 2 Auto-Start Web Panel PASS (200 OK with persisted token '{PERSIST_TOKEN}')")

        # Verify persisted bootcfg status
        bc_out = run_shell_cmd(qmp, SERIAL_LOG_P2, "bootcfg status", "V83_P2_BC_END")
        assert "Splash=on" in bc_out and "WebPanelAutostart=on" in bc_out and "loaded=yes" in bc_out, (
            f"Persisted bootcfg mismatch:\n{bc_out}"
        )
        print("[v8.3] Phase 2 Persisted bootcfg status PASS (Splash=on, WebPanelAutostart=on, loaded=yes)")

        # Verify UsedFr delta = +0 frames across stop -> start -> HTTP -> stop
        run_shell_cmd(qmp, SERIAL_LOG_P2, "webpanel stop", "V83_P2_STOP0")
        time.sleep(0.4)
        used_before = query_used_frames(qmp, SERIAL_LOG_P2, "V83_P2_MEM_BEFORE")
        run_shell_cmd(qmp, SERIAL_LOG_P2, "webpanel start", "V83_P2_START1")
        st2 = wait_http_status(host_port, headers, timeout=15.0)
        assert st2["drivers"]["ip"] == EXPECTED_IP
        run_shell_cmd(qmp, SERIAL_LOG_P2, "webpanel stop", "V83_P2_STOP1")
        time.sleep(0.5)
        used_after = query_used_frames(qmp, SERIAL_LOG_P2, "V83_P2_MEM_AFTER")
        delta = used_after - used_before
        assert delta == 0, f"Phase 2 memory leak: UsedFr delta = {delta:+d} frames"
        print(f"[v8.3] Phase 2 Memory Accounting PASS (UsedFr={used_before} -> {used_after}, delta=+0 frames)")
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


def phase3_no_com1() -> None:
    qmp_port = pick_free_port()
    host_port = pick_free_port()
    while host_port == qmp_port:
        host_port = pick_free_port()

    print(f"[v8.3] Phase 3: Booting QEMU with `-serial none` (COM1 absent, hostfwd :{host_port})...")
    t0 = time.monotonic()
    with open(QEMU_LOG, "a") as qlog:
        proc = subprocess.Popen(build_qemu_cmd(qmp_port, host_port, None), stdout=qlog, stderr=subprocess.STDOUT)

    try:
        headers = {"Authorization": f"Bearer {PERSIST_TOKEN}"}
        st1 = wait_http_status(host_port, headers, timeout=35.0)
        boot_secs = time.monotonic() - t0
        assert parse_version_tuple(st1["version"]) >= MIN_VERSION

        # Verify COM1=absent via POST /api/exec bootcfg status
        code, body = http_req(
            host_port,
            "POST",
            "/api/exec",
            headers={**headers, "Content-Type": "application/json"},
            body=json.dumps({"cmd": "bootcfg status"}).encode("utf-8"),
        )
        assert code == 200, f"POST /api/exec bootcfg failed: {code}"
        bc_resp = json.loads(body.decode("utf-8"))
        assert "COM1=absent" in bc_resp["output"], f"Expected COM1=absent, got:\n{bc_resp}"

        # Verify dmesg still works without COM1
        code, dbody = http_req(
            host_port,
            "POST",
            "/api/exec",
            headers={**headers, "Content-Type": "application/json"},
            body=json.dumps({"cmd": "dmesg"}).encode("utf-8"),
        )
        assert code == 200
        dm_resp = json.loads(dbody.decode("utf-8"))
        assert "COM1=OFF" in dm_resp["output"], f"Expected COM1=OFF in dmesg, got:\n{dm_resp['output'][:400]}"

        # Verify UsedFr delta = +0 frames across repeated status requests with COM1 absent
        st_a = wait_http_status(host_port, headers, timeout=15.0)
        time.sleep(0.4)
        st_b = wait_http_status(host_port, headers, timeout=15.0)
        delta = st_b["memory"]["used_frames"] - st_a["memory"]["used_frames"]
        assert delta == 0, f"Phase 3 memory leak: UsedFr delta = {delta:+d} frames"
        print(
            f"[v8.3] Phase 3 No-COM1 Boot PASS ({boot_secs:.1f}s, COM1=absent, dmesg intact, "
            f"UsedFr={st_a['memory']['used_frames']} -> {st_b['memory']['used_frames']}, delta=+0 frames)"
        )
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


def main() -> int:
    assert os.path.exists(ISO_PATH), f"Missing ISO: {ISO_PATH}"
    v80.create_blank_disk(SATA_DISK, 32)
    v80.create_fat32_usb_image(USB_DISK, b"FipSOs v8.3 Persistent Config Seed\n")

    phase1()
    phase2()
    phase3_no_com1()
    print("[v8.3] ALL 3 PHASES PASSED (ICMP ping/arp, dmesg, fipsos.cfg persistence, No-COM1 boot, UsedFr delta=+0).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
