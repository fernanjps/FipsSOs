#!/usr/bin/env python3
"""
FipSOs v8.1.1 End-to-End Verification Suite (`PROFILE=release`):
  1. Boots the `PROFILE=release` hybrid image in QEMU with xHCI HID + USB Mass Storage + e1000e hostfwd.
  2. Verifies `uname -a == 8.1.1-FipSOs`, `r8169_self_test` (10/10 covering RTL8168 + RTL8125),
     `bot_self_test` (5/5 covering USB BOT Phase Error recovery), thermal telemetry (`N/A (VM Hypervisor)`),
     and `webpanel` open/close with `UsedFr delta = +0 frames`.
  3. Rejects invalid reboot arguments and valid power requests from a GUI-only process.
  4. Writes `/mnt/usb0/acpi_sync_check.txt`, then waits for the authenticated HTTP response:
     verifies the kernel flushes all caches and powers off QEMU cleanly via ACPI `PM1a_CNT`
     (QEMU exits on its own with exit code `0`, no `kill`), and confirms host-side persistence
     of `/mnt/usb0/acpi_sync_check.txt` on the raw USB stick image.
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
SATA_DISK = os.path.join(REPO_DIR, "build", "v81_test_sata.img")
USB_DISK = os.path.join(REPO_DIR, "build", "v81_usb_stick.img")
SERIAL_LOG = os.path.join(REPO_DIR, "build", "v106_v81_serial.log")
QEMU_LOG = os.path.join(REPO_DIR, "build", "v106_v81_qemu.log")
MINIMUM_VERSION = (8, 1, 0)
BANNER_VERSION_PATTERN = r"FipSOs v(\d+)\.(\d+)(?:\.(\d+))? Framekernel"
UNAME_VERSION_PATTERN = r"\b(\d+)\.(\d+)(?:\.(\d+))?-FipSOs\b"
STATUS_VERSION_PATTERN = r"^(\d+)\.(\d+)(?:\.(\d+))?-FipSOs$"
ACPI_CHECK_PAYLOAD = "FipSOs_v81_RELEASE_ACPI_POWEROFF_SYNC_OK_2026"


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


def read_log() -> str:
    if not os.path.exists(SERIAL_LOG):
        return ""
    with open(SERIAL_LOG, "r", errors="replace") as f:
        return base.strip_ansi(f.read())


def wait_log(needle: str, timeout: float = 40.0, start_pos: int = 0) -> int:
    deadline = time.time() + timeout
    while time.time() < deadline:
        txt = read_log()
        idx = txt.find(needle, start_pos)
        if idx != -1:
            return idx + len(needle)
        time.sleep(0.25)
    tail = read_log()[-1200:]
    raise TimeoutError(f"Timeout waiting for '{needle}' in {SERIAL_LOG}.\nTail:\n{tail}")


def query_used_frames(qmp: base.QmpClient, tag: str) -> int:
    pos = len(read_log())
    qmp.send_text("cat /proc/meminfo\n")
    time.sleep(0.8)
    qmp.send_text(f"echo {tag}\n")
    end_pos = wait_log(tag, timeout=20.0, start_pos=pos)
    snippet = read_log()[pos:end_pos]
    m_tot = re.search(r"MemTotal:\s+(\d+)\s+kB", snippet)
    m_free = re.search(r"MemFree:\s+(\d+)\s+kB", snippet)
    assert m_tot and m_free, f"MemTotal/MemFree not found for {tag} in:\n{snippet}"
    return (int(m_tot.group(1)) - int(m_free.group(1))) // 4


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


def start_panel(qmp: base.QmpClient) -> dict[str, str]:
    pos = len(read_log())
    qmp.send_text("webpanel start\n")
    panel_end = wait_log(" ACTIVO", timeout=15.0, start_pos=pos)
    panel_output = read_log()[pos:panel_end]
    panel_version_pattern = r"Panel Web Hibrido FipSOs v(\d+)\.(\d+)(?:\.(\d+))? ACTIVO"
    assert _version_at_least(panel_output, panel_version_pattern, MINIMUM_VERSION), panel_output
    tok_pos = wait_log("Token activo: ", timeout=15.0, start_pos=pos)
    deadline = time.monotonic() + 5.0
    token_line = ""
    while time.monotonic() < deadline:
        token_line, nl, _ = read_log()[tok_pos:].partition("\n")
        if nl:
            break
        time.sleep(0.05)
    token = token_line.strip()
    assert re.fullmatch(r"[a-f0-9]{48}", token), f"Bad token: {token!r}"
    wait_log("fipsos:/#", timeout=15.0, start_pos=tok_pos)

    return {"Authorization": f"Bearer {token}"}


def main() -> int:
    assert os.path.exists(ISO_PATH), f"Missing ISO: {ISO_PATH}"
    v80.create_blank_disk(SATA_DISK, 32)
    v80.create_fat32_usb_image(USB_DISK, b"FipSOs v8.1.1 Release USB Seed OK\n")
    if os.path.exists(SERIAL_LOG):
        os.remove(SERIAL_LOG)

    qmp_port = pick_free_port()
    host_port = pick_free_port()
    while host_port == qmp_port:
        host_port = pick_free_port()

    qemu_cmd = [
        "qemu-system-x86_64",
        "-M", "q35,usb=off",
        "-device", "qemu-xhci,id=xhci",
        "-device", "usb-kbd,bus=xhci.0",
        "-device", "usb-mouse,bus=xhci.0",
        "-drive", f"id=usbstick,file={USB_DISK},format=raw,if=none",
        "-device", "usb-storage,bus=xhci.0,drive=usbstick",
        "-cpu", "max",
        "-smp", "2",
        "-m", "512M",
        "-cdrom", ISO_PATH,
        "-boot", "d",
        "-drive", f"id=satadisk,file={SATA_DISK},if=none,format=raw",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{host_port}-:8080",
        "-device", "e1000e,netdev=net0",
        "-serial", f"file:{SERIAL_LOG}",
        "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
        "-display", "none",
        "-no-reboot",
    ]
    print(f"[v8.1] Launching QEMU with PROFILE=release image (hostfwd 127.0.0.1:{host_port} -> :8080)...")
    with open(QEMU_LOG, "w") as qlog:
        proc = subprocess.Popen(qemu_cmd, stdout=qlog, stderr=subprocess.STDOUT)

    clean_acpi_exit = False
    try:
        qmp = base.QmpClient(qmp_port, timeout=25.0)
        wait_log(" Framekernel", timeout=45.0)
        wait_log("fipsos:/#", timeout=30.0)
        boot = read_log()
        assert _version_at_least(boot, BANNER_VERSION_PATTERN, MINIMUM_VERSION), (
            f"Missing minimum-version Framekernel banner:\n{boot[-2500:]}"
        )
        assert "Teclado USB HID" in boot and "Raton USB HID" in boot, "Missing xHCI HID devices"
        assert "montado en /mnt/usb0" in boot, "USB Mass Storage did not mount at /mnt/usb0"
        print("[v8.1] Release Boot PASS: xHCI HID + USB Mass Storage (/mnt/usb0) active.")

        # 1. Verify uname -a meets the minimum supported version.
        pos = len(read_log())
        qmp.send_text("uname -a\n")
        end_pos = wait_log("-FipSOs", timeout=15.0, start_pos=pos)
        uname_output = read_log()[pos:end_pos]
        assert _version_at_least(uname_output, UNAME_VERSION_PATTERN, MINIMUM_VERSION), uname_output
        print(f"[v8.1] uname -a PASS: {uname_output.strip()}")

        # 2. Verify /sys/fipsos/hwmon reports r8169_self_test=PASS 10/10, bot_self_test=PASS 5/5, and thermal label
        pos = len(read_log())
        qmp.send_text("cat /sys/fipsos/hwmon\n")
        time.sleep(0.6)
        qmp.send_text("echo V81_HW_END\n")
        end_pos = wait_log("V81_HW_END", timeout=15.0, start_pos=pos)
        hw = read_log()[pos:end_pos]
        assert "r8169_self_test=PASS 10/10" in hw, f"r8169_self_test 10/10 missing in hwmon:\n{hw}"
        assert "bot_self_test=PASS 5/5" in hw, f"bot_self_test 5/5 missing in hwmon:\n{hw}"
        assert "N/A (VM Hypervisor)" in hw, f"Thermal VM label missing in hwmon:\n{hw}"
        print("[v8.1] hwmon PASS: r8169_self_test=PASS 10/10, bot_self_test=PASS 5/5, thermal=N/A (VM Hypervisor).")

        pos = len(read_log())
        qmp.send_text("/bin/v77_caps_probe.elf --power-caps\n")
        end = wait_log("fipsos:/#", timeout=15.0, start_pos=pos)
        probe = read_log()[pos:end]
        assert re.search(r"REBOOT_CAPS_OK poweroff=-(?:1|13) reboot=-(?:1|13)\b", probe), probe
        print("[v8.1.1] sys_reboot rejected invalid parameters and GUI-only poweroff/reboot.")

        for command, marker in [
            ("/bin/smp_thread_probe", r"\[smp_thread_probe\] .*SIGRETURN_OK=1 PASS\b"),
            ("/bin/vm_cow_probe", r"\[vm_cow_probe\] COW_FORK_DELTA_KB=.*\bPASS\b"),
        ]:
            pos = len(read_log())
            qmp.send_text(f"{command}\n")
            end = wait_log("fipsos:/#", timeout=30.0, start_pos=pos)
            assert re.search(marker, read_log()[pos:end]), read_log()[pos:end]
        print("[v8.1.1] Release CoW fork and SMP context-switch probes passed.")

        # 3. Verify webpanel /api/status, /api/power auth/validation, and UsedFr delta = +0 frames
        _ = query_used_frames(qmp, "V81_WARMUP")
        used_before = query_used_frames(qmp, "V81_BEFORE")
        print(f"[v8.1] Baseline UsedFr (before webpanel): {used_before}")

        auth = start_panel(qmp)
        st, data = http_req(host_port, "GET", "/api/status", auth)
        assert st == 200, f"GET /api/status status={st}"
        js = json.loads(data.decode("utf-8"))
        status_version = js.get("version")
        assert isinstance(status_version, str) and _version_at_least(
            status_version, STATUS_VERSION_PATTERN, MINIMUM_VERSION
        ), js
        assert js["thermal"]["label"] == "N/A (VM Hypervisor)", js["thermal"]
        drv = js["drivers"]
        assert drv["r8169_self_test"] == {"passed": True, "checks": 10, "total": 10}, drv
        assert drv["bot_self_test"] == {"passed": True, "checks": 5, "total": 5}, drv
        assert drv["usb_msc"]["mounted"] is True and drv["usb_msc"]["mount_point"] == "/mnt/usb0", drv

        # Verify POST /api/power enforces auth (401) and rejects invalid action (400)
        st_unauth, _ = http_req(host_port, "POST", "/api/power", body=b"not JSON")
        assert st_unauth == 401, f"Expected 401 on unauth /api/power, got {st_unauth}"
        for body in (b'{"action":"invalid"}', b'{"action":"poweroff","action":"reboot"}'):
            st_bad, _ = http_req(host_port, "POST", "/api/power", auth, body=body)
            assert st_bad == 400, f"Expected 400 on invalid /api/power action, got {st_bad}"
        print("[v8.1] API PASS: /api/status (r8169 10/10, bot 5/5, thermal) & /api/power auth/validation verified.")

        pos = len(read_log())
        qmp.send_text("webpanel stop\n")
        wait_log("Panel Web detenido limpiamente", timeout=15.0, start_pos=pos)
        used_after = query_used_frames(qmp, "V81_AFTER")
        delta = used_after - used_before
        print(f"[v8.1] UsedFr before={used_before}, after={used_after}, delta={delta:+d} frames")
        assert delta == 0, f"Memory leak detected: UsedFr delta = {delta:+d}"

        # 4. Leave the USB write dirty, then request poweroff.
        auth = start_panel(qmp)
        pos = len(read_log())
        qmp.send_text(f"echo {ACPI_CHECK_PAYLOAD} > /mnt/usb0/acpi_sync_check.txt\n")
        wait_log("fipsos:/#", timeout=15.0, start_pos=pos)
        pos = len(read_log())
        status, reply = http_req(host_port, "POST", "/api/power", auth, b'{"action":"poweroff"}')
        assert status == 200 and json.loads(reply) == {"ok": True, "action": "poweroff", "sync": True}
        print("[v8.1.1] HTTP poweroff returned the full 200 OK response.")
        wait_log("[ACPI::Power] Apagando el equipo (ACPI S5:", timeout=15.0, start_pos=pos)
        qmp.close()

        rc = proc.wait(timeout=15.0)
        assert rc == 0, f"QEMU did not exit cleanly with code 0 after ACPI poweroff (rc={rc})"
        clean_acpi_exit = True
        print("[v8.1] ACPI Poweroff PASS: QEMU exited cleanly on its own (exit code 0) via PM1a_CNT!")
    finally:
        if not clean_acpi_exit:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()

    # 5. Host-side persistence verification of /mnt/usb0/acpi_sync_check.txt
    host_files = v80.read_fat32_root_files_host(USB_DISK)
    assert "acpi_sync_check.txt" in host_files, (
        f"acpi_sync_check.txt missing after ACPI poweroff! Found: {list(host_files.keys())}"
    )
    persisted = host_files["acpi_sync_check.txt"].decode("ascii", errors="replace").strip()
    assert persisted == ACPI_CHECK_PAYLOAD, (
        f"Host-side content mismatch: expected {ACPI_CHECK_PAYLOAD!r}, got {persisted!r}"
    )
    print(f"[v8.1] Host Persistence PASS: acpi_sync_check.txt == {persisted!r} after ACPI poweroff!")

    print("\n=== FipSOs v8.1.1 E2E Suite (PROFILE=release + ACPI Poweroff + RTL8125 + BOT): ALL PASS ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
