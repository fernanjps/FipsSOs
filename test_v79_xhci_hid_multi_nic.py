#!/usr/bin/env python3
"""
FipSOs v7.9.1 End-to-End Verification Suite:
  Phase 1: Operational xHCI USB 3.0 HID (Keyboard + Mouse) in CLI and GUI (`UsedFr delta = +0 frames`)
  Phase 2: Multi-NIC HAL with Realtek `rtl8139` (no `e1000e`) + Web Panel over `hostfwd` (`UsedFr delta = +0 frames`)
"""

import http.client
import json
import os
import re
import socket
import subprocess
import time

import test_v51_layer3_suite as base

REPO_DIR = base.REPO_DIR
ISO_PATH = base.ISO_PATH
DISK_PATH = os.path.join(REPO_DIR, "build", "v791_test_sata.img")
MINIMUM_VERSION = (7, 9, 0)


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


def read_log(path: str) -> str:
    if not os.path.exists(path):
        return ""
    with open(path, "r", errors="replace") as f:
        return base.strip_ansi(f.read())


def wait_log(path: str, needle: str, timeout: float = 40.0, start_pos: int = 0) -> int:
    deadline = time.time() + timeout
    while time.time() < deadline:
        txt = read_log(path)
        idx = txt.find(needle, start_pos)
        if idx != -1:
            return idx + len(needle)
        time.sleep(0.25)
    tail = read_log(path)[-1200:]
    raise TimeoutError(f"Timeout waiting for '{needle}' in {path}.\nTail:\n{tail}")


def query_used_frames(qmp: base.QmpClient, serial_log: str, tag: str) -> int:
    pos = len(read_log(serial_log))
    qmp.send_text("cat /proc/meminfo\n")
    time.sleep(0.8)
    qmp.send_text(f"echo {tag}\n")
    end_pos = wait_log(serial_log, tag, timeout=20.0, start_pos=pos)
    snippet = read_log(serial_log)[pos:end_pos]
    m_tot = re.search(r"MemTotal:\s+(\d+)\s+kB", snippet)
    m_free = re.search(r"MemFree:\s+(\d+)\s+kB", snippet)
    assert m_tot and m_free, f"MemTotal/MemFree not found for {tag} in:\n{snippet}"
    return (int(m_tot.group(1)) - int(m_free.group(1))) // 4


def query_hwmon(qmp: base.QmpClient, serial_log: str, tag: str) -> str:
    pos = len(read_log(serial_log))
    qmp.send_text("cat /sys/fipsos/hwmon\n")
    time.sleep(0.6)
    qmp.send_text(f"echo {tag}\n")
    end_pos = wait_log(serial_log, tag, timeout=20.0, start_pos=pos)
    return read_log(serial_log)[pos:end_pos]


def parse_xhci_hid_counts(hwmon_text: str) -> tuple[int, int, int, int]:
    m = re.search(r"HID kbd=(\d+)\s+mouse=(\d+),\s+ev=(\d+)/(\d+)", hwmon_text)
    assert m, f"Missing xHCI HID telemetry in hwmon:\n{hwmon_text}"
    return int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4))


def send_usb_mouse_move_and_click(qmp: base.QmpClient, dx: int, dy: int) -> None:
    qmp.cmd(
        "input-send-event",
        {
            "events": [
                {"type": "rel", "data": {"axis": "x", "value": dx}},
                {"type": "rel", "data": {"axis": "y", "value": dy}},
            ]
        },
    )
    time.sleep(0.12)
    qmp.cmd(
        "input-send-event",
        {"events": [{"type": "btn", "data": {"down": True, "button": "left"}}]},
    )
    time.sleep(0.10)
    qmp.cmd(
        "input-send-event",
        {"events": [{"type": "btn", "data": {"down": False, "button": "left"}}]},
    )
    time.sleep(0.15)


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
        conn.request(method, path, body=body, headers=dict(headers or {}))
        resp = conn.getresponse()
        data = resp.read()
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_hdrs, data
    finally:
        conn.close()


def run_phase1_xhci_hid() -> None:
    serial_log = os.path.join(REPO_DIR, "build", "v791_phase1_xhci_serial.log")
    qemu_log_path = os.path.join(REPO_DIR, "build", "v791_phase1_xhci_qemu.log")
    if os.path.exists(serial_log):
        os.remove(serial_log)
    create_blank_disk(DISK_PATH, 32)
    qmp_port = pick_free_port()

    qemu_cmd = [
        "qemu-system-x86_64",
        "-M", "q35,usb=off",
        "-device", "qemu-xhci,id=xhci",
        "-device", "usb-kbd,bus=xhci.0",
        "-device", "usb-mouse,bus=xhci.0,id=mouse0",
        "-cpu", "max",
        "-smp", "2",
        "-m", "512M",
        "-cdrom", ISO_PATH,
        "-boot", "d",
        "-drive", f"id=satadisk,file={DISK_PATH},if=none,format=raw",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-netdev", "user,id=net0",
        "-device", "e1000e,netdev=net0",
        "-netdev", "user,id=standby", "-device", "rtl8139,netdev=standby",
        "-serial", f"file:{serial_log}",
        "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
        "-display", "none",
        "-no-reboot",
    ]
    print("[v7.9.1 Phase 1] Launching QEMU with qemu-xhci + usb-kbd + usb-mouse...")
    with open(qemu_log_path, "w") as qlog:
        proc = subprocess.Popen(qemu_cmd, stdout=qlog, stderr=subprocess.STDOUT)

    try:
        qmp = base.QmpClient(qmp_port, timeout=25.0)
        wait_log(serial_log, "Framekernel", timeout=45.0)
        wait_log(serial_log, "fipsos:/#", timeout=30.0)
        boot_txt = read_log(serial_log)
        banner_pattern = r"FipSOs v(\d+)\.(\d+)(?:\.(\d+))? Framekernel"
        assert _version_at_least(boot_txt, banner_pattern, MINIMUM_VERSION), (
            f"Missing minimum-version Framekernel banner:\n{boot_txt[-2500:]}"
        )
        assert "Teclado USB HID" in boot_txt, "Missing USB HID Keyboard enumeration in boot log"
        assert "Raton USB HID" in boot_txt, "Missing USB HID Mouse enumeration in boot log"
        print("[v7.9.1 Phase 1] Boot OK: xHCI enumerated Teclado USB HID + Raton USB HID.")

        # Verify uname -a meets the suite's minimum release.
        pos = len(read_log(serial_log))
        qmp.send_text("uname -a\n")
        uname_end = wait_log(serial_log, "-FipSOs", timeout=15.0, start_pos=pos)
        uname_out = read_log(serial_log)[pos:uname_end]
        uname_pattern = r"\b(\d+)\.(\d+)(?:\.(\d+))?-FipSOs\b"
        assert _version_at_least(uname_out, uname_pattern, MINIMUM_VERSION), (
            f"Unexpected uname release:\n{uname_out}"
        )
        print(f"[v7.9.1 Phase 1] uname -a verified: {uname_out.strip()}")

        # Over 64 USB reports exercise repeated ring wraps.
        pos = len(read_log(serial_log))
        marker = "xhci_keyboard_ring_wrap_verified_with_more_than_sixty_four_key_events"
        qmp.send_text(f"echo {marker}\n")
        wait_log(serial_log, "\n" + marker, timeout=15, start_pos=pos)

        # Exercise USB HID mouse in CLI and verify hwmon counts increment
        send_usb_mouse_move_and_click(qmp, 24, -12)
        time.sleep(0.4)
        hw_cli = query_hwmon(qmp, serial_log, "V79_HW_CLI")
        assert "xHCI USB 3.0 ON" in hw_cli, f"xHCI ON missing in hwmon:\n{hw_cli}"
        nic_line = next(line for line in hw_cli.splitlines() if "[NIC]" in line)
        assert "e1000e" in nic_line.lower(), nic_line
        kbd_n, mouse_n, kbd_ev_cli, mouse_ev_cli = parse_xhci_hid_counts(hw_cli)
        assert kbd_n >= 1 and mouse_n >= 1, f"Expected kbd>=1 & mouse>=1, got {kbd_n}/{mouse_n}"
        assert kbd_ev_cli > 64 and mouse_ev_cli > 0, (
            f"Expected positive CLI USB HID events, got kbd={kbd_ev_cli}, mouse={mouse_ev_cli}"
        )
        print(
            f"[v7.9.1 Phase 1] CLI HID PASS: kbd={kbd_n} mouse={mouse_n} "
            f"ev_kbd={kbd_ev_cli} ev_mouse={mouse_ev_cli}"
        )

        # Warm up meminfo and capture baseline before GUI session
        _ = query_used_frames(qmp, serial_log, "V79_P1_WARMUP")
        used_before = query_used_frames(qmp, serial_log, "V79_P1_BEFORE")
        print(f"[v7.9.1 Phase 1] Baseline UsedFr (before gui): {used_before}")

        # Launch GUI, send real USB HID mouse movements/click + Q to return to TTY
        pos = len(read_log(serial_log))
        qmp.send_text("gui\n")
        gui_end = wait_log(serial_log, "Split Dock Window Server Compositor", timeout=25.0, start_pos=pos)
        gui_log = read_log(serial_log)[pos:gui_end]
        gui_pattern = r"FipSOs v(\d+)\.(\d+)(?:\.(\d+))? Split Dock Window Server Compositor"
        assert _version_at_least(gui_log, gui_pattern, MINIMUM_VERSION), (
            f"Unexpected GUI banner:\n{gui_log}"
        )
        time.sleep(0.8)
        send_usb_mouse_move_and_click(qmp, 40, 20)
        send_usb_mouse_move_and_click(qmp, -20, -10)
        time.sleep(0.4)
        qmp.send_key("q")
        tty_end = wait_log(serial_log, ":/$", timeout=20.0, start_pos=pos)
        tty_log = read_log(serial_log)[pos:tty_end]
        tty_pattern = r"Retornando a TTY fipsos@v(\d+)\.(\d+)(?:\.(\d+))?:/\$"
        assert _version_at_least(tty_log, tty_pattern, MINIMUM_VERSION), (
            f"Unexpected TTY release:\n{tty_log}"
        )
        time.sleep(0.5)

        hw_gui = query_hwmon(qmp, serial_log, "V79_HW_GUI")
        _, _, kbd_ev_gui, mouse_ev_gui = parse_xhci_hid_counts(hw_gui)
        assert kbd_ev_gui > kbd_ev_cli and mouse_ev_gui > mouse_ev_cli, (
            f"Expected USB HID events to increase during GUI: "
            f"kbd {kbd_ev_cli}->{kbd_ev_gui}, mouse {mouse_ev_cli}->{mouse_ev_gui}"
        )
        print(
            f"[v7.9.1 Phase 1] GUI HID PASS: ev_kbd {kbd_ev_cli}->{kbd_ev_gui}, "
            f"ev_mouse {mouse_ev_cli}->{mouse_ev_gui}"
        )

        used_after = query_used_frames(qmp, serial_log, "V79_P1_AFTER")
        delta = used_after - used_before
        print(f"[v7.9.1 Phase 1] UsedFr before={used_before}, after={used_after}, delta={delta:+d} frames")
        assert delta == 0, f"Phase 1 memory leak detected: UsedFr delta = {delta:+d}"
        pos = len(read_log(serial_log))
        response = qmp.cmd("device_del", {"id": "mouse0"})
        assert "return" in response, response
        wait_log(serial_log, "Disable Slot completado", start_pos=pos, timeout=10)
        after_unplug = query_used_frames(qmp, serial_log, "V791_AFTER_UNPLUG")
        assert used_after - after_unplug == 3, (used_after, after_unplug)
        _, mice, _, _ = parse_xhci_hid_counts(query_hwmon(qmp, serial_log, "V791_UNPLUG_HWMON"))
        assert mice == 0
        print("[v7.9.1 Phase 1] Disable Slot PASS: returned exactly three device DMA frames.")
        qmp.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def run_phase2_rtl8139() -> None:
    serial_log = os.path.join(REPO_DIR, "build", "v791_phase2_rtl8139_serial.log")
    qemu_log_path = os.path.join(REPO_DIR, "build", "v791_phase2_rtl8139_qemu.log")
    if os.path.exists(serial_log):
        os.remove(serial_log)
    create_blank_disk(DISK_PATH, 32)
    qmp_port = pick_free_port()
    host_port = pick_free_port()
    while host_port == qmp_port:
        host_port = pick_free_port()

    qemu_cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "max",
        "-smp", "2",
        "-m", "4608M",
        "-cdrom", ISO_PATH,
        "-boot", "d",
        "-drive", f"id=satadisk,file={DISK_PATH},if=none,format=raw",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{host_port}-:8080",
        "-device", "rtl8139,netdev=net0",
        "-serial", f"file:{serial_log}",
        "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
        "-display", "none",
        "-no-reboot",
    ]
    print(f"[v7.9.1 Phase 2] Launching QEMU with Realtek rtl8139 (hostfwd 127.0.0.1:{host_port} -> :8080)...")
    with open(qemu_log_path, "w") as qlog:
        proc = subprocess.Popen(qemu_cmd, stdout=qlog, stderr=subprocess.STDOUT)

    try:
        qmp = base.QmpClient(qmp_port, timeout=25.0)
        wait_log(serial_log, "Framekernel", timeout=45.0)
        wait_log(serial_log, "fipsos:/#", timeout=30.0)
        boot_txt = read_log(serial_log)
        banner_pattern = r"FipSOs v(\d+)\.(\d+)(?:\.(\d+))? Framekernel"
        assert _version_at_least(boot_txt, banner_pattern, MINIMUM_VERSION), (
            f"Missing minimum-version Framekernel banner:\n{boot_txt[-2500:]}"
        )
        assert "[ostd::net::rtl8139]" in boot_txt, "RTL8139 driver did not initialize during boot"
        assert "0x10ec:0x8139" in boot_txt, "RTL8139 PCI ID missing in boot log"
        dma_match = re.search(r"DMA RX=(0x[0-9a-f]+) TX=(0x[0-9a-f]+)", boot_txt)
        assert dma_match, "Missing RTL8139 DMA addresses"
        rx, tx = (int(addr, 16) for addr in dma_match.groups())
        assert rx + 12 * 1024 <= 1 << 32 and tx + 8 * 1024 <= 1 << 32
        print(f"[v7.9.1 Phase 2] Realtek active with DMA32 RX={rx:#x}, TX={tx:#x}.")

        _ = query_used_frames(qmp, serial_log, "V79_P2_WARMUP")
        used_before = query_used_frames(qmp, serial_log, "V79_P2_BEFORE")
        print(f"[v7.9.1 Phase 2] Baseline UsedFr (before webpanel): {used_before}")

        pos = len(read_log(serial_log))
        qmp.send_text("webpanel start\n")
        panel_end = wait_log(serial_log, " ACTIVO", timeout=15.0, start_pos=pos)
        panel_log = read_log(serial_log)[pos:panel_end]
        panel_pattern = r"Panel Web Hibrido FipSOs v(\d+)\.(\d+)(?:\.(\d+))? ACTIVO"
        assert _version_at_least(panel_log, panel_pattern, MINIMUM_VERSION), (
            f"Unexpected web panel version:\n{panel_log}"
        )
        token_end = wait_log(serial_log, "Token activo: ", timeout=15.0, start_pos=pos)
        deadline = time.monotonic() + 5.0
        token_line = ""
        while time.monotonic() < deadline:
            token_line, newline, _ = read_log(serial_log)[token_end:].partition("\n")
            if newline:
                break
            time.sleep(0.05)
        token = token_line.strip()
        assert re.fullmatch(r"[a-f0-9]{48}", token), f"Invalid generated token: {token!r}"

        # GET / (multi-segment HTML over rtl8139)
        st, hdrs, html_bytes = http_req(host_port, "GET", "/")
        assert st == 200, f"GET / status={st}"
        clen = int(hdrs.get("content-length", "0"))
        assert clen == len(html_bytes) and len(html_bytes) > 3072, (
            f"HTML truncated: hdr={clen}, actual={len(html_bytes)}"
        )
        html_text = html_bytes.decode("utf-8")
        html_banner_pattern = r"FipSOs v(\d+)\.(\d+)(?:\.(\d+))? Hybrid Node"
        assert _version_at_least(html_text, html_banner_pattern, MINIMUM_VERSION) and "</html>" in html_text
        print(f"[v7.9.1 Phase 2] GET / PASS over rtl8139 ({len(html_bytes)} B HTML).")

        # GET /api/status (verify nic_driver == rtl8139)
        headers = {"Authorization": f"Bearer {token}"}
        st, _, data = http_req(host_port, "GET", "/api/status", headers=headers)
        assert st == 200, f"GET /api/status status={st}"
        js = json.loads(data.decode("utf-8"))
        api_release_pattern = r"^(\d+)\.(\d+)(?:\.(\d+))?-FipSOs$"
        api_version = js.get("version")
        assert isinstance(api_version, str) and _version_at_least(
            api_version, api_release_pattern, MINIMUM_VERSION
        ), f"Unexpected version: {js}"
        drv = js["drivers"]
        assert drv["nic_driver"] == "rtl8139", f"Expected nic_driver=rtl8139, got {drv}"
        assert drv["rtl8139"] is True and drv["e1000e"] is False and drv["nic_link"] is True, drv
        print(f"[v7.9.1 Phase 2] GET /api/status PASS: nic_driver={drv['nic_driver']} link={drv['nic_link']}")
        uname_pattern = r"\b(\d+)\.(\d+)(?:\.(\d+))?-FipSOs\b"
        body = b'{"cmd":"uname -r"}' + b' ' * 1200
        for _ in range(12):
            status, _, result = http_req(host_port, "POST", "/api/exec", headers=headers, body=body)
            output = json.loads(result).get("output")
            assert status == 200 and isinstance(output, str) and _version_at_least(
                output, uname_pattern, MINIMUM_VERSION
            )
        print("[v7.9.1 Phase 2] Repeated large POSTs passed across RX and TX ring wraps.")

        # POST /api/exec hwmon check
        st, _, data = http_req(
            host_port, "POST", "/api/exec", headers=headers,
            body=b'{"cmd":"cat /sys/fipsos/hwmon"}',
        )
        assert st == 200
        out = json.loads(data.decode("utf-8"))["output"]
        nic_line = next((l for l in out.splitlines() if "[NIC]" in l), "")
        assert "rtl8139" in nic_line and "LINK UP" in nic_line, f"Unexpected NIC hwmon line: {nic_line}"
        print(f"[v7.9.1 Phase 2] hwmon NIC line PASS: {nic_line.strip()}")

        pos = len(read_log(serial_log))
        qmp.send_text("webpanel stop\n")
        wait_log(serial_log, "Panel Web detenido limpiamente", timeout=15.0, start_pos=pos)

        used_after = query_used_frames(qmp, serial_log, "V79_P2_AFTER")
        delta = used_after - used_before
        print(f"[v7.9.1 Phase 2] UsedFr before={used_before}, after={used_after}, delta={delta:+d} frames")
        assert delta == 0, f"Phase 2 memory leak detected: UsedFr delta = {delta:+d}"
        qmp.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def main() -> int:
    assert os.path.exists(ISO_PATH), f"Missing ISO: {ISO_PATH}"
    run_phase1_xhci_hid()
    run_phase2_rtl8139()
    print("\n=== FipSOs v7.9.1 E2E Suite (xHCI USB HID + Multi-NIC RTL8139): ALL PASS ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
