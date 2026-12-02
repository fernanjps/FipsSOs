#!/usr/bin/env python3
"""
FipSOs v8.2 End-to-End Verification Suite (Real Physical Networking: DHCPv4 + Dynamic/Static NetConfig):
  Phase 1 (Custom LAN Subnet via Real DHCPv4 - NOT 10.0.2.x):
    - Boots QEMU with `-netdev user,id=net0,net=192.168.76.0/24,dhcpstart=192.168.76.50,hostfwd=tcp:127.0.0.1:<port>-:8080`.
    - Verifies numeric kernel release >= (8, 2, 0).
    - Verifies real DHCPv4 negotiation: IP=192.168.76.50, MASK=255.255.255.0, GW=192.168.76.2, DNS=192.168.76.3.
    - Verifies `/etc/resolv.conf` (`nameserver 192.168.76.3`), `netcfg status`, and `/sys/fipsos/hwmon`.
    - Verifies Web Panel `GET /` and `GET /api/status` (`net_mode == "dhcp"`) with `UsedFr delta = +0 frames`.
  Phase 2 (Hot Static IP, Invalid-Arg Rejection & Hot DHCP Renewal):
    - Runs `netcfg static 192.168.76.77 255.255.255.0 192.168.76.2 192.168.76.3` and verifies in `netcfg status` & `hwmon`.
    - Validates rejection of invalid arguments (`0.0.0.0`, `999.1.1.1`) without mutating active config.
    - Runs `netcfg dhcp` in hot mode, confirms return to `192.168.76.50` (`MODE=dhcp`), verifies Web Panel HTTP access,
      and confirms `UsedFr delta = +0 frames`.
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
SATA_DISK = os.path.join(REPO_DIR, "build", "v82_test_sata.img")
SERIAL_LOG = os.path.join(REPO_DIR, "build", "v82_serial.log")
QEMU_LOG = os.path.join(REPO_DIR, "build", "v82_qemu.log")

MIN_VERSION = (8, 2, 0)
EXPECTED_DHCP_IP = "192.168.76.50"
EXPECTED_STATIC_IP = "192.168.76.77"
EXPECTED_MASK = "255.255.255.0"
EXPECTED_GW = "192.168.76.2"
EXPECTED_DNS = "192.168.76.3"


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
        time.sleep(0.2)
    tail = read_log()[-1400:]
    raise TimeoutError(f"Timeout waiting for '{needle}' in {SERIAL_LOG}.\nTail:\n{tail}")


def run_shell_cmd(qmp: base.QmpClient, cmd: str, tag: str, timeout: float = 20.0) -> str:
    pos = len(read_log())
    qmp.send_text(f"{cmd}\n")
    time.sleep(0.45)
    qmp.send_text(f"echo {tag}\n")
    end_pos = wait_log(tag, timeout=timeout, start_pos=pos)
    return read_log()[pos:end_pos]


def query_used_frames(qmp: base.QmpClient, tag: str) -> int:
    snippet = run_shell_cmd(qmp, "cat /proc/meminfo", tag, timeout=20.0)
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


def start_panel(qmp: base.QmpClient) -> dict[str, str]:
    pos = len(read_log())
    qmp.send_text("webpanel start\n")
    wait_log("Panel Web Hibrido FipSOs v", timeout=15.0, start_pos=pos)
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


def stop_panel(qmp: base.QmpClient, tag: str) -> None:
    out = run_shell_cmd(qmp, "webpanel stop", tag, timeout=15.0)
    assert "Panel Web detenido" in out, f"webpanel stop failed:\n{out}"


def main() -> int:
    assert os.path.exists(ISO_PATH), f"Missing ISO: {ISO_PATH}"
    v80.create_blank_disk(SATA_DISK, 32)
    if os.path.exists(SERIAL_LOG):
        os.remove(SERIAL_LOG)

    qmp_port = pick_free_port()
    host_port = pick_free_port()
    while host_port == qmp_port:
        host_port = pick_free_port()

    qemu_cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "max",
        "-smp", "2",
        "-m", "512M",
        "-cdrom", ISO_PATH,
        "-boot", "d",
        "-drive", f"id=satadisk,file={SATA_DISK},if=none,format=raw",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-netdev", (
            f"user,id=net0,net=192.168.76.0/24,dhcpstart={EXPECTED_DHCP_IP},"
            f"hostfwd=tcp:127.0.0.1:{host_port}-:8080"
        ),
        "-device", "e1000e,netdev=net0",
        "-serial", f"file:{SERIAL_LOG}",
        "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
        "-display", "none",
        "-no-reboot",
    ]
    print(f"[v8.2] Launching QEMU on custom LAN 192.168.76.0/24 (hostfwd 127.0.0.1:{host_port} -> :8080)...")
    with open(QEMU_LOG, "w") as qlog:
        proc = subprocess.Popen(qemu_cmd, stdout=qlog, stderr=subprocess.STDOUT)

    try:
        qmp = base.QmpClient(qmp_port, timeout=25.0)
        wait_log("fipsos:/#", timeout=45.0)
        boot_log = read_log()
        assert f"DHCPACK confirmado: IP={EXPECTED_DHCP_IP}" in boot_log, (
            f"Expected boot DHCPACK for {EXPECTED_DHCP_IP} in serial log"
        )
        print(f"[v8.2] Phase 1 Boot DHCPACK PASS: {EXPECTED_DHCP_IP}")

        # Verify numeric version >= (8, 2, 0)
        uname_out = run_shell_cmd(qmp, "uname -a", "V82_UNAME_END")
        ver = parse_version_tuple(uname_out)
        assert ver >= MIN_VERSION, f"Version {ver} < {MIN_VERSION}"
        print(f"[v8.2] uname -a PASS: {ver[0]}.{ver[1]}.{ver[2]}-FipSOs")

        # Verify /etc/resolv.conf
        resolv_out = run_shell_cmd(qmp, "cat /etc/resolv.conf", "V82_RESOLV_END")
        assert f"nameserver {EXPECTED_DNS}" in resolv_out, f"Bad /etc/resolv.conf:\n{resolv_out}"
        print(f"[v8.2] /etc/resolv.conf PASS: nameserver {EXPECTED_DNS}")

        # Verify netcfg status
        nc1 = run_shell_cmd(qmp, "netcfg status", "V82_NC1_END")
        for needle in (
            f"IP={EXPECTED_DHCP_IP}",
            f"MASK={EXPECTED_MASK}",
            f"GW={EXPECTED_GW}",
            f"DNS={EXPECTED_DNS}",
            "MODE=dhcp",
        ):
            assert needle in nc1, f"Missing '{needle}' in netcfg status:\n{nc1}"
        print("[v8.2] netcfg status (Phase 1 DHCP) PASS")

        # Verify /sys/fipsos/hwmon
        hw1 = run_shell_cmd(qmp, "cat /sys/fipsos/hwmon", "V82_HW1_END")
        for needle in (
            f"IP={EXPECTED_DHCP_IP}",
            f"MASK={EXPECTED_MASK}",
            f"GW={EXPECTED_GW}",
            f"DNS={EXPECTED_DNS}",
            "MODE=dhcp",
        ):
            assert needle in hw1, f"Missing '{needle}' in hwmon:\n{hw1}"
        print("[v8.2] /sys/fipsos/hwmon (Phase 1 DHCP) PASS")

        # Phase 1 Web Panel + UsedFr delta = +0 frames
        used_before_p1 = query_used_frames(qmp, "V82_MEM_P1_BEFORE")
        headers = start_panel(qmp)
        code, html = http_req(host_port, "GET", "/")
        assert code == 200 and b"FipSOs v8.2" in html, f"GET / failed: {code}"
        code, st_bytes = http_req(host_port, "GET", "/api/status", headers=headers)
        assert code == 200, f"GET /api/status failed: {code}"
        st = json.loads(st_bytes.decode("utf-8"))
        assert parse_version_tuple(st["version"]) >= MIN_VERSION
        assert st["net_mode"] == "dhcp", f"Expected net_mode=dhcp, got {st.get('net_mode')}"
        assert st["drivers"]["ip"] == EXPECTED_DHCP_IP, f"Bad status ip: {st['drivers']}"
        assert st["drivers"]["netmask"] == EXPECTED_MASK
        assert st["drivers"]["gateway"] == EXPECTED_GW
        assert st["drivers"]["dns"] == EXPECTED_DNS
        assert st["drivers"]["net_mode"] == "dhcp"
        stop_panel(qmp, "V82_PANEL_STOP_P1")
        time.sleep(0.5)
        used_after_p1 = query_used_frames(qmp, "V82_MEM_P1_AFTER")
        delta_p1 = used_after_p1 - used_before_p1
        assert delta_p1 == 0, f"Phase 1 memory leak: UsedFr delta = {delta_p1:+d} frames"
        print(f"[v8.2] Phase 1 Web Panel + Memory PASS (UsedFr={used_before_p1} -> {used_after_p1}, delta=+0 frames)")

        # Phase 2: Hot Static IP configuration
        used_before_p2 = query_used_frames(qmp, "V82_MEM_P2_BEFORE")
        st_cmd = f"netcfg static {EXPECTED_STATIC_IP} {EXPECTED_MASK} {EXPECTED_GW} {EXPECTED_DNS}"
        st_out = run_shell_cmd(qmp, st_cmd, "V82_STATIC_END")
        assert f"IP={EXPECTED_STATIC_IP}" in st_out and "MODE=static" in st_out, (
            f"netcfg static failed:\n{st_out}"
        )

        nc2 = run_shell_cmd(qmp, "netcfg status", "V82_NC2_END")
        assert f"IP={EXPECTED_STATIC_IP}" in nc2 and "MODE=static" in nc2, f"Bad static status:\n{nc2}"

        hw2 = run_shell_cmd(qmp, "cat /sys/fipsos/hwmon", "V82_HW2_END")
        assert f"IP={EXPECTED_STATIC_IP}" in hw2 and "MODE=static" in hw2, f"Bad static hwmon:\n{hw2}"
        print(f"[v8.2] Phase 2 Static IP PASS: {EXPECTED_STATIC_IP} (MODE=static)")

        # Reject invalid arguments
        bad1 = run_shell_cmd(qmp, "netcfg static 0.0.0.0 255.255.255.0 192.168.76.2", "V82_BAD1_END")
        assert "Error" in bad1, f"Expected error for 0.0.0.0:\n{bad1}"
        bad2 = run_shell_cmd(qmp, "netcfg static 999.1.1.1 255.255.255.0 192.168.76.2", "V82_BAD2_END")
        assert "Error" in bad2, f"Expected error for 999.1.1.1:\n{bad2}"
        nc_still = run_shell_cmd(qmp, "netcfg status", "V82_STILL_END")
        assert f"IP={EXPECTED_STATIC_IP}" in nc_still, f"Invalid netcfg mutated IP:\n{nc_still}"
        print("[v8.2] Phase 2 Invalid Argument Rejection PASS")

        # Hot DHCP renewal back to 192.168.76.50
        dhcp_out = run_shell_cmd(qmp, "netcfg dhcp", "V82_DHCP_HOT_END", timeout=25.0)
        assert f"IP={EXPECTED_DHCP_IP}" in dhcp_out and "MODE=dhcp" in dhcp_out, (
            f"Hot netcfg dhcp failed:\n{dhcp_out}"
        )
        print(f"[v8.2] Phase 2 Hot DHCP Renewal PASS: returned to {EXPECTED_DHCP_IP} (MODE=dhcp)")

        # Confirm Web Panel HTTP access after hot DHCP renewal + UsedFr delta = +0 frames
        headers2 = start_panel(qmp)
        code2, st_bytes2 = http_req(host_port, "GET", "/api/status", headers=headers2)
        assert code2 == 200, f"Phase 2 GET /api/status failed: {code2}"
        st2 = json.loads(st_bytes2.decode("utf-8"))
        assert st2["drivers"]["ip"] == EXPECTED_DHCP_IP and st2["net_mode"] == "dhcp", (
            f"Unexpected Phase 2 status: {st2['drivers']}"
        )
        stop_panel(qmp, "V82_PANEL_STOP_P2")
        time.sleep(0.5)
        used_after_p2 = query_used_frames(qmp, "V82_MEM_P2_AFTER")
        delta_p2 = used_after_p2 - used_before_p2
        assert delta_p2 == 0, f"Phase 2 memory leak: UsedFr delta = {delta_p2:+d} frames"
        print(f"[v8.2] Phase 2 Web Panel + Memory PASS (UsedFr={used_before_p2} -> {used_after_p2}, delta=+0 frames)")

        print("[v8.2] ALL CHECKS PASSED (DHCPv4 LAN 192.168.76.0/24, Static IP, Hot DHCP, Web Panel, UsedFr delta=+0).")
        return 0
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
