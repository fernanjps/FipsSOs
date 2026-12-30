#!/usr/bin/env python3
"""FipSOs v8.2.1 QEMU SMP checks for DHCP on a LAN, hot netcfg and bounded fallback."""

import http.client
import json
import os
import re
import socket
import subprocess
import time
from contextlib import contextmanager

import test_v51_layer3_suite as base
import test_v80_usb_storage_r8169 as v80

REPO_DIR = base.REPO_DIR
ISO_PATH = os.environ.get("FIPSOS_V821_ISO", base.ISO_PATH)
LOG_PREFIX = os.path.join(REPO_DIR, "build", os.environ.get("FIPSOS_V821_LOG_PREFIX", "v821"))
SATA_DISK = f"{LOG_PREFIX}_test_sata.img"
SERIAL_LOG = f"{LOG_PREFIX}_serial.log"
QEMU_LOG = f"{LOG_PREFIX}_qemu.log"

MIN_VERSION = (8, 2, 0)
DHCP_IP = "192.168.76.50"
STATIC_IP = "192.168.76.77"
MASK = "255.255.255.0"
DHCP_GW = "192.168.76.2"
DHCP_DNS = "192.168.76.3"
STATIC_GW = "192.168.76.254"
STATIC_DNS = "192.168.76.123"
STATIC = {"mode": "static", "ip": STATIC_IP, "netmask": MASK, "gateway": STATIC_GW, "dns": STATIC_DNS}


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
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        txt = read_log()
        idx = txt.find(needle, start_pos)
        if idx != -1:
            return idx + len(needle)
        time.sleep(0.2)
    tail = read_log()[-1400:]
    raise TimeoutError(f"Timeout waiting for '{needle}' in {SERIAL_LOG}.\nTail:\n{tail}")


def run_shell_cmd(uart: socket.socket, cmd: str, tag: str, timeout: float = 20.0) -> str:
    pos = len(read_log())
    uart.sendall(f"{cmd}\r".encode("ascii"))
    try:
        end_pos = wait_log("fipsos:/#", timeout=timeout, start_pos=pos)
    except TimeoutError as error:
        raise TimeoutError(f"{tag} running {cmd!r}: {error}") from error
    return read_log()[pos:end_pos]


def query_used_frames(uart: socket.socket, tag: str) -> int:
    snippet = run_shell_cmd(uart, "cat /proc/meminfo", tag, timeout=20.0)
    m_tot = re.search(r"MemTotal:\s+(\d+)\s+kB", snippet)
    m_free = re.search(r"MemFree:\s+(\d+)\s+kB", snippet)
    assert m_tot and m_free, f"MemTotal/MemFree not found for {tag} in:\n{snippet}"
    return (int(m_tot.group(1)) - int(m_free.group(1))) // 4


def parse_version_tuple(text: str, pattern: str = r"(\d+)\.(\d+)(?:\.(\d+))?-FipSOs") -> tuple[int, int, int]:
    m = re.search(pattern, text)
    assert m, f"Could not parse FipSOs version from:\n{text}"
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or "0"))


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


def start_panel(uart: socket.socket) -> dict[str, str]:
    pos = len(read_log())
    uart.sendall(b"webpanel start\r")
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


def stop_panel(uart: socket.socket, tag: str) -> None:
    out = run_shell_cmd(uart, "webpanel stop", tag, timeout=15.0)
    assert "Panel Web detenido" in out, f"webpanel stop failed:\n{out}"


@contextmanager
def boot_qemu(netdev: str, uart_port: int, qemu_log: str):
    v80.create_blank_disk(SATA_DISK, 32)
    if os.path.exists(SERIAL_LOG):
        os.remove(SERIAL_LOG)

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
        "-netdev", netdev,
        "-device", "e1000e,netdev=net0",
        "-chardev", (
            f"socket,id=uart,host=127.0.0.1,port={uart_port},server=on,wait=off,logfile={SERIAL_LOG}"
        ),
        "-serial", "chardev:uart",
        "-display", "none",
        "-no-reboot",
    ]
    with open(qemu_log, "w") as qlog:
        proc = subprocess.Popen(qemu_cmd, stdout=qlog, stderr=subprocess.STDOUT)

    try:
        deadline = time.monotonic() + 10
        while True:
            try:
                uart = socket.create_connection(("127.0.0.1", uart_port), timeout=5)
                break
            except OSError:
                if proc.poll() is not None or time.monotonic() >= deadline:
                    raise
                time.sleep(0.1)
        with uart:
            wait_log("fipsos:/#", timeout=45.0)
            yield uart
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def assert_config(uart, tag, ip, mode, gateway, dns):
    expected = (f"IP={ip}", f"MASK={MASK}", f"GW={gateway}", f"DNS={dns}", f"MODE={mode}")
    for index, command in enumerate(("netcfg status", "cat /sys/fipsos/hwmon")):
        out = run_shell_cmd(uart, command, f"{tag}_CFG{index}")
        assert all(value in out for value in expected), out
    resolv = run_shell_cmd(uart, "cat /etc/resolv.conf", f"{tag}_DNS")
    assert f"nameserver {dns}\n" in resolv, resolv
    hosts = run_shell_cmd(uart, "cat /etc/hosts", f"{tag}_HOSTS")
    assert f"127.0.0.1 localhost\n{gateway} host\n" in hosts, hosts


def assert_panel(port, headers, ip, mode, gateway, dns):
    status, body = http_req(port, "GET", "/api/status", headers)
    assert status == 200, (status, body)
    result = json.loads(body)
    assert parse_version_tuple(result["version"]) >= MIN_VERSION, result["version"]
    assert result["net_mode"] == mode, result
    for key, value in {"ip": ip, "netmask": MASK, "gateway": gateway, "dns": dns, "net_mode": mode}.items():
        assert result["drivers"][key] == value, result["drivers"]


def post_config(port, headers, payload):
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return http_req(port, "POST", "/api/netcfg", {**headers, "Content-Type": "application/json"}, body)


def assert_frames(uart, before, tag):
    after = query_used_frames(uart, f"{tag}_MEM_AFTER")
    delta = after - before
    assert delta == 0, f"{tag}: UsedFr delta = {delta:+d} frames ({before} -> {after})"
    print(f"[v8.2.1] {tag} PASS, UsedFr delta = +0 frames ({before} -> {after})")


def test_lan():
    ports = set()
    while len(ports) < 3:
        ports.add(pick_free_port())
    uart_port, dhcp_port, static_port = ports
    netdev = (
        f"user,id=net0,net=192.168.76.0/24,dhcpstart={DHCP_IP},"
        f"hostfwd=tcp:127.0.0.1:{dhcp_port}-{DHCP_IP}:8080,"
        f"hostfwd=tcp:127.0.0.1:{static_port}-{STATIC_IP}:8080"
    )
    with boot_qemu(netdev, uart_port, QEMU_LOG) as uart:
        assert f"DHCPACK confirmado: IP={DHCP_IP}" in read_log()
        assert parse_version_tuple(run_shell_cmd(uart, "uname -r", "V821_UNAME")) >= MIN_VERSION
        assert_config(uart, "V821_BOOT", DHCP_IP, "dhcp", DHCP_GW, DHCP_DNS)
        print(f"[v8.2.1] DHCP on custom LAN PASS ({DHCP_IP}/{MASK})")

        before = query_used_frames(uart, "V821_MEM_BEFORE")
        probe = run_shell_cmd(uart, "/bin/v77_caps_probe.elf --netcfg-caps", "V821_CAPS_END")
        assert "NETCFG_CAPS_OK rc=-13" in probe, probe
        print("[v8.2.1] ioctl without CAP_NET PASS (-EACCES for status, DHCP and static)")
        headers = start_panel(uart)
        status, body = http_req(dhcp_port, "GET", "/")
        assert status == 200, (status, body[:80])
        assert parse_version_tuple(
            body.decode("utf-8"), r"FipSOs v(\d+)\.(\d+)(?:\.(\d+))?\b"
        ) >= MIN_VERSION, body[:500]
        assert_panel(dhcp_port, headers, DHCP_IP, "dhcp", DHCP_GW, DHCP_DNS)

        status, _ = post_config(dhcp_port, {}, b"malformed")
        assert status == 401, status
        for invalid in (
            b'{"mode":"dhcp",}',
            b'{"mode":"dhcp","mode":"dhcp"}',
            b'{"mode":"dhcp","ip":"0.0.0.0"}',
            {**STATIC, "netmask": "255.0.255.0"},
            {**STATIC, "ip": "192.168.76.0"},
            {**STATIC, "ip": "192.168.76.255"},
            {**STATIC, "ip": "999.1.1.1"},
            {**STATIC, "gateway": "192.168.77.2"},
        ):
            status, body = post_config(dhcp_port, headers, invalid)
            assert status == 400, (invalid, status, body)
        bad_mask = run_shell_cmd(
            uart, f"netcfg static {STATIC_IP} 255.0.255.0 {DHCP_GW}", "V821_BAD_MASK"
        )
        assert "Error" in bad_mask, bad_mask
        assert_panel(dhcp_port, headers, DHCP_IP, "dhcp", DHCP_GW, DHCP_DNS)
        print("[v8.2.1] Web auth, JSON, IP and mask rejections PASS")

        status, body = post_config(dhcp_port, headers, STATIC)
        assert status == 200 and json.loads(body) == {"ok": True, "mode": "static", "deferred": True}, (status, body)
        assert_config(uart, "V821_WEB_STATIC", STATIC_IP, "static", STATIC_GW, STATIC_DNS)
        assert_panel(static_port, headers, STATIC_IP, "static", STATIC_GW, STATIC_DNS)

        start_pos = len(read_log())
        status, body = post_config(static_port, headers, {"mode": "dhcp"})
        assert status == 200 and json.loads(body) == {"ok": True, "mode": "dhcp", "deferred": True}, (status, body)
        wait_log(f"DHCPACK confirmado: IP={DHCP_IP}", start_pos=start_pos)
        assert_config(uart, "V821_WEB_DHCP", DHCP_IP, "dhcp", DHCP_GW, DHCP_DNS)
        assert_panel(dhcp_port, headers, DHCP_IP, "dhcp", DHCP_GW, DHCP_DNS)
        print("[v8.2.1] Full wire POST responses and panel reconnect after both IP changes PASS")

        cmd = f"netcfg static {STATIC_IP} {MASK} {STATIC_GW} {STATIC_DNS}"
        out = run_shell_cmd(uart, cmd, "V821_CLI_STATIC")
        assert f"IP={STATIC_IP}" in out and "MODE=static" in out, out
        out = run_shell_cmd(uart, "netcfg dhcp", "V821_CLI_DHCP")
        assert f"IP={DHCP_IP}" in out and "MODE=dhcp" in out, out
        assert_config(uart, "V821_CLI_DHCP", DHCP_IP, "dhcp", DHCP_GW, DHCP_DNS)
        assert_panel(dhcp_port, headers, DHCP_IP, "dhcp", DHCP_GW, DHCP_DNS)

        files = run_shell_cmd(uart, "/bin/v77_caps_probe.elf --netcfg-files", "V821_FILES_END")
        assert "NETCFG_FILES_OK" in files, files
        print("[v8.2.1] Open resolver and hosts descriptors PASS (read, fstat, and SEEK_END)")

        stop_panel(uart, "V821_PANEL_STOP")
        assert_frames(uart, before, "LAN")


def test_no_dhcp():
    global SERIAL_LOG
    SERIAL_LOG = f"{LOG_PREFIX}_fallback_serial.log"
    # A QEMU hub has an up Ethernet link and no DHCP service or forwarding backend.
    with boot_qemu("hubport,id=net0,hubid=0", pick_free_port(), f"{LOG_PREFIX}_fallback_qemu.log") as uart:
        serial = read_log()
        assert "[ostd::net::dhcp] DORA intento 3/3" in serial, serial[-1400:]
        assert "fallback IP=10.0.2.15/24" in serial, serial[-1400:]
        assert_config(uart, "V821_FALLBACK", "10.0.2.15", "fallback", "10.0.2.2", "10.0.2.3")
        before = query_used_frames(uart, "V821_FALLBACK_MEM_BEFORE")
        for attempt in range(2):
            out = run_shell_cmd(uart, "netcfg dhcp", f"V821_NO_DHCP_{attempt}")
            assert "Error renovando DHCPv4" in out, out
        assert_config(uart, "V821_FALLBACK_AFTER", "10.0.2.15", "fallback", "10.0.2.2", "10.0.2.3")
        assert_frames(uart, before, "Fallback")


def main() -> int:
    assert os.path.exists(ISO_PATH), f"Missing ISO: {ISO_PATH}"
    print("[v8.2.1] Testing SMP DHCP and live netcfg on 192.168.76.0/24")
    test_lan()
    test_no_dhcp()
    print("[v8.2.1] ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
