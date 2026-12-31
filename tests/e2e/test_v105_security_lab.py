"""Run on the release ISO with probes. All network stimuli stay on QEMU's private user network."""
import http.client
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time

from test_v102_firefox_wayland import assert_quarantine_zero, base, pick_free_port, v73

SERIAL = f"{base.BUILD_DIR}/v10161_v105_lab_serial.log"
CATEGORIES = {"SECCOMP", "SIGRETURN_ABI", "ISOLATION", "MEMORY_ABI", "FIREWALL"}


def http_get(port, path, token=None, expected=200):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        headers = {"Connection": "close"}
        if token:
            headers["Authorization"] = "Bearer " + token
        conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        body = response.read()
        assert response.status == expected, (path, response.status, body[:150])
        assert len(body) == int(response.getheader("Content-Length"))
        if expected == 401:
            return
        if path == "/":
            assert b"/api/security" in body and b"HTTP File Server" in body
            return
        assert response.getheader("Content-Type").startswith("application/json")
        if path == "/api/security":
            assert len(body) < 8192 and b"0xffff" not in body.lower()
        return json.loads(body)
    finally:
        conn.close()


def check_report(data):
    assert data["capacity"] == 256 and set(data["categories"]) == CATEGORIES
    assert all(n > 0 for n in data["categories"].values())
    assert data["seq"] == sum(data["categories"].values())
    crashes = data["crashes"]
    assert crashes["total"] >= 3 and 0 < len(crashes["recent"]) <= 6
    for crash in crashes["recent"]:
        assert re.fullmatch(r"[A-Za-z0-9+_.-]{1,15}", crash["name"])
        assert re.fullmatch(r"[A-Z0-9_]{1,24}", crash["cause"])
    events = data["events"]
    assert 0 < len(events) <= 24
    assert [e["seq"] for e in events] == list(range(data["seq"] - len(events) + 1, data["seq"] + 1))
    for e in events:
        assert set(e) == {"seq", "tick", "pid", "category", "action", "code"}
        assert e["category"] in CATEGORIES and isinstance(e["code"], int)
        assert e["tick"] > 0 and (e["pid"] == 0) == (e["category"] == "FIREWALL")
    assert all(a["tick"] <= b["tick"] for a, b in zip(events, events[1:]))
    assert all(data["seccomp"][k] > 0 for k in ("errnos", "kills", "traps", "installs", "verifier_rejects"))
    return data["firewall"]


def wait(marker, offset, timeout=45):
    assert base.wait_for_serial(marker, timeout=timeout, offset=offset)[0], base.read_serial()[offset:][-1800:]


def run(q, tcp_port, udp_port):
    wait("fipsos:/#", 0, 90)
    v73.run_cli_cmd(q, "uname -a", "10.17.0-FipSOs")
    cpus = v73.run_cli_cmd(q, "cat /proc/cpuinfo")
    assert re.findall(r"processor\s*:\s*(\d+)", cpus) == ["0", "1", "2", "3"]
    assert_quarantine_zero(q, "boot")
    baseline = v73.parse_used_frames(q)
    v73.run_cli_cmd(q, "fw add allow tcp any 8080", "agregada")
    v73.run_cli_cmd(q, "fw add deny udp any 10505", "agregada")
    v73.run_cli_cmd(q, "fw rate 7 200 500", "threshold=7 window_ticks=200 ban_ticks=500")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as wire:
        wire.connect(("127.0.0.1", udp_port))
        start = len(base.read_serial())
        v73.send_text_ext(q, "/bin/v105_security_lab.elf\n")
        wait("V105 READY WIRE", start, 90)
        wire.send(b"lab: E")
        wait("fipsos:/#", start)
        out = base.strip_ansi(base.read_serial()[start:])
        assert "V105 FAIL" not in out and "V105_SECURITY_LAB_OK" in out, out[-1800:]
        for block in "ABCDE":
            assert out.count(f"V105 {block} PASS") == 1, out[-1800:]
        print("[PASS] A-E, isolated fatal signals, EFAULT, seccomp, namespaces, EMFILE and audit")
        assert v73.parse_used_frames(q) == baseline
        start = len(base.read_serial())
        v73.send_text_ext(q, "/bin/fipsos_httpd.elf serve 8080 --fg --max 5\n")
        wait("Escuchando HTTP/1.0", start)
        before = http_get(tcp_port, "/api/security")
        fw0 = check_report(before)
        assert (fw0["threshold"], fw0["window_ticks"], fw0["ban_ticks"]) == (7, 200, 500)
        assert fw0["rules"] == 2 and fw0["drops"] >= 1 and fw0["active_bans"] == 0
        assert any(e["action"] == "RULE_DROP" and e["code"] == 10505 for e in before["events"])
        http_get(tcp_port, "/")
        for i in range(fw0["threshold"] + 5):
            wire.send(bytes([i]))
            time.sleep(.01)
        time.sleep(.12)
        during = http_get(tcp_port, "/api/security")
        fw = check_report(during)
        print("[WIRE]", fw)
        assert fw["auto_bans"] == fw0["auto_bans"] + 1 and fw["active_bans"] == 1
        assert fw["rate_drops"] > fw0["rate_drops"] and fw["drops"] > fw0["drops"]
        assert {"RULE_DROP", "AUTO_BAN", "RATE_DROP"} <= {e["action"] for e in during["events"]}
        status = http_get(tcp_port, "/api/status")
        assert status["version"] == "10.17.0-FipSOs" and status["ok"] is True
        # FipSOs uses 100 Hz ticks. Leave margin for the emulated timer.
        time.sleep(fw["ban_ticks"] / 100 + 2)
        after = check_report(http_get(tcp_port, "/api/security"))
        assert after["active_bans"] == 0 and after["auto_bans"] == fw["auto_bans"], after
        wait("fipsos:/#", start)
    print("[PASS] HTTP /, /api/security, /api/status and temporary ban expiry")
    perf = v73.run_cli_cmd(q, "cat /proc/perf", "firewall_rate_drops:")
    for name in ("auto_bans", "rate_drops", "active_bans"):
        assert re.search(rf"firewall_{name}:\s+{after[name]}\b", perf), perf[-1000:]
    # The administrative panel uses a distinct server and requires a bearer token.
    panel = v73.run_cli_cmd(q, "webpanel start 8080", "Token")
    try:
        token = re.search(r"Token[^:]*:\s*([!-~]{12,127})", panel)[1]
        http_get(tcp_port, "/api/security", expected=401)
        admin = check_report(http_get(tcp_port, "/api/security", token))
        assert admin["auto_bans"] == after["auto_bans"]
        assert http_get(tcp_port, "/api/firewall", token)["rate_drops"] == admin["rate_drops"]
        assert http_get(tcp_port, "/api/status", token)["version"] == "10.17.0-FipSOs"
    finally:
        v73.run_cli_cmd(q, "webpanel stop", "detenido")
    print("[PASS] Administrative panel 401/200 and firewall counters")
    assert_quarantine_zero(q, "after lab")
    delta = v73.parse_used_frames(q) - baseline
    assert delta == 0, delta
    serial = base.read_serial()
    assert not re.search(r"\[(PANIC|KERNEL FAULT)\]", serial)
    print("[PASS] UsedFr delta = +0 frames, QuarantinedFr = 0, TlbTimeouts = 0, no kernel faults")


def main():
    Path(SERIAL).write_bytes(b"")
    base.SERIAL_LOG = v73.SERIAL_LOG = SERIAL
    qmp_port, tcp_port = pick_free_port(), pick_free_port()
    while qmp_port == tcp_port:
        tcp_port = pick_free_port()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        udp_port = s.getsockname()[1]
    with tempfile.TemporaryDirectory() as tmp:
        disk = os.path.join(tmp, "sata.img")
        v73.create_raw_disk(disk, 2048)
        proc = subprocess.Popen([
            "qemu-system-x86_64", "-M", "q35", "-cpu", "max", "-smp", "4", "-m", "512M",
            "-display", "none", "-no-reboot", "-no-shutdown", "-serial", "file:" + SERIAL,
            "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
            "-drive", f"id=sata,file={disk},format=raw,if=none", "-device", "ide-hd,drive=sata,bus=ide.0",
            "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{tcp_port}-:8080,"
                       f"hostfwd=udp:127.0.0.1:{udp_port}-:10505",
            "-device", "e1000e,netdev=net0", "-boot", "d", "-cdrom", base.ISO_PATH,
        ])
        q = None
        try:
            q = base.QmpClient(qmp_port)
            run(q, tcp_port, udp_port)
        finally:
            v73.stop_qemu(proc, q)
    print("=== FipSOs v10.17.0 SECURITY LAB PASSED ===")


if __name__ == "__main__":
    main()
