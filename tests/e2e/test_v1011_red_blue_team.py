"""FipSOs v10.19.1 Red Team / Blue Team E2E Suite (QEMU SMP -smp 4, PROFILE=release, Live RO).
Attacks all 5 surfaces (A-E) without softening any vector, verifies Blue Team telemetry &
/bin/fips_sec_audit, QMP 0-byte internal writes, unchanged SATA/NVMe SHA-256, and UsedFr delta = +0.
"""
import hashlib
import http.client
import json
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import time

from test_v102_firefox_wayland import assert_quarantine_zero, base, pick_free_port, v73
import test_v80_usb_storage_r8169 as usb

SERIAL = f"{base.BUILD_DIR}/v1011_redblue_serial.log"
AUTH_TOKEN = "FipSOs-RT1011-Bearer-Secret"


def sha256_file(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def pick_distinct_ports(count):
    ports = []
    while len(ports) < count:
        p = pick_free_port()
        if p not in ports:
            ports.append(p)
    return ports


def pick_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def build_nvme_fat_ext2_disk(path, tmp):
    usb.create_fat32_usb_image(path, b"NVME-REDTEAM-CANARY\n")
    root = Path(tmp) / "nvme_ext2_root"
    root.mkdir()
    (root / "origin").write_text("internal-nvme-ro\n")
    ext = Path(tmp) / "nvme.ext2"
    subprocess.run(
        [
            "mke2fs", "-q", "-F", "-t", "ext2", "-b", "4096", "-I", "128",
            "-O", "none,filetype,sparse_super,large_file", "-d", str(root), str(ext), "16M",
        ],
        check=True,
    )
    start = Path(path).stat().st_size // 512
    with Path(path).open("r+b") as f:
        f.seek(462)
        f.write(struct.pack("<B3xB3xII", 0, 0x83, start, ext.stat().st_size // 512))
        f.seek(start * 512)
        with ext.open("rb") as src:
            shutil.copyfileobj(src, f)
        f.truncate(f.tell() + 1024 * 1024)


def assert_zero_internal_writes(q):
    stats = {item["device"]: item["stats"] for item in q.cmd("query-blockstats")["return"]}
    for dev in ("sata", "nvme"):
        s = stats[dev]
        assert s["rd_bytes"] > 0, (dev, s)
        assert s["wr_bytes"] == 0 and s["wr_operations"] == 0, (dev, s)
        assert s["flush_operations"] == 0 and s.get("unmap_operations", 0) == 0, (dev, s)
    print("[PASS] QMP query-blockstats: 0 bytes written, 0 flushes, 0 discards on SATA & NVMe")


def raw_http_exchange(port, payload, recv_timeout=5.0):
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        s.settimeout(recv_timeout)
        s.sendall(payload)
        chunks = []
        while True:
            try:
                data = s.recv(4096)
                if not data:
                    break
                chunks.append(data)
            except socket.timeout:
                break
        return b"".join(chunks)


def http_status_code(raw_resp):
    first = raw_resp.split(b"\r\n", 1)[0].decode("latin1", "replace")
    parts = first.split()
    assert len(parts) >= 2 and parts[0].startswith("HTTP/"), f"Bad HTTP status line: {first!r}"
    return int(parts[1]), raw_resp


def http_get_json(port, path, token=None, expected=200):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        headers = {"Connection": "close"}
        if token:
            headers["Authorization"] = "Bearer " + token
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        body = resp.read()
        assert resp.status == expected, (path, resp.status, body[:200])
        if expected == 200:
            return json.loads(body)
        return body
    finally:
        conn.close()


def wait_marker(marker, offset, timeout=90):
    ok, _ = base.wait_for_serial(marker, timeout=timeout, offset=offset)
    assert ok, f"Missing marker {marker!r}:\n" + base.read_serial()[offset:][-2000:]


def run_suite(q, ports):
    tcp_http, tcp_closed, udp_deny, udp_closed = ports
    wait_marker("fipsos:/#", 0, timeout=90)
    boot = base.read_serial()
    assert "BOOT_MODE=LIVE" in boot, "Expected Live RO boot mode"

    v73.run_cli_cmd(q, "uname -a", "10.19.1-FipSOs")
    cpus = v73.run_cli_cmd(q, "cat /proc/cpuinfo")
    assert re.findall(r"processor\s*:\s*(\d+)", cpus) == ["0", "1", "2", "3"]
    mounts = v73.run_cli_cmd(q, "cat /proc/mounts")
    for tok in ("/mnt/fat0 vfat ro", "/mnt/nvme0 vfat ro", "/mnt/ext2 ext2 ro"):
        assert tok in mounts, mounts
    assert_quarantine_zero(q, "boot")
    baseline_frames = v73.parse_used_frames(q)

    # Surfaces A, B, C, D + Blue Team telemetry probe in Ring 3
    start = len(base.read_serial())
    v73.send_text_ext(q, "/bin/v1011_redteam_probe.elf\n")
    wait_marker("fipsos:/#", start, timeout=180)
    out = base.strip_ansi(base.read_serial()[start:])
    assert "V1011 FAIL" not in out, out[-2500:]
    for tag in (
        "V1011 SURFACE_A PASS",
        "V1011 SURFACE_B PASS",
        "V1011 SURFACE_C PASS",
        "V1011 SURFACE_D PASS",
        "V1011 BLUETEAM_TELEMETRY PASS",
        "V1011_REDTEAM_PROBE_OK",
    ):
        assert tag in out, f"Missing {tag} in probe output:\n" + out[-2500:]
    print("[PASS] Surfaces A-D + Blue Team crash/audit verification passed in Ring 3")

    assert_quarantine_zero(q, "after surfaces A-D")
    delta_ad = v73.parse_used_frames(q) - baseline_frames
    assert delta_ad == 0, f"Frame leak after Surfaces A-D: delta={delta_ad}"
    print("[PASS] Post-probe memory invariant: UsedFr delta = +0, QuarantinedFr = 0, TlbTimeouts = 0")

    # Surface E: External network Red Team (SYN scan, UDP flood, slow/zero-window, malicious HTTP)
    v73.run_cli_cmd(q, "fw add allow tcp any 8080", "agregada")
    v73.run_cli_cmd(q, "fw add deny udp any 10511", "agregada")
    v73.run_cli_cmd(q, "fw rate 6 200 400", "threshold=6 window_ticks=200 ban_ticks=400")

    start = len(base.read_serial())
    v73.send_text_ext(
        q,
        f"/bin/fipsos_httpd.elf serve 8080 --fg --token {AUTH_TOKEN} --max 12\n",
    )
    wait_marker("Escuchando HTTP/1.0", start, timeout=30)

    # E.1: Malicious HTTP payloads against hardened fipsos_httpd (400 / 401 / 403)
    code, _ = http_status_code(raw_http_exchange(tcp_http, b"GET /../../etc/passwd HTTP/1.0\r\n\r\n"))
    assert code == 403, f"Expected 403 for traversal, got {code}"
    code, _ = http_status_code(raw_http_exchange(tcp_http, b"GET /%2e%2e/%2e%2e/etc/passwd HTTP/1.0\r\n\r\n"))
    assert code == 403, f"Expected 403 for %2e%2e traversal, got {code}"
    code, _ = http_status_code(raw_http_exchange(tcp_http, b"GET /api/status\x00../../etc/passwd HTTP/1.0\r\n\r\n"))
    assert code == 400, f"Expected 400 for embedded NUL, got {code}"
    huge_hdr = b"GET /api/status HTTP/1.0\r\nX-Big: " + (b"A" * 2400) + b"\r\n\r\n"
    code, _ = http_status_code(raw_http_exchange(tcp_http, huge_hdr))
    assert code == 400, f"Expected 400 for oversized header, got {code}"
    code, _ = http_status_code(
        raw_http_exchange(tcp_http, b"GET /api/status HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n")
    )
    assert code == 400, f"Expected 400 for TE smuggling, got {code}"
    http_get_json(tcp_http, "/api/security", token=None, expected=401)
    http_get_json(tcp_http, "/api/security", token="wrong-token-12345", expected=401)

    # E.2: Slow/zero-window partial client stall must time out cleanly without hanging httpd
    with socket.create_connection(("127.0.0.1", tcp_http), timeout=10) as slow:
        slow.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
        slow.sendall(b"GET /api/status HTTP/1.0\r\nX-Slow: ")
        time.sleep(0.35)
        slow.close()
    # Immediately after slow-client disconnect, valid authenticated request must return 200 OK
    sec_before = http_get_json(tcp_http, "/api/security", token=AUTH_TOKEN, expected=200)
    assert sec_before["policy"]["live_ro"] is True and sec_before["policy"]["wx_strict"] is True
    assert sec_before["crashes"]["total"] >= 3
    fw0 = sec_before["firewall"]

    # E.3: External SYN closed-port scan + UDP closed/denied flood -> AutoBan triggers
    for _ in range(4):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setblocking(False)
        try:
            s.connect_ex(("127.0.0.1", tcp_closed))
        finally:
            time.sleep(0.03)
            s.close()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u1, \
         socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u2:
        for i in range(fw0["threshold"] + 6):
            u1.sendto(bytes([i & 0xFF]), ("127.0.0.1", udp_deny))
            u2.sendto(bytes([(i + 1) & 0xFF]), ("127.0.0.1", udp_closed))
            time.sleep(0.015)
    time.sleep(0.15)

    sec_during = http_get_json(tcp_http, "/api/security", token=AUTH_TOKEN, expected=200)
    fw1 = sec_during["firewall"]
    assert fw1["auto_bans"] >= fw0["auto_bans"] + 1 and fw1["active_bans"] >= 1, fw1
    assert fw1["rate_drops"] > fw0["rate_drops"] and fw1["drops"] > fw0["drops"], fw1
    print("[PASS] Surface E: HTTP 400/401/403/200, slow-client resilience, SYN/UDP flood -> AutoBan", fw1)

    # Wait for temporary AutoBan expiry (400 ticks @ 100 Hz = 4s + margin)
    time.sleep(fw1["ban_ticks"] / 100 + 2.0)
    sec_after = http_get_json(tcp_http, "/api/security", token=AUTH_TOKEN, expected=200)
    assert sec_after["firewall"]["active_bans"] == 0, sec_after["firewall"]
    # Drain remaining --max slot so httpd exits cleanly
    http_get_json(tcp_http, "/api/status", token=AUTH_TOKEN, expected=200)
    wait_marker("fipsos:/#", start, timeout=30)

    # E.4: Verify gateway connectivity (conntrack reply works; gateway is NOT bricked)
    v73.run_cli_cmd(q, "ping", "Ping ICMP/ARP a 10.0.2.2 completado con exito.")
    print("[PASS] Surface E: Gateway ARP/ICMP healthy and temporary AutoBan expired cleanly")

    # E.4b: Also verify kernel webpanel rejects traversal/oversized/missing-token & accepts valid token
    panel = v73.run_cli_cmd(q, "webpanel start 8080", "Token")
    try:
        ptok = re.search(r"Token[^:]*:\s*([!-~]{12,127})", panel)[1]
        code, _ = http_status_code(raw_http_exchange(tcp_http, b"GET /../../etc/passwd HTTP/1.1\r\nHost: x\r\n\r\n"))
        assert code == 403, f"webpanel traversal expected 403, got {code}"
        code, _ = http_status_code(raw_http_exchange(tcp_http, b"GET /api/status HTTP/1.1\r\nX-Big: " + b"B" * 4200 + b"\r\n\r\n"))
        assert code in (400, 431), f"webpanel oversized expected 400/431, got {code}"
        http_get_json(tcp_http, "/api/security", token=None, expected=401)
        http_get_json(tcp_http, "/api/security", token="invalid-tok-xyz", expected=401)
        wp_sec = http_get_json(tcp_http, "/api/security", token=ptok, expected=200)
        assert wp_sec["policy"]["live_ro"] is True and wp_sec["crashes"]["total"] >= 3
    finally:
        v73.run_cli_cmd(q, "webpanel stop", "detenido")
    print("[PASS] Surface E: Kernel webpanel 400/401/403/431 & Bearer 200 verified")

    # E.5: Verify /bin/fips_sec_audit single-screen Blue Team report
    audit_out = v73.run_cli_cmd(q, "/bin/fips_sec_audit", "FipSOs Blue Team Security Audit")
    for expected_tok in (
        "Live RO Policy : ACTIVE",
        "W^X Enforcement : STRICT",
        "QuarantinedFr=0",
        "TlbTimeouts=0",
        "PF_NX",
        "SECCOMP_KILL",
        "SIGRETURN_REJECT",
    ):
        assert expected_tok in audit_out, f"Missing {expected_tok} in fips_sec_audit:\n{audit_out}"
    print("[PASS] /bin/fips_sec_audit single-screen Blue Team report verified")

    assert_zero_internal_writes(q)
    assert_quarantine_zero(q, "final")
    delta_final = v73.parse_used_frames(q) - baseline_frames
    assert delta_final == 0, f"Final UsedFr delta={delta_final} (expected 0)"
    serial = base.read_serial()
    assert not re.search(r"\[(PANIC|KERNEL FAULT|KERNEL PANIC)\]", serial), "Kernel panic detected!"
    print("[PASS] Final invariants: UsedFr delta = +0, QuarantinedFr = 0, TlbTimeouts = 0, 0 Ring 0 faults")


def main():
    Path(SERIAL).write_bytes(b"")
    base.SERIAL_LOG = v73.SERIAL_LOG = SERIAL
    qmp_port, tcp_http, tcp_closed = pick_distinct_ports(3)
    udp_deny, udp_closed = pick_udp_port(), pick_udp_port()
    while udp_closed == udp_deny:
        udp_closed = pick_udp_port()

    with tempfile.TemporaryDirectory() as tmp:
        sata = Path(tmp) / "sata_canary.img"
        nvme = Path(tmp) / "nvme_canary.img"
        usb.create_fat32_usb_image(sata, b"SATA-REDTEAM-CANARY\n")
        build_nvme_fat_ext2_disk(nvme, tmp)
        sata_sha_before = sha256_file(sata)
        nvme_sha_before = sha256_file(nvme)

        cmd = [
            "qemu-system-x86_64", "-M", "q35", "-cpu", "max", "-smp", "4", "-m", "512M",
            "-display", "none", "-no-reboot",
            "-serial", "file:" + SERIAL,
            "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
            "-drive", f"id=sata,file={sata},format=raw,if=none",
            "-device", "ide-hd,drive=sata,bus=ide.0",
            "-drive", f"id=nvme,file={nvme},format=raw,if=none",
            "-device", "nvme,serial=rt1011nvme,drive=nvme",
            "-netdev",
            f"user,id=net0,"
            f"hostfwd=tcp:127.0.0.1:{tcp_http}-:8080,"
            f"hostfwd=tcp:127.0.0.1:{tcp_closed}-:10512,"
            f"hostfwd=udp:127.0.0.1:{udp_deny}-:10511,"
            f"hostfwd=udp:127.0.0.1:{udp_closed}-:10513",
            "-device", "e1000e,netdev=net0",
            "-boot", "d", "-cdrom", base.ISO_PATH,
        ]
        proc = subprocess.Popen(cmd)
        q = None
        try:
            q = base.QmpClient(qmp_port, timeout=30)
            run_suite(q, (tcp_http, tcp_closed, udp_deny, udp_closed))
            v73.send_text_ext(q, "poweroff\n")
            assert proc.wait(timeout=30) == 0, "ACPI S5 poweroff did not exit cleanly"
            assert "apagando ACPI S5" in base.read_serial()
        finally:
            if q is not None:
                q.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait()

        sata_sha_after = sha256_file(sata)
        nvme_sha_after = sha256_file(nvme)
        assert sata_sha_after == sata_sha_before, (sata_sha_before, sata_sha_after)
        assert nvme_sha_after == nvme_sha_before, (nvme_sha_before, nvme_sha_after)
        print(f"[PASS] SHA-256 unchanged: SATA={sata_sha_after[:16]}... NVMe={nvme_sha_after[:16]}...")

    print("=== FipSOs v10.19.1 RED TEAM / BLUE TEAM SUITE PASSED ===")


if __name__ == "__main__":
    main()
