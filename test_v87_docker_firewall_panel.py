#!/usr/bin/env python3
"""
FipSOs v8.7.1 End-to-End Verification Suite:
  1. Verifies uname -r >= (8, 7, 1) and FipSOs v8.7.1 banners in QEMU SMP (PROFILE=release).
  2. Imports alpine:mini on NVMe ext2, launches detached container with bind mount /mnt/usb0:/data
     and env -e MODE=v87, verifies docker ps, docker logs, docker exec, host persistence on
     /mnt/usb0/docker_vol.txt, docker stop + docker rm, and UsedFr delta == +0 frames.
  3. Verifies Ring 0 Firewall: ICMP allow -> fw add deny icmp any any -> blocked + rx_dropped > 0
     -> fw del 1 -> ICMP recovered, plus -EACCES without CAP_NET (/bin/v77_caps_probe.elf --fw-caps).
  4. Verifies authenticated Web Panel endpoints GET/POST /api/containers, /api/containers/action,
     GET/POST /api/firewall (including 401 without token and 400 on invalid rule), and UsedFr delta == +0.
"""

import http.client
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time

import test_v51_layer3_suite as base
import test_v73_alpine_musl_container as v73

REPO_DIR = base.REPO_DIR
BUILD_DIR = os.path.join(REPO_DIR, "build")
SATA_IMG = os.path.join(BUILD_DIR, "test_v87_sata.img")
NVME_IMG = os.path.join(BUILD_DIR, "test_v87_nvme.img")
USB_IMG = os.path.join(BUILD_DIR, "test_v87_usb.img")
ALPINE_TAR = os.path.join(BUILD_DIR, "alpine-v87.tar")
LOG_PREFIX = os.environ.get("FIPSOS_V87_LOG_PREFIX", "v871")
SERIAL_LOG = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_serial.log")
QEMU_LOG = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_qemu.log")
QMP_PORT = 4527
MIN_VERSION = (8, 7, 1)
USB_SEED_TEXT = b"USB_SEED_V87_PERSIST_OK\n"


def parse_version_tuple(text: str) -> tuple[int, int, int]:
    match = re.search(r"\b(\d+)\.(\d+)(?:\.(\d+))?-FipSOs\b", text)
    assert match is not None, f"Could not parse FipSOs version from:\n{text}"
    return tuple(int(g or "0") for g in match.groups())


def parse_banner_version(text: str) -> tuple[int, int, int]:
    match = re.search(r"FipSOs v(\d+)\.(\d+)(?:\.(\d+))?", text)
    assert match is not None, f"Missing FipSOs version banner:\n{text[:2500]}"
    return tuple(int(g or "0") for g in match.groups())


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def create_fat32_usb_with_seed(path: str, filename_83: bytes, payload: bytes) -> None:
    """Builds a 36 MiB MBR + FAT32 USB mass-storage image containing `usb_seed.txt`."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    total_sectors = 73728  # 36 MiB
    part_start = 2048
    part_sectors = total_sectors - part_start
    reserved = 32
    num_fats = 2
    fat_sectors = 560
    root_cluster = 2

    img = bytearray(total_sectors * 512)
    img[446:462] = struct.pack("<BBBBBBBBII", 0x00, 0, 0, 0, 0x0C, 0, 0, 0, part_start, part_sectors)
    img[510:512] = b"\x55\xAA"

    vbr_off = part_start * 512
    vbr = bytearray(512)
    vbr[0:3] = b"\xEB\x58\x90"
    vbr[3:11] = b"FIPSOS87"
    struct.pack_into("<H", vbr, 11, 512)
    vbr[13] = 1
    struct.pack_into("<H", vbr, 14, reserved)
    vbr[16] = num_fats
    vbr[21] = 0xF8
    struct.pack_into("<I", vbr, 28, part_start)
    struct.pack_into("<I", vbr, 32, part_sectors)
    struct.pack_into("<I", vbr, 36, fat_sectors)
    struct.pack_into("<I", vbr, 44, root_cluster)
    struct.pack_into("<H", vbr, 48, 1)
    struct.pack_into("<H", vbr, 50, 6)
    vbr[66] = 0x29
    struct.pack_into("<I", vbr, 67, 0x8700_2026)
    vbr[71:82] = b"FIPSOS_USB0"
    vbr[82:90] = b"FAT32   "
    vbr[510:512] = b"\x55\xAA"
    img[vbr_off:vbr_off + 512] = vbr

    fsi_off = (part_start + 1) * 512
    struct.pack_into("<I", img, fsi_off + 0, 0x41615252)
    struct.pack_into("<I", img, fsi_off + 484, 0x61417272)
    struct.pack_into("<I", img, fsi_off + 488, 0xFFFFFFFF)
    struct.pack_into("<I", img, fsi_off + 492, 4)
    img[fsi_off + 510:fsi_off + 512] = b"\x55\xAA"

    data_start = part_start + reserved + num_fats * fat_sectors
    root_off = data_start * 512
    file_cluster = 3
    for fidx in range(num_fats):
        fat_off = (part_start + reserved + fidx * fat_sectors) * 512
        struct.pack_into("<IIII", img, fat_off, 0x0FFFFFF8, 0x0FFFFFFF, 0x0FFFFFFF, 0x0FFFFFFF)

    ent = bytearray(32)
    ent[0:11] = filename_83.ljust(11, b" ")[:11]
    ent[11] = 0x20
    struct.pack_into("<H", ent, 20, (file_cluster >> 16) & 0xFFFF)
    struct.pack_into("<H", ent, 26, file_cluster & 0xFFFF)
    struct.pack_into("<I", ent, 28, len(payload))
    img[root_off:root_off + 32] = ent

    file_off = (data_start + (file_cluster - 2)) * 512
    img[file_off:file_off + len(payload)] = payload

    with open(path, "wb") as f:
        f.write(img)


def launch_qemu_v87(web_port: int) -> subprocess.Popen:
    for p in (SERIAL_LOG, QEMU_LOG):
        if os.path.exists(p):
            os.remove(p)
    cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "EPYC,+hypervisor,+avx2",
        "-smp", "2",
        "-m", "512M",
        "-cdrom", base.ISO_PATH,
        "-drive", f"id=satadisk,file={SATA_IMG},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-drive", f"id=nvmedisk,file={NVME_IMG},format=raw,if=none",
        "-device", "nvme,drive=nvmedisk,serial=FIPSOSNVME87",
        "-device", "qemu-xhci,id=xhci",
        "-drive", f"id=usbstick,file={USB_IMG},format=raw,if=none",
        "-device", "usb-storage,id=usb0,bus=xhci.0,drive=usbstick",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{web_port}-:8080",
        "-device", "e1000e,netdev=net0",
        "-serial", f"file:{SERIAL_LOG}",
        "-qmp", f"tcp:127.0.0.1:{QMP_PORT},server,nowait",
        "-display", "none",
    ]
    log_fh = open(QEMU_LOG, "wb")
    proc = subprocess.Popen(cmd, stdout=log_fh, stderr=subprocess.STDOUT)
    time.sleep(1.5)
    return proc


def http_req(port: int, method: str, path: str, headers: dict | None = None, body: bytes | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, data
    finally:
        conn.close()


def main() -> int:
    print("=== FipSOs v8.7.1 E2E Suite: Docker Lifecycle, Ring 0 Firewall & Web Panel ===")
    v73.DISK_PATH = SATA_IMG
    v73.NVME_PATH = NVME_IMG
    v73.SERIAL_LOG = SERIAL_LOG
    v73.QMP_PORT = QMP_PORT
    base.SERIAL_LOG = SERIAL_LOG

    v73.inspect_and_unpack_alpine(ALPINE_TAR)
    v73.create_raw_disk(SATA_IMG, 64)
    v73.build_nvme_with_alpine_ext2(NVME_IMG, ALPINE_TAR)
    create_fat32_usb_with_seed(USB_IMG, b"USB_SEEDTXT", USB_SEED_TEXT)

    web_port = pick_free_port()
    proc = launch_qemu_v87(web_port)
    qmp = None
    try:
        qmp = base.QmpClient(QMP_PORT)
        ok, _ = base.wait_for_serial("fipsos:/#", timeout=55.0)
        assert ok, f"Boot failed:\n{base.read_serial()[-1500:]}"

        boot_log = base.strip_ansi(base.read_serial())
        banner_ver = parse_banner_version(boot_log)
        assert banner_ver >= MIN_VERSION, f"Expected FipSOs banner >= {MIN_VERSION}, got {banner_ver}"

        uname_out = v73.run_cli_cmd(qmp, "uname -r", "-FipSOs")
        ver = parse_version_tuple(uname_out)
        assert ver >= MIN_VERSION, f"Expected version >= {MIN_VERSION}, got {ver}"
        print(f"[PASS] uname -r = {ver[0]}.{ver[1]}.{ver[2]}-FipSOs (banner >= v8.7.1)")

        # 1. Import Alpine image onto /mnt/ext2
        v73.run_cli_cmd(qmp, "docker import /mnt/ext2/alpine.tar alpine:mini", "Importado 'alpine:mini'", timeout=120.0)

        probe = v73.run_cli_cmd(qmp, "/bin/v871_sendfile_probe.elf", "SENDFILE_QA_OK", timeout=15.0)
        assert "SENDFILE_QA_OK" in probe, probe
        print("[PASS] sendfile offsets and dup2 verified for files, pipes, PTYs and the console")

        # 2. Full Docker container lifecycle (-d, --name, -v /mnt/usb0:/data, -e MODE=v87, ps, logs, exec, stop, rm)
        used_before_ctr = v73.parse_used_frames(qmp)
        run_cmd = (
            'docker run -d --name worker1 -v /mnt/usb0:/data -e MODE=v87 '
            'alpine:mini /bin/sh -c "echo WORKER_READY_$MODE; cat /data/usb_seed.txt; '
            'echo FROM_CONTAINER > /data/docker_vol.txt; sleep 60"'
        )
        run_out = v73.run_cli_cmd(qmp, run_cmd, "fipsos:/#", timeout=30.0)
        print(f"[INFO] docker run -d output: {run_out.strip().splitlines()[:3]}")
        time.sleep(1.5)

        ps_out = v73.run_cli_cmd(qmp, "docker ps", "worker1", timeout=15.0)
        assert "RUNNING" in ps_out and "worker1" in ps_out, f"docker ps missing RUNNING worker1:\n{ps_out}"
        print("[PASS] docker ps shows worker1 RUNNING")

        duplicate = v73.run_cli_cmd(
            qmp, "docker run -d --name worker1 alpine:mini /bin/true", "err=17", timeout=15.0
        )
        assert "err=17" in duplicate, duplicate

        logs_out = v73.run_cli_cmd(qmp, "docker logs worker1", "WORKER_READY_v87", timeout=15.0)
        assert "USB_SEED_V87_PERSIST_OK" in logs_out, f"docker logs missing usb_seed.txt content:\n{logs_out}"
        print("[PASS] docker logs worker1 captured WORKER_READY_v87 + USB seed content")

        exec_out = v73.run_cli_cmd(
            qmp,
            'docker exec worker1 /bin/sh -c "echo EXEC_OK && cat /data/docker_vol.txt"',
            "EXEC_OK",
            timeout=20.0,
        )
        assert "FROM_CONTAINER" in exec_out, f"docker exec missing /data/docker_vol.txt:\n{exec_out}"
        print("[PASS] docker exec worker1 verified EXEC_OK and bind mount read")

        host_vol = v73.run_cli_cmd(qmp, "cat /mnt/usb0/docker_vol.txt", "FROM_CONTAINER", timeout=15.0)
        assert "FROM_CONTAINER" in host_vol, f"Host /mnt/usb0/docker_vol.txt missing:\n{host_vol}"
        print("[PASS] Host persistence verified at /mnt/usb0/docker_vol.txt")

        stop_out = v73.run_cli_cmd(qmp, "docker stop worker1", "detenido", timeout=20.0)
        stopped_exec = v73.run_cli_cmd(qmp, "docker exec worker1 /bin/true", "no esta en ejecucion", timeout=15.0)
        assert "no esta en ejecucion" in stopped_exec, stopped_exec
        print("[PASS] docker exec rejects a stopped container")
        assert "detenido" in stop_out, f"docker stop failed:\n{stop_out}"
        rm_out = v73.run_cli_cmd(qmp, "docker rm worker1", "eliminado", timeout=15.0)
        v73.run_cli_cmd(
            qmp, 'docker run -d --name forceqa alpine:mini /bin/sh -c "sleep 30"',
            None, timeout=15.0,
        )
        forced = v73.run_cli_cmd(qmp, "docker rm -f forceqa", "eliminado", timeout=15.0)
        assert "eliminado" in forced, forced
        assert "eliminado" in rm_out, f"docker rm failed:\n{rm_out}"

        used_after_ctr = v73.parse_used_frames(qmp)
        v73.assert_empty_quarantine(qmp)
        delta_ctr = used_after_ctr - used_before_ctr
        print(f"[INFO] UsedFr across Docker lifecycle: {used_before_ctr} -> {used_after_ctr} (delta={delta_ctr:+d})")
        assert delta_ctr == 0, f"Frame leak in Docker lifecycle! delta={delta_ctr}"
        print("[PASS] docker stop + docker rm clean, UsedFr delta = +0 frames")

        # 3. Ring 0 Firewall CLI + CAP_NET enforcement
        ping_ok = v73.run_cli_cmd(qmp, "ping 10.0.2.2 1", "1 received", timeout=15.0)
        assert "1 received" in ping_ok, f"Baseline ICMP ping failed:\n{ping_ok}"

        fw_add = v73.run_cli_cmd(qmp, "fw add deny icmp any any", "Regla #1 agregada", timeout=15.0)
        assert "Regla #1" in fw_add, f"fw add failed:\n{fw_add}"

        ping_blocked = v73.run_cli_cmd(qmp, "ping 10.0.2.2 1", "0 received", timeout=15.0)
        assert "0 received" in ping_blocked, f"ICMP was not blocked by Ring 0 firewall:\n{ping_blocked}"

        fw_st = v73.run_cli_cmd(qmp, "fw status", "rx_dropped=", timeout=15.0)
        m_drop = re.search(r"rx_dropped=(\d+)", fw_st)
        assert m_drop and int(m_drop.group(1)) > 0, f"Expected rx_dropped > 0:\n{fw_st}"
        print(f"[PASS] Ring 0 Firewall blocked ICMP (rx_dropped={m_drop.group(1)})")

        v73.run_cli_cmd(qmp, "fw del 1", "Regla #1 eliminada", timeout=15.0)
        ping_rec = v73.run_cli_cmd(qmp, "ping 10.0.2.2 1", "1 received", timeout=15.0)
        assert "1 received" in ping_rec, f"ICMP did not recover after fw del:\n{ping_rec}"
        print("[PASS] Traffic recovered immediately after fw del 1")

        dhcp_rule = v73.run_cli_cmd(qmp, "fw add deny udp any 68", "agregada", timeout=15.0)
        dhcp_id = re.search(r"Regla #(\d+) agregada", dhcp_rule)
        assert dhcp_id, dhcp_rule
        lease = v73.run_cli_cmd(qmp, "netcfg dhcp", "Lease DHCPv4 aplicado", timeout=20.0)
        assert "MODE=dhcp" in lease, lease
        v73.run_cli_cmd(qmp, f"fw del {dhcp_id.group(1)}", "eliminada", timeout=15.0)
        print("[PASS] Firewall accepts verified replies during a real DHCPv4 exchange")

        cap_out = v73.run_cli_cmd(qmp, "/bin/v77_caps_probe.elf --fw-caps", "FW_CAPS_OK rc=-13", timeout=15.0)
        assert "FW_CAPS_OK rc=-13" in cap_out, f"CAP_NET denial failed:\n{cap_out}"
        print("[PASS] FIPSOS_IOCTL_FIREWALL_CTL returns -EACCES (-13) without CAP_NET")

        # 4. Web Panel OPNsense API (Containers + Firewall + Auth + Validation)
        wp_out = v73.run_cli_cmd(qmp, "webpanel start 8080", "Token", timeout=15.0)
        m_tok = re.search(r"Token[^:]*:\s*([!-~]{6,127})", wp_out)
        assert m_tok, f"Could not extract Web Panel token from:\n{wp_out}"
        token = m_tok.group(1).strip()
        auth_hdr = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

        # 401 without token
        for method, path in (
            ("GET", "/api/containers"),
            ("POST", "/api/containers/action"),
            ("GET", "/api/firewall"),
            ("POST", "/api/firewall"),
        ):
            st, _ = http_req(web_port, method, path, {}, b"{}" if method == "POST" else None)
            assert st == 401, f"Expected 401 on {method} {path} without token, got {st}"
        print("[PASS] Web Panel enforces 401 Unauthorized on /api/containers and /api/firewall")

        used_before_web = v73.parse_used_frames(qmp)

        # GET /api/status
        st, body = http_req(web_port, "GET", "/api/status", auth_hdr)
        assert st == 200, (st, body)
        status_json = json.loads(body.decode())
        assert parse_version_tuple(status_json["version"]) >= MIN_VERSION
        assert "firewall" in status_json and "containers" in status_json
        print("[PASS] GET /api/status includes v8.7 version, firewall, and containers summary")

        # POST /api/firewall invalid rule -> 400
        st, _ = http_req(
            web_port, "POST", "/api/firewall", auth_hdr,
            json.dumps({"action": "add", "rule_action": "deny", "proto": "tcp", "src": "10.0.0.1/33", "dst_port": 80}).encode(),
        )
        assert st == 400, f"Expected 400 on invalid prefix /33, got {st}"

        # POST /api/firewall add + GET + del
        st, body = http_req(
            web_port, "POST", "/api/firewall", auth_hdr,
            json.dumps({"action": "add", "rule_action": "deny", "proto": "tcp", "src": "192.0.2.0/24", "dst_port": 9999}).encode(),
        )
        assert st == 200, (st, body)
        rule_id = json.loads(body.decode())["id"]

        st, body = http_req(web_port, "GET", "/api/firewall", auth_hdr)
        assert st == 200
        fw_json = json.loads(body.decode())
        assert any(r["id"] == rule_id and r["dst_port"] == 9999 for r in fw_json["rules"]), fw_json

        st, _ = http_req(web_port, "POST", "/api/firewall", auth_hdr, json.dumps({"action": "del", "id": rule_id}).encode())
        assert st == 200
        print("[PASS] GET/POST /api/firewall add, validate(400), list, and delete verified")

        # Fill the table with valid rules, preserving the order and IDs of surviving entries.
        def firewall_post(payload: dict) -> tuple[int, bytes]:
            return http_req(web_port, "POST", "/api/firewall", auth_hdr, json.dumps(payload).encode())

        rule = {"action": "add", "rule_action": "allow", "proto": "tcp", "dst_port": 65535}
        ids = []
        for i in range(32):
            st, body = firewall_post(dict(rule, src=f"192.0.2.{i}/32"))
            assert st == 200, (i, st, body)
            ids.append(json.loads(body)["id"])
        assert len(set(ids)) == 32
        assert firewall_post(dict(rule, src="192.0.2.32/32"))[0] == 400
        assert firewall_post({"action": "del", "id": ids[15]})[0] == 200
        st, body = firewall_post(dict(rule, src="192.0.2.32/32"))
        assert st == 200, (st, body)
        replacement = json.loads(body)["id"]
        st, body = http_req(web_port, "GET", "/api/firewall", auth_hdr)
        assert st == 200, (st, body)
        assert [item["id"] for item in json.loads(body)["rules"]] == ids[:15] + ids[16:] + [replacement]
        assert firewall_post({"action": "reset"})[0] == 200
        print("[PASS] Firewall enforces the 32-rule limit and preserves priority and IDs")

        st, _ = http_req(
            web_port, "POST", "/api/containers/action", auth_hdr,
            json.dumps({"action": "run", "image": "missing-image:qa", "name": "missingqa"}).encode(),
        )
        assert st == 400, st

        # POST /api/containers/action run -> poll GET /api/containers -> logs -> stop -> rm
        st, body = http_req(
            web_port, "POST", "/api/containers/action", auth_hdr,
            json.dumps({"action": "run", "image": "alpine:mini", "name": "webctr", "cmd": "/bin/sh -c \"printf %05000d 0; cat /data/usb_seed.txt; echo WEB_PANEL_CTR_OK; sleep 30\"", "volumes": ["/mnt/usb0:/data"]}).encode(),
        )
        assert st == 200, (st, body)

        found = False
        for _ in range(25):
            time.sleep(0.4)
            st, body = http_req(web_port, "GET", "/api/containers", auth_hdr)
            assert st == 200
            ctrs = json.loads(body.decode())["containers"]
            if any(c["name"] == "webctr" and c["status"] == "RUNNING" for c in ctrs):
                found = True
                break
        assert found, f"webctr did not appear RUNNING in GET /api/containers: {ctrs}"

        logs_json = {}
        for _ in range(20):
            st, body = http_req(
                web_port, "POST", "/api/containers/action", auth_hdr,
                json.dumps({"action": "logs", "target": "webctr"}).encode(),
            )
            assert st == 200, (st, body)
            logs_json = json.loads(body.decode())
            if "WEB_PANEL_CTR_OK" in logs_json.get("logs", ""):
                break
            time.sleep(0.3)
        assert "WEB_PANEL_CTR_OK" in logs_json.get("logs", ""), logs_json
        assert USB_SEED_TEXT.decode().strip() in logs_json["logs"], logs_json
        assert 4000 <= len(logs_json["logs"].encode()) <= 4096, logs_json

        st, _ = http_req(
            web_port, "POST", "/api/containers/action", auth_hdr,
            json.dumps({"action": "stop", "target": "webctr", "force": True}).encode(),
        )
        assert st == 200
        time.sleep(0.6)

        st, _ = http_req(
            web_port, "POST", "/api/containers/action", auth_hdr,
            json.dumps({"action": "rm", "target": "webctr", "force": True}).encode(),
        )
        assert st == 200
        print("[PASS] GET/POST /api/containers & /api/containers/action (run, logs, stop, rm) verified")

        time.sleep(0.5)
        used_after_web = v73.parse_used_frames(qmp)
        v73.assert_empty_quarantine(qmp)
        delta_web = used_after_web - used_before_web
        print(f"[INFO] UsedFr across Web Panel API operations: {used_before_web} -> {used_after_web} (delta={delta_web:+d})")
        assert delta_web == 0, f"Frame leak in Web Panel container/firewall API! delta={delta_web}"
        out = v73.run_cli_cmd(qmp, "cat /proc/meminfo", "QuarantinedFr:", timeout=15.0)
        quarantine = re.search(r"QuarantinedFr:\s+(\d+)", out)
        assert quarantine and int(quarantine[1]) == 0, out
        print("[PASS] QuarantinedFr = 0")
        print("[PASS] ALL FipSOs v8.7.1 E2E CHECKS PASSED (UsedFr delta = +0 frames)")
        return 0
    finally:
        if qmp is not None:
            try:
                qmp.close()
            except Exception:
                pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    sys.exit(main())
