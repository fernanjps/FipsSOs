#!/usr/bin/env python3
"""
FipSOs v9.7 End-to-End Verification Suite (Ring 0/3 Hardening & Layer 1-2 Security):
  1. Verifies uname -r >= (9, 7, 1)-FipSOs and FipSOs v9.7.1 banners in QEMU SMP (PROFILE=release).
  2. Executes /bin/v97_hardening_probe.elf validating DF=1 syscalls, #GP -> SIGSEGV (11),
     default -ENOTTY (-25), ext2 unlink-while-open without SpinLock deadlock, fd=0 admin
     rejection, and /dev/shm/io_ring OOB + bounded drain with UsedFr delta == +0 frames.
  3. Verifies httpd_bg / WebPanel authentication:
       - Unauthenticated POST /upload?file=evil.txt and GET /<file> -> 401 Unauthorized
       - Public /, /index.html remain accessible -> 200 OK
       - Authenticated POST /upload & GET /<file> succeed -> 200 OK
       - Percent-encoded traversal (%2e%2e%2f) is rejected -> 403 Forbidden
  4. Verifies Container Isolation (both Zero-Copy VMO fipsos/base:6.4 & Alpine alpine:mini):
       - Shared binary O_TRUNC attempts fail with EACCES/EROFS, leaving host /bin/busybox intact
       - Host admin ioctls, setsockopt(0x4648), /dev/fipsos_ctl, and foreign epoll FDs fail
       - Host firewall/bootcfg state remains intact and UsedFr delta == +0 frames.
"""

from __future__ import annotations

import http.client
import os
import re
import subprocess
import sys
import time

import test_v51_layer3_suite as base
import test_v73_alpine_musl_container as v73
import test_v87_docker_firewall_panel as v87

REPO_DIR = base.REPO_DIR
BUILD_DIR = os.path.join(REPO_DIR, "build")
SATA_IMG = os.path.join(BUILD_DIR, "test_v97_sata.img")
NVME_IMG = os.path.join(BUILD_DIR, "test_v97_nvme.img")
USB_IMG = os.path.join(BUILD_DIR, "test_v97_usb.img")
ALPINE_TAR = os.path.join(BUILD_DIR, "alpine-v97.tar")
LOG_PREFIX = os.environ.get("FIPSOS_V97_LOG_PREFIX", "v97")
SERIAL_LOG = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_serial.log")
QEMU_LOG = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_qemu.log")
QMP_PORT = 4597
MIN_VERSION = (9, 7, 1)


def launch_qemu_v97(web_port: int) -> subprocess.Popen:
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
        "-device", "nvme,drive=nvmedisk,serial=FIPSOSNVME97",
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


def query_stat_size(qmp: base.QmpClient, path: str) -> int:
    out = v73.run_cli_cmd(qmp, f"/bin/v97_hardening_probe.elf --stat {path}", "elf_ok=1", timeout=15.0)
    m = re.search(r"\[v97_stat\] path=\S+ size=(\d+) elf_ok=1", out)
    assert m is not None, f"Could not read ELF stat for {path} from:\n{out}"
    return int(m.group(1))


def main() -> int:
    print("=== FipSOs v9.7 E2E Suite: Ring 0/3 Boundary, Non-Blocking ISRs & Security ===")
    v73.DISK_PATH = SATA_IMG
    v73.NVME_PATH = NVME_IMG
    v73.SERIAL_LOG = SERIAL_LOG
    v73.QMP_PORT = QMP_PORT
    base.SERIAL_LOG = SERIAL_LOG

    v73.inspect_and_unpack_alpine(ALPINE_TAR)
    v73.create_raw_disk(SATA_IMG, 64)
    v73.build_nvme_with_alpine_ext2(NVME_IMG, ALPINE_TAR)
    v87.create_fat32_usb_with_seed(USB_IMG, b"V97_SEEDTXT", b"V97_FAT32_SEED_OK\n")

    web_port = v87.pick_free_port()
    proc = launch_qemu_v97(web_port)
    qmp = None
    try:
        qmp = base.QmpClient(QMP_PORT)
        ok, _ = base.wait_for_serial("fipsos:/#", timeout=55.0)
        assert ok, f"Boot failed:\n{base.read_serial()[-1500:]}"

        boot_log = base.strip_ansi(base.read_serial())
        banner_ver = v87.parse_banner_version(boot_log)
        assert banner_ver >= MIN_VERSION, f"Expected FipSOs banner >= {MIN_VERSION}, got {banner_ver}"

        uname_out = v73.run_cli_cmd(qmp, "uname -r", "-FipSOs")
        ver = v87.parse_version_tuple(uname_out)
        assert ver >= MIN_VERSION, f"Expected uname -r >= {MIN_VERSION}, got {ver}"
        print(f"[PASS] uname -r = {ver[0]}.{ver[1]}.{ver[2]}-FipSOs (banner >= v9.7.1)")

        # 1. Host Ring 0/3 hardening & ext2 unlink-while-open probe
        used_base = v73.parse_used_frames(qmp)
        probe_out = v73.run_cli_cmd(qmp, "/bin/v97_hardening_probe.elf", "[v97_probe] ALL_PASS", timeout=25.0)
        assert "[v97_probe] ALL_PASS" in probe_out, f"v97_hardening_probe failed:\n{probe_out}"
        used_after_probe = v73.parse_used_frames(qmp)
        assert used_after_probe == used_base, f"Frame leak after probe: {used_base} -> {used_after_probe}"
        print("[PASS] /bin/v97_hardening_probe.elf ALL_PASS (UsedFr delta = +0 frames)")

        # 2. httpd_bg / WebPanel mandatory auth + percent-decoding path traversal rejection
        wp_out = v73.run_cli_cmd(qmp, "webpanel start 8080", "Token", timeout=15.0)
        m_tok = re.search(r"Token[^:]*:\s*([!-~]{6,127})", wp_out)
        assert m_tok, f"Missing token in webpanel output:\n{wp_out}"
        token = m_tok.group(1).strip()
        tok_hdr = {"X-FipSOs-Token": token}

        st, _ = v87.http_req(web_port, "GET", "/")
        assert st == 200, f"Public GET / failed: {st}"

        st, _ = v87.http_req(web_port, "POST", "/upload?file=evil.txt", {}, b"EVIL_DATA")
        assert st == 401, f"Expected 401 on unauthenticated POST /upload, got {st}"

        st, _ = v87.http_req(web_port, "GET", "/V97_SEED.TXT")
        assert st == 401, f"Expected 401 on unauthenticated GET /V97_SEED.TXT, got {st}"

        payload = b"FIPSOS_V97_AUTH_UPLOAD_OK\n"
        st, body = v87.http_req(web_port, "POST", "/upload?file=v97_ok.txt", tok_hdr, payload)
        assert st == 200 and b'"ok":true' in body, f"Authenticated upload failed: {st} {body!r}"

        st, _ = v87.http_req(web_port, "GET", "/v97_ok.txt")
        assert st == 401, f"Expected 401 on unauthenticated GET /v97_ok.txt, got {st}"

        st, got = v87.http_req(web_port, "GET", "/v97_ok.txt", tok_hdr)
        assert st == 200 and got == payload, f"Authenticated GET /v97_ok.txt mismatch: {st} {got!r}"

        st, _ = v87.http_req(web_port, "POST", "/upload?file=%2e%2e%2fevil.txt", tok_hdr, b"TRAV")
        assert st == 403, f"Expected 403 on percent-encoded upload traversal, got {st}"

        st, _ = v87.http_req(web_port, "GET", "/%2e%2e%2fetc%2fmotd.txt", tok_hdr)
        assert st == 403, f"Expected 403 on percent-encoded GET traversal, got {st}"

        for route in ("/%252e%252e%252fsecret", "/bad%0dname", "/bad%5cname"):
            assert v87.http_req(web_port, "GET", route, tok_hdr)[0] == 403
        for route in ("/bad%0", "/bad%zz", "/%ff"):
            assert v87.http_req(web_port, "GET", route, tok_hdr)[0] == 400
        route = "//./%61pi/status"
        st, _ = v87.http_req(web_port, "GET", route)
        assert st == 401, (route, st)
        st, _ = v87.http_req(web_port, "GET", route, tok_hdr)
        assert st == 200, (route, st)
        assert v87.http_req(web_port, "GET", "/api/status", {
            **tok_hdr, "Authorization": "Bearer invalid"
        })[0] == 401
        bearer = {"Authorization": f"Bearer {token}"}
        assert v87.http_req(web_port, "GET", "/api/status", bearer)[0] == 200
        for _ in range(12):
            assert v87.http_req(web_port, "GET", "/api/status")[0] == 401
        assert v87.http_req(web_port, "GET", "/api/status", bearer)[0] == 401
        time.sleep(2.5)
        assert v87.http_req(web_port, "GET", "/api/status")[0] == 401
        assert v87.http_req(web_port, "GET", "/api/status", bearer)[0] == 200
        print("[PASS] Malformed paths, conflicting credentials and auth cooldown recovery")

        v73.run_cli_cmd(qmp, "webpanel stop", "detenido", timeout=15.0)
        time.sleep(0.3)
        used_after_web = v73.parse_used_frames(qmp)
        assert used_after_web == used_base, f"Frame leak across webpanel: {used_base} -> {used_after_web}"
        print("[PASS] httpd_bg enforces 401 on /upload & GET /<file>, allows token, rejects %2e%2e -> 403")

        # 3. Container Isolation (Zero-Copy VMO base container + Alpine container)
        busybox_size_before = query_stat_size(qmp, "/bin/busybox")
        assert busybox_size_before > 100000, f"Unexpected busybox size: {busybox_size_before}"

        base_out = v73.run_cli_cmd(
            qmp,
            "docker run --name v97base fipsos/base:6.4 /bin/v97_hardening_probe.elf --container-probe",
            "[v97_container_probe] ALL_PASS",
            timeout=30.0,
        )
        assert "[v97_container_probe] ALL_PASS" in base_out, f"Base container probe failed:\n{base_out}"
        v73.run_cli_cmd(qmp, "docker rm v97base", "eliminado", timeout=15.0)
        print("[PASS] Zero-Copy VMO base container O_TRUNC/ioctl/epoll/setsockopt isolation passed")

        v73.run_cli_cmd(qmp, "docker import /mnt/ext2/alpine.tar alpine:mini", "Importado 'alpine:mini'", timeout=120.0)
        v73.run_cli_cmd(qmp, "mkdir /mnt/ext2/probe_dir", "fipsos:/#", timeout=15.0)
        stage_out = v73.run_cli_cmd(
            qmp,
            "/bin/v97_hardening_probe.elf --stage /mnt/ext2/probe_dir/v97p.elf",
            "[v97_stage] dst=/mnt/ext2/probe_dir/v97p.elf ok=1",
            timeout=20.0,
        )
        assert "[v97_stage] dst=/mnt/ext2/probe_dir/v97p.elf ok=1" in stage_out, stage_out
        alp_out = v73.run_cli_cmd(
            qmp,
            "docker run --name v97alp -v /mnt/ext2/probe_dir:/probe alpine:mini /probe/v97p.elf --container-alpine",
            "[v97_container_probe] ALL_PASS",
            timeout=30.0,
        )
        assert "[v97_container_probe] ALL_PASS" in alp_out, f"Alpine container probe failed:\n{alp_out}"
        v73.run_cli_cmd(qmp, "docker rm v97alp", "eliminado", timeout=15.0)
        v73.run_cli_cmd(qmp, "rm /mnt/ext2/probe_dir/v97p.elf", "fipsos:/#", timeout=15.0)
        v73.run_cli_cmd(qmp, "rmdir /mnt/ext2/probe_dir", "fipsos:/#", timeout=15.0)

        busybox_size_after = query_stat_size(qmp, "/bin/busybox")
        assert busybox_size_after == busybox_size_before, (
            f"Host /bin/busybox size changed: {busybox_size_before} -> {busybox_size_after}"
        )
        fw_out = v73.run_cli_cmd(qmp, "fw status", "Policy=ALLOW", timeout=15.0)
        assert "Policy=ALLOW" in fw_out, fw_out

        time.sleep(0.4)
        used_final = v73.parse_used_frames(qmp)
        meminfo = v73.run_cli_cmd(qmp, "cat /proc/meminfo", "QuarantinedFr:", timeout=15.0)
        quarantine = re.search(r"QuarantinedFr:\s+(\d+)", meminfo)
        assert quarantine and int(quarantine[1]) == 0, meminfo
        print("[PASS] QuarantinedFr = 0")
        v73.assert_empty_quarantine(qmp)
        delta_total = used_final - used_base
        print(f"[INFO] UsedFr across full v9.7 suite: {used_base} -> {used_final} (delta={delta_total:+d})")
        assert delta_total == 0, f"Memory leak detected across v9.7 suite! delta={delta_total}"
        print("[PASS] ALL FipSOs v9.7 E2E CHECKS PASSED (UsedFr delta = +0 frames)")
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
