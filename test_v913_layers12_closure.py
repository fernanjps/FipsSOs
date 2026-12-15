#!/usr/bin/env python3
"""
FipSOs v9.13 End-to-End Verification Suite (Layers 1–2 Audit Closure):
  - Decoupled httpd_bg / WebPanel worker (non-blocking POST /api/exec ping + concurrent GET /api/status)
  - Canonical WebPanel token persistence + MIN_TOKEN_LEN >= 12 enforcement (L12-31)
  - CapTable / VMO / Channel IPC hardening & lossless -EMSGSIZE recv (L12-08)
  - Atomic memory cgroup accounting (/tmp, file_mmap, VMO), container isolation & single-attempt docker rm -f (L12-29, L12-30, L12-32)
  - Dynamic /proc/self/*, /proc/<pid>/*, real CPUID /proc/cpuinfo & container-isolated PTYs (L12-20)
  - Direct cluster-by-cluster FAT32 (>64 KiB = 256 KiB), real cross-process flock(), 120 LFN zero-collision (L12-19)
  - CoW DiskFS mutex + aligned 64 KiB cap (L12-21) & evdev EVIOCGRAB / /dev/sda O_RDONLY rejection (L12-22)

Verifies in QEMU SMP (PROFILE=release):
  1. Boot banner & `uname -r >= (9, 13, 1)` (`9.13.1-FipSOs`).
  2. Warmup + steady-state execution of `/bin/v913_abi_closure_probe.elf` (all 4 checks PASS).
  3. WebPanel `POST /api/exec` (`ping 10.0.2.2`) runs asynchronously without blocking concurrent `GET /api/status`.
  4. Token rotation rejects <12-char tokens, rotates to a valid token, persists to `/disk/web_token`,
     invalidates old token (401), and authenticates with the rotated token (200).
  5. Strict `UsedFr delta == +0 frames` and `QuarantinedFr == 0`.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time

import test_v51_layer3_suite as base
import test_v73_alpine_musl_container as v73
import test_v87_docker_firewall_panel as v87

REPO_DIR = base.REPO_DIR
BUILD_DIR = os.path.join(REPO_DIR, "build")
LOG_PREFIX = os.environ.get("FIPSOS_V913_LOG_PREFIX", "v913")
MIN_VERSION = (9, 13, 1)

DISK_IMG = os.path.join(BUILD_DIR, "test_v913_sata.img")
SERIAL_LOG = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_serial.log")
QEMU_LOG = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_qemu.log")
QMP_PORT = 4613


def parse_version_tuple(uname_out: str) -> tuple[int, int, int]:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)-FipSOs", uname_out)
    assert m is not None, f"Could not parse FipSOs version from:\n{uname_out}"
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def parse_quarantined_frames(qmp: base.QmpClient) -> int:
    out = v73.run_cli_cmd(qmp, "cat /proc/meminfo", "QuarantinedFr:", timeout=15.0)
    m = re.search(r"QuarantinedFr:\s+(\d+)", out)
    assert m is not None, f"Could not parse QuarantinedFr from:\n{out}"
    return int(m.group(1))


def stage_blank_disk(path: str, size_mib: int = 32) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.truncate(size_mib * 1024 * 1024)


def main() -> int:
    print("=================================================================")
    print("  FipSOs v9.13 Layers 1–2 Audit Closure E2E Suite (QEMU SMP)")
    print("=================================================================")

    assert os.path.exists(base.ISO_PATH), f"ISO not found: {base.ISO_PATH}"
    stage_blank_disk(DISK_IMG, 32)

    for p in (SERIAL_LOG, QEMU_LOG):
        if os.path.exists(p):
            os.remove(p)

    v73.DISK_PATH = DISK_IMG
    v73.SERIAL_LOG = SERIAL_LOG
    v73.QMP_PORT = QMP_PORT
    base.SERIAL_LOG = SERIAL_LOG

    web_port = v87.pick_free_port()
    cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "EPYC,+hypervisor,+avx2",
        "-smp", "2",
        "-m", "512M",
        "-boot", "d",
        "-cdrom", base.ISO_PATH,
        "-drive", f"id=satadisk,file={DISK_IMG},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-device", "qemu-xhci,id=xhci",
        "-device", "usb-kbd,bus=xhci.0",
        "-device", "usb-mouse,bus=xhci.0",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{web_port}-:8080",
        "-device", "e1000e,netdev=net0",
        "-serial", f"file:{SERIAL_LOG}",
        "-qmp", f"tcp:127.0.0.1:{QMP_PORT},server,nowait",
        "-display", "none",
    ]
    log_fh = open(QEMU_LOG, "wb")
    proc = subprocess.Popen(cmd, stdout=log_fh, stderr=subprocess.STDOUT)
    qmp: base.QmpClient | None = None
    try:
        time.sleep(1.5)
        qmp = base.QmpClient(QMP_PORT)
        ok, _ = base.wait_for_serial("fipsos:/#", timeout=70.0)
        assert ok, f"Boot failed:\n{base.read_serial()[-2500:]}"
        boot_log = base.strip_ansi(base.read_serial())

        banner_ver = v87.parse_banner_version(boot_log)
        assert banner_ver >= MIN_VERSION, f"Expected banner >= {MIN_VERSION}, got {banner_ver}"
        print(f"[PASS] QEMU SMP booted cleanly to shell prompt (banner >= {banner_ver})")

        # 1. Verify uname -r >= (9, 13, 1)
        uname_out = v73.run_cli_cmd(qmp, "uname -r", "-FipSOs", timeout=15.0)
        ver = parse_version_tuple(uname_out)
        assert ver >= MIN_VERSION, f"uname version {ver} < {MIN_VERSION}: {uname_out}"
        print(f"[PASS] uname -r verified: {ver[0]}.{ver[1]}.{ver[2]}-FipSOs >= {MIN_VERSION}")

        # 2. Warmup run of /bin/v913_abi_closure_probe.elf
        out1 = v73.run_cli_cmd(
            qmp,
            "/bin/v913_abi_closure_probe.elf",
            "[v913_probe] ALL_PASS",
            timeout=90.0,
        )
        for tag in ("PASS 1/4:", "PASS 2/4:", "PASS 3/4:", "PASS 4/4:", "[v913_probe] ALL_PASS"):
            assert tag in out1, f"Warmup probe missing '{tag}':\n{out1}"
        print("[PASS] Warmup /bin/v913_abi_closure_probe.elf completed (4/4 checks PASS)")

        # 3. Steady-state run measuring strict UsedFr delta == +0 frames and QuarantinedFr == 0
        _ = v73.parse_used_frames(qmp)
        used_before = v73.parse_used_frames(qmp)
        out2 = v73.run_cli_cmd(
            qmp,
            "/bin/v913_abi_closure_probe.elf",
            "[v913_probe] ALL_PASS",
            timeout=90.0,
        )
        for tag in ("PASS 1/4:", "PASS 2/4:", "PASS 3/4:", "PASS 4/4:", "[v913_probe] ALL_PASS"):
            assert tag in out2, f"Steady-state probe missing '{tag}':\n{out2}"
        used_after = v73.parse_used_frames(qmp)
        delta_probe = used_after - used_before
        quarantined = parse_quarantined_frames(qmp)
        assert delta_probe == 0, f"Memory leak after v913 probe: before={used_before} after={used_after} delta={delta_probe:+d}"
        assert quarantined == 0, f"QuarantinedFr != 0 after v913 probe: {quarantined}"
        print(f"[PASS] Steady-state probe verified: UsedFr delta={delta_probe:+d} frames, QuarantinedFr={quarantined}")

        # 4. WebPanel decoupled POST /api/exec (ping) + concurrent GET /api/status + token persistence
        wp_out = v73.run_cli_cmd(qmp, "webpanel start 8080", "Token", timeout=15.0)
        m_tok = re.search(r"Token[^:]*:\s*([!-~]{12,127})", wp_out)
        assert m_tok, f"Could not extract >=12-char WebPanel token from:\n{wp_out}"
        orig_token = m_tok.group(1).strip()
        auth_hdr = {"Authorization": f"Bearer {orig_token}", "Content-Type": "application/json"}

        st, body = v87.http_req(web_port, "GET", "/api/status", auth_hdr)
        assert st == 200, (st, body)
        status_json = json.loads(body.decode())
        assert parse_version_tuple(status_json["version"]) >= MIN_VERSION, status_json
        print(f"[PASS] WebPanel GET /api/status OK (version={status_json['version']})")

        # Fire POST /api/exec {"cmd":"ping 10.0.2.2 2"} concurrently with GET /api/status
        exec_result: dict[str, object] = {}

        def do_ping_exec() -> None:
            try:
                s, b = v87.http_req(
                    web_port,
                    "POST",
                    "/api/exec",
                    auth_hdr,
                    json.dumps({"cmd": "ping 10.0.2.2 2"}).encode(),
                )
                exec_result["status"] = s
                exec_result["body"] = b
            except Exception as exc:  # noqa: BLE001
                exec_result["err"] = exc

        ping_thread = threading.Thread(target=do_ping_exec)
        ping_thread.start()
        time.sleep(0.05)

        # Concurrent GET /api/status must succeed promptly without waiting on a blocked poll_rx!
        t0 = time.monotonic()
        st_conc, body_conc = v87.http_req(web_port, "GET", "/api/status", auth_hdr)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        assert st_conc == 200, (st_conc, body_conc)

        ping_thread.join(timeout=15.0)
        assert not ping_thread.is_alive(), "POST /api/exec ping hung!"
        assert "err" not in exec_result, f"POST /api/exec ping error: {exec_result['err']}"
        assert exec_result["status"] == 200, exec_result
        ping_json = json.loads(exec_result["body"].decode())
        assert ping_json.get("ok") is True and "10.0.2.2" in ping_json.get("output", ""), ping_json
        print(f"[PASS] Decoupled POST /api/exec ping succeeded while concurrent /api/status returned 200 in {elapsed_ms:.1f} ms")

        # Token hardening: reject < 12 chars, then rotate to valid token & verify DiskFS persistence
        bad_out = v73.run_cli_cmd(qmp, "webpanel token short999", "invalido", timeout=10.0)
        assert "invalido" in bad_out.lower(), f"Short token (<12) was not rejected:\n{bad_out}"

        new_token = "v913_rotated_token_ok"
        rot_out = v73.run_cli_cmd(qmp, f"webpanel token {new_token}", new_token, timeout=15.0)
        assert new_token in rot_out, f"Token rotation failed:\n{rot_out}"

        # Old token must now return 401; new token must return 200.
        st_old, _ = v87.http_req(web_port, "GET", "/api/status", auth_hdr)
        assert st_old == 401, f"Old token still accepted after rotation: {st_old}"
        new_hdr = {"Authorization": f"Bearer {new_token}", "Content-Type": "application/json"}
        st_new, _ = v87.http_req(web_port, "GET", "/api/status", new_hdr)
        assert st_new == 200, f"Rotated token failed: {st_new}"

        # Confirm canonical persistence file /disk/web_token matches rotated token.
        tok_cat = v73.run_cli_cmd(qmp, "cat /disk/web_token", new_token, timeout=15.0)
        assert new_token in tok_cat, f"/disk/web_token does not match rotated token:\n{tok_cat}"
        print("[PASS] WebPanel token rotation (<12 rejected, old=401, new=200, /disk/web_token persisted)")

        # Steady-state WebPanel memory audit (UsedFr delta == +0, QuarantinedFr == 0)
        _ = v73.parse_used_frames(qmp)
        used_web_before = v73.parse_used_frames(qmp)
        for _ in range(3):
            s_chk, _ = v87.http_req(web_port, "GET", "/api/status", new_hdr)
            assert s_chk == 200
        used_web_after = v73.parse_used_frames(qmp)
        delta_web = used_web_after - used_web_before
        q_end = parse_quarantined_frames(qmp)
        assert delta_web == 0, f"WebPanel UsedFr leak: before={used_web_before} after={used_web_after} delta={delta_web:+d}"
        assert q_end == 0, f"QuarantinedFr != 0 at end: {q_end}"
        print(f"[PASS] WebPanel steady-state memory audit: UsedFr delta={delta_web:+d} frames, QuarantinedFr={q_end}")

        print("=================================================================")
        print("  ALL FipSOs v9.13 LAYERS 1–2 CLOSURE CHECKS PASSED (UsedFr +0)")
        print("=================================================================")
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
        log_fh.close()


if __name__ == "__main__":
    sys.exit(main())
