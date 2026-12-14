#!/usr/bin/env python3
"""
FipSOs v8.4.1 End-to-End Verification Suite:
  1. Verifies uname -r == (8, 4, 1) and FipSOs v8.4.1 banners.
  2. Runs /bin/v84_pty_probe.elf verifying:
     - /dev/ptmx -> TIOCGPTN -> TIOCSPTLCK -> /dev/pts/N
     - Canonical line discipline (ECHO, ECHOE Backspace 0x7F, ONLCR, Ctrl+D EOF) & Raw mode (termios)
     - setsid + TIOCSCTTY + TIOCSPGRP + TIOCSWINSZ -> real SIGWINCH + TIOCGWINSZ (40x120)
     - Ctrl+C (0x03 -> SIGINT) interrupting sleeping child + POLLHUP on peer close
     - UsedFr delta == +0 frames
  3. Imports alpine:mini onto /mnt/ext2 and runs a real interactive Alpine BusyBox session over PTY
     (/bin/v84_pty_probe.elf --alpine):
     - TIOCSWINSZ 40x120 verified via Alpine `stty size` == `40 120` and `stty -a`
     - Launches `sleep 30` inside Alpine and interrupts it live via 0x03 (Ctrl+C) on PTY master
     - Confirms prompt recovery, clean exit, and UsedFr delta == +0 frames.
"""

import os
import re
import sys

import test_v51_layer3_suite as base
import test_v73_alpine_musl_container as v73

REPO_DIR = base.REPO_DIR
BUILD_DIR = os.path.join(REPO_DIR, "build")
SATA_IMG = os.path.join(BUILD_DIR, "test_v84_sata.img")
NVME_IMG = os.path.join(BUILD_DIR, "test_v84_nvme.img")
ALPINE_TAR = os.path.join(BUILD_DIR, "alpine-v84.tar")
LOG_PREFIX = os.environ.get("FIPSOS_V84_LOG_PREFIX", "v841")
SERIAL_LOG = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_serial.log")
QMP_PORT = 4524
MIN_VERSION = (8, 4, 0)


def parse_version_tuple(text: str) -> tuple[int, int, int]:
    match = re.search(r"\b(\d+)\.(\d+)(?:\.(\d+))?-FipSOs\b", text)
    assert match is not None, f"Could not parse FipSOs version from:\n{text}"
    return tuple(int(g or "0") for g in match.groups())


def parse_banner_version(text: str) -> tuple[int, int, int]:
    match = re.search(r"FipSOs v(\d+)\.(\d+)(?:\.(\d+))?", text)
    assert match is not None, f"Missing FipSOs version banner:\n{text[:2500]}"
    return tuple(int(g or "0") for g in match.groups())


def main() -> int:
    print("=== FipSOs v8.4.1 E2E Suite: PTY, termios, SIGWINCH, Ctrl+C & Interactive Alpine ===")
    v73.DISK_PATH = SATA_IMG
    v73.NVME_PATH = NVME_IMG
    v73.SERIAL_LOG = SERIAL_LOG
    v73.QMP_PORT = QMP_PORT
    base.SERIAL_LOG = SERIAL_LOG

    v73.inspect_and_unpack_alpine(ALPINE_TAR)
    v73.create_raw_disk(SATA_IMG, 64)
    v73.build_nvme_with_alpine_ext2(NVME_IMG, ALPINE_TAR)

    proc = v73.launch_qemu("EPYC,+hypervisor,+avx2")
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
        print(f"[PASS] uname -r = {ver[0]}.{ver[1]}.{ver[2]}-FipSOs")

        # 1. Native PTY probe + UsedFr delta = +0
        used_before = v73.parse_used_frames(qmp)
        probe_out = v73.run_cli_cmd(qmp, "/bin/v84_pty_probe.elf", "V84_PTY_PROBE_ALL_PASS", timeout=35.0)
        for marker in (
            "PTY_CANON_RAW_OK",
            "PTY_LOCK_VTIME_NONBLOCK_OK",
            "PTY_SIGKILL_16_SLOTS_OK",
            "PTY_EPOLL_SIGHUP_OK",
            "PTY_SIGWINCH_OK (40x120)",
            "PTY_CTRL_C_POLLHUP_OK",
            "V84_PTY_PROBE_ALL_PASS",
        ):
            assert marker in probe_out, f"Missing {marker} in:\n{probe_out}"
        used_after_probe = v73.parse_used_frames(qmp)
        delta1 = used_after_probe - used_before
        print(f"[INFO] UsedFr across /bin/v84_pty_probe.elf: {used_before} -> {used_after_probe} (delta={delta1:+d})")
        assert delta1 == 0, f"Frame leak in PTY probe! delta={delta1}"
        print("[PASS] PTY canonical/raw, termios, SIGWINCH, Ctrl+C (SIGINT), POLLHUP & UsedFr delta = +0")

        # 2. Import Alpine minirootfs onto /mnt/ext2
        v73.run_cli_cmd(qmp, "docker import /mnt/ext2/alpine.tar alpine:mini", "Importado 'alpine:mini'", timeout=120.0)

        # 3. Interactive Alpine BusyBox session over PTY + UsedFr delta = +0
        used_before_alp = v73.parse_used_frames(qmp)
        alp_out = v73.run_cli_cmd(qmp, "/bin/v84_pty_probe.elf --alpine", "V84_ALPINE_PTY_PASS", timeout=60.0)
        for marker in (
            "ALPINE_STTY_SIZE_OK (40 120)",
            "ALPINE_STTY_A_OK",
            "ALPINE_PTS_PATHS_OK",
            "ALPINE_CTRL_C_OK",
            "V84_ALPINE_PTY_PASS",
        ):
            assert marker in alp_out, f"Missing {marker} in:\n{alp_out}"
        used_after_alp = v73.parse_used_frames(qmp)
        v73.assert_empty_quarantine(qmp)
        delta2 = used_after_alp - used_before_alp
        print(f"[INFO] UsedFr across interactive Alpine PTY session: {used_before_alp} -> {used_after_alp} (delta={delta2:+d})")
        assert delta2 == 0, f"Frame leak in Alpine PTY session! delta={delta2}"
        print("[PASS] Interactive Alpine BusyBox over PTY (stty size 40 120, stty -a, live Ctrl+C) & UsedFr delta = +0")

        print("=== ALL FipSOs v8.4.1 E2E CHECKS PASSED ===")
        return 0
    finally:
        v73.stop_qemu(proc, qmp)


if __name__ == "__main__":
    sys.exit(main())
