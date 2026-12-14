#!/usr/bin/env python3
"""
FipSOs v9.8 End-to-End Verification Suite (Memory Coherence, PROT_NONE, CoW SMP,
Drainable TLB Quarantine, ext2 page_cache Coherence & Per-Process POSIX FD Recycling):
  1. Verifies boot banner and uname -r >= (9, 8, 0)-FipSOs in QEMU SMP (PROFILE=release).
  2. Executes /bin/v98_mm_fd_probe.elf on a mounted NVMe GPT ext2 filesystem validating:
       - mprotect(PROT_NONE): child read dies with SIGSEGV (11); parent restores RW intact + munmap
       - Multithreaded SMP CoW stress: fork() + 4 concurrent writer threads + RO->fork->RW isolation
       - POSIX FD recycling: close(1); dup(fd) == 1, 2000 open/close cycles, select(), epoll cleanup,
         and cross-process isolation from child dup2(0, 1024)
       - ext2 page_cache coherence: mmap(MAP_SHARED) writes immediately visible via read()/MAP_PRIVATE
       - mmap/munmap + MAP_FIXED virtual gap reuse without collisions
  3. Confirms UsedFr delta == +0 frames and QuarantinedFr == 0 across repeated probe runs.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

import test_v51_layer3_suite as base
import test_v73_alpine_musl_container as v73
import test_v87_docker_firewall_panel as v87

REPO_DIR = base.REPO_DIR
BUILD_DIR = os.path.join(REPO_DIR, "build")
SATA_IMG = os.path.join(BUILD_DIR, "test_v98_sata.img")
NVME_IMG = os.path.join(BUILD_DIR, "test_v98_nvme.img")
LOG_PREFIX = os.environ.get("FIPSOS_V98_LOG_PREFIX", "v98")
SERIAL_LOG = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_serial.log")
QEMU_LOG = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_qemu.log")
QMP_PORT = 4598
MIN_VERSION = (9, 8, 0)


def build_nvme_ext2_disk(nvme_path: str) -> None:
    os.makedirs(os.path.dirname(nvme_path), exist_ok=True)
    if os.path.exists(nvme_path):
        os.remove(nvme_path)
    total_mib = 64
    p1_start, p1_end = 2048, 34815             # ~16 MiB MS Basic Data (FAT32)
    p2_start, p2_end = 34816, total_mib * 2048 - 64  # ~47 MiB Linux FS (ext2)
    p2_sectors = p2_end - p2_start + 1

    with open(nvme_path, "wb") as f:
        f.truncate(total_mib * 1024 * 1024)

    subprocess.run(
        [
            "/usr/sbin/sgdisk", "--clear",
            f"--new=1:{p1_start}:{p1_end}", "--typecode=1:0700", "--change-name=1:FIPSOS_NVME0",
            f"--new=2:{p2_start}:{p2_end}", "--typecode=2:8300", "--change-name=2:FIPSOS_EXT2",
            nvme_path,
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        stage_dir = os.path.join(tmpdir, "stage")
        os.makedirs(stage_dir, exist_ok=True)
        with open(os.path.join(stage_dir, "v98_seed.txt"), "wb") as sf:
            sf.write(b"FIPSOS_V98_EXT2_SEED_OK\n")
        p2_img = os.path.join(tmpdir, "p2.ext2")
        with open(p2_img, "wb") as pf:
            pf.truncate(p2_sectors * 512)
        subprocess.run(
            [
                "/usr/sbin/mke2fs", "-q", "-F", "-t", "ext2", "-b", "4096", "-I", "128",
                "-N", "2048", "-O", "filetype,^sparse_super,^resize_inode,^ext_attr,^dir_index",
                "-L", "FIPSOS_EXT2", "-d", stage_dir, p2_img,
            ],
            check=True,
        )
        with open(p2_img, "rb") as src, open(nvme_path, "r+b") as dst:
            dst.seek(p2_start * 512)
            shutil.copyfileobj(src, dst, length=1024 * 1024)
    print(f"[PASS] NVMe GPT ext2 disk staged at {nvme_path}")


def launch_qemu_v98() -> subprocess.Popen:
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
        "-device", "nvme,drive=nvmedisk,serial=FIPSOSNVME98",
        "-netdev", "user,id=net0",
        "-device", "e1000e,netdev=net0",
        "-serial", f"file:{SERIAL_LOG}",
        "-qmp", f"tcp:127.0.0.1:{QMP_PORT},server,nowait",
        "-display", "none",
    ]
    log_fh = open(QEMU_LOG, "wb")
    proc = subprocess.Popen(cmd, stdout=log_fh, stderr=subprocess.STDOUT)
    time.sleep(1.5)
    return proc


def parse_quarantined_frames(qmp: base.QmpClient) -> int:
    out = v73.run_cli_cmd(qmp, "cat /proc/meminfo", "QuarantinedFr:", timeout=15.0)
    m = re.search(r"QuarantinedFr:\s+(\d+)", out)
    assert m is not None, f"Could not parse QuarantinedFr from:\n{out}"
    return int(m.group(1))


def main() -> int:
    print("=== FipSOs v9.8 E2E Suite: Memory Coherence, PROT_NONE, CoW SMP & POSIX FDs ===")
    v73.DISK_PATH = SATA_IMG
    v73.NVME_PATH = NVME_IMG
    v73.SERIAL_LOG = SERIAL_LOG
    v73.QMP_PORT = QMP_PORT
    base.SERIAL_LOG = SERIAL_LOG

    v73.create_raw_disk(SATA_IMG, 64)
    build_nvme_ext2_disk(NVME_IMG)

    proc = launch_qemu_v98()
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
        print(f"[PASS] uname -r = {ver[0]}.{ver[1]}.{ver[2]}-FipSOs (banner >= v9.8.0)")

        # Verify /mnt/ext2 mounted cleanly
        seed_out = v73.run_cli_cmd(qmp, "cat /mnt/ext2/v98_seed.txt", "FIPSOS_V98_EXT2_SEED_OK")
        assert "FIPSOS_V98_EXT2_SEED_OK" in seed_out, f"ext2 mount check failed:\n{seed_out}"

        # Warm up meminfo baseline then run 2 consecutive full passes of /bin/v98_mm_fd_probe.elf
        _ = v73.parse_used_frames(qmp)
        used_base = v73.parse_used_frames(qmp)

        for run_idx in (1, 2):
            probe_out = v73.run_cli_cmd(
                qmp,
                "/bin/v98_mm_fd_probe.elf",
                "[v98_probe] ALL_PASS",
                timeout=35.0,
            )
            for marker in (
                "[v98_probe] PASS 1/5 prot_none",
                "[v98_probe] PASS 2/5 cow_smp_stress",
                "[v98_probe] PASS 3/5 posix_fd_recycling",
                "[v98_probe] PASS 4/5 ext2_page_cache",
                "[v98_probe] PASS 5/5 mmap_gap_fixed",
                "[v98_probe] ALL_PASS",
            ):
                assert marker in probe_out, f"Missing {marker!r} in run {run_idx}:\n{probe_out}"

            used_after = v73.parse_used_frames(qmp)
            quarantined = parse_quarantined_frames(qmp)
            delta = used_after - used_base
            assert delta == 0, f"Frame leak in run {run_idx}: {used_base} -> {used_after} (delta={delta:+d})"
            assert quarantined == 0, f"Non-zero QuarantinedFr after run {run_idx}: {quarantined}"
            print(
                f"[PASS] /bin/v98_mm_fd_probe.elf run #{run_idx} ALL_PASS "
                f"(UsedFr delta = {delta:+d} frames, QuarantinedFr = {quarantined})"
            )

        print("=== FipSOs v9.8 E2E Suite: ALL TESTS PASSED (UsedFr delta = +0 frames) ===")
        return 0
    finally:
        if qmp is not None:
            try:
                qmp.quit()
            except Exception:
                pass
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


if __name__ == "__main__":
    sys.exit(main())
