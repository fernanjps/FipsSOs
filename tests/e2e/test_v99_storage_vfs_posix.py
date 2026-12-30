#!/usr/bin/env python3
"""
FipSOs v9.9 End-to-End Verification Suite (Bare-Metal NVMe 4Kn, Multi-Group ext2 >128 MiB
& POSIX Directory / stat() / getdents64() / Dynamic tmpfs Semantics):

  Phase A (SATA AHCI + 256 MiB Multi-Group ext2):
    - Creates a 256 MiB GPT SATA disk with an empty Linux FS partition (~255 MiB > 128 MiB).
    - Boots QEMU SMP (PROFILE=release) so FipSOs's own multi-group mkfs_ext2 formats /mnt/ext2.
    - Verifies banner & uname -r >= (9, 9, 1)-FipSOs and confirms multi-group ext2 mount (>1 group).
    - Runs /bin/v99_storage_vfs_probe.elf validating:
        1) 300-file single-pass rm -rf (getdents64 + concurrent unlink) + unique (st_dev, st_ino)
        2) 200-file dynamic /tmp footprint + concurrent /proc snapshots
        3) O_CREAT|O_EXCL, O_DIRECTORY, O_ACCMODE, lseek on dup2(fd, 0), PATH_MAX >300B, safe rename
        4) >2,500 files on multi-group ext2 + ftruncate 20 MiB (>16 MiB) + 80 KiB pwrite/pread
    - Confirms UsedFr delta == +0 frames and QuarantinedFr == 0.
    - Extracts the partition from the SATA image on host and validates it with `e2fsck -fn`.

  Phase B (Real QEMU NVMe 4Kn: logical_block_size=4096, physical_block_size=4096):
    - Boots QEMU SMP with a real 4Kn NVMe namespace and confirms `LBA=4096B` in serial boot log.
    - Runs /bin/v99_storage_vfs_probe.elf --nvme4kn validating aligned 8 KiB (PRP1+PRP2),
      isolated 512 B unaligned RMW, cross-4KiB-boundary 1536 B RMW, 4 KiB guard blocks, and NVM FLUSH.
    - Confirms UsedFr delta == +0 frames, QuarantinedFr == 0, and verifies exact bytes in the host image.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import time

import test_v51_layer3_suite as base
import test_v73_alpine_musl_container as v73
import test_v87_docker_firewall_panel as v87

REPO_DIR = base.REPO_DIR
BUILD_DIR = os.path.join(REPO_DIR, "build")
LOG_PREFIX = os.environ.get("FIPSOS_V99_LOG_PREFIX", "v99")
MIN_VERSION = (9, 9, 1)

# Phase A constants
SATA_256_IMG = os.path.join(BUILD_DIR, "test_v99_sata256.img")
P1_START_LBA = 2048
P1_END_LBA = 256 * 2048 - 64  # ~255 MiB Linux FS partition (> 128 MiB -> 2+ block groups)
SERIAL_LOG_A = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_phase_a_serial.log")
QEMU_LOG_A = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_phase_a_qemu.log")
QMP_PORT_A = 4599

# Phase B constants
SATA_B_IMG = os.path.join(BUILD_DIR, "test_v99_sata_b.img")
NVME_4KN_IMG = os.path.join(BUILD_DIR, "test_v99_nvme4kn.img")
SERIAL_LOG_B = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_phase_b_serial.log")
QEMU_LOG_B = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_phase_b_qemu.log")
QMP_PORT_B = 4600


def parse_quarantined_frames(qmp: base.QmpClient) -> int:
    out = v73.run_cli_cmd(qmp, "cat /proc/meminfo", "QuarantinedFr:", timeout=15.0)
    m = re.search(r"QuarantinedFr:\s+(\d+)", out)
    assert m is not None, f"Could not parse QuarantinedFr from:\n{out}"
    return int(m.group(1))


def build_sata_256m_gpt_disk(path: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.exists(path):
        os.remove(path)
    with open(path, "wb") as f:
        f.truncate(256 * 1024 * 1024)
    subprocess.run(
        [
            "/usr/sbin/sgdisk",
            "--clear",
            f"--new=1:{P1_START_LBA}:{P1_END_LBA}",
            "--typecode=1:8300",
            "--change-name=1:FIPSOS_EXT2",
            path,
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    # Corrupt only the primary header checksum on this disposable SATA image.
    # The partition can now be discovered only via the backup and its entry CRC.
    with open(path, "r+b") as disk:
        disk.seek(512 + 16)
        original = disk.read(1)
        disk.seek(512 + 16)
        disk.write(bytes([original[0] ^ 1]))
    print(f"[PASS] Phase A: 256 MiB GPT SATA disk staged (blank Linux FS LBA {P1_START_LBA}..{P1_END_LBA})")


def build_nvme_4kn_raw_disk(path: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.exists(path):
        os.remove(path)
    with open(path, "wb") as f:
        f.truncate(64 * 1024 * 1024)
        # Non-zero signature in LBA 0 prevents auto-GPT formatting over our raw test region at 1 MiB.
        f.seek(0)
        f.write(b"FIPSOS_V99_NVME4KN_RAW_TEST\0")
    print(f"[PASS] Phase B: 64 MiB raw NVMe 4Kn disk staged at {path}")


def launch_qemu(cmd: list[str], serial_log: str, qemu_log: str) -> subprocess.Popen:
    for p in (serial_log, qemu_log):
        if os.path.exists(p):
            os.remove(p)
    log_fh = open(qemu_log, "wb")
    proc = subprocess.Popen(cmd, stdout=log_fh, stderr=subprocess.STDOUT)
    time.sleep(1.5)
    return proc


def stop_qemu(proc: subprocess.Popen, qmp: base.QmpClient | None) -> None:
    if qmp is not None:
        try:
            qmp.quit()
        except Exception:
            pass
    try:
        proc.wait(timeout=8)
    except Exception:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


def verify_e2fsck_sata_partition(disk_path: str) -> None:
    part_bytes = (P1_END_LBA - P1_START_LBA + 1) * 512
    with tempfile.TemporaryDirectory() as tmpdir:
        ext2_img = os.path.join(tmpdir, "sata_p1.ext2")
        with open(disk_path, "rb") as src, open(ext2_img, "wb") as dst:
            src.seek(P1_START_LBA * 512)
            remaining = part_bytes
            while remaining > 0:
                chunk = src.read(min(remaining, 1024 * 1024))
                if not chunk:
                    break
                dst.write(chunk)
                remaining -= len(chunk)
        res = subprocess.run(
            ["/usr/sbin/e2fsck", "-fn", ext2_img],
            capture_output=True,
            text=True,
        )
        print(f"[e2fsck -fn] rc={res.returncode}\n{res.stdout.strip()}")
        if res.stderr.strip():
            print(f"[e2fsck stderr]\n{res.stderr.strip()}")
        assert res.returncode == 0, f"e2fsck -fn failed on multi-group ext2 partition (rc={res.returncode})"
    print("[PASS] Phase A: host e2fsck -fn verified multi-group 255 MiB ext2 cleanly (rc=0)")


def run_phase_a() -> None:
    print("\n--- Phase A: SATA AHCI + 256 MiB Multi-Group ext2 + POSIX VFS/tmpfs ---")
    build_sata_256m_gpt_disk(SATA_256_IMG)

    v73.DISK_PATH = SATA_256_IMG
    v73.SERIAL_LOG = SERIAL_LOG_A
    v73.QMP_PORT = QMP_PORT_A
    base.SERIAL_LOG = SERIAL_LOG_A

    cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "EPYC,+hypervisor,+avx2",
        "-smp", "2",
        "-m", "512M",
        "-boot", "d",
        "-cdrom", base.ISO_PATH,
        "-drive", f"id=satadisk,file={SATA_256_IMG},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-netdev", "user,id=net0",
        "-device", "e1000e,netdev=net0",
        "-serial", f"file:{SERIAL_LOG_A}",
        "-qmp", f"tcp:127.0.0.1:{QMP_PORT_A},server,nowait",
        "-display", "none",
    ]
    proc = launch_qemu(cmd, SERIAL_LOG_A, QEMU_LOG_A)
    qmp = None
    try:
        qmp = base.QmpClient(QMP_PORT_A)
        ok, _ = base.wait_for_serial("fipsos:/#", timeout=70.0)
        assert ok, f"Phase A boot failed:\n{base.read_serial()[-2000:]}"

        boot_log = base.strip_ansi(base.read_serial())
        banner_ver = v87.parse_banner_version(boot_log)
        assert banner_ver >= MIN_VERSION, f"Expected banner >= {MIN_VERSION}, got {banner_ver}"
        assert "[GPT] Fallback a Backup GPT valido" in boot_log, "Missing backup GPT fallback"
        print("[PASS] Phase A: backup GPT after primary CRC failure")
        assert "[ext2]" in boot_log and "/mnt/ext2" in boot_log, (
            f"Expected ext2 auto-format/mount in boot log:\n{boot_log[-2500:]}"
        )

        uname_out = v73.run_cli_cmd(qmp, "uname -r", "-FipSOs")
        ver = v87.parse_version_tuple(uname_out)
        assert ver >= MIN_VERSION, f"Expected uname -r >= {MIN_VERSION}, got {ver}"
        print(f"[PASS] Phase A: uname -r = {ver[0]}.{ver[1]}.{ver[2]}-FipSOs (banner >= v9.9.1)")

        # Establish clean baseline UsedFr (warm up once)
        _ = v73.parse_used_frames(qmp)
        used_base = v73.parse_used_frames(qmp)

        probe_out = v73.run_cli_cmd(
            qmp,
            "/bin/v99_storage_vfs_probe.elf",
            "[v99_probe] ALL_PASS",
            timeout=90.0,
        )
        for marker in (
            "[v99_probe] PASS 1/4 rm_rf_300_and_unique_ino",
            "[v99_probe] PASS 2/4 dynamic_tmpfs_200",
            "[v99_probe] PASS 3/4 posix_open_lseek_pathmax_rename",
            "[v991] PASS dirent255, stdio, mmap, unlink, triple",
            "[v99_probe] PASS 4/4 ext2_multigroup_2500_and_ftruncate_gt16m",
            "[v99_probe] ALL_PASS",
        ):
            assert marker in probe_out, f"Missing {marker!r} in Phase A output:\n{probe_out}"

        used_after = v73.parse_used_frames(qmp)
        quarantined = parse_quarantined_frames(qmp)
        delta = used_after - used_base
        assert delta == 0, f"Phase A frame leak: {used_base} -> {used_after} (delta={delta:+d})"
        assert quarantined == 0, f"Phase A non-zero QuarantinedFr: {quarantined}"
        print(
            f"[PASS] Phase A: /bin/v99_storage_vfs_probe.elf ALL_PASS "
            f"(UsedFr {used_base} -> {used_after}, delta={delta:+d}, QuarantinedFr={quarantined})"
        )
    finally:
        stop_qemu(proc, qmp)

    verify_e2fsck_sata_partition(SATA_256_IMG)


def verify_host_nvme_4kn_image(path: str) -> None:
    k_base = 1024 * 1024
    guard_pre = bytes([0x5A] * 4096)
    guard_post = bytes([0xA5] * 4096)
    expect = bytearray(((i * 13 + 7) & 0xFF) for i in range(8192))
    expect[512:1024] = bytes((0xE0 ^ (i & 0x3F)) for i in range(512))
    expect[3584:5120] = bytes((0x90 + (i % 53)) for i in range(1536))

    with open(path, "rb") as f:
        f.seek(k_base - 4096)
        raw = f.read(16384)
    assert len(raw) == 16384, f"Short read on NVMe 4Kn host image: {len(raw)}"
    assert raw[:4096] == guard_pre, "Host NVMe 4Kn pre-guard 4 KiB block mismatch"
    assert raw[4096:12288] == bytes(expect), "Host NVMe 4Kn 8 KiB aligned+RMW payload mismatch"
    assert raw[12288:16384] == guard_post, "Host NVMe 4Kn post-guard 4 KiB block mismatch"
    print("[PASS] Phase B: host NVMe 4Kn image verified byte-for-byte (guards + PRP2 8KiB + 512B/1536B RMW)")


def run_phase_b() -> None:
    print("\n--- Phase B: Real QEMU NVMe 4Kn (logical_block_size=4096, physical_block_size=4096) ---")
    v73.create_raw_disk(SATA_B_IMG, 16)
    build_nvme_4kn_raw_disk(NVME_4KN_IMG)

    v73.DISK_PATH = SATA_B_IMG
    v73.NVME_PATH = NVME_4KN_IMG
    v73.SERIAL_LOG = SERIAL_LOG_B
    v73.QMP_PORT = QMP_PORT_B
    base.SERIAL_LOG = SERIAL_LOG_B

    cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "EPYC,+hypervisor,+avx2",
        "-smp", "2",
        "-m", "512M",
        "-boot", "d",
        "-cdrom", base.ISO_PATH,
        "-drive", f"id=satadisk,file={SATA_B_IMG},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-drive", f"id=nvmedisk,file={NVME_4KN_IMG},format=raw,if=none",
        "-device", "nvme,id=nvme0,serial=FIPSOS4KN99",
        "-device", "nvme-ns,drive=nvmedisk,bus=nvme0,nsid=1,logical_block_size=4096,physical_block_size=4096",
        "-netdev", "user,id=net0",
        "-device", "e1000e,netdev=net0",
        "-serial", f"file:{SERIAL_LOG_B}",
        "-qmp", f"tcp:127.0.0.1:{QMP_PORT_B},server,nowait",
        "-display", "none",
    ]
    proc = launch_qemu(cmd, SERIAL_LOG_B, QEMU_LOG_B)
    qmp = None
    try:
        qmp = base.QmpClient(QMP_PORT_B)
        ok, _ = base.wait_for_serial("fipsos:/#", timeout=60.0)
        assert ok, f"Phase B boot failed:\n{base.read_serial()[-2000:]}"

        boot_log = base.strip_ansi(base.read_serial())
        assert "LBA=4096B" in boot_log, (
            f"Expected NVMe 4Kn 'LBA=4096B' detection in boot log:\n{boot_log[:3000]}"
        )
        print("[PASS] Phase B: NVMe 4Kn namespace detected (LBA=4096B)")

        _ = v73.parse_used_frames(qmp)
        used_base = v73.parse_used_frames(qmp)

        probe_out = v73.run_cli_cmd(
            qmp,
            "/bin/v99_storage_vfs_probe.elf --nvme4kn",
            "[v99_probe] NVME4KN_PASS",
            timeout=45.0,
        )
        assert "[v99_probe] NVME4KN_PASS" in probe_out, f"Phase B NVMe 4Kn probe failed:\n{probe_out}"

        used_after = v73.parse_used_frames(qmp)
        quarantined = parse_quarantined_frames(qmp)
        delta = used_after - used_base
        assert delta == 0, f"Phase B frame leak: {used_base} -> {used_after} (delta={delta:+d})"
        assert quarantined == 0, f"Phase B non-zero QuarantinedFr: {quarantined}"
        print(
            f"[PASS] Phase B: /bin/v99_storage_vfs_probe.elf --nvme4kn NVME4KN_PASS "
            f"(UsedFr {used_base} -> {used_after}, delta={delta:+d}, QuarantinedFr={quarantined})"
        )
    finally:
        stop_qemu(proc, qmp)

    verify_host_nvme_4kn_image(NVME_4KN_IMG)


def main() -> int:
    print("=== FipSOs v9.9 E2E Suite: NVMe 4Kn, Multi-Group ext2 & POSIX VFS ===")
    run_phase_a()
    run_phase_b()
    print("\n=== FipSOs v9.9 E2E Suite: ALL TESTS PASSED (UsedFr delta = +0 frames) ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
