#!/usr/bin/env python3
"""
FipSOs v7.7 End-to-End Verification Suite:
  1. Modern ext2 with 256-byte inodes (`mke2fs -t ext2 -I 256`), dirty superblock
     detection on mount without corruption/panic, persistent `uid`/`gid`/`atime`/`mtime`
     via `chown`/`fchown`/`utimensat`/`stat`, and clean `s_state=1` restoration on `sync()`.
  2. Per-process capability enforcement (`SYS_FIPS_SPAWN` + `HandleTable`/Kernel):
     restricted `fs_ro` child denied `-EACCES` (-13) on `socket()`, write `open()`,
     `unlink()`, `mkdir()`, `rename()`, and `fipsos.wm.v1` connect; `fs_ro,fs_rw`
     child writes normally; `/sys/fipsos/caps` exposes `PID | NAME | CAPS`.
  3. `/etc/fipsos/apps.conf` capability profiles in `desktop_ui.elf`: spawns
     `/bin/fips_calc.elf` (`gui` = 0x20) and `/bin/fips_editor.elf` (`gui,fs_ro,fs_rw` = 0x23),
     confirms normal operation and strict `UsedFr delta == +0 frames`.
"""

import os
import re
import shutil
import struct
import subprocess
import tempfile
import time

import test_v51_layer3_suite as base
import test_v72_split_dock_fps_super as v72
import test_v73_alpine_musl_container as v73

REPO_DIR = base.REPO_DIR
ISO_PATH = base.ISO_PATH
DISK_PATH = os.path.join(REPO_DIR, "build", "v77_test_sata.img")
NVME_PATH = os.path.join(REPO_DIR, "build", "v77_test_nvme.img")
SERIAL_LOG = os.path.join(REPO_DIR, "build", "v77_serial.log")
QMP_PORT = 4510
ARTIFACT_DIR = os.path.join(REPO_DIR, "build")

P2_START_LBA = 133120  # Matches test_v73 GPT layout (64 MiB FAT32 + 190 MiB ext2)


def build_nvme_ext2_256(nvme_path: str) -> int:
    """Creates a GPT NVMe disk with p1=FAT32 and p2=ext2 formatted with 256-byte inodes (dirty)."""
    os.makedirs(os.path.dirname(nvme_path), exist_ok=True)
    if os.path.exists(nvme_path):
        os.remove(nvme_path)
    total_mib = 256
    with open(nvme_path, "wb") as f:
        f.truncate(total_mib * 1024 * 1024)

    p1_start = 2048
    p1_sectors = 131072
    p2_start = P2_START_LBA
    p2_sectors = (total_mib * 2048) - p2_start - 2048

    gpt_script = (
        f"label: gpt\n"
        f"start={p1_start}, size={p1_sectors}, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, name=FIPSOS_FAT\n"
        f"start={p2_start}, size={p2_sectors}, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name=FIPSOS_EXT2\n"
    )
    subprocess.run(
        ["/usr/sbin/sfdisk", "--quiet", nvme_path],
        input=gpt_script.encode("ascii"),
        check=True,
        stdout=subprocess.DEVNULL,
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        stage_dir = os.path.join(tmpdir, "stage")
        os.makedirs(stage_dir, exist_ok=True)
        with open(os.path.join(stage_dir, "seed_256.txt"), "w", encoding="ascii") as sf:
            sf.write("SEED_FROM_MKE2FS_I256\n")

        p2_img = os.path.join(tmpdir, "p2_256.ext2")
        with open(p2_img, "wb") as pf:
            pf.truncate(p2_sectors * 512)
        res = subprocess.run(
            [
                "/usr/sbin/mke2fs", "-q", "-F", "-t", "ext2", "-b", "4096", "-I", "256",
                "-L", "FIPSOS_EXT2", "-d", stage_dir, p2_img,
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        assert "128" not in res.stderr, f"Unexpected 128-byte inode warning: {res.stderr}"

        # Mark s_state = 2 (EXT2_ERROR_FS / dirty) to test safe dirty-mount detection
        with open(p2_img, "r+b") as pf:
            pf.seek(1024 + 58)
            pf.write(struct.pack("<H", 2))
            pf.seek(1024 + 88)
            isz = struct.unpack("<H", pf.read(2))[0]
            assert isz == 256, f"Expected mke2fs s_inode_size=256, got {isz}"

        with open(p2_img, "rb") as src, open(nvme_path, "r+b") as dst:
            dst.seek(p2_start * 512)
            shutil.copyfileobj(src, dst, length=1024 * 1024)
    print(f"[PASS] NVMe GPT ext2 (256B inodes, dirty s_state=2) staged at {nvme_path}")
    return p2_start


def parse_spawn_caps(log_slice: str, prog_substr: str) -> tuple[int, int]:
    pat = re.compile(
        r'\[linux_abi::spawn\] sys_fips_spawn\("[^"]*' + re.escape(prog_substr) +
        r'[^"]*"\) -> PID=(\d+) \(Slot=\d+\) \| caps=(0x[0-9a-fA-F]+)'
    )
    m = pat.search(log_slice)
    assert m, f"Missing sys_fips_spawn caps record for {prog_substr!r} in:\n{log_slice}"
    return int(m.group(1)), int(m.group(2), 16)


def main() -> int:
    print("=== FipSOs v7.7 Modern ext2 (256B) + App Capability Profiles E2E Suite ===")
    assert os.path.exists(ISO_PATH), f"Missing {ISO_PATH}"
    v72.ARTIFACT_DIR = ARTIFACT_DIR
    v73.ARTIFACT_DIR = ARTIFACT_DIR
    v73.DISK_PATH = DISK_PATH
    v73.NVME_PATH = NVME_PATH
    v73.SERIAL_LOG = SERIAL_LOG
    v73.QMP_PORT = QMP_PORT

    v73.create_raw_disk(DISK_PATH, 16)
    p2_start = build_nvme_ext2_256(NVME_PATH)

    proc = v73.launch_qemu("EPYC,+hypervisor,+avx2")
    qmp = None
    try:
        qmp = base.QmpClient(QMP_PORT)
        ok, _ = base.wait_for_serial("fipsos:/#", timeout=55.0)
        assert ok, f"Boot prompt not reached:\n{base.read_serial()[-1500:]}"

        boot_log = base.strip_ansi(base.read_serial())
        assert "FipSOs v7.7" in boot_log, f"Missing FipSOs v7.7 banner:\n{boot_log[:2500]}"
        assert "inode_size=256 B" in boot_log, f"Missing ext2 inode_size=256 B mount log:\n{boot_log}"
        assert "superbloque sucio/dirty (s_state=0x0002)" in boot_log, (
            f"Missing dirty superblock warning on mount:\n{boot_log}"
        )
        print("[PASS] ext2 256-byte inode mount + dirty superblock warning verified")

        v73.run_cli_cmd(qmp, "uname -a", "7.7.0-FipSOs")
        v73.run_cli_cmd(qmp, "cat /mnt/ext2/seed_256.txt", "SEED_FROM_MKE2FS_I256")
        print("[PASS] Read seed_256.txt from mke2fs -I 256 partition")

        # 1. ext2 256B metadata persistence (chown/fchown/utimensat/stat + sync)
        v73.run_cli_cmd(
            qmp,
            "/bin/v77_caps_probe.elf --ext2-meta",
            "EXT2_256_META_OK uid=1002 gid=2003 atime=1700001111 mtime=1700002222",
        )
        print("[PASS] ext2 256B uid/gid/atime/mtime persistence + sync verified")

        # 2. Capability enforcement + /sys/fipsos/caps
        v73.run_cli_cmd(qmp, "cat /sys/fipsos/caps", "PID | NAME | CAPS")
        v73.run_cli_cmd(qmp, "/bin/v77_caps_probe.elf --caps-driver", "CAPS_DRIVER_OK")
        caps_log = base.strip_ansi(base.read_serial())
        assert "CHILD_RO_DENIALS_OK" in caps_log, "Missing CHILD_RO_DENIALS_OK"
        assert "CHILD_RW_OK" in caps_log, "Missing CHILD_RW_OK"
        print("[PASS] Per-process capability denials (-EACCES) & fs_rw write verified")

        # 3. apps.conf profiles in desktop_ui.elf + UsedFr delta == 0
        used_before = v73.parse_used_frames(qmp)
        print(f"[INFO] Baseline UsedFr before v7.7 GUI session = {used_before}")

        off_gui = len(base.read_serial())
        v73.send_text_ext(qmp, "gui\n")
        assert base.wait_for_serial("FipSOs v7.7 Split Dock Window Server Compositor", timeout=15.0, offset=off_gui)[0]
        time.sleep(0.5)

        # Spawn /bin/fips_calc.elf from apps.conf (profile: gui -> 0x20)
        off_calc = len(base.read_serial())
        qmp.send_key("meta_l")
        assert base.wait_for_serial("[ui_start_menu] Manifiesto cargado: 4 apps externas", timeout=10.0, offset=off_calc)[0], (
            f"Manifest not loaded:\n{base.read_serial()[off_calc:]}"
        )
        time.sleep(0.35)
        v73.send_text_ext(qmp, "calc\n")
        assert base.wait_for_serial("[fips_calc.elf] PID=", timeout=15.0, offset=off_calc)[0], (
            f"fips_calc.elf failed to launch:\n{base.read_serial()[off_calc:]}"
        )
        calc_pid, calc_caps = parse_spawn_caps(base.read_serial()[off_calc:], "fips_calc.elf")
        assert calc_caps == 0x20, f"Expected fips_calc.elf caps=0x20 (gui), got {hex(calc_caps)}"
        print(f"[PASS] apps.conf spawned /bin/fips_calc.elf PID={calc_pid} with caps={hex(calc_caps)} (gui)")
        time.sleep(0.3)

        # Spawn /bin/fips_editor.elf from apps.conf (profile: gui,fs_ro,fs_rw -> 0x23)
        off_ed = len(base.read_serial())
        qmp.send_key("meta_l")
        time.sleep(0.35)
        v73.send_text_ext(qmp, "editor\n")
        assert base.wait_for_serial("[fips_editor.elf] PID=", timeout=15.0, offset=off_ed)[0], (
            f"fips_editor.elf failed to launch:\n{base.read_serial()[off_ed:]}"
        )
        ed_pid, ed_caps = parse_spawn_caps(base.read_serial()[off_ed:], "fips_editor.elf")
        assert ed_caps == 0x23, f"Expected fips_editor.elf caps=0x23 (gui,fs_ro,fs_rw), got {hex(ed_caps)}"
        print(f"[PASS] apps.conf spawned /bin/fips_editor.elf PID={ed_pid} with caps={hex(ed_caps)} (gui,fs_ro,fs_rw)")
        time.sleep(0.3)

        # Exit desktop_ui cleanly and verify UsedFr delta == +0
        off_exit = len(base.read_serial())
        qmp.send_combo(["meta_l", "q"])
        assert base.wait_for_serial("fipsos:/#", timeout=20.0, offset=off_exit)[0], (
            f"Did not return to shell after Super+Q:\n{base.read_serial()[off_exit:]}"
        )
        time.sleep(0.5)

        used_after = v73.parse_used_frames(qmp)
        delta = used_after - used_before
        print(f"[INFO] UsedFr after v7.7 GUI session = {used_after} (delta={delta:+d} frames)")
        assert delta == 0, f"Physical memory leak detected: UsedFr delta = {delta:+d} frames!"
        print("[PASS] Strict physical memory accounting: UsedFr delta = +0 frames")

        qmp.cmd("quit")
        proc.wait(timeout=10)
    finally:
        if qmp is not None:
            qmp.close()
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()

    # Verify on-disk ext2 superblock s_state was restored to 1 (EXT2_VALID_FS / clean) by sync()
    with open(NVME_PATH, "rb") as nf:
        nf.seek(p2_start * 512 + 1024 + 58)
        final_state = struct.unpack("<H", nf.read(2))[0]
    assert final_state == 1, f"Expected clean ext2 s_state=1 after sync(), got {final_state}"
    print("[PASS] On-disk ext2 256B superblock verified clean (s_state=1) after sync()")
    print("=== ALL FipSOs v7.7 E2E CHECKS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
