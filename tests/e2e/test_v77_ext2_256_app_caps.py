#!/usr/bin/env python3
"""
FipSOs v7.7 End-to-End Verification Suite:
  1. Modern ext2 with 256-byte inodes (`mke2fs -t ext2 -I 256`), dirty superblock
     detection on mount without corruption/panic, persistent `uid`/`gid`/`atime`/`mtime`
     via chown/fchown/utimensat/stat, and superblock preservation on sync.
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
LOG_PREFIX = os.environ.get("FIPSOS_V77_LOG_PREFIX", "v811_v77")
SERIAL_LOG = os.path.join(REPO_DIR, "build", f"{LOG_PREFIX}_serial_256.log")
QMP_PORT = 4510
ARTIFACT_DIR = os.path.join(REPO_DIR, "build")

P2_START_LBA = 133120  # Matches test_v73 GPT layout (64 MiB FAT32 + 190 MiB ext2)
META_OK = "EXT2_META_OK uid=71002 gid=72004 atime=1700001111 mtime=1700002222"
MINIMUM_VERSION = (7, 7, 0)


def _version_at_least(text: str, pattern: str, minimum: tuple[int, int, int]) -> bool:
    match = re.search(pattern, text)
    if match is None:
        return False
    major, minor, patch = (int(value or "0") for value in match.groups())
    return (major, minor, patch) >= minimum


def build_nvme_ext2(nvme_path: str, inode_size: int):
    """Create the GPT disk and save the original primary metadata for comparison."""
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
        with open(os.path.join(stage_dir, "seed.txt"), "w", encoding="ascii") as sf:
            sf.write("SEED_FROM_MKE2FS\n")
        if inode_size == 128:
            conf_dir = os.path.join(stage_dir, "etc", "fipsos")
            os.makedirs(conf_dir)
            with open(os.path.join(conf_dir, "apps.conf"), "w", encoding="ascii") as f:
                f.write("Calculadora|/bin/fips_calc.elf|calc|calc|all,\n")
                f.write("Editor|/bin/fips_editor.elf|editor|editor|gui,unknown\n")

        p2_img = os.path.join(tmpdir, "p2.ext2")
        with open(p2_img, "wb") as pf:
            pf.truncate(p2_sectors * 512)
        block_size = 1024 if inode_size == 128 else 4096
        revision_args = ["-E", "revision=0"] if inode_size == 128 else []
        env = {**os.environ, "MKE2FS_CONFIG": os.devnull} if inode_size == 128 else None
        result = subprocess.run(
            [
                "/usr/sbin/mke2fs", "-q", "-F", "-t", "ext2", "-b", str(block_size),
                "-I", str(inode_size), *revision_args, "-L", "FIPSOS_EXT2", "-d", stage_dir, p2_img,
            ],
            capture_output=True,
            text=True,
            env=env,
        )
        assert result.returncode == 0, result.stderr
        with open(p2_img, "r+b") as pf:
            if inode_size == 256:
                pf.seek(1024 + 58)
                pf.write(struct.pack("<H", 2))  # EXT2_ERROR_FS
            pf.seek(1024)
            superblock = pf.read(1024)
            revision = struct.unpack_from("<I", superblock, 76)[0]
            assert revision == (0 if inode_size == 128 else 1)
            if revision != 0:
                assert struct.unpack_from("<H", superblock, 88)[0] == inode_size
            gd_offset = max(2048, block_size)
            pf.seek(gd_offset)
            group_desc = pf.read(block_size)

        with open(p2_img, "rb") as src, open(nvme_path, "r+b") as dst:
            dst.seek(p2_start * 512)
            shutil.copyfileobj(src, dst, length=1024 * 1024)
    print(f"[PASS] NVMe GPT ext2 with {inode_size}-byte inodes staged")
    return p2_start, p2_sectors, superblock, gd_offset, group_desc


def verify_disk(fixture, inode_size: int):
    start_lba, sectors, original_sb, gd_offset, original_gd = fixture
    with tempfile.TemporaryDirectory() as tmp, open(NVME_PATH, "rb") as disk:
        part = os.path.join(tmp, "ext2.img")
        disk.seek(start_lba * 512 + 1024)
        superblock = disk.read(1024)
        assert superblock[:12] == original_sb[:12] and superblock[20:] == original_sb[20:], (
            "ext2 changed superblock bytes outside the free counters"
        )
        disk.seek(start_lba * 512 + gd_offset)
        group_desc = disk.read(len(original_gd))
        for off in range(0, len(group_desc), 32):
            assert group_desc[off:off + 12] == original_gd[off:off + 12]
            assert group_desc[off + 18:off + 32] == original_gd[off + 18:off + 32]
        disk.seek(start_lba * 512)
        with open(part, "wb") as out:
            remaining = sectors * 512
            while remaining:
                chunk = disk.read(min(remaining, 1024 * 1024))
                assert chunk, "Incomplete ext2 partition"
                out.write(chunk)
                remaining -= len(chunk)

        def debugfs(command: str) -> str:
            return subprocess.run(
                ["/usr/sbin/debugfs", "-R", command, part],
                check=True, capture_output=True, text=True,
            ).stdout

        st = debugfs("stat /v77_meta.txt")
        assert re.search(r"User:\s+71002\s+Group:\s+72004", st), st
        for field, expected in (("atime", 1700001111), ("mtime", 1700002222)):
            m = re.search(rf"{field}:\s+0x([0-9a-f]+)", st)
            assert m and int(m.group(1), 16) == expected, st
        assert debugfs("cat /v77_meta.txt") == "FIPSOS_V771_EXT2_OK\n"
        assert debugfs("cat /seed.txt") == "SEED_FROM_MKE2FS\n"
        assert "Type: directory" in debugfs("stat /v771_dir")
        assert "/./" in debugfs("ls -p /v771_dir")
    print(f"[PASS] {inode_size}B ext2 payload, UID/GID, timestamps and preserved metadata on disk")


def parse_spawn_caps(log_slice: str, prog_substr: str) -> tuple[int, int]:
    pat = re.compile(
        r'\[linux_abi::spawn\] sys_fips_spawn\("[^"]*' + re.escape(prog_substr) +
        r'[^"]*"\) -> PID=(\d+) \(Slot=\d+\) \| caps=(0x[0-9a-fA-F]+)'
    )
    m = pat.search(log_slice)
    assert m, f"Missing sys_fips_spawn caps record for {prog_substr!r} in:\n{log_slice}"
    return int(m.group(1)), int(m.group(2), 16)


def verify_legacy():
    v73.SERIAL_LOG = os.path.join(REPO_DIR, "build", f"{LOG_PREFIX}_serial_128.log")
    v73.create_raw_disk(DISK_PATH, 16)
    fixture = build_nvme_ext2(NVME_PATH, 128)
    proc = v73.launch_qemu()
    qmp = None
    try:
        qmp = base.QmpClient(QMP_PORT)
        assert base.wait_for_serial("fipsos:/#", timeout=55.0)[0], base.read_serial()[-1500:]
        assert "inode_size=128 B" in base.read_serial()
        v73.run_cli_cmd(qmp, "/bin/v77_caps_probe.elf --ext2-meta", META_OK)
        used_before = v73.parse_used_frames(qmp)
        off_gui = len(base.read_serial())
        v73.send_text_ext(qmp, "gui\n")
        assert base.wait_for_serial("Split Dock Window Server Compositor", timeout=15.0, offset=off_gui)[0]
        time.sleep(0.5)
        for app in ("calc", "editor"):
            off = len(base.read_serial())
            qmp.send_key("meta_l")
            time.sleep(0.35)
            v73.send_text_ext(qmp, app + "\n")
            assert base.wait_for_serial("[ui_start_menu] Perfil de capacidades invalido", timeout=10.0, offset=off)[0]
            assert 'sys_fips_spawn("/bin/fips_' not in base.read_serial()[off:]
        print("[PASS] Unknown tokens and trailing separators prevent app launches")
        off_exit = len(base.read_serial())
        qmp.send_combo(["meta_l", "q"])
        assert base.wait_for_serial("fipsos:/#", timeout=20.0, offset=off_exit)[0]
        used_after = v73.parse_used_frames(qmp)
        assert used_before == used_after, f"Legacy GUI UsedFr delta = {used_after - used_before:+d} frames"
        print(f"[PASS] Legacy GUI UsedFr delta = +0 frames ({used_before} before and after)")
        qmp.cmd("quit")
        proc.wait(timeout=10)
    finally:
        if qmp is not None:
            qmp.close()
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)
    verify_disk(fixture, 128)


def main() -> int:
    print("=== FipSOs v7.7.1 ext2 (128B/256B) and app capability profiles ===")
    assert os.path.exists(ISO_PATH), f"Missing {ISO_PATH}"
    v72.ARTIFACT_DIR = ARTIFACT_DIR
    v73.ARTIFACT_DIR = ARTIFACT_DIR
    v73.DISK_PATH = DISK_PATH
    v73.NVME_PATH = NVME_PATH
    v73.SERIAL_LOG = SERIAL_LOG
    v73.QMP_PORT = QMP_PORT

    v73.create_raw_disk(DISK_PATH, 16)
    fixture = build_nvme_ext2(NVME_PATH, 256)

    proc = v73.launch_qemu("EPYC,+hypervisor,+avx2")
    qmp = None
    try:
        qmp = base.QmpClient(QMP_PORT)
        ok, _ = base.wait_for_serial("fipsos:/#", timeout=55.0)
        assert ok, f"Boot prompt not reached:\n{base.read_serial()[-1500:]}"

        boot_log = base.strip_ansi(base.read_serial())
        assert _version_at_least(
            boot_log, r"FipSOs v(\d+)\.(\d+)(?:\.(\d+))?", MINIMUM_VERSION
        ), f"Missing FipSOs v7.7.0+ banner:\n{boot_log[:2500]}"
        assert "inode_size=256 B" in boot_log, f"Missing ext2 inode_size=256 B mount log:\n{boot_log}"
        assert "superbloque sucio/dirty (s_state=0x0002)" in boot_log, (
            f"Missing dirty superblock warning on mount:\n{boot_log}"
        )
        print("[PASS] ext2 256-byte inode mount + dirty superblock warning verified")

        uname_out = v73.run_cli_cmd(qmp, "uname -a", "-FipSOs")
        uname_pattern = r"\b(\d+)\.(\d+)(?:\.(\d+))?-FipSOs\b"
        assert _version_at_least(uname_out, uname_pattern, MINIMUM_VERSION), (
            f"Unexpected uname release:\n{uname_out}"
        )
        v73.run_cli_cmd(qmp, "cat /mnt/ext2/seed.txt", "SEED_FROM_MKE2FS")

        # 1. ext2 256B metadata persistence (chown/fchown/utimensat/stat + sync)
        v73.run_cli_cmd(
            qmp,
            "/bin/v77_caps_probe.elf --ext2-meta",
            META_OK,
        )
        print("[PASS] ext2 256B uid/gid/atime/mtime persistence + sync verified")

        # 2. Capability enforcement + /sys/fipsos/caps
        v73.run_cli_cmd(qmp, "cat /sys/fipsos/caps", "PID | NAME | CAPS")
        used_before_caps = v73.parse_used_frames(qmp)
        v73.run_cli_cmd(qmp, "/bin/v77_caps_probe.elf --caps-driver", "CAPS_DRIVER_OK")
        caps_log = base.strip_ansi(base.read_serial())
        assert "CHILD_RO_DENIALS_OK" in caps_log, "Missing CHILD_RO_DENIALS_OK"
        assert "CHILD_RW_OK" in caps_log, "Missing CHILD_RW_OK"
        assert "CAPS_INHERITANCE_OK" in caps_log, "Missing CAPS_INHERITANCE_OK"
        print("[PASS] Per-process capability denials (-EACCES) & fs_rw write verified")

        # 3. apps.conf profiles in desktop_ui.elf + UsedFr delta == 0
        used_before = v73.parse_used_frames(qmp)
        assert used_before == used_before_caps, f"Capability probes changed UsedFr by {used_before - used_before_caps:+d}"
        print(f"[INFO] Baseline UsedFr before v7.7 GUI session = {used_before}")

        off_gui = len(base.read_serial())
        v73.send_text_ext(qmp, "gui\n")
        assert base.wait_for_serial("Split Dock Window Server Compositor", timeout=15.0, offset=off_gui)[0]
        time.sleep(0.5)

        # Spawn /bin/fips_calc.elf from apps.conf (profile: gui -> 0x20)
        off_calc = len(base.read_serial())
        qmp.send_key("meta_l")
        # The compositor loads the manifest at startup, before the first Super tap.
        with open(os.path.join(REPO_DIR, "etc", "fipsos", "apps.conf"), encoding="utf-8") as manifest:
            expected = sum(1 for row in manifest if row.strip() and not row.lstrip().startswith("#"))
        assert expected >= 4
        marker = f"[ui_start_menu] Manifiesto cargado: {expected} apps externas"
        assert marker in base.read_serial()[off_gui:], f"Missing {marker}"
        time.sleep(0.35)
        v73.send_text_ext(qmp, "calc\n")
        assert base.wait_for_serial(" ventana externa lista", timeout=15.0, offset=off_calc)[0], (
            f"fips_calc.elf failed to launch:\n{base.read_serial()[off_calc:]}"
        )
        calc_pid, calc_caps = parse_spawn_caps(base.read_serial()[off_calc:], "fips_calc.elf")
        assert calc_caps == 0x20, f"Expected fips_calc.elf caps=0x20 (gui), got {hex(calc_caps)}"
        calc_record = f"[fips_calc.elf] PID={calc_pid} ventana externa lista"
        assert calc_record in base.read_serial()[off_calc:].splitlines(), (
            f"COM1 truncated or interleaved the calculator record:\n{base.read_serial()[off_calc:]}"
        )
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

    verify_disk(fixture, 256)
    verify_legacy()
    print("=== ALL FipSOs v7.7.1 E2E CHECKS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
