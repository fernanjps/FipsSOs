#!/usr/bin/env python3
"""
FipSOs v10.0 End-to-End Verification Suite (Modern Linux IPC + Real apk & git on 512 MiB ext2):
  1. Boots QEMU SMP (PROFILE=release, 2 GiB RAM, 512 MiB NVMe ext2 volume) and verifies
     `uname -r >= (10, 0, 1)` (`10.0.1-FipSOs`).
  2. Executes warmup + steady-state `/bin/v100_ipc_modern_probe.elf`:
     - Wayland `wl_shm` / Firefox IPC: `memfd_create` + `/proc/self/fd/<N>` + `fallocate` +
       `F_ADD_SEALS` (`F_SEAL_SHRINK`, `F_SEAL_WRITE` `-EBUSY`/`-EPERM`) + `AF_UNIX`
       `SOCK_SEQPACKET`/`SOCK_DGRAM` + `SCM_RIGHTS` (`MSG_CMSG_CLOEXEC`) + `SO_PEERCRED` +
       Zero-Copy cross-CR3 `MAP_SHARED` mutation.
     - `epoll_wait` multiplexing `eventfd2(EFD_SEMAPHORE)` + periodic 20 ms `timerfd` + `signalfd4(SIGUSR1)`.
     - `/dev/shm` (`01777`), `/run` (`0755`), `/run/user/0` (`0700`) `TMPFS_MAGIC = 0x01021994` +
       cross-process `/dev/shm` `MAP_SHARED` coherence.
     - Strict `UsedFr delta == +0 frames` and `QuarantinedFr == 0`.
  3. Real Alpine `apk` package install (`apk update && apk add fipsdemo`) + real HTTP `git clone`
     on the 512 MiB `ext2` volume, `sync`, reboot onto the same disk to verify persistence,
     `UsedFr delta == +0 frames`, `QuarantinedFr == 0`, and host `e2fsck -fn` clean (`rc == 0`).
"""

from __future__ import annotations

import http.server
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import uuid
import zlib

import test_v51_layer3_suite as base
import test_v73_alpine_musl_container as v73
import test_v75_async_fork_net_apk as v75
import test_v88_git_posix_compat as v88

REPO_DIR = base.REPO_DIR
BUILD_DIR = os.path.join(REPO_DIR, "build")
LOG_PREFIX = os.environ.get("FIPSOS_V100_LOG_PREFIX", "v100")
MIN_VERSION = (10, 0, 1)

SATA_IMG = os.path.join(BUILD_DIR, "test_v100_sata.img")
NVME_IMG = os.path.join(BUILD_DIR, "test_v100_nvme_512m.img")
ALPINE_TAR = v88.ALPINE_TAR
SERIAL_LOG = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_serial.log")
QEMU_LOG = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_qemu.log")
QMP_PORT = 4620

EXT2_SIZE_MIB = 512
FAT_SIZE_MIB = 16


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def parse_version_tuple(text: str) -> tuple[int, int, int]:
    m = re.search(r"\b(\d+)\.(\d+)(?:\.(\d+))?-FipSOs\b", text)
    assert m is not None, f"Could not parse FipSOs version from:\n{text}"
    return tuple(int(g or "0") for g in m.groups())


def parse_banner_version(text: str) -> tuple[int, int, int]:
    m = re.search(r"FipSOs v(\d+)\.(\d+)(?:\.(\d+))?", text)
    assert m is not None, f"Missing FipSOs version banner:\n{text[:2500]}"
    return tuple(int(g or "0") for g in m.groups())


def assert_quarantine_zero(qmp: base.QmpClient, tag: str) -> None:
    out = v73.run_cli_cmd(qmp, "cat /proc/meminfo", "QuarantinedFr:", timeout=15.0)
    m = re.search(r"QuarantinedFr:\s+(\d+)", out)
    assert m is not None and int(m.group(1)) == 0, f"{tag}: QuarantinedFr != 0:\n{out}"


def build_nvme_512m_ext2(nvme_path: str) -> tuple[int, int]:
    """Builds a GPT NVMe disk with 16 MiB FAT32 (p1) + 512 MiB ext2 (p2) containing Alpine apk + git.
    Returns `(p2_start_lba, p2_sectors)` for post-shutdown `e2fsck -fn` verification."""
    v73.inspect_and_unpack_alpine(ALPINE_TAR)
    pkgs = v88.resolve_apk_closure(["git", "ca-certificates-bundle"])
    apk_files = []
    for name, ver in pkgs:
        fname = f"{name}-{ver}.apk"
        apk_files.append(
            v88.fetch_cached(f"{v88.ALPINE_MAIN_URL}/{fname}", os.path.join(v88.CACHE_DIR, fname))
        )
    print(f"[PASS] Resolved & cached {len(apk_files)} Alpine v3.24 packages for apk + git")

    os.makedirs(os.path.dirname(nvme_path), exist_ok=True)
    with tempfile.TemporaryDirectory() as tmpdir:
        stage_dir = os.path.join(tmpdir, "ext2_root")
        rootfs = os.path.join(stage_dir, "containers", "alpine_v100-rootfs")
        os.makedirs(rootfs, exist_ok=True)
        with tarfile.open(ALPINE_TAR, "r:") as tf:
            tf.extractall(rootfs, filter="tar")
        for apk in apk_files:
            v88.extract_apk_into(apk, rootfs)
        assert os.path.exists(os.path.join(rootfs, "sbin", "apk")), "apk binary missing!"
        assert os.path.exists(os.path.join(rootfs, "usr", "bin", "git")), "git binary missing!"
        for sub in ("work", "tmp", "dev", "etc", "run"):
            os.makedirs(os.path.join(rootfs, sub), exist_ok=True)
        with open(os.path.join(rootfs, "etc", "resolv.conf"), "w", encoding="utf-8") as rf:
            rf.write("nameserver 10.0.2.3\n")

        subprocess.run([
            "gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-static", "-no-pie",
            os.path.join(REPO_DIR, "tests", "probes", "v1001_container_ipc.c"),
            "-o", os.path.join(rootfs, "bin", "v1001_container_ipc"),
        ], check=True)
        ext2_part = os.path.join(tmpdir, "p2.ext2")
        subprocess.run(
            [
                "/usr/sbin/mke2fs", "-q", "-F", "-t", "ext2", "-b", "4096", "-I", "128",
                "-N", "32768", "-O", "^has_journal,^ext_attr,^dir_index,^resize_inode,^64bit",
                "-d", stage_dir, ext2_part, f"{EXT2_SIZE_MIB}M",
            ],
            check=True,
        )

        p1_start = 2048
        p1_end = p1_start + FAT_SIZE_MIB * 2048 - 1
        p2_start = p1_end + 1
        ext2_bytes = os.path.getsize(ext2_part)
        p2_sectors = (ext2_bytes + 511) // 512
        total_sectors = p2_start + p2_sectors + 64

        with open(nvme_path, "wb") as disk:
            disk.truncate(total_sectors * 512)
            disk.seek(446)
            disk.write(
                b"\x00\x00\x02\x00\xEE\xFF\xFF\xFF\x01\x00\x00\x00"
                + (total_sectors - 1).to_bytes(4, "little")
            )
            disk.seek(510)
            disk.write(b"\x55\xAA")

            entries = bytearray(128 * 128)
            esp_guid = uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7").bytes_le
            linux_guid = uuid.UUID("0FC63DAF-8483-4772-8E79-3D69D8477DE4").bytes_le
            struct.pack_into(
                "<16s16sQQQ72s", entries, 0, esp_guid, uuid.uuid4().bytes_le,
                p1_start, p1_end, 0, "FAT32".encode("utf-16le"),
            )
            struct.pack_into(
                "<16s16sQQQ72s", entries, 128, linux_guid, uuid.uuid4().bytes_le,
                p2_start, p2_start + p2_sectors - 1, 0, "EXT2".encode("utf-16le"),
            )
            entries_crc = zlib.crc32(entries) & 0xFFFFFFFF

            hdr = bytearray(92)
            struct.pack_into(
                "<8sIIIIQQQQ16sQIII", hdr, 0,
                b"EFI PART", 0x00010000, 92, 0, 0,
                1, total_sectors - 1, 34, total_sectors - 34,
                uuid.uuid4().bytes_le, 2, 128, 128, entries_crc,
            )
            hdr_crc = zlib.crc32(hdr) & 0xFFFFFFFF
            struct.pack_into("<I", hdr, 16, hdr_crc)
            disk.seek(512)
            disk.write(hdr)
            disk.seek(1024)
            disk.write(entries)

            disk.seek(p2_start * 512)
            with open(ext2_part, "rb") as ef:
                shutil.copyfileobj(ef, disk)

    print(f"[PASS] Staged 512 MiB GPT NVMe ext2 volume at {nvme_path} (p2 LBA {p2_start}, {p2_sectors} sectors)")
    return p2_start, p2_sectors


def start_combined_apk_git_server(serve_dir: str) -> tuple[http.server.ThreadingHTTPServer, int, str, str]:
    """Serves both a genuine Alpine APK repo (`/repo/x86_64`) and a bare Git repo (`/repo.git`)."""
    v75.build_local_apk_repo(serve_dir, ALPINE_TAR)

    work = os.path.join(serve_dir, "src_work")
    bare = os.path.join(serve_dir, "repo.git")
    os.makedirs(work, exist_ok=True)
    env = os.environ.copy()
    env.update({
        "GIT_AUTHOR_NAME": "FipSOs v10",
        "GIT_AUTHOR_EMAIL": "v10@fipsos.local",
        "GIT_COMMITTER_NAME": "FipSOs v10",
        "GIT_COMMITTER_EMAIL": "v10@fipsos.local",
    })
    subprocess.run(["git", "init", "-b", "main"], cwd=work, check=True, env=env, stdout=subprocess.DEVNULL)
    with open(os.path.join(work, "README.md"), "w", encoding="utf-8") as f:
        f.write("FipSOs v10.0 Real Git + APK ext2 Persistence Repo\n")
    with open(os.path.join(work, "hello.txt"), "w", encoding="utf-8") as f:
        f.write("commit-1-v100\n")
    subprocess.run(["git", "add", "."], cwd=work, check=True, env=env)
    subprocess.run(["git", "commit", "-m", "Initial commit v10.0"], cwd=work, check=True, env=env, stdout=subprocess.DEVNULL)
    h1 = subprocess.check_output(["git", "rev-parse", "--short=7", "HEAD"], cwd=work, env=env).decode().strip()

    with open(os.path.join(work, "hello.txt"), "w", encoding="utf-8") as f:
        f.write("commit-2-verified-v100\n")
    subprocess.run(["git", "commit", "-am", "Second commit v10.0"], cwd=work, check=True, env=env, stdout=subprocess.DEVNULL)
    h2 = subprocess.check_output(["git", "rev-parse", "--short=7", "HEAD"], cwd=work, env=env).decode().strip()

    subprocess.run(["git", "clone", "--bare", work, bare], check=True, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["git", "--git-dir", bare, "update-server-info"], check=True, env=env)

    class QuietHandler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=serve_dir, **kwargs)

        def log_message(self, format: str, *args: object) -> None:
            pass

    port = pick_free_port()
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", port), QuietHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    print(f"[PASS] Combined APK + Git HTTP server ready on http://127.0.0.1:{port} (commits {h1}, {h2})")
    return httpd, port, h1, h2


def launch_qemu(serial_log: str, qemu_log: str, qmp_port: int) -> tuple[subprocess.Popen, object]:
    for p in (serial_log, qemu_log):
        if os.path.exists(p):
            os.remove(p)
    cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "EPYC,+hypervisor,+avx2",
        "-smp", "2",
        "-m", "2048M",
        "-boot", "d",
        "-cdrom", base.ISO_PATH,
        "-drive", f"id=satadisk,file={SATA_IMG},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-drive", f"id=nvmedisk,file={NVME_IMG},format=raw,if=none",
        "-device", "nvme,drive=nvmedisk,serial=FIPSOSNVME100",
        "-netdev", "user,id=net0",
        "-device", "e1000e,netdev=net0",
        "-serial", f"file:{serial_log}",
        "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
        "-display", "none",
    ]
    log_fh = open(qemu_log, "wb")
    proc = subprocess.Popen(cmd, stdout=log_fh, stderr=subprocess.STDOUT)
    time.sleep(1.5)
    return proc, log_fh


def stop_qemu(proc: subprocess.Popen, qmp: base.QmpClient | None, log_fh: object) -> None:
    if qmp is not None:
        try:
            qmp.cmd("quit")
        except Exception:
            pass
        try:
            qmp.close()
        except Exception:
            pass
    try:
        proc.wait(timeout=8)
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    try:
        log_fh.close()
    except Exception:
        pass


def verify_ext2_e2fsck(nvme_path: str, p2_start: int, p2_sectors: int) -> None:
    with tempfile.NamedTemporaryFile(dir=BUILD_DIR, prefix="v100_e2fsck_", suffix=".ext2", delete=False) as tf:
        part_path = tf.name
    try:
        total_bytes = p2_sectors * 512
        with open(nvme_path, "rb") as src, open(part_path, "wb") as dst:
            src.seek(p2_start * 512)
            rem = total_bytes
            while rem > 0:
                chunk = src.read(min(rem, 4 * 1024 * 1024))
                if not chunk:
                    break
                dst.write(chunk)
                rem -= len(chunk)
        res = subprocess.run(["/usr/sbin/e2fsck", "-fn", part_path], capture_output=True, text=True)
        print(f"[INFO] e2fsck -fn rc={res.returncode}: {(res.stdout + res.stderr).strip()}")
        assert res.returncode == 0, f"e2fsck -fn failed (rc={res.returncode}):\n{res.stdout}\n{res.stderr}"
        print("[PASS] Host e2fsck -fn clean (rc=0) on 512 MiB ext2 partition after apk + git + reboot")
    finally:
        if os.path.exists(part_path):
            os.remove(part_path)


def main() -> int:
    print("=========================================================================")
    print("  FipSOs v10.0 E2E Suite: Modern IPC + Real apk & git on 512 MiB ext2")
    print("=========================================================================")
    assert os.path.exists(base.ISO_PATH), f"ISO not found: {base.ISO_PATH}"

    v73.DISK_PATH = SATA_IMG
    v73.NVME_PATH = NVME_IMG
    v73.create_raw_disk(SATA_IMG, 64)
    p2_start, p2_sectors = build_nvme_512m_ext2(NVME_IMG)

    with tempfile.TemporaryDirectory() as srv_dir:
        httpd, port, h1, h2 = start_combined_apk_git_server(srv_dir)
        try:
            # --- BOOT 1: Probe + Real apk add + Real git clone on 512 MiB ext2 ---
            boot1_serial = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_boot1_serial.log")
            boot1_qemu = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_boot1_qemu.log")
            v73.SERIAL_LOG = boot1_serial
            v73.QMP_PORT = QMP_PORT
            base.SERIAL_LOG = boot1_serial

            proc, log_fh = launch_qemu(boot1_serial, boot1_qemu, QMP_PORT)
            qmp = None
            try:
                qmp = base.QmpClient(QMP_PORT)
                ok, _ = base.wait_for_serial("fipsos:/#", timeout=70.0)
                assert ok, f"Boot 1 failed:\n{base.read_serial()[-2500:]}"

                boot_log = base.strip_ansi(base.read_serial())
                banner_ver = parse_banner_version(boot_log)
                assert banner_ver >= MIN_VERSION, f"Banner {banner_ver} < {MIN_VERSION}"

                uname_out = v73.run_cli_cmd(qmp, "uname -r", "-FipSOs", timeout=15.0)
                ver = parse_version_tuple(uname_out)
                assert ver >= MIN_VERSION, f"uname {ver} < {MIN_VERSION}: {uname_out}"
                print(f"[PASS] Boot 1 QEMU SMP (2 GiB RAM): uname -r = {ver[0]}.{ver[1]}.{ver[2]}-FipSOs")

                # Warmup + steady-state /bin/v100_ipc_modern_probe.elf
                out1 = v73.run_cli_cmd(qmp, "/bin/v100_ipc_modern_probe.elf", "[v100_probe] ALL_PASS", timeout=60.0)
                for tag in ("[v1001] PASS", "PASS 1/3:", "PASS 2/3:", "PASS 3/3:", "[v100_probe] ALL_PASS"):
                    assert tag in out1, f"Warmup v100 probe missing '{tag}':\n{out1}"
                print("[PASS] Warmup /bin/v100_ipc_modern_probe.elf passed (3/3)")

                _ = v73.parse_used_frames(qmp)
                used_before_probe = v73.parse_used_frames(qmp)
                out2 = v73.run_cli_cmd(qmp, "/bin/v100_ipc_modern_probe.elf", "[v100_probe] ALL_PASS", timeout=60.0)
                for tag in ("[v1001] PASS", "PASS 1/3:", "PASS 2/3:", "PASS 3/3:", "[v100_probe] ALL_PASS"):
                    assert tag in out2, f"Steady-state v100 probe missing '{tag}':\n{out2}"
                used_after_probe = v73.parse_used_frames(qmp)
                delta_probe = used_after_probe - used_before_probe
                assert_quarantine_zero(qmp, "v100_probe")
                assert delta_probe == 0, f"Memory leak in v100 probe: {used_before_probe} -> {used_after_probe} ({delta_probe:+d})"
                print(f"[PASS] Steady-state /bin/v100_ipc_modern_probe.elf: UsedFr delta={delta_probe:+d}, QuarantinedFr=0")

                # Real Alpine apk install + HTTP git clone inside ext2 container
                used_before_work = v73.parse_used_frames(qmp)
                v73.run_cli_cmd(
                    qmp,
                    "docker run --mem 8 /mnt/ext2/containers/alpine_v100-rootfs /bin/v1001_container_ipc",
                    "V1001_QUOTA_WAITS_OK", timeout=30.0,
                )
                print("[PASS] fallocate quota and timerfd epoll/poll/select in 8 MiB cgroup")
                private = v73.run_cli_cmd(
                    qmp,
                    'docker run /mnt/ext2/containers/alpine_v100-rootfs /bin/sh -c "'
                    'set -e; test ! -e /dev/shm/io_ring; echo private > /dev/shm/v1001; '
                    'echo private > /run/user/0/v1001; grep -q private /dev/shm/v1001; '
                    'grep -q private /run/user/0/v1001; echo V1001_PRIVATE"',
                    "V1001_PRIVATE", timeout=30.0,
                )
                assert "V1001_PRIVATE" in private.splitlines()
                work_script = (
                    f"set -e; "
                    f"ls -ld /dev/shm /run /run/user/0; "
                    f"echo http://10.0.2.2:{port}/repo > /etc/apk/repositories; "
                    f"/sbin/apk --version; "
                    f"/sbin/apk --allow-untrusted update; "
                    f"/sbin/apk --allow-untrusted add fipsdemo; "
                    f"/usr/bin/fipsdemo; "
                    f"git --version; "
                    f"git clone http://10.0.2.2:{port}/repo.git /work/cloned_v100; "
                    f"cd /work/cloned_v100 && git status && git log --oneline && cat README.md && cat hello.txt; "
                    f"echo V100_APK_GIT_STAGE1_OK"
                )
                work_out = v73.run_cli_cmd(
                    qmp,
                    f'docker run /mnt/ext2/containers/alpine_v100-rootfs /bin/sh -c "{work_script}"',
                    "V100_APK_GIT_STAGE1_OK",
                    timeout=120.0,
                )
                for marker in (
                    "apk-tools",
                    "FIPSOS_V75_APK_BIN_EXEC_OK",
                    "git version",
                    "FipSOs v10.0 Real Git + APK ext2 Persistence Repo",
                    "commit-2-verified-v100",
                    h1,
                    h2,
                    "V100_APK_GIT_STAGE1_OK",
                ):
                    assert marker in work_out, f"Missing '{marker}' in Boot 1 apk+git output:\n{work_out[-2500:]}"

                v73.run_cli_cmd(qmp, "sync", "fipsos:/#", timeout=20.0)
                isolated = v73.run_cli_cmd(
                    qmp,
                    'docker run /mnt/ext2/containers/alpine_v100-rootfs /bin/sh -c "'
                    'test ! -e /dev/shm/v1001 && test ! -e /run/user/0/v1001 && echo V1001_ISOLATED"',
                    "V1001_ISOLATED", timeout=30.0,
                )
                assert "V1001_ISOLATED" in isolated.splitlines()
                print("[PASS] Private /dev/shm and /run/user/0 across ext2 containers")
                used_after_work = v73.parse_used_frames(qmp)
                delta_work = used_after_work - used_before_work
                assert_quarantine_zero(qmp, "apk_git_boot1")
                assert delta_work == 0, f"Memory leak after apk+git: {used_before_work} -> {used_after_work} ({delta_work:+d})"
                print(f"[PASS] Boot 1 Alpine apk + HTTP git clone on 512 MiB ext2: UsedFr delta={delta_work:+d}, QuarantinedFr=0")
            finally:
                stop_qemu(proc, qmp, log_fh)

            # --- BOOT 2: Cold reboot on same 512 MiB ext2 disk to confirm persistence ---
            boot2_serial = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_boot2_serial.log")
            boot2_qemu = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_boot2_qemu.log")
            v73.SERIAL_LOG = boot2_serial
            v73.QMP_PORT = QMP_PORT + 1
            base.SERIAL_LOG = boot2_serial

            proc2, log_fh2 = launch_qemu(boot2_serial, boot2_qemu, QMP_PORT + 1)
            qmp2 = None
            try:
                qmp2 = base.QmpClient(QMP_PORT + 1)
                ok2, _ = base.wait_for_serial("fipsos:/#", timeout=70.0)
                assert ok2, f"Boot 2 failed:\n{base.read_serial()[-2500:]}"

                _ = v73.parse_used_frames(qmp2)
                used_before_b2 = v73.parse_used_frames(qmp2)
                persist_script = (
                    "set -e; "
                    "/sbin/apk info fipsdemo; "
                    "/usr/bin/fipsdemo; "
                    "cd /work/cloned_v100 && git status && git log --oneline && "
                    "grep -q commit-2-verified-v100 hello.txt && echo V100_PERSIST_OK"
                )
                persist_out = v73.run_cli_cmd(
                    qmp2,
                    f'docker run /mnt/ext2/containers/alpine_v100-rootfs /bin/sh -c "{persist_script}"',
                    "V100_PERSIST_OK",
                    timeout=90.0,
                )
                for marker in ("fipsdemo", "FIPSOS_V75_APK_BIN_EXEC_OK", h1, h2, "V100_PERSIST_OK"):
                    assert marker in persist_out, f"Missing '{marker}' in Boot 2 persistence check:\n{persist_out[-2500:]}"

                v73.run_cli_cmd(qmp2, "sync", "fipsos:/#", timeout=20.0)
                used_after_b2 = v73.parse_used_frames(qmp2)
                delta_b2 = used_after_b2 - used_before_b2
                assert_quarantine_zero(qmp2, "persist_boot2")
                assert delta_b2 == 0, f"Memory leak on Boot 2 persistence check: {used_before_b2} -> {used_after_b2} ({delta_b2:+d})"
                print(f"[PASS] Boot 2 persistence verified (apk fipsdemo + git repo intact): UsedFr delta={delta_b2:+d}, QuarantinedFr=0")
            finally:
                stop_qemu(proc2, qmp2, log_fh2)
        finally:
            httpd.shutdown()

    # --- HOST e2fsck -fn ---
    verify_ext2_e2fsck(NVME_IMG, p2_start, p2_sectors)
    print("=========================================================================")
    print("  ALL FipSOs v10.0 E2E CHECKS PASSED (UsedFr delta=+0, QuarantinedFr=0)")
    print("=========================================================================")
    return 0


if __name__ == "__main__":
    sys.exit(main())
