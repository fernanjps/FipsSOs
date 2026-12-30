#!/usr/bin/env python3
"""
FipSOs v7.5 End-to-End Verification Suite:
  1. SATA AHCI ext2 (VirtualBox mode, NO NVMe): MBR /dev/sda1 ext2 auto-mounted at /mnt/ext2.
  2. Async SMP fork()/vfork() + concurrent pipe (>16 KiB) + waitpid (WNOHANG, WIFEXITED, WIFSIGNALED)
     with strict physical memory accounting (UsedFr delta == 0).
  3. Outbound UDP DNS (/etc/resolv.conf auto-synced from DHCP/NAT) + real TCP/e1000 HTTP (`wget`)
     + real Alpine 3.24.4 `/sbin/apk` (`apk --version`, `apk update`, `apk add fipsdemo`, execute
     installed ELF binary `/usr/bin/fipsdemo` on `/mnt/ext2`).
  4. Real concurrent Alpine BusyBox shell pipeline (`pipe` + async `fork` + `waitpid`).
"""

import functools
import http.server
import os
import re
import shutil
import socketserver
import struct
import subprocess
import tarfile
import tempfile
import threading
import time

import test_v51_layer3_suite as base
import test_v73_alpine_musl_container as v73

REPO_DIR = base.REPO_DIR
ISO_PATH = base.ISO_PATH
SATA_ONLY_IMG = os.path.join(REPO_DIR, "build", "test_v75_sata_only_ext2.img")
SATA_MAIN_IMG = os.path.join(REPO_DIR, "build", "test_v75_sata_main.img")
NVME_MAIN_IMG = os.path.join(REPO_DIR, "build", "test_v75_nvme_main.img")
LOG_PREFIX = os.environ.get("FIPSOS_V75_LOG_PREFIX", "v782_v75")
SERIAL_LOG = os.path.join(REPO_DIR, "build", f"{LOG_PREFIX}_serial.log")
SATA_SERIAL_LOG = os.path.join(REPO_DIR, "build", f"{LOG_PREFIX}_sata_serial.log")
QMP_PORT = 4508
MINIMUM_VERSION = (7, 5, 0)


def _version_at_least(text: str, pattern: str, minimum: tuple[int, int, int]) -> bool:
    match = re.search(pattern, text)
    if match is None:
        return False
    major, minor, patch = (int(value or "0") for value in match.groups())
    return (major, minor, patch) >= minimum


def build_local_apk_repo(repo_root: str, alpine_tar: str) -> bytes:
    """Builds a genuine Alpine 3.24.4 APK repository (`APKINDEX.tar.gz` + `fipsdemo-1.0-r0.apk`)
    using Alpine's own `apk mkpkg` and `apk mkndx`, containing a real x86_64 ELF `/usr/bin/fipsdemo`."""
    arch_dir = os.path.join(repo_root, "repo", "x86_64")
    os.makedirs(arch_dir, exist_ok=True)
    with open(os.path.join(repo_root, "hello.txt"), "wb") as f:
        f.write(b"FIPSOS_V75_HTTP_TCP_OK\n")

    with tempfile.TemporaryDirectory() as tmp:
        alpine_root = os.path.join(tmp, "alpine")
        os.makedirs(alpine_root, exist_ok=True)
        with tarfile.open(alpine_tar, "r:") as tf:
            tf.extractall(alpine_root, filter="tar")

        pkg_files = os.path.join(tmp, "pkgfiles")
        os.makedirs(os.path.join(pkg_files, "usr", "bin"), exist_ok=True)
        src = os.path.join(tmp, "fipsdemo.c")
        bin_path = os.path.join(pkg_files, "usr", "bin", "fipsdemo")
        with open(src, "w", encoding="utf-8") as sf:
            sf.write(
                'static inline long sc3(long n, long a, long b, long c) {\n'
                '    long r;\n'
                '    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");\n'
                '    return r;\n'
                '}\n'
                'void _start(void) {\n'
                '    static const char msg[] = "FIPSOS_V75_APK_BIN_EXEC_OK\\n";\n'
                '    sc3(1, 1, (long)msg, (long)(sizeof(msg) - 1));\n'
                '    sc3(60, 0, 0, 0);\n'
                '    __builtin_unreachable();\n'
                '}\n'
            )
        subprocess.run(
            [
                "gcc", "-nostdlib", "-static", "-no-pie", "-O2", "-s",
                "-Wall", "-Wextra", "-Werror", src, "-o", bin_path,
            ],
            check=True,
        )
        os.chmod(bin_path, 0o755)

        ld = os.path.join(alpine_root, "lib", "ld-musl-x86_64.so.1")
        lib_path = os.path.join(alpine_root, "lib") + ":" + os.path.join(alpine_root, "usr", "lib")
        apk_bin = os.path.join(alpine_root, "sbin", "apk")
        pkg_apk = os.path.join(arch_dir, "fipsdemo-1.0-r0.apk")
        idx_apk = os.path.join(arch_dir, "APKINDEX.tar.gz")

        subprocess.run(
            [
                ld, "--library-path", lib_path, apk_bin, "mkpkg",
                "-I", "name:fipsdemo",
                "-I", "version:1.0-r0",
                "-I", "arch:x86_64",
                "-I", "description:FipSOs v7.5 Alpine apk verification package",
                "-I", "url:http://10.0.2.2/",
                "-I", "license:MIT",
                "-F", pkg_files,
                "-o", pkg_apk,
            ],
            check=True,
        )
        subprocess.run(
            [
                ld, "--library-path", lib_path, apk_bin, "mkndx",
                "--allow-untrusted",
                "-o", idx_apk,
                pkg_apk,
            ],
            check=True,
        )
        return open(pkg_apk, "rb").read()


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        pass


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_repo_server(repo_root: str) -> tuple[ThreadedHTTPServer, int]:
    handler = functools.partial(QuietHandler, directory=repo_root)
    srv = ThreadedHTTPServer(("0.0.0.0", 0), handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


def build_sata_mbr_ext2(img_path: str) -> None:
    """Creates a 64 MiB SATA disk with legacy MBR p1 (type 0x83) formatted ext2 for VirtualBox test."""
    if os.path.exists(img_path):
        os.remove(img_path)
    total_mib = 64
    p1_start = 2048
    p1_sectors = total_mib * 2048 - p1_start
    with open(img_path, "wb") as f:
        f.truncate(total_mib * 1024 * 1024)
        # Write legacy MBR partition entry #1 (type 0x83 Linux)
        mbr = bytearray(512)
        struct.pack_into("<BBBBBBBBII", mbr, 446, 0x80, 0, 2, 0, 0x83, 0xFE, 0xFF, 0xFF, p1_start, p1_sectors)
        mbr[510] = 0x55
        mbr[511] = 0xAA
        f.seek(0)
        f.write(mbr)

    with tempfile.TemporaryDirectory() as tmp:
        stage = os.path.join(tmp, "stage")
        os.makedirs(stage)
        with open(os.path.join(stage, "vbox_sata_ok.txt"), "w", encoding="utf-8") as mf:
            mf.write("FIPSOS_V75_SATA_AHCI_MBR_EXT2_OK\n")
        p1_img = os.path.join(tmp, "p1.ext2")
        with open(p1_img, "wb") as pf:
            pf.truncate(p1_sectors * 512)
        subprocess.run(
            [
                "/usr/sbin/mke2fs", "-q", "-F", "-t", "ext2", "-b", "4096", "-I", "128",
                "-N", "2048", "-O", "filetype,^sparse_super,^resize_inode,^ext_attr,^dir_index",
                "-L", "VBOX_EXT2", "-d", stage, p1_img,
            ],
            check=True,
        )
        with open(p1_img, "rb") as src, open(img_path, "r+b") as dst:
            dst.seek(p1_start * 512)
            shutil.copyfileobj(src, dst, length=1024 * 1024)
    print(f"[PASS] SATA AHCI MBR ext2 image staged at {img_path}")


def build_nvme_with_v75_probes(nvme_path: str, alpine_tar: str) -> None:
    """Stages alpine.tar + v75_async_fork_probe on NVMe GPT p2 ext2."""
    v73.build_nvme_with_alpine_ext2(nvme_path, alpine_tar)
    # Rebuild p2 with v75_async_fork_probe included
    total_mib = 160
    p2_start, p2_end = 83968, total_mib * 2048 - 64
    p2_sectors = p2_end - p2_start + 1
    with tempfile.TemporaryDirectory() as tmp:
        stage = os.path.join(tmp, "stage")
        os.makedirs(stage)
        shutil.copy2(alpine_tar, os.path.join(stage, "alpine.tar"))
        subprocess.run(
            [
                "gcc", "-static", "-no-pie", "-O2", "-Wall", "-Wextra", "-Werror",
                os.path.join(REPO_DIR, "tests", "probes", "v75_async_fork_probe.c"),
                "-o", os.path.join(stage, "v75_async_fork_probe"),
            ],
            check=True,
        )
        p2_img = os.path.join(tmp, "p2.ext2")
        with open(p2_img, "wb") as pf:
            pf.truncate(p2_sectors * 512)
        subprocess.run(
            [
                "/usr/sbin/mke2fs", "-q", "-F", "-t", "ext2", "-b", "4096", "-I", "128",
                "-N", "4096", "-O", "filetype,^sparse_super,^resize_inode,^ext_attr,^dir_index",
                "-L", "FIPSOS_EXT2", "-d", stage, p2_img,
            ],
            check=True,
        )
        with open(p2_img, "rb") as src, open(nvme_path, "r+b") as dst:
            dst.seek(p2_start * 512)
            shutil.copyfileobj(src, dst, length=1024 * 1024)
    print("[PASS] NVMe ext2 staged with alpine.tar + v75_async_fork_probe")


def test_sata_ahci_ext2_only() -> None:
    print("\n--- [Phase 1/3] SATA AHCI ext2 (VirtualBox mode, NO NVMe) ---")
    build_sata_mbr_ext2(SATA_ONLY_IMG)
    if os.path.exists(SATA_SERIAL_LOG):
        os.remove(SATA_SERIAL_LOG)
    base.SERIAL_LOG = SATA_SERIAL_LOG
    cmd = [
        "qemu-system-x86_64",
        "-M", "q35", "-cpu", "EPYC,+hypervisor,+avx2", "-smp", "2", "-m", "1024M",
        "-display", "none", "-vga", "std",
        "-cdrom", ISO_PATH, "-boot", "d",
        "-no-reboot", "-no-shutdown",
        "-serial", f"file:{SATA_SERIAL_LOG}",
        "-qmp", f"tcp:127.0.0.1:{QMP_PORT},server,nowait",
        "-drive", f"id=satadisk,file={SATA_ONLY_IMG},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-netdev", "user,id=net0", "-device", "e1000e,netdev=net0",
    ]
    proc = subprocess.Popen(cmd)
    qmp = None
    try:
        qmp = base.QmpClient(QMP_PORT)
        ok, _ = base.wait_for_serial("fipsos:/#", timeout=50.0)
        assert ok, f"SATA-only boot failed:\n{base.read_serial()[-1500:]}"
        boot_log = base.strip_ansi(base.read_serial())
        assert "/dev/sda1" in boot_log and "en /mnt/ext2" in boot_log, (
            f"SATA /dev/sda1 not mounted at /mnt/ext2:\n{boot_log[:3000]}"
        )
        v73.run_cli_cmd(qmp, "cat /mnt/ext2/vbox_sata_ok.txt", "FIPSOS_V75_SATA_AHCI_MBR_EXT2_OK", timeout=15.0)
        print("[PASS] SATA AHCI MBR /dev/sda1 auto-mounted at /mnt/ext2 without NVMe!")
    finally:
        v73.stop_qemu(proc, qmp)
        if os.path.exists(SATA_ONLY_IMG):
            os.remove(SATA_ONLY_IMG)


def main() -> int:
    print("=== FipSOs v7.5 Async SMP fork(), TCP/DNS/apk & SATA ext2 E2E Suite ===")
    assert os.path.exists(ISO_PATH), f"Missing {ISO_PATH}"

    # Phase 1: VirtualBox SATA AHCI ext2 (no NVMe)
    test_sata_ahci_ext2_only()

    # Phase 2 & 3: Main SMP + NVMe + e1000e + Alpine apk + async fork/pipe/waitpid
    print("\n--- [Phase 2-3/3] Async SMP fork/pipe/waitpid + TCP/DNS + Alpine apk ---")
    v73.DISK_PATH = SATA_MAIN_IMG
    v73.NVME_PATH = NVME_MAIN_IMG
    v73.SERIAL_LOG = SERIAL_LOG
    v73.QMP_PORT = QMP_PORT
    base.SERIAL_LOG = SERIAL_LOG

    alpine_tar = os.path.join(REPO_DIR, "build", "alpine-v75.tar")
    v73.inspect_and_unpack_alpine(alpine_tar)
    v73.create_raw_disk(SATA_MAIN_IMG, 128)
    build_nvme_with_v75_probes(NVME_MAIN_IMG, alpine_tar)

    with tempfile.TemporaryDirectory() as repo_dir:
        build_local_apk_repo(repo_dir, alpine_tar)
        srv, http_port = start_repo_server(repo_dir)
        print(f"[INFO] Local Alpine APK HTTP repository running on 10.0.2.2:{http_port}")

        proc = v73.launch_qemu("EPYC,+hypervisor,+avx2")
        qmp = None
        try:
            qmp = base.QmpClient(QMP_PORT)
            ok, _ = base.wait_for_serial("fipsos:/#", timeout=55.0)
            assert ok, f"Main boot failed:\n{base.read_serial()[-1500:]}"

            boot_log = base.strip_ansi(base.read_serial())
            assert _version_at_least(
                boot_log, r"FipSOs v(\d+)\.(\d+)(?:\.(\d+))?", MINIMUM_VERSION
            ), f"Missing FipSOs v7.5.0+ banner:\n{boot_log[:2500]}"
            uname_out = v73.run_cli_cmd(qmp, "uname -a", "-FipSOs")
            uname_pattern = r"\b(\d+)\.(\d+)(?:\.(\d+))?-FipSOs\b"
            assert _version_at_least(uname_out, uname_pattern, MINIMUM_VERSION), (
                f"Unexpected uname release:\n{uname_out}"
            )

            # 1. Async SMP fork + 48 KiB concurrent pipe + WNOHANG + WIFEXITED + WIFSIGNALED + UsedFr delta=0
            used_before = v73.parse_used_frames(qmp)
            probe_out = v73.run_cli_cmd(qmp, "/mnt/ext2/v75_async_fork_probe", "V75_ASYNC_FORK_PROBE_OK", timeout=35.0)
            for marker in (
                "CONCURRENT_PIPE_48K_OK", "WNOHANG_AND_WIFSIGNALED_OK", "PIPE_AND_WAIT_EINTR_OK",
                "CONCURRENT_COW_EXITS_OK", "KILLED_PARENT_PIPE_EOF_OK", "DIRFD_NOFOLLOW_OK",
                "INHERITED_PIPE_POLLHUP_BEFORE_WAIT_OK",
            ):
                assert marker in probe_out, probe_out
            used_after = v73.parse_used_frames(qmp)
            delta = used_after - used_before
            print(f"[INFO] UsedFr across async fork/pipe/SIGKILL probe: {used_before} -> {used_after} (delta={delta:+d})")
            assert delta == 0, f"Physical frame leak across async fork/waitpid! delta={delta}"
            print("[PASS] Async fork, EINTR, CoW exits, pipe EOF, dirfd, and UsedFr delta = +0 frames")

            # 2. Import Alpine 3.24.4 onto /mnt/ext2
            v73.run_cli_cmd(qmp, "docker import /mnt/ext2/alpine.tar alpine:mini", "Importado 'alpine:mini'", timeout=120.0)

            # 3. Verify /etc/resolv.conf, real concurrent BusyBox subshell pipeline, UDP DNS, HTTP wget, and apk
            # 3a. Concurrent BusyBox pipeline & subshell + /etc/resolv.conf check
            pipe_cmd = (
                'docker run --name alp_pipe alpine:mini /bin/sh -c '
                '"cat /etc/resolv.conf && seq 1 400 | wc -l && echo PIPE_SUBSHELL=$(echo hello_v75 | tr a-z A-Z)"'
            )
            pipe_out = v73.run_cli_cmd(qmp, pipe_cmd, "PIPE_SUBSHELL=HELLO_V75", timeout=45.0)
            assert "nameserver 10.0.2." in pipe_out, f"Missing synced /etc/resolv.conf:\n{pipe_out}"
            assert "400" in pipe_out, f"Pipeline seq|wc failed:\n{pipe_out}"
            v73.run_cli_cmd(qmp, "docker rm alp_pipe", "eliminado", timeout=15.0)
            print("[PASS] Alpine /etc/resolv.conf sync + concurrent pipe/subshell verified")

            # 3b. Real UDP DNS + HTTP GET via BusyBox wget over TCP/e1000
            net_cmd = (
                'docker run --name alp_net alpine:mini /bin/sh -c '
                f'"nslookup -type=a dl-cdn.alpinelinux.org && wget -qO- http://10.0.2.2:{http_port}/hello.txt"'
            )
            net_out = v73.run_cli_cmd(qmp, net_cmd, "FIPSOS_V75_HTTP_TCP_OK", timeout=60.0)
            assert "Address:" in net_out, f"UDP DNS nslookup output missing Address:\n{net_out}"
            v73.run_cli_cmd(qmp, "docker rm alp_net", "eliminado", timeout=15.0)
            print("[PASS] Alpine UDP DNS (10.0.2.3) + real HTTP GET over TCP/e1000 verified")

            # 3c. Real `/sbin/apk`: --version, update, add fipsdemo over HTTP/TCP, execute /usr/bin/fipsdemo
            apk_cmd = (
                'docker run --name alp_apk alpine:mini /bin/sh -c '
                f'"/sbin/apk --version && '
                f'echo http://10.0.2.2:{http_port}/repo > /etc/apk/repositories && '
                f'/sbin/apk --allow-untrusted update && '
                f'/sbin/apk --allow-untrusted add fipsdemo && '
                f'/usr/bin/fipsdemo"'
            )
            # BusyBox's install trigger can spend several minutes updating ext2 under TCG.
            apk_out = v73.run_cli_cmd(qmp, apk_cmd, "FIPSOS_V75_APK_BIN_EXEC_OK", timeout=240.0)
            assert "apk-tools" in apk_out, f"Missing apk --version output:\n{apk_out}"
            assert re.search(r"Executing busybox-[^\s]+\.trigger", apk_out), (
                f"Missing BusyBox trigger execution:\n{apk_out}"
            )
            v73.run_cli_cmd(qmp, "docker rm alp_apk", "eliminado", timeout=15.0)
            print("[PASS] Alpine `/sbin/apk` update + install + ELF execution verified on /mnt/ext2!")

            full_log = base.strip_ansi(base.read_serial())
            assert (
                "UNRECOVERABLE RING 0 EXCEPTION" not in full_log
                and "[FipSOs PANIC]" not in full_log
                and "Triple" not in full_log
            ), "Kernel exception detected during v7.5 E2E run!"
        except Exception:
            try:
                print("[SERIAL_TAIL_ON_FAIL]\n" + base.strip_ansi(base.read_serial())[-4000:])
            except Exception:
                pass
            if qmp is not None:
                try:
                    registers = qmp.cmd("human-monitor-command", {"command-line": "info registers -a"})
                    print("[VCPU_REGISTERS_ON_FAIL]\n" + registers.get("return", "Unavailable"))
                except OSError as exc:
                    print(f"[VCPU_REGISTERS_ON_FAIL] {exc}")
            raise
        finally:
            srv.shutdown()
            v73.stop_qemu(proc, qmp)
            for f in [SATA_MAIN_IMG, NVME_MAIN_IMG, alpine_tar]:
                if os.path.exists(f):
                    try:
                        os.remove(f)
                    except OSError:
                        pass

    print("\n=== ALL FipSOs v7.5 ASYNC FORK, TCP/DNS, ALPINE APK & SATA EXT2 TESTS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
