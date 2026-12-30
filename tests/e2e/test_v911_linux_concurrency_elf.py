#!/usr/bin/env python3
"""
FipSOs v9.11 End-to-End Verification Suite (256-Slot Scalability, Hash-Bucket Futex,
RT Signals 32..=64 + Linux rt_sigframe, CLONE_VFORK / posix_spawn, Streaming ELF64,
Dynamic brk, POSIX argv/envp >20 KiB, Lazy PROT_NONE, mremap, MADV_DONTNEED, access & fcntl locks):

  1. Stages a 64 MiB GPT SATA disk with an ext2 partition so /mnt/ext2 mounts cleanly.
  2. Boots QEMU SMP (PROFILE=release).
  3. Verifies boot banner & `uname -r >= (9, 11, 1)` (`9.11.1-FipSOs`).
  4. Runs `/bin/v911_linux_concurrency_probe.elf` (warmup + steady-state audit) validating:
       - 68 concurrent forked processes + 8 CLONE_THREAD workers (>64 slots),
         partitioned futex wait/wake/timeout and requeue, and wait4(rusage)
       - posix_spawn("/no/existe") ENOENT propagation via CLONE_VM|CLONE_VFORK,
         CLONE_NEWPID -> EINVAL, RT signals 32/34/64 + sigaltstack/SA_ONSTACK + rt_sigpending,
         SA_RESTART, SA_RESETHAND, execve from a worker, per-thread rt_sigprocmask isolation, and fatal SIG_DFL on SIGABRT & SIGPIPE
       - execve with 100 args + 48 envs (>20 KiB), lazy PROT_NONE (0 frames),
         EBADF without MAP_ANONYMOUS, MAP_FIXED_NOREPLACE, MAP_SHARED|MAP_ANONYMOUS across fork,
         mremap(MREMAP_MAYMOVE), madvise(MADV_DONTNEED), access(X_OK), mknodat(S_IFIFO),
         renameat2(RENAME_NOREPLACE), prctl PR_SET_NAME/PR_GET_NAME, clock_getres, getrusage,
         getxattr(EOPNOTSUPP), and fcntl(F_SETLK/F_GETLK) conflict across processes on ext2.
  5. Confirms `UsedFr delta == +0 frames` and `QuarantinedFr == 0`.
"""

from __future__ import annotations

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
LOG_PREFIX = os.environ.get("FIPSOS_V911_LOG_PREFIX", "v911")
MIN_VERSION = (9, 11, 1)

DISK_IMG = os.path.join(BUILD_DIR, "test_v911_ext2.img")
P1_START_LBA = 2048
P1_END_LBA = 64 * 2048 - 64
SERIAL_LOG = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_serial.log")
QEMU_LOG = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_qemu.log")
QMP_PORT = 4611


def parse_version_tuple(uname_out: str) -> tuple[int, int, int]:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)-FipSOs", uname_out)
    assert m is not None, f"Could not parse FipSOs version from:\n{uname_out}"
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def parse_quarantined_frames(qmp: base.QmpClient) -> int:
    out = v73.run_cli_cmd(qmp, "cat /proc/meminfo", "QuarantinedFr:", timeout=15.0)
    m = re.search(r"QuarantinedFr:\s+(\d+)", out)
    assert m is not None, f"Could not parse QuarantinedFr from:\n{out}"
    return int(m.group(1))


def stage_gpt_ext2_disk(path: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.exists(path):
        os.remove(path)
    with open(path, "wb") as f:
        f.truncate(64 * 1024 * 1024)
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


def main() -> int:
    print("=================================================================")
    print("  FipSOs v9.11 Concurrency, RT Signals, Streaming ELF & mmap E2E")
    print("=================================================================")

    assert os.path.exists(base.ISO_PATH), f"ISO not found: {base.ISO_PATH}"
    stage_gpt_ext2_disk(DISK_IMG)

    for p in (SERIAL_LOG, QEMU_LOG):
        if os.path.exists(p):
            os.remove(p)

    v73.DISK_PATH = DISK_IMG
    v73.SERIAL_LOG = SERIAL_LOG
    v73.QMP_PORT = QMP_PORT
    base.SERIAL_LOG = SERIAL_LOG

    cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "EPYC,+hypervisor,+avx2",
        "-smp", "4",
        "-m", "512M",
        "-boot", "d",
        "-cdrom", base.ISO_PATH,
        "-drive", f"id=satadisk,file={DISK_IMG},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-netdev", "user,id=net0",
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
        assert ok, f"Boot failed:\n{base.read_serial()[-2000:]}"
        boot_log = base.strip_ansi(base.read_serial())
        banner_ver = v87.parse_banner_version(boot_log)
        assert banner_ver >= MIN_VERSION, f"Expected banner >= {MIN_VERSION}, got {banner_ver}"
        cpus = v73.run_cli_cmd(qmp, "cat /proc/cpuinfo", "fipsos:/#", timeout=20.0)
        assert re.findall(r"processor\s*:\s*(\d+)", cpus) == ["0", "1", "2", "3"], cpus
        print(f"[PASS] QEMU -smp 4 booted with all CPUs online (banner >= {banner_ver})")

        # 1. Verify uname -r >= (9, 11, 1)
        uname_out = v73.run_cli_cmd(qmp, "uname -r", "-FipSOs", timeout=15.0)
        ver = parse_version_tuple(uname_out)
        assert ver >= MIN_VERSION, f"uname version {ver} < {MIN_VERSION}: {uname_out}"
        print(f"[PASS] uname -r verified: {ver[0]}.{ver[1]}.{ver[2]}-FipSOs >= {MIN_VERSION}")

        # 2. Verify /mnt/ext2 mounted cleanly
        mounts_out = v73.run_cli_cmd(qmp, "cat /proc/mounts", "/mnt/ext2", timeout=15.0)
        assert "/mnt/ext2 ext2" in mounts_out, f"ext2 not mounted:\n{mounts_out}"
        print("[PASS] /mnt/ext2 mounted on GPT SATA partition")

        # 3. Warmup run of /bin/v911_linux_concurrency_probe.elf
        out1 = v73.run_cli_cmd(
            qmp,
            "/bin/v911_linux_concurrency_probe.elf",
            "ALL 3/3 CHECKS PASSED!",
            timeout=60.0,
        )
        assert "PASS 1/3" in out1 and "PASS 2/3" in out1 and "PASS 3/3" in out1, out1
        assert "68 concurrent procs" in out1, out1
        assert "[v911_exec_child] PASS" in out1, out1
        print("[PASS] Warmup run of /bin/v911_linux_concurrency_probe.elf passed (3/3)")

        # 4. Steady-state run auditing UsedFr delta == +0 and QuarantinedFr == 0
        _ = v73.parse_used_frames(qmp)
        used_before = v73.parse_used_frames(qmp)
        out2 = v73.run_cli_cmd(
            qmp,
            "/bin/v911_linux_concurrency_probe.elf",
            "ALL 3/3 CHECKS PASSED!",
            timeout=60.0,
        )
        assert "ALL 3/3 CHECKS PASSED!" in out2, out2
        used_after = v73.parse_used_frames(qmp)
        quarantined = parse_quarantined_frames(qmp)
        delta = used_after - used_before
        print(
            f"[PASS] Steady-state audit: UsedFr delta = {delta:+d} frames, QuarantinedFr = {quarantined}"
        )
        assert delta == 0, f"Memory leak detected in v9.11 probe: delta={delta} frames"
        assert quarantined == 0, f"Unexpected QuarantinedFr={quarantined}"

        print("\n[SUCCESS] FipSOs v9.11 Concurrency, RT Signals, Streaming ELF & mmap E2E PASSED!")
        return 0
    finally:
        if qmp is not None:
            try:
                qmp.quit()
            except Exception:
                pass
        try:
            proc.wait(timeout=8)
        except Exception:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
        log_fh.close()


if __name__ == "__main__":
    sys.exit(main())
