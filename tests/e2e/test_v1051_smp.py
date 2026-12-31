"""Run identical tty and wait probes against a release ISO and optionally v10.5.0.

Build the candidate with WITH_PROBES=1. Only temporary ISO copies are modified.
"""
import argparse
from pathlib import Path
import subprocess
import tarfile
import tempfile

from test_v102_firefox_wayland import assert_quarantine_zero, base, pick_free_port, v73


def run(*args):
    subprocess.run(args, check=True)


def prepare(tmp, candidate):
    root = tmp / "root"
    run("xorriso", "-osirrox", "on", "-indev", candidate, "-extract", "/", root)
    run("gcc", "-std=c11", "-D_DEFAULT_SOURCE", "-static", "-O2", "-Wall", "-Wextra",
        "-Werror", "-no-pie", Path(base.REPO_DIR) / "tests/host/test_v1051_tty.c", "-o", tmp / "tx_check")
    ramdisk = root / "boot/initramfs.tar"
    ramdisk.chmod(0o600)
    with tarfile.open(ramdisk, "a", format=tarfile.USTAR_FORMAT) as tar:
        assert "bin/v104_seccomp_probe.elf" in tar.getnames(), "Need WITH_PROBES=1"
        tar.add(tmp / "tx_check", arcname="bin/tx_check")
    return root


def check(tmp, root, version):
    iso = tmp / f"{version}.iso"
    run("xorriso", "-as", "mkisofs", "-b", "boot/limine/limine-bios-cd.bin",
        "-no-emul-boot", "-boot-load-size", "4", "-boot-info-table",
        "--efi-boot", "boot/limine/limine-uefi-cd.bin", "-efi-boot-part", "--efi-boot-image",
        "--protective-msdos-label", root, "-o", iso)
    run(Path(base.BUILD_DIR) / "limine-ro/limine", "bios-install", iso)
    port = pick_free_port()
    serial = f"{base.BUILD_DIR}/v1051_smp_{version}_serial.log"
    Path(serial).write_bytes(b"")
    base.SERIAL_LOG = v73.SERIAL_LOG = serial
    scratch = str(tmp / f"{version}_sata.img")
    v73.create_raw_disk(scratch, 2048)
    proc = subprocess.Popen([
        "qemu-system-x86_64", "-M", "q35", "-cpu", "max", "-smp", "4", "-m", "512M",
        "-display", "none", "-no-reboot", "-no-shutdown", "-serial", "file:" + serial,
        "-qmp", f"tcp:127.0.0.1:{port},server,nowait",
        "-drive", f"id=sata,file={scratch},format=raw,if=none", "-device", "ide-hd,drive=sata,bus=ide.0",
        "-netdev", "user,id=net0", "-device", "e1000e,netdev=net0", "-boot", "d", "-cdrom", iso,
    ])
    q = None
    try:
        assert base.wait_for_serial("fipsos:/#", timeout=55)[0]
        q = base.QmpClient(port)
        v73.run_cli_cmd(q, "uname -a", version + "-FipSOs")
        out = v73.run_cli_cmd(q, "/bin/tx_check", "fipsos:/#", timeout=60)
        assert "TX_DONE" in out, "short write or child failure"
        lines = out.splitlines()
        expected = [f"TX{i}-{k:02}:" + chr(97+i)*232 for i in range(4) for k in range(40)]
        count = sum(lines.count(item) == 1 for item in expected)
        print(version, "complete tty records", count, "/", len(expected))
        out = v73.run_cli_cmd(q, "/bin/v104_seccomp_probe.elf", "fipsos:/#", timeout=90)
        failures = [line for line in out.splitlines() if "V104_SECCOMP_PROBE FAIL" in line]
        if version == "10.5.0":
            assert any("errno=10" in line and "waitpid(pid" in line for line in failures), failures
            print(version, "reproduced premature ECHILD", failures[0])
        else:
            assert count == len(expected), count
            assert "V104_SECCOMP_PROBE PASS" in out and not failures, failures
            print(version, "WNOWAIT, SIG_IGN and single wait4 consumption passed")
        assert_quarantine_zero(q, version)
    finally:
        v73.stop_qemu(proc, q)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--iso", default=base.ISO_PATH, help="v10.17.0 ISO with probes")
    parser.add_argument("--baseline", help="optional v10.5.0 ISO for comparison")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        tmp = Path(work)
        root = prepare(tmp, args.iso)
        check(tmp, root, "10.17.0")
        if args.baseline:
            kernel = root / "boot/fipsos-kernel"
            kernel.parent.chmod(0o755)
            kernel.unlink()
            run("xorriso", "-osirrox", "on", "-indev", args.baseline, "-extract", "/boot/fipsos-kernel", kernel)
            check(tmp, root, "10.5.0")


if __name__ == "__main__":
    main()
