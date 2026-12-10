#!/usr/bin/env python3
"""FipSOs v9.4 E2E Suite: Real Disk Installer (GPT+FAT32+ext2+Limine) & Cold Boot WITHOUT ISO."""

import os
import re
import socket
import subprocess
import time
from contextlib import contextmanager

import test_v51_layer3_suite as base
import test_v80_usb_storage_r8169 as v80

BUILD = os.path.join(base.REPO_DIR, "build")
DISK_IMG = os.path.join(BUILD, "v94_installed_disk.img")
OVMF_FD = "/usr/share/ovmf/OVMF.fd"
MIN_VERSION = (9, 4, 0)


def read_log(path):
    try:
        with open(path, errors="replace") as f:
            return base.strip_ansi(f.read())
    except FileNotFoundError:
        return ""


def wait_log(path, needle, start=0, timeout=45):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        text = read_log(path)
        if needle in text[start:]:
            return text
        time.sleep(0.05)
    raise TimeoutError(f"{needle!r} missing in {path}:\n{read_log(path)[-1500:]}")


def shell(uart, serial, command, timeout=25):
    start = len(read_log(serial))
    uart.sendall(f"{command}\r".encode("ascii"))
    text = wait_log(serial, "fipsos:/#", start, timeout)
    return text[start:text.index("fipsos:/#", start)]


def used_frames(uart, serial):
    out = shell(uart, serial, "cat /proc/meminfo")
    total = re.search(r"MemTotal:\s+(\d+) kB", out)
    free = re.search(r"MemFree:\s+(\d+) kB", out)
    assert total and free, out
    return (int(total[1]) - int(free[1])) // 4


def assert_delta(before, after, label):
    assert before == after, f"{label}: UsedFr delta = {after - before:+d} frames ({before} -> {after})"
    print(f"[v9.4] {label}: UsedFr delta = +0 frames ({before} -> {after})")


def check_version(uname_out):
    m = re.search(r"^(\d+)\.(\d+)(?:\.(\d+))?-FipSOs$", uname_out.strip(), re.MULTILINE)
    assert m, f"Unexpected uname -r: {uname_out!r}"
    ver = tuple(int(g or 0) for g in m.groups())
    assert ver >= MIN_VERSION, f"Version {ver} < {MIN_VERSION}"
    return ver


def create_zero_disk(path, mib=128):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "wb") as f:
        f.truncate(mib * 1024 * 1024)


@contextmanager
def boot_qemu(label, iso=None, uefi=False):
    serial = os.path.join(BUILD, f"v94_{label}_serial.log")
    qlog = os.path.join(BUILD, f"v94_{label}_qemu.log")
    if os.path.exists(serial):
        os.remove(serial)
    ports = set()
    while len(ports) < 2:
        ports.add(v80.pick_free_port())
    qmp_port, uart_port = ports

    cmd = [
        "qemu-system-x86_64", "-M", "q35", "-cpu", "max", "-smp", "2", "-m", "512M",
        "-drive", f"id=satadisk,file={DISK_IMG},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-netdev", "user,id=net0,net=192.168.76.0/24,dhcpstart=192.168.76.50",
        "-device", "e1000e,netdev=net0",
        "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
        "-chardev", f"socket,id=uart,host=127.0.0.1,port={uart_port},server=on,wait=off,logfile={serial}",
        "-serial", "chardev:uart",
        "-display", "none", "-no-reboot",
    ]
    if iso is not None:
        cmd += ["-cdrom", iso, "-boot", "d"]
    else:
        cmd += ["-boot", "c"]
    if uefi:
        cmd += ["-bios", OVMF_FD]

    with open(qlog, "w") as f:
        proc = subprocess.Popen(cmd, stdout=f, stderr=subprocess.STDOUT)
    qmp = None
    uart = None
    try:
        qmp = base.QmpClient(qmp_port, timeout=15.0)
        uart = socket.create_connection(("127.0.0.1", uart_port), timeout=5.0)
        yield proc, qmp, uart, serial
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        if uart:
            uart.close()
        if qmp:
            qmp.sock.close()


def phase1_install_from_live_iso():
    print("[v9.4] === Fase 1: Instalacion Live ISO -> Disco SATA vacio 128 MiB ===")
    create_zero_disk(DISK_IMG, 128)
    with boot_qemu("phase1_install", iso=base.ISO_PATH) as (proc, _, uart, serial):
        wait_log(serial, "fipsos:/#", timeout=40)
        ver = check_version(shell(uart, serial, "uname -r"))
        print(f"[v9.4] Live ISO uname={ver}")

        hwmon = shell(uart, serial, "cat /sys/fipsos/hwmon")
        assert "BOOT_MODE=LIVE" in hwmon, hwmon

        boot_ls = shell(uart, serial, "ls /sys/fipsos/boot")
        assert "kernel.elf" in boot_ls and "initramfs.tar" in boot_ls, boot_ls

        disks_out = shell(uart, serial, "/bin/fips_install.elf --list")
        assert "/dev/sda" in disks_out and "128 MiB" in disks_out and "ELIGIBLE" in disks_out, disks_out

        # Safety checks: invalid target & interactive confirmation refusal
        bad_out = shell(uart, serial, "/bin/fips_install.elf --target /dev/nope --yes")
        assert "invalido" in bad_out.lower(), bad_out

        start = len(read_log(serial))
        uart.sendall(b"/bin/fips_install.elf --target /dev/sda\r")
        wait_log(serial, "Escribe SI para continuar:", start, timeout=15)
        start2 = len(read_log(serial))
        uart.sendall(b"NO\r")
        wait_log(serial, "fipsos:/#", start2, timeout=15)
        deny_text = read_log(serial)[start2:]
        assert "rechazada" in deny_text.lower() or "intacto" in deny_text.lower(), deny_text

        # Warmup and UsedFr measurement across dry-run + real install
        _ = shell(uart, serial, "/bin/fips_install.elf --target /dev/sda --dry-run")
        before = used_frames(uart, serial)

        dry_out = shell(uart, serial, "/bin/fips_install.elf --target /dev/sda --dry-run")
        assert "DRY_RUN_OK" in dry_out and "target=/dev/sda" in dry_out, dry_out

        inst_out = shell(uart, serial, "/bin/fips_install.elf --target /dev/sda --yes", timeout=90)
        for stage in ("STAGE 1", "STAGE 2", "STAGE 3", "STAGE 4", "STAGE 5", "INSTALL_OK", "crc_ok=1"):
            assert stage in inst_out, f"Missing {stage} in:\n{inst_out}"

        after = used_frames(uart, serial)
        assert_delta(before, after, "Phase 1 Dry-Run + Install")

        uart.sendall(b"poweroff\r")
        assert proc.wait(timeout=30) == 0
        print("[v9.4] Fase 1 OK (Instalacion GPT + FAT32 ESP + Limine + ext2 + UsedFr delta = +0)")


def phase2_cold_boot_without_iso():
    print("[v9.4] === Fase 2: Arranque en Frio SIN ISO (BIOS + UEFI OVMF) ===")
    # 2A: Pure BIOS boot from installed disk ONLY (no -cdrom, no ISO)
    with boot_qemu("phase2_bios_no_iso", iso=None, uefi=False) as (proc, _, uart, serial):
        wait_log(serial, "fipsos:/#", timeout=45)
        ver = check_version(shell(uart, serial, "uname -r"))
        log_all = read_log(serial)
        assert "BOOT_MODE=INSTALLED" in log_all, log_all[:1500]
        hwmon = shell(uart, serial, "cat /sys/fipsos/hwmon")
        assert "BOOT_MODE=INSTALLED" in hwmon, hwmon

        rel = shell(uart, serial, "cat /mnt/ext2/etc/fipsos-release")
        assert "BOOT_MODE=INSTALLED" in rel and "9.4.0-FipSOs" in rel, rel
        cfg = shell(uart, serial, "cat /mnt/fat0/fipsos_installed.cfg")
        assert "mode=installed" in cfg, cfg
        sdk_home = shell(uart, serial, "cat /home/user/hello_sdk.c")
        assert "hello_sdk" in sdk_home, sdk_home

        # Warmup fips-cc before UsedFr measurement? Measure steady-state delta around fips-cc + persistence
        before = used_frames(uart, serial)
        shell(uart, serial, "echo PERSIST_V94_OK > /mnt/ext2/home/user/persist_test.txt")
        cc_out = shell(uart, serial, "fips-cc /mnt/ext2/home/user/hello_sdk.c -o /mnt/ext2/home/user/hello_sdk.elf", timeout=30)
        assert "Error" not in cc_out and "error" not in cc_out.lower(), cc_out
        run_out = shell(uart, serial, "/mnt/ext2/home/user/hello_sdk.elf", timeout=15)
        assert "Hola desde fips-cc SDK!" in run_out, run_out
        shell(uart, serial, "sync")
        after = used_frames(uart, serial)
        assert_delta(before, after, "Phase 2 BIOS Persistent Compile & Run")

        uart.sendall(b"poweroff\r")
        assert proc.wait(timeout=30) == 0
        print(f"[v9.4] Fase 2A OK (BIOS sin ISO uname={ver}, BOOT_MODE=INSTALLED, fips-cc + sync PASS)")

    # 2B: Pure UEFI OVMF boot from the exact same installed disk (no -cdrom, no ISO)
    if os.path.isfile(OVMF_FD):
        with boot_qemu("phase2_uefi_no_iso", iso=None, uefi=True) as (proc, _, uart, serial):
            wait_log(serial, "fipsos:/#", timeout=55)
            ver = check_version(shell(uart, serial, "uname -r"))
            hwmon = shell(uart, serial, "cat /sys/fipsos/hwmon")
            assert "BOOT_MODE=INSTALLED" in hwmon, hwmon
            pers = shell(uart, serial, "cat /mnt/ext2/home/user/persist_test.txt")
            assert "PERSIST_V94_OK" in pers, pers
            uart.sendall(b"poweroff\r")
            assert proc.wait(timeout=30) == 0
            print(f"[v9.4] Fase 2B OK (UEFI OVMF sin ISO uname={ver}, BOOT_MODE=INSTALLED, persistencia OK)")
    else:
        print("[v9.4] Fase 2B omitida (OVMF.fd no presente)")


def phase3_second_cold_boot_and_gui():
    print("[v9.4] === Fase 3: Segundo Arranque en Frio SIN ISO + GUI Installer Auto-Test ===")
    with boot_qemu("phase3_gui_no_iso", iso=None, uefi=False) as (proc, qmp, uart, serial):
        wait_log(serial, "fipsos:/#", timeout=45)
        pers = shell(uart, serial, "cat /mnt/ext2/home/user/persist_test.txt")
        assert "PERSIST_V94_OK" in pers, pers
        run_out = shell(uart, serial, "/mnt/ext2/home/user/hello_sdk.elf", timeout=15)
        assert "Hola desde fips-cc SDK!" in run_out, run_out

        before = used_frames(uart, serial)
        start = len(read_log(serial))
        uart.sendall(b"/bin/fips_installer_ui.elf --auto-test &\r")
        time.sleep(0.3)
        uart.sendall(b"gui\r")
        for marker in ("DISKS_LISTED", "DRY_RUN_OK", "INSTALLER_UI_AUTOTEST_PASS"):
            wait_log(serial, marker, start, timeout=35)
        time.sleep(0.3)
        back = len(read_log(serial))
        qmp.send_key("q")
        wait_log(serial, "fipsos:/#", back, timeout=20)
        after = used_frames(uart, serial)
        assert_delta(before, after, "Phase 3 GUI Installer Auto-Test")

        uart.sendall(b"poweroff\r")
        assert proc.wait(timeout=30) == 0
        print("[v9.4] Fase 3 OK (Persistencia tras 2do arranque sin ISO + GUI --auto-test + UsedFr delta = +0)")


def main():
    assert os.path.isfile(base.ISO_PATH), f"Missing ISO: {base.ISO_PATH}"
    phase1_install_from_live_iso()
    phase2_cold_boot_without_iso()
    phase3_second_cold_boot_and_gui()
    print("[v9.4] ALL INSTALLER & NO-ISO COLD BOOT TESTS PASSED!")


if __name__ == "__main__":
    main()
