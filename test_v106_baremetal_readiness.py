"""Release Live image. Never attach physical disks or the cached Firefox fixture."""
import argparse
import hashlib
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import time

import test_v51_layer3_suite as base
import test_v73_alpine_musl_container as cli
import test_v80_usb_storage_r8169 as usb
from test_v102_firefox_wayland import assert_quarantine_zero

SERIAL = "build/v106_live_serial.log"
# The guest must reject opens before the first dirty page or device write.
LIVE_CHECK = r"""
#define _GNU_SOURCE
#include <sched.h>
#include <sys/mman.h>
#include <stdatomic.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

static _Atomic int ready, done, tid;
static _Alignas(16) unsigned char stack[65536];

static int worker(void *unused) {
    (void)unused;
    atomic_store(&ready, 1);
    while (!atomic_load(&done)) {}
    return 0;
}

static int shared_vm(void) {
    int flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD
              | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID;
    if (clone(worker, stack + sizeof stack, flags, NULL, &tid, NULL, &tid) < 0) return 4;
    while (!atomic_load(&ready)) sched_yield();
    int status = 0;
    for (int i = 0; i < 16; ++i) {
        char *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
        if (p == MAP_FAILED) { status = 5; break; }
        *(volatile char *)p = 1;
        if (munmap(p, 4096)) { status = 6; break; }
    }
    atomic_store(&done, 1);
    while (atomic_load(&tid)) sched_yield();
    return status;
}

int main(void) {
    if (shared_vm()) return 4;
    const char *paths[] = {
        "/mnt/nvme0/blocked", "/mnt/fat0/blocked", "/mnt/nvme0/usb_seed.txt",
        "/dev/nvme0n1", "/dev/nvme0n1p1", "/dev/sda"
    };
    for (unsigned i = 0; i < sizeof paths / sizeof *paths; i++) {
        int flags = O_WRONLY | (i < 3 ? O_CREAT | O_TRUNC : 0);
        int fd = open(paths[i], flags, 0644);
        if (fd >= 0 || errno != EROFS) {
            printf("Unexpected open %s fd=%d errno=%d\n", paths[i], fd, errno);
            return 1;
        }
    }
    if (open("/mnt/nvme0/nvme_ready.txt", O_RDONLY) >= 0 || errno != ENOENT) return 2;
    int out = open("/mnt/usb0/live.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (out < 0 || write(out, "FIPS106-USB", 11) != 11 || close(out)) return 3;
    puts("LIVE_EROFS_OK");
    return 0;
}
"""


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def add_linux_partition(path, tmp, name):
    # Preserve the first FAT32 partition, append an actual ext2 root.
    root = tmp / name
    root.mkdir()
    (root / "origin").write_text(name + "\n")
    if name == "usb-root":
        subprocess.run(["gcc", "-std=c11", "-Werror", "-Wall", "-Wextra", "-static", "-Os",
                        "-x", "c", "-", "-o", root / "livecheck"], input=LIVE_CHECK, text=True, check=True)
    ext = tmp / (name + ".ext2")
    subprocess.run(["mke2fs", "-q", "-F", "-t", "ext2", "-b", "4096", "-I", "128",
                    "-O", "none,filetype,sparse_super,large_file", "-d", root, ext, "16M"], check=True)
    start = path.stat().st_size // 512
    with path.open("r+b") as f:
        f.seek(462)
        f.write(struct.pack("<B3xB3xII", 0, 0x83, start, ext.stat().st_size // 512))
        f.seek(start * 512)
        with ext.open("rb") as src:
            shutil.copyfileobj(src, f)
        f.truncate(f.tell() + 1024 * 1024)


def exercise(q):
    assert base.wait_for_serial("fipsos:/#", timeout=90)[0], "No prompt"
    boot = base.read_serial()
    for token in ("BOOT_MODE=LIVE", "x2APIC activo", "Teclado USB HID",
                  "Raton USB HID", "montado en /mnt/usb0"):
        assert token in boot, token
    run = lambda cmd, token=None: cli.run_cli_cmd(q, cmd, token)
    run("uname -a", "10.6.0-FipSOs")
    run("cat /sys/devices/system/cpu/online", "0-7")
    mounts = run("cat /proc/mounts")
    for line in ("/mnt/nvme0 vfat ro", "/mnt/fat0 vfat ro", "/mnt/usb0 vfat rw",
                 "/dev/usb0p2 /mnt/ext2 ext2 rw"):
        assert line in mounts, mounts
    run("cat /mnt/ext2/origin", "usb-root")
    run("cat /mnt/nvme0/usb_seed.txt", "EFI-CANARY")
    first = assert_quarantine_zero(q, "boot")
    run("/mnt/ext2/livecheck", "LIVE_EROFS_OK")
    run("sync")
    run("cat /mnt/usb0/live.txt", "FIPS106-USB")
    assert "return" in q.cmd("input-send-event", {"events": [
        {"type": "rel", "data": {"axis": "x", "value": 16}}]})
    time.sleep(0.25)
    hw = run("cat /sys/fipsos/hwmon", "r8169_self_test=PASS 10/10")
    assert re.search(r"HID kbd=1 mouse=1, ev=[1-9]\d*/[1-9]\d*", hw), hw
    print("[PASS] 8 x2APIC CPUs, two xHCI controllers, HID input, MSC, USB ext2 priority, EROFS")
    before = cli.parse_used_frames(q)
    # Recheck the whole workload with warm caches, including thread teardown.
    run("/mnt/ext2/livecheck", "LIVE_EROFS_OK")
    run("sync")
    for _ in range(3):
        run("cat /mnt/ext2/origin", "usb-root")
    stats = assert_quarantine_zero(q, "LIVE")
    shoots = lambda s: int(re.search(r"TlbShootdowns:\s+(\d+)", s)[1])
    assert shoots(stats) > shoots(first), stats
    print(f"[PASS] {shoots(stats) - shoots(first)} remote TLB shootdowns")
    delta = cli.parse_used_frames(q) - before
    assert delta == 0, delta
    print("[PASS] UsedFr delta = +0 frames, QuarantinedFr = 0, TlbTimeouts = 0")


def fallback(q):
    assert base.wait_for_serial("fipsos:/#", timeout=90)[0]
    assert "xAPIC activo" in base.read_serial()
    cli.run_cli_cmd(q, "cat /sys/devices/system/cpu/online", "0-7")
    cli.run_cli_cmd(q, "cat /proc/mounts", "/dev/nvme0n1p2 /mnt/ext2 ext2 ro")
    cli.run_cli_cmd(q, "cat /mnt/ext2/origin", "internal-root")
    assert_quarantine_zero(q, "xAPIC")
    print("[PASS] xAPIC and read-only internal ext2 fallback")


def boot(command, port, serial, check):
    base.SERIAL_LOG = cli.SERIAL_LOG = serial
    Path(serial).write_bytes(b"")
    with open(serial.replace("_serial", "_qemu"), "wb") as console:
        proc = subprocess.Popen(command, stdout=console, stderr=subprocess.STDOUT)
        try:
            q = base.QmpClient(port, timeout=30)
            try:
                check(q)
                cli.send_text_ext(q, "poweroff\n")
                assert proc.wait(timeout=30) == 0
                assert "apagando ACPI S5" in base.read_serial()
            finally:
                q.close()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def extra_boot(uefi):
    """Optional OVMF boot from a disposable USB overlay, or SMP table saturation."""
    port = usb.pick_free_port()
    serial = "build/v106_uefi_serial.log" if uefi else "build/v106_smp65_serial.log"

    def check(q):
        assert base.wait_for_serial("fipsos:/#", timeout=130)[0]
        log = base.read_serial()
        assert "BOOT_MODE=LIVE" in log and "x2APIC activo" in log
        if uefi:
            assert "Teclado USB HID" in log and "Raton USB HID" in log
        else:
            assert "Limine CPUs=65" in log
        online = "0-7" if uefi else "0-63"
        result = cli.run_cli_cmd(q, "cat /sys/devices/system/cpu/online", online)
        assert online in result.splitlines(), result
        assert_quarantine_zero(q, "UEFI" if uefi else "SMP limit")
        print("[PASS] UEFI USB boot, HID, 8 CPUs" if uefi else "[PASS] 65 CPUs offered, 64 online")

    command = [
        "qemu-system-x86_64", "-M", "q35,usb=off", "-smp", "8" if uefi else "65",
        "-cpu", "max,+x2apic", "-m", "1G", "-display", "none", "-no-reboot",
        "-serial", "file:" + serial, "-qmp", f"tcp:127.0.0.1:{port},server,nowait", "-net", "none",
    ]
    with tempfile.TemporaryDirectory() as tmp:
        if uefi:
            variables = Path(tmp) / "vars.fd"
            shutil.copyfile("/usr/share/OVMF/OVMF_VARS_4M.fd", variables)
            command += [
                "-drive", "if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
                "-drive", f"if=pflash,format=raw,unit=1,file={variables}",
                "-device", "qemu-xhci,id=active", "-device", "usb-kbd,bus=active.0",
                "-device", "usb-mouse,bus=active.0",
                "-drive", "id=u,file=build/fipsos-baremetal-usb.img,format=raw,if=none,snapshot=on",
                "-device", "usb-storage,bus=active.0,drive=u,bootindex=1",
            ]
        else:
            command += ["-boot", "d", "-cdrom", base.ISO_PATH]
        boot(command, port, serial, check)


def main():
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        sata, nvme, stick = (tmp / (n + ".img") for n in ("sata", "nvme", "usb"))
        usb.create_fat32_usb_image(sata, b"SATA-CANARY\n")
        usb.create_fat32_usb_image(nvme, b"EFI-CANARY\n")
        add_linux_partition(nvme, tmp, "internal-root")
        subprocess.run(["sgdisk", "--mbrtogpt", "--typecode=1:ef00", nvme], check=True)
        usb.create_fat32_usb_image(stick, b"USB-CANARY\n")
        add_linux_partition(stick, tmp, "usb-root")
        original = {path: digest(path) for path in (sata, nvme)}
        port = usb.pick_free_port()
        common = [
            "qemu-system-x86_64", "-M", "q35,usb=off", "-smp", "8", "-cpu", "max,+x2apic",
            "-m", "1G", "-display", "none", "-no-reboot", "-boot", "d", "-cdrom", base.ISO_PATH,
            "-serial", "file:" + SERIAL, "-qmp", f"tcp:127.0.0.1:{port},server,nowait",
            "-netdev", "user,id=n", "-device", "e1000e,netdev=n",
            "-drive", f"id=a,file={sata},format=raw,if=none", "-device", "ide-hd,drive=a,bus=ide.0",
            "-drive", f"id=b,file={nvme},format=raw,if=none", "-device", "nvme,serial=live106,drive=b",
        ]
        command = common + [
            "-device", "qemu-xhci,id=empty", "-device", "qemu-xhci,id=active",
            "-device", "usb-kbd,bus=active.0", "-device", "usb-mouse,bus=active.0",
            "-drive", f"id=u,file={stick},format=raw,if=none",
            "-device", "usb-storage,bus=active.0,drive=u",
        ]
        try:
            boot(command, port, SERIAL, exercise)
            for path, sha in original.items():
                assert digest(path) == sha, f"MODIFIED after USB boot: {path.name}"
            # Remove the USB device and explicitly turn off x2APIC for the second boot.
            serial = "build/v106_fallback_serial.log"
            second = common.copy()
            second[second.index("max,+x2apic")] = "max,-x2apic"
            second[second.index("file:" + SERIAL)] = "file:" + serial
            boot(second, port, serial, fallback)
        finally:
            for path, sha in original.items():
                assert digest(path) == sha, f"MODIFIED: {path.name}"
                print(f"[PASS] {path.name} unchanged SHA-256 {sha}")
        files = usb.read_fat32_root_files_host(stick)
        assert any(k.lower() == "live.txt" and v == b"FIPS106-USB" for k, v in files.items()), files.keys()
        print("[PASS] USB persisted after ACPI S5")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    cases = parser.add_mutually_exclusive_group()
    cases.add_argument("--uefi-usb", action="store_true", help="Boot the USB image with OVMF")
    cases.add_argument("--smp-limit", action="store_true", help="Offer 65 CPUs to Limine")
    args = parser.parse_args()
    if args.uefi_usb or args.smp_limit:
        extra_boot(args.uefi_usb)
    else:
        main()
