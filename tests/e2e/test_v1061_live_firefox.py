"""Exercise the cached Firefox GPT as a Live NVMe disk, then as USB MSC."""
from pathlib import Path
import shutil
import subprocess
import tempfile

import test_v102_firefox_wayland as firefox
import test_v106_baremetal_readiness as live


def check_partition(disk):
    part = disk.with_suffix(".ext2")
    # v102_firefox_disk.py builds p2 at 9 MiB, length 2048 MiB.
    subprocess.run(["dd", f"if={disk}", f"of={part}", "bs=1M", "skip=9", "count=2048",
                    "conv=sparse", "status=none"], check=True)
    subprocess.run(["e2fsck", "-fn", part], check=True)


def run(disk, usb):
    mode = "usb" if usb else "nvme"
    serial = f"{firefox.BUILD_DIR}/v1071_firefox_{mode}_serial.log"
    port = firefox.pick_free_port()
    command = [
        "qemu-system-x86_64", "-M", "q35,usb=off", "-cpu", "EPYC,+hypervisor,+avx2",
        "-smp", "4", "-m", "4096M", "-display", "none", "-no-reboot", "-boot", "d",
        "-cdrom", live.base.ISO_PATH, "-serial", "file:" + serial,
        "-qmp", f"tcp:127.0.0.1:{port},server,nowait",
        "-netdev", "user,id=n", "-device", "e1000e,netdev=n",
        "-drive", f"id=ff,file={disk},format=raw,if=none",
    ]
    if usb:
        command += ["-device", "qemu-xhci,id=x", "-device", "usb-storage,bus=x.0,drive=ff"]
    else:
        command += ["-device", "nvme,serial=FF1061,drive=ff"]

    def check(q):
        assert live.base.wait_for_serial("fipsos:/#", timeout=90)[0]
        assert "BOOT_MODE=LIVE" in live.base.read_serial()
        device = "/dev/usb0p2" if usb else "/dev/nvme0n1p2"
        access = "rw" if usb else "ro"
        live.cli.run_cli_cmd(q, "cat /proc/mounts", f"{device} /mnt/ext2 ext2 {access}")
        live.cli.run_cli_cmd(q, "ls /mnt/ext2/containers/alpine_firefox-rootfs/usr/bin", "firefox")
        if usb:
            server, http_port, requests = firefox.start_test_http_server()
            try:
                firefox.run_headless(q, f"http://10.0.2.2:{http_port}/", requests)
            finally:
                server.shutdown()
                server.server_close()
        else:
            live.cli.run_cli_cmd(q, "/bin/fips_firefox --setup", "/mnt/ext2 de solo lectura")
            server, http_port, requests = firefox.start_test_http_server()
            try:
                cmd = ("/bin/fips_firefox --headless --window-size 800,600 "
                       f"--screenshot /tmp/ro.png http://10.0.2.2:{http_port}/")
                output = live.cli.run_cli_cmd(q, cmd, "fipsos:/#", timeout=300)
                assert "Live RO perfil RAM" in output and "[fips_firefox] Firefox exit=0" in output
                assert any(p.startswith("/js-ok") and "Firefox/160." in ua for p, ua in requests)
            finally:
                server.shutdown()
                server.server_close()
            live.cli.run_cli_cmd(q, "sync")
            live.no_internal_writes(q, ("ff",))
        firefox.assert_quarantine_zero(q, mode)

    live.boot(command, port, serial, check)
    check_partition(disk)
    print(f"[PASS] {mode} Live and clean ext2 after S5")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        disk = Path(tmp) / "firefox.img"
        shutil.copyfile(firefox.NVME_IMG, disk)
        before = live.digest(disk)
        run(disk, False)
        assert live.digest(disk) == before
        run(disk, True)


if __name__ == "__main__":
    main()
