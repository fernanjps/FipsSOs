"""Release SMP Live. The guest, not QEMU, must enforce read-only NVMe."""
from pathlib import Path
import re
import shutil
import tempfile
import time

import test_v102_firefox_wayland as ff
from test_v104_firefox_sandbox import has_yellow_sandbox_banner
from test_v106_baremetal_readiness import base, boot, cli, digest, no_internal_writes


def firewall(q):
    report = cli.run_cli_cmd(q, "fw status", "fipsos:/#")
    assert "Policy=DENY" in report, report
    counts = re.search(r"rx_allowed=(\d+).*conntrack_hits=(\d+)", report)
    assert counts, report
    return tuple(map(int, counts.groups()))


def desktop(q):
    off = len(base.read_serial())
    cli.send_text_ext(q, "gui\n")
    assert base.wait_for_serial("activo en /run/user/0/wayland-0", timeout=30, offset=off)[0]
    time.sleep(1)


def leave_desktop(q):
    off = len(base.read_serial())
    q.send_combo(["meta_l", "q"])
    assert base.wait_for_serial("fipsos:/#", timeout=45, offset=off)[0]
    time.sleep(1)


def firefox(q, url, requests, tmp):
    desktop(q)
    leave_desktop(q)
    before = cli.parse_used_frames(q)
    desktop(q)
    q.send_combo(["meta_l", "t"])
    time.sleep(1)
    start = len(base.read_serial())
    cli.send_text_ext(q, f"/bin/fips_firefox --window-size 960,620 {url} & > /dev/tty0\n")
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        log = base.read_serial()[start:]
        assert "Firefox exit=" not in log and "[USER FAULT" not in log, log[-1800:]
        if any(p == "/js-ok/ready" and "Firefox/160." in ua for p, ua in requests):
            w, h, rgb = ff.dump_rgb(q, str(tmp / "v1071_gui"), [])
            if all(ff.has_firefox_page_colors(rgb, w, h)):
                assert not has_yellow_sandbox_banner(rgb, w, h)
                break
        time.sleep(2)
    else:
        raise AssertionError((requests, base.read_serial()[start:][-1800:]))
    log = base.read_serial()[start:]
    assert "Live RO perfil RAM /tmp/fips_live_profile" in log
    assert "[seccomp::ns] clone_ns" in log and "[seccomp::ns] unshare" in log
    assert re.search(r"\[seccomp\] filter installed pid=\d+ .*tsync=true", log)
    assert "The security sandbox is disabled" not in log
    assert "Tab crash reporter" not in log
    print("[PASS] Firefox 160 Live RAM, userns + seccomp TSYNC, Wayland HTML/CSS/JS + BMP")
    # Exercise the actual xdg_popup path while Gecko uses the USB TCP connection.
    ff.v72.ARTIFACT_DIR = cli.ARTIFACT_DIR = ff.BUILD_DIR
    q.mouse_x, q.mouse_y = w // 2, h // 2
    shots = []
    try:
        ff.verify_wayland_input(q, w, h, requests, 0, shots)
    finally:
        for path in shots:
            Path(path).unlink(missing_ok=True)
    q.send_combo(["meta_l", "t"])
    time.sleep(0.6)
    refocus = len(base.read_serial())
    q.send_combo(["meta_l", "f"])
    time.sleep(0.7)
    assert 'sys_fips_spawn("/bin/fips_firefox")' not in base.read_serial()[refocus:]
    q.send_combo(["ctrl", "q"])
    assert base.wait_for_serial("[fips_firefox] Firefox exit=0", timeout=240, offset=start)[0]
    time.sleep(2)
    leave_desktop(q)
    assert "No se pudo liberar" not in base.read_serial()[start:]
    history = cli.run_cli_cmd(q, "cat /tmp/.fips_history")
    assert f"/bin/fips_firefox --window-size 960,620 {url}" in history, history
    print("[PASS] Super+F refocused Firefox, TTY and PTY share Live RAM history")
    private = re.search(r"/tmp/(ff_live_\d+)", log)
    assert private and private[1] not in cli.run_cli_cmd(q, "ls /tmp", "fipsos:/#")
    after = cli.parse_used_frames(q)
    assert after == before, f"UsedFr delta = {after-before:+d}"
    print("[PASS] UsedFr delta = +0")


def failover():
    """Use separate DHCP subnets so a stale lease cannot pass the handoff."""
    serial = f"{base.BUILD_DIR}/v10161_v107_failover_serial.log"
    port = ff.pick_free_port()
    command = [
        "qemu-system-x86_64", "-M", "q35,usb=off", "-cpu", "max", "-smp", "4",
        "-m", "768M", "-display", "none", "-no-reboot", "-boot", "d",
        "-cdrom", base.ISO_PATH, "-serial", "file:" + serial,
        "-qmp", f"tcp:127.0.0.1:{port},server,nowait",
        "-device", "qemu-xhci,id=x", "-netdev", "user,id=n",
        "-device", "usb-net,bus=x.0,netdev=n",
        "-netdev", "user,id=p,net=10.0.3.0/24", "-device", "e1000e,id=pcieth,netdev=p",
    ]

    def check(q):
        def link(up, ip):
            start = len(base.read_serial())
            assert "return" in q.cmd("set_link", {"name": "pcieth", "up": up})
            assert base.wait_for_serial("DHCPACK confirmado: IP=" + ip, timeout=55, offset=start)[0]

        assert base.wait_for_serial("fipsos:/#", timeout=90)[0]
        assert "DHCPACK confirmado: IP=10.0.3.15" in base.read_serial()
        link(False, "10.0.2.15")
        server, http_port, requests = ff.start_test_http_server()
        try:
            cli.run_cli_cmd(q, "fw policy deny")
            cli.run_cli_cmd(q, f"/bin/fips_fetch.elf http://10.0.2.2:{http_port}/", "<!DOCTYPE html>")
            assert any(path == "/" for path, _ in requests)
        finally:
            server.shutdown()
            server.server_close()
        cli.run_cli_cmd(q, "fw policy allow")
        link(True, "10.0.3.15")
        ff.assert_quarantine_zero(q, "failover")

    boot(command, port, serial, check, reboot=True)
    print("[PASS] e1000e -> USB HTTP -> e1000e, DHCP on both subnets and reboot")


def main():
    serial = f"{base.BUILD_DIR}/v10161_v107_usbnet_serial.log"
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        disk = tmp / "alpine.img"
        shutil.copyfile(ff.NVME_IMG, disk)
        original = digest(disk)
        port = ff.pick_free_port()
        command = [
            "qemu-system-x86_64", "-M", "q35,usb=off", "-cpu", "EPYC,+hypervisor,+avx2",
            "-smp", "4", "-m", "4096M", "-display", "none", "-no-reboot", "-boot", "d",
            "-cdrom", base.ISO_PATH, "-serial", "file:" + serial,
            "-qmp", f"tcp:127.0.0.1:{port},server,nowait",
            "-device", "qemu-xhci,id=x", "-netdev", "user,id=n",
            "-device", "usb-net,bus=x.0,netdev=n",
            "-drive", f"id=ff,file={disk},format=raw,if=none",
            "-device", "nvme,serial=FF107,drive=ff",
            "-audiodev", "none,id=a", "-device", "intel-hda", "-device", "hda-duplex,audiodev=a",
        ]

        def check(q):
            assert base.wait_for_serial("fipsos:/#", timeout=95)[0]
            log = base.read_serial()
            assert "BOOT_MODE=LIVE" in log
            assert re.search(r"USB Ethernet activo: (rndis|cdc-ecm)", log)
            assert "DHCPACK confirmado: IP=10.0.2.15" in log and "FALLBACK_STATIC" not in log
            cli.run_cli_cmd(q, "uname -a", "10.18.0-FipSOs")
            cli.run_cli_cmd(q, "cat /sys/devices/system/cpu/online", "0-3")
            cli.run_cli_cmd(q, "cat /proc/mounts", "/dev/nvme0n1p2 /mnt/ext2 ext2 ro")
            cli.run_cli_cmd(q, "/bin/fips_firefox --setup", "solo lectura")
            print("[PASS] USB Ethernet only, DHCPACK, NVMe Live RO")
            # ALLOW intentionally skips the established-flow lookup. Require
            # stateful replies across this NIC with an actual default deny.
            cli.run_cli_cmd(q, "fw policy deny")
            allowed, hits = firewall(q)
            server, http_port, requests = ff.start_test_http_server()
            try:
                firefox(q, f"http://10.0.2.2:{http_port}/", requests, tmp)
            finally:
                server.shutdown()
                server.server_close()
            new_allowed, new_hits = firewall(q)
            assert new_allowed > allowed and new_hits > hits, (allowed, hits, new_allowed, new_hits)
            print("[PASS] HTTP over USB TCP, firewall", new_allowed, new_hits)
            ff.assert_quarantine_zero(q, "v107")
            print("[PASS] QuarantinedFr = 0, TlbTimeouts = 0")
            cli.run_cli_cmd(q, "sync")
            no_internal_writes(q, ("ff",))

        try:
            boot(command, port, serial, check)
            assert "[ACPI::Power] Apagando el equipo (ACPI S5: PM1a=" in base.read_serial()
            print("[PASS] FADT + DSDT S5 poweroff, QEMU exit 0")
        finally:
            assert digest(disk) == original
            print("[PASS] unchanged NVMe SHA-256", original)


if __name__ == "__main__":
    main()
    failover()
