"""Exercise repeated Disable Slot and re-enumeration on a release Live ISO.

Use FIPSOS_ISO_PATH to select a Live image with fipsos.usb_net=ecm and
pass --ecm to require that protocol on every attach.
"""
import argparse

import test_v102_firefox_wayland as ff
from test_v106_baremetal_readiness import base, boot, cli


def run(protocol):
    port = ff.pick_free_port()
    serial = f"{base.BUILD_DIR}/v1071_{protocol}_serial.log"
    cmd = [
        "qemu-system-x86_64", "-M", "q35,usb=off", "-cpu", "max", "-smp", "4",
        "-m", "768M", "-display", "none", "-no-reboot", "-boot", "d",
        "-cdrom", base.ISO_PATH, "-serial", "file:" + serial,
        "-qmp", f"tcp:127.0.0.1:{port},server,nowait",
        "-device", "qemu-xhci,id=x", "-netdev", "user,id=n",
        "-device", "usb-net,bus=x.0,netdev=n,id=gadget",
    ]

    def wait(text, start=0):
        assert base.wait_for_serial(text, timeout=55, offset=start)[0], base.read_serial()[-1200:]

    def check(q):
        wait("fipsos:/#")
        wait("USB Ethernet activo: " + protocol)
        wait("DHCPACK confirmado: IP=10.0.2.15")
        cli.run_cli_cmd(q, "uname -a", "10.17.1-FipSOs")
        baseline = cli.parse_used_frames(q)
        for cycle in range(3):
            off = len(base.read_serial())
            assert "return" in q.cmd("device_del", {"id": "gadget"})
            wait("Disable Slot completado (Slot=", off)
            wait("cambio de enlace: none", off)
            detached = cli.parse_used_frames(q)
            assert detached < baseline, (detached, baseline)
            off = len(base.read_serial())
            reply = q.cmd("device_add", {
                "driver": "usb-net", "id": "gadget", "bus": "x.0", "netdev": "n",
            })
            assert "return" in reply, reply
            wait("[usb-net] " + protocol, off)
            wait("DHCPACK confirmado: IP=10.0.2.15", off)
            after = cli.parse_used_frames(q)
            assert after == baseline, (after, baseline)
            print(f"[PASS] {protocol} cycle {cycle+1}, released {baseline-detached} frames, UsedFr delta = +0")
        server, http_port, requests = ff.start_test_http_server()
        try:
            cli.run_cli_cmd(q, "fw policy deny")
            cli.run_cli_cmd(q, f"/bin/fips_fetch.elf http://10.0.2.2:{http_port}/", "<!DOCTYPE html>")
            assert any(path == "/" for path, _ in requests)
        finally:
            server.shutdown()
            server.server_close()
        ff.assert_quarantine_zero(q, protocol)
        print("[PASS] HTTP after re-enumeration")

    boot(cmd, port, serial, check)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ecm", action="store_true")
    run("cdc-ecm" if parser.parse_args().ecm else "rndis")
