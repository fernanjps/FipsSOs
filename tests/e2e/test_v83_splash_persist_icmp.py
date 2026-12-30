#!/usr/bin/env python3
"""FipSOs v8.3.1 QEMU release checks for quiet boot, persistence, UART and ICMP."""

import http.client
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import time
from contextlib import contextmanager

import test_v51_layer3_suite as base
import test_v80_usb_storage_r8169 as v80

BUILD = os.path.join(base.REPO_DIR, "build")
LOG_PREFIX = os.environ.get("FIPSOS_V83_LOG_PREFIX", "v831")
SATA_DISK = os.path.join(BUILD, "v831_test_sata.img")
USB_DISK = os.path.join(BUILD, "v831_persist_usb.img")
MIN_VERSION = (8, 3, 0)
TOKEN = "persist-v831-test"
GW = "192.168.76.2"
IP = "192.168.76.50"
UNREACHABLE = "192.168.76.240"


def supported_version(output):
    match = re.search(r"^(\d+)\.(\d+)(?:\.(\d+))?-FipSOs$", output.strip(), re.MULTILINE)
    return match is not None and tuple(int(n or 0) for n in match.groups()) >= MIN_VERSION


def wait_log(path, needle, start=0, timeout=45):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        text = read_log(path)
        if needle in text[start:]:
            return text
        time.sleep(0.05)
    raise TimeoutError(f"{needle!r} missing in {path}:\n{read_log(path)[-1400:]}")


def read_log(path):
    try:
        with open(path, errors="replace") as f:
            return base.strip_ansi(f.read())
    except FileNotFoundError:
        return ""


def shell(uart, path, command, timeout=15):
    start = len(read_log(path))
    uart.sendall(f"{command}\r".encode("ascii"))
    text = wait_log(path, "fipsos:/#", start, timeout)
    return text[start:text.index("fipsos:/#", start)]


def used_frames(uart, serial):
    out = shell(uart, serial, "cat /proc/meminfo")
    total = re.search(r"MemTotal:\s+(\d+) kB", out)
    free = re.search(r"MemFree:\s+(\d+) kB", out)
    assert total and free, out
    return (int(total[1]) - int(free[1])) // 4


def assert_delta(before, after, label):
    assert before == after, f"{label}: UsedFr delta = {after - before:+d} frames ({before} -> {after})"
    print(f"[v8.3.1] {label}: UsedFr delta = +0 frames ({before} -> {after})")


def http_req(port, method, path, payload=None, token=TOKEN):
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    with_http = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        with_http.request(method, path, json.dumps(payload).encode() if payload else None, headers)
        response = with_http.getresponse()
        data = response.read()
        assert response.status == 200, (response.status, data)
        return json.loads(data)
    finally:
        with_http.close()


def web_status(port):
    deadline = time.monotonic() + 28
    while True:
        try:
            return http_req(port, "GET", "/api/status")
        except (OSError, http.client.HTTPException) as error:
            if time.monotonic() >= deadline:
                raise TimeoutError("Web Panel did not start") from error
            time.sleep(0.2)


def web_exec(port, cmd):
    return http_req(port, "POST", "/api/exec", {"cmd": cmd})


def iso_for_target(target):
    output = os.path.join(BUILD, f"v831_{target}.iso")
    with tempfile.TemporaryDirectory(prefix="v831_iso_", dir=BUILD) as stage:
        shutil.copytree(os.path.join(BUILD, "iso_root"), stage, dirs_exist_ok=True)
        config = (
            f"timeout: 0\n\n/FipSOs v8.3.1 ({target})\n"
            "    protocol: limine\n    kernel_path: boot():/boot/fipsos-kernel\n"
            f"    cmdline: quiet target={target}\n    module_path: boot():/boot/initramfs.tar\n"
        )
        with open(os.path.join(stage, "boot", "limine", "limine.conf"), "w", encoding="ascii") as f:
            f.write(config)
        with open(os.path.join(BUILD, f"{LOG_PREFIX}_iso_{target}.log"), "w") as log:
            subprocess.run([
                "xorriso", "-as", "mkisofs", "-b", "boot/limine/limine-bios-cd.bin",
                "-no-emul-boot", "-boot-load-size", "4", "-boot-info-table",
                "--efi-boot", "boot/limine/limine-uefi-cd.bin", "-efi-boot-part",
                "--efi-boot-image", "--protective-msdos-label", stage, "-o", output,
            ], check=True, stdout=log, stderr=subprocess.STDOUT)
            subprocess.run([os.path.join(BUILD, "limine-ro", "limine"), "bios-install", output],
                           check=True, stdout=log, stderr=subprocess.STDOUT)
    return output


@contextmanager
def boot(label, iso, with_com=True, disks=(SATA_DISK, USB_DISK)):
    serial = os.path.join(BUILD, f"{LOG_PREFIX}_{label}_serial.log")
    output = os.path.join(BUILD, f"{LOG_PREFIX}_{label}_qemu.log")
    ports = set()
    while len(ports) < 3:
        ports.add(v80.pick_free_port())
    qmp_port, web_port, uart_port = ports
    sata, usb = disks
    cmd = [
        "qemu-system-x86_64", "-M", "q35,usb=off",
        "-device", "qemu-xhci,id=xhci", "-device", "usb-kbd,bus=xhci.0",
        "-drive", f"id=usbstick,file={usb},format=raw,if=none",
        "-device", "usb-storage,bus=xhci.0,drive=usbstick",
        "-cpu", "max", "-smp", "2", "-m", "512M", "-cdrom", iso, "-boot", "d",
        "-drive", f"id=satadisk,file={sata},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-netdev", f"user,id=net0,net=192.168.76.0/24,dhcpstart={IP},hostfwd=tcp:127.0.0.1:{web_port}-:8080",
        "-device", "e1000e,netdev=net0",
        "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
        "-display", "none", "-no-reboot",
    ]
    if with_com:
        cmd += ["-chardev", f"socket,id=uart,host=127.0.0.1,port={uart_port},server=on,wait=off,logfile={serial}",
                "-serial", "chardev:uart"]
    else:
        cmd += ["-serial", "none"]
    with open(output, "w") as log:
        proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
    uart = None
    qmp = None
    try:
        qmp = base.QmpClient(qmp_port, timeout=15.0)
        if with_com:
            uart = socket.create_connection(("127.0.0.1", uart_port), timeout=5)
        yield proc, qmp, web_port, uart, serial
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


def capture(qmp, label):
    ppm = os.path.join(BUILD, f"v831_{label}.ppm")
    png = os.path.join(BUILD, f"v831_{label}.png")
    result = qmp.cmd("screendump", {"filename": ppm})
    assert "return" in result, result
    base.ppm_to_png(ppm, png)
    with open(ppm, "rb") as file:
        assert file.readline().strip() == b"P6"
        width, height = map(int, file.readline().split())
        assert int(file.readline()) == 255
        pixels = file.read()
    assert len(pixels) == width * height * 3
    return width, height, pixels


def test_save():
    with boot("save", base.ISO_PATH) as (proc, _, _, uart, serial):
        wait_log(serial, "fipsos:/#")
        assert supported_version(shell(uart, serial, "uname -r"))
        before = used_frames(uart, serial)
        out = shell(uart, serial, f"ping {GW} 3")
        assert f"64 bytes from {GW}: icmp_seq=1" in out and "3 packets transmitted, 3 received" in out, out
        start = time.monotonic()
        out = shell(uart, serial, f"ping {UNREACHABLE} 2", timeout=5)
        assert "Request timeout for icmp_seq=2" in out and "2 packets transmitted, 0 received" in out, out
        assert time.monotonic() - start < 5
        assert "Conteo invalido" in shell(uart, serial, f"ping {GW} 2junk")
        out = shell(uart, serial, "arp")
        assert GW in out and "REACHABLE" in out, out
        out = shell(uart, serial, "dmesg")
        assert "Limine Higher-Half OK" in out and "COM1=ON" in out and "\ufffd" not in out, out[:600]

        for cap, marker in (("net", "BOOTCFG_CAPS_OK"), ("fs", "PING_CAPS_OK")):
            out = shell(uart, serial, f"/bin/v77_caps_probe.elf --v831-{cap}-only")
            assert f"{marker} rc=-13" in out, out
        print("[v8.3.1] CLI ping, timeout, ARP, dmesg and independent capability denials PASS")
        assert_delta(before, used_frames(uart, serial), "CLI / ICMP")

        assert "Token rotado correctamente" in shell(uart, serial, f"webpanel token {TOKEN}")
        assert "Autostart configurado en: on" in shell(uart, serial, "webpanel autostart on")
        assert "Target=appliance" in shell(uart, serial, "bootcfg target appliance")
        assert "Splash=on" in shell(uart, serial, "bootcfg splash on")
        assert "fipsos.cfg" in shell(uart, serial, "bootcfg save")
        uart.sendall(b"poweroff\r")
        assert proc.wait(timeout=30) == 0
        print("[v8.3.1] Config saved and clean ACPI shutdown PASS")


def test_appliance(iso):
    with boot("appliance", iso) as (_, qmp, port, uart, serial):
        wait_log(serial, "fipsos:/#")
        assert "quiet=true | target=appliance" in read_log(serial)
        _, _, pixels = capture(qmp, "appliance")
        assert pixels.count(bytes.fromhex("1b2a4a")) > 10000, "Expected the TTY framebuffer background"
        # The file service does not publish or overwrite the persisted Web Panel token.
        for method, route in (
            ("GET", "/fipsos.cfg"),
            ("GET", "/FIPSOS~1.CFG"),
            ("POST", "/upload?file=FIPSOS.CFG"),
        ):
            for headers, expected in (({}, 401), ({"Authorization": f"Bearer {TOKEN}"}, 403)):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    conn.request(method, route, body=b"" if method == "POST" else None, headers=headers)
                    response = conn.getresponse()
                    assert response.status == expected, (method, route, expected, response.status)
                    response.read()
                finally:
                    conn.close()
        st = web_status(port)
        assert supported_version(st["version"]) and st["drivers"]["ip"] == IP
        cfg = shell(uart, serial, "bootcfg status")
        assert all(text in cfg for text in ("Target=appliance", "Splash=on", "WebPanelAutostart=on", "loaded=yes")), cfg
        before = used_frames(uart, serial)
        result = web_exec(port, f"ping {GW} 3")
        assert result["ok"] and "3 packets transmitted, 3 received" in result["output"], result
        start = time.monotonic()
        result = web_exec(port, f"ping {UNREACHABLE} 2")
        assert result["exit_code"] == 1 and "2 packets transmitted, 0 received" in result["output"], result
        assert time.monotonic() - start < 5
        result = web_exec(port, f"ping {GW} 999")
        assert result["exit_code"] == 2, result
        assert_delta(before, used_frames(uart, serial), "Appliance / Web ICMP")
        print("[v8.3.1] Cold boot, token restore and quiet appliance framebuffer PASS")


def test_no_com(iso):
    with boot("no_com1", iso, with_com=False) as (_, _, port, _, _):
        start = time.monotonic()
        status = web_status(port)
        assert supported_version(status["version"])
        # The AP can serve /api/status before the BSP has loaded the initial
        # ELF. Wait for its registered process, as the UART test waits for PS1.
        deadline = time.monotonic() + 20
        while True:
            tasks = web_exec(port, "ps")["output"]
            shell_row = re.search(r"(?m)^(\d+)\s*\|\s*fipsos_sh\s*\|", tasks)
            # slots.rs seeds slot zero with 1033 until register_primary_process.
            if shell_row and int(shell_row[1]) != 1033:
                break
            assert time.monotonic() < deadline, f"Initial shell never registered: {tasks}"
            time.sleep(0.1)
        time.sleep(0.5)  # allow the shell to initialize its libc heap
        status = web_status(port)
        elapsed = time.monotonic() - start
        assert "COM1=absent" in web_exec(port, "bootcfg status")["output"]
        dmesg = web_exec(port, "dmesg")["output"]
        assert "COM1=OFF" in dmesg and "Limine Higher-Half OK" in dmesg, dmesg[:700]
        assert_delta(status["memory"]["used_frames"], web_status(port)["memory"]["used_frames"], "No COM1")
        print(f"[v8.3.1] QEMU -serial none boot and dmesg PASS ({elapsed:.1f}s)")


def test_desktop(iso):
    with boot("desktop", iso) as (_, qmp, port, uart, serial):
        wait_log(serial, "Split Dock Window Server Compositor")
        assert "quiet=true | target=desktop" in read_log(serial)
        _, _, pixels = capture(qmp, "desktop")
        assert len(set(pixels[::18])) > 16, "Desktop frame was not composed"
        assert "Target=desktop" in web_exec(port, "bootcfg status")["output"]
        before = web_status(port)["memory"]["used_frames"]
        assert supported_version(web_exec(port, "uname -r")["output"].strip())
        assert_delta(before, web_status(port)["memory"]["used_frames"], "Quiet desktop")
        start = len(read_log(serial))
        qmp.send_key("q")
        wait_log(serial, "fipsos:/#", start, timeout=12)
        assert supported_version(shell(uart, serial, "uname -r"))
        width, _, pixels = capture(qmp, "desktop_to_tty")
        assert pixels.count(bytes.fromhex("1b2a4a")) > 10000, "TTY did not reclaim the framebuffer"
        # The title ends before the right-hand mouse coordinates.
        for row in range(16, 31):
            gap = pixels[(row * width + 630) * 3:(row * width + width - 212) * 3]
            assert gap == bytes.fromhex("0d1526") * (width - 212 - 630), "Framebuffer header overlaps the HUD"
        tty_frames = used_frames(uart, serial)
        start = len(read_log(serial))
        uart.sendall(b"desktop\r")
        wait_log(serial, "Split Dock Window Server Compositor", start)
        start = len(read_log(serial))
        qmp.send_key("q")
        wait_log(serial, "fipsos:/#", start, timeout=12)
        assert_delta(tty_frames, used_frames(uart, serial), "Desktop to TTY")
        print("[v8.3.1] Limine desktop overrides persisted appliance and restores TTY on exit PASS")


def put_config_fixture(path, data, oversized=False):
    v80.create_fat32_usb_image(path, data if not oversized else b"seed")
    with open(path, "r+b") as file:
        file.seek(446 + 8)
        part = struct.unpack("<I", file.read(4))[0]
        file.seek(part * 512)
        bpb = file.read(512)
        first_data = part + struct.unpack_from("<H", bpb, 14)[0] + bpb[16] * struct.unpack_from("<I", bpb, 36)[0]
        index = 1 if oversized else 0
        file.seek(first_data * 512 + index * 32)
        file.write(b"FIPSOS  CFG")
        if oversized:
            file.seek((first_data + 2) * 512)
            file.write(data)


def test_corrupt_config():
    sata = os.path.join(BUILD, "v831_oversized_sata.img")
    usb = os.path.join(BUILD, "v831_corrupt_usb.img")
    put_config_fixture(sata, b"boot_target=desktop\nboot_splash=0\n", oversized=True)
    put_config_fixture(
        usb,
        b"boot_splash=1\r\nunknown=value\nboot_splash=corrupt\n"
        b"net_mode=static\nip=999.168.76.50\nmask=255.255.255.0\ngw=192.168.76.2\n"
        b"webpanel_token=valid-looking-token \nwebpanel_token=bad\x01token\n"
        b"boot_target=shell\n\xffgarbage\nwebpanel_autostart=1",
    )
    with boot("corrupt", base.ISO_PATH, disks=(sata, usb)) as (_, _, _, uart, serial):
        wait_log(serial, "fipsos:/#")
        assert "Configuracion cargada desde /mnt/usb0/fipsos.cfg" in read_log(serial)
        cfg = shell(uart, serial, "bootcfg status")
        assert all(text in cfg for text in ("Target=shell", "Splash=on", "WebPanelAutostart=off", "loaded=yes")), cfg
        net = shell(uart, serial, "netcfg status")
        assert f"IP={IP}" in net and "MODE=dhcp" in net, net
        print("[v8.3.1] Oversized config skipped, malformed/incomplete settings ignored PASS")


def main():
    assert os.path.isfile(base.ISO_PATH), base.ISO_PATH
    v80.create_blank_disk(SATA_DISK, 32)
    v80.create_fat32_usb_image(USB_DISK, b"FipSOs v8.3.1 persistent test\n")
    appliance = iso_for_target("appliance")
    desktop = iso_for_target("desktop")
    test_save()
    test_appliance(appliance)
    test_no_com(appliance)
    test_desktop(desktop)
    test_corrupt_config()
    print("[v8.3.1] ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
