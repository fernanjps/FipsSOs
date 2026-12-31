"""Exercise the real TTY/PTY editor, Live RO and a writable USB ext2 across boots."""
from pathlib import Path
import tempfile
import time

from test_v106_baremetal_readiness import (
    add_linux_partition, assert_quarantine_zero, base, boot, cli, digest, no_internal_writes, usb,
)


def submit(q, parts, expected):
    start = len(base.read_serial())
    for part in parts:
        if isinstance(part, tuple):
            q.send_combo(list(part))
            time.sleep(0.14)
        else:
            cli.send_text_ext(q, part)
    # Redrawing a command can itself print a prompt. Require the command
    # output on its own line, followed by the next prompt.
    q.send_key("ret")
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        text = base.read_serial()[start:].replace("\r", "")
        if "\n" + expected + "\nfipsos:/#" in text:
            print("[PASS] editor", parts, "->", expected)
            return
        time.sleep(0.1)
    raise AssertionError((parts, expected, text[-1200:]))


def live(q):
    cli.run_cli_cmd(q, "cat /proc/mounts", "/mnt/ext2 ext2 ro")
    submit(q, ["ech", ("tab",), " memory109"], "memory109")
    submit(q, [("up",)], "memory109")
    submit(q, ["echo drft", ("left",), ("left",), ("up",), ("down",), "a"], "draft")
    submit(q, ["xecho ok", ("home",), ("delete",), ("end",), ("ctrl", "l")], "ok")
    submit(q, ["bad", ("ctrl", "c"), "echo /bi", ("tab",), "fips_firef", ("tab",)], "/bin/fips_firefox")
    submit(q, ["echo /bin/fips_f", ("tab",), ("tab",)], "/bin/fips_firefox")
    submit(q, ["echo /bin/fips_f", ("tab",), ("tab",), ("tab",)], "/bin/fips_fetch.elf")
    submit(q, ["una", ("tab",), " -r"], "10.17.1-FipSOs")
    history = cli.run_cli_cmd(q, "cat /tmp/.fips_history")
    assert history.splitlines().count("echo memory109") == 1, history
    cli.run_cli_cmd(q, "cat /mnt/ext2/root/.fips_history", "No existe")
    start = len(base.read_serial())
    cli.send_text_ext(q, "gui\n")
    assert base.wait_for_serial("Split Dock Window Server Compositor", timeout=25, offset=start)[0]
    # Alt+F4 with no windows open, standalone Escape, and bare 'q' must NOT exit desktop_ui.
    q.send_combo(["alt", "f4"])
    time.sleep(0.25)
    q.send_key("esc")
    time.sleep(0.25)
    q.send_key("q")
    time.sleep(0.25)
    assert "Sesion grafica finalizada" not in base.read_serial()[start:], "desktop_ui exited unexpectedly"
    q.send_combo(["meta_l", "t"])
    assert base.wait_for_serial("PTY active on", timeout=10, offset=start)[0]
    time.sleep(0.6)
    # Tab completion inside PTY Terminal (TCGETS2/TCSETS2 raw mode) + Up/Down history recovery.
    cli.send_text_ext(q, "ech")
    q.send_key("tab")
    time.sleep(0.25)
    cli.send_text_ext(q, " /bin/fips_firef")
    q.send_key("tab")
    time.sleep(0.25)
    q.send_key("ret")
    time.sleep(0.35)
    cli.send_text_ext(q, "ech")
    q.send_key("tab")
    time.sleep(0.25)
    cli.send_text_ext(q, " shared109")
    for key in ["up", "down", "ret"]:
        q.send_key(key)
        time.sleep(0.25)
    time.sleep(0.5)
    q.send_combo(["alt", "f4"])
    assert base.wait_for_serial("PTY closed and child reaped cleanly", timeout=15, offset=start)[0]
    end = len(base.read_serial())
    q.send_combo(["ctrl", "alt", "backspace"])
    assert base.wait_for_serial("fipsos:/#", timeout=20, offset=end)[0]
    submit(q, [("up",)], "shared109")
    submit(q, [("up",), ("up",)], "/bin/fips_firefox")
    print("[PASS] desktop_ui survival, PTY Tab (/bin/fips_firefox) + history, Ctrl+Alt+Bksp exit")


def save(q):
    cli.run_cli_cmd(q, "cat /proc/mounts", "/mnt/ext2 ext2 rw")
    submit(q, ["ech", ("tab",), " persistent109"], "persistent109")
    cli.run_cli_cmd(q, "cat /mnt/ext2/root/.fips_history", "echo persistent109")
    cli.run_cli_cmd(q, "sync")


def reload_history(q):
    # First input after power-on. Walk back over poweroff, sync and cat.
    submit(q, [("up",)] * 4, "persistent109")
    print("[PASS] USB ext2 history reloaded across power cycles")


def main():
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        sata, nvme, stick = (root / n for n in ("sata.img", "nvme.img", "stick.img"))
        for disk in [sata, nvme, stick]:
            usb.create_fat32_usb_image(disk, b"v109\n")
        add_linux_partition(nvme, root, "internal")
        add_linux_partition(stick, root, "removable")
        original = [digest(sata), digest(nvme)]
        for test in (live, save, reload_history):
            port = usb.pick_free_port()
            serial = f"{base.BUILD_DIR}/v109_{test.__name__}_serial.log"
            command = [
                "qemu-system-x86_64", "-M", "q35,usb=off", "-cpu", "max", "-smp", "4",
                "-m", "1024M", "-display", "none", "-no-reboot", "-boot", "d",
                "-serial", "file:" + serial, "-qmp", f"tcp:127.0.0.1:{port},server,nowait",
                "-cdrom", base.ISO_PATH, "-net", "none",
                "-drive", f"id=a,file={sata},format=raw,if=none", "-device", "ide-hd,drive=a,bus=ide.0",
                "-drive", f"id=b,file={nvme},format=raw,if=none", "-device", "nvme,serial=nv109,drive=b",
            ]
            if test != live:
                command += [
                    "-device", "qemu-xhci,id=x", "-device", "usb-kbd,bus=x.0",
                    "-drive", f"id=u,file={stick},format=raw,if=none", "-device", "usb-storage,bus=x.0,drive=u",
                ]

            def check(q):
                assert base.wait_for_serial("fipsos:/#", timeout=90)[0]
                assert "BOOT_MODE=LIVE" in base.read_serial()
                test(q)
                if test != save:
                    assert_quarantine_zero(q, test.__name__)
                no_internal_writes(q)

            boot(command, port, serial, check)
            assert [digest(sata), digest(nvme)] == original
        print("[PASS] 3 sequential SMP boots, SATA/NVMe unchanged")


if __name__ == "__main__":
    main()
