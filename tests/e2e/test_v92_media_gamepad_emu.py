#!/usr/bin/env python3
"""
FipSOs v9.2 End-to-End Verification Suite:
  1. Verifies uname -r >= (9, 2, 1), /usr/share/roms/fips_pong.gb, and /dev/js0 in QEMU SMP.
  2. Runs /bin/v92_media_emu_probe.elf (Intel HDA mixer ioctls + WAV->48kHz, /dev/js0 caps/inject/read,
     and >=120 frames of real DMG-01 execution on fips_pong.gb) with UsedFr delta == +0 frames.
  3. Launches desktop (`gui`) + --auto-test of /bin/fips_player.elf, /bin/fips_imgview.elf,
     and /bin/fips_emu.elf, verifies PLAYER_AUTOTEST_OK, IMGVIEW_AUTOTEST_OK, EMU_AUTOTEST_OK,
     returns cleanly to TTY, checks `vol=75%` in /sys/fipsos/hwmon, and confirms UsedFr delta == +0.
  4. Repeats the media app checks without a disk, including invalid inputs and cleanup.
"""

import os
import subprocess
import sys
import time

import test_v51_layer3_suite as base
import test_v73_alpine_musl_container as v73
import test_v86_pthreads_nonblock_tls13 as v86

REPO_DIR = base.REPO_DIR
BUILD_DIR = os.path.join(REPO_DIR, "build")
SATA_IMG = os.path.join(BUILD_DIR, "v92_test_sata.img")
LOG_PREFIX = os.path.join(BUILD_DIR, os.environ.get("FIPSOS_V92_LOG_PREFIX", "v92_e2e"))
SERIAL_LOG = f"{LOG_PREFIX}_serial.log"
QEMU_LOG = f"{LOG_PREFIX}_qemu.log"
QMP_PORT = 4532
MIN_VERSION = (9, 2, 1)


def launch_qemu(serial_log=SERIAL_LOG, qemu_log=QEMU_LOG, with_disk=True) -> subprocess.Popen:
    for p in (serial_log, qemu_log):
        if os.path.exists(p):
            os.remove(p)
    cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "max",
        "-smp", "2",
        "-m", "512M",
        "-display", "none",
        "-no-reboot",
        "-no-shutdown",
        "-cdrom", base.ISO_PATH,
        "-device", "qemu-xhci,id=xhci",
        "-device", "usb-kbd,bus=xhci.0",
        "-device", "usb-mouse,bus=xhci.0",
        "-audiodev", "none,id=aud0",
        "-device", "intel-hda",
        "-device", "hda-duplex,audiodev=aud0",
        "-netdev", "user,id=net0",
        "-device", "e1000e,netdev=net0",
        "-serial", f"file:{serial_log}",
        "-qmp", f"tcp:127.0.0.1:{QMP_PORT},server,nowait",
    ]
    if with_disk:
        with open(SATA_IMG, "wb") as disk:
            disk.truncate(32 * 1024 * 1024)
        cmd.extend(["-drive", f"id=satadisk,file={SATA_IMG},format=raw,if=none",
                    "-device", "ide-hd,drive=satadisk,bus=ide.0"])
    with open(qemu_log, "wb") as qlog:
        return subprocess.Popen(cmd, stdout=qlog, stderr=subprocess.STDOUT)


def stop_qemu(proc: subprocess.Popen, qmp) -> None:
    try:
        if qmp is not None:
            qmp.cmd("quit")
            qmp.close()
    except Exception:
        pass
    if proc is not None and proc.poll() is None:
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def send_bg_cmd(qmp, cmd: str) -> None:
    qmp.send_text(cmd + " ")
    qmp.cmd("send-key", {"keys": [{"type": "qcode", "data": "shift"}, {"type": "qcode", "data": "7"}]})
    qmp.send_text("\n")


def check_desktop(qmp):
    for app in ("fips_player", "fips_imgview", "fips_emu"):
        send_bg_cmd(qmp, f"/bin/{app}.elf --auto-test")
        time.sleep(0.3)
    qmp.send_text("gui\n")

    for marker in ("PLAYER_AUTOTEST_OK", "IMGVIEW_AUTOTEST_OK", "EMU_AUTOTEST_OK"):
        seen, _ = base.wait_for_serial(marker, timeout=35.0)
        assert seen, f"Missing {marker} in desktop serial:\n{base.read_serial()[-2500:]}"

    time.sleep(0.5)
    offset = len(base.read_serial())
    qmp.cmd("send-key", {"keys": [{"type": "qcode", "data": "q"}]})
    returned, _ = base.wait_for_serial("fipsos:/#", timeout=20.0, offset=offset)
    assert returned, f"Desktop did not exit cleanly to TTY:\n{base.read_serial()[-1500:]}"


def check_diskless():
    serial_log = f"{LOG_PREFIX}_diskless_serial.log"
    v73.SERIAL_LOG = base.SERIAL_LOG = serial_log
    proc = launch_qemu(serial_log, f"{LOG_PREFIX}_diskless_qemu.log", with_disk=False)
    qmp = None
    try:
        qmp = base.QmpClient(QMP_PORT)
        booted, _ = base.wait_for_serial("fipsos:/#", timeout=55.0)
        assert booted, base.read_serial()[-1500:]
        before = v73.parse_used_frames(qmp)
        invalid = "/tmp/v921_invalid"
        v73.run_cli_cmd(qmp, f"echo v921 invalid media > {invalid}")
        for app, message in (("fips_player", "Error cargando WAV"),
                             ("fips_imgview", "Error decodificando imagen"),
                             ("fips_emu", "Error cargando ROM Game Boy")):
            v73.run_cli_cmd(qmp, f"/bin/{app}.elf {invalid}", message)
        v73.run_cli_cmd(qmp, f"rm {invalid}")
        after_invalid = v73.parse_used_frames(qmp)
        assert after_invalid == before, f"Invalid media leaked frames: {before} -> {after_invalid}"
        check_desktop(qmp)
        after = v73.parse_used_frames(qmp)
        assert after == before, f"Diskless GUI leaked frames: {before} -> {after}"
        print(f"[PASS] Diskless media apps and invalid-file cleanup, UsedFr delta = +0 frames ({before} -> {after})")
    finally:
        stop_qemu(proc, qmp)


def main() -> int:
    print("=== FipSOs v9.2 E2E Suite: Audio Mixer + /dev/js0 + Media Apps + DMG-01 ===")
    v73.DISK_PATH = SATA_IMG
    v73.SERIAL_LOG = SERIAL_LOG
    v73.QMP_PORT = QMP_PORT
    base.SERIAL_LOG = SERIAL_LOG

    proc = launch_qemu()
    qmp = None
    try:
        qmp = base.QmpClient(QMP_PORT)
        ok, _ = base.wait_for_serial("fipsos:/#", timeout=55.0)
        assert ok, f"Boot failed:\n{base.read_serial()[-1500:]}"

        boot_log = base.strip_ansi(base.read_serial())
        assert v86.parse_banner_version(boot_log) >= MIN_VERSION, f"Banner < {MIN_VERSION}"
        uname_out = v73.run_cli_cmd(qmp, "uname -r", "-FipSOs")
        ver = v86.parse_version_tuple(uname_out)
        assert ver >= MIN_VERSION, f"Expected >= {MIN_VERSION}, got {ver}"
        print(f"[PASS] uname -r = {ver[0]}.{ver[1]}.{ver[2]}-FipSOs")

        rom_ls = v73.run_cli_cmd(qmp, "ls /usr/share/roms", "fips_pong.gb")
        assert "fips_pong.gb" in rom_ls, f"Missing ROM:\n{rom_ls}"
        js_ls = v73.run_cli_cmd(qmp, "ls /dev", "js0")
        assert "js0" in js_ls, f"Missing /dev/js0:\n{js_ls}"
        print("[PASS] /usr/share/roms/fips_pong.gb and /dev/js0 present")

        # 1. Run /bin/v92_media_emu_probe.elf + UsedFr delta == +0
        used_before = v73.parse_used_frames(qmp)
        probe_out = v73.run_cli_cmd(qmp, "/bin/v92_media_emu_probe.elf", "ALL_PASS", timeout=45.0)
        for marker in ("AUDIO_WAV_OK", "GAMEPAD_JS0_OK", "GAMEBOY_DMG_OK", "ALL_PASS"):
            assert marker in probe_out, f"Missing {marker} in probe output:\n{probe_out}"
        used_after = v73.parse_used_frames(qmp)
        assert used_after == used_before, f"Probe UsedFr leak: {used_before} -> {used_after}"
        print(f"[PASS] v92_media_emu_probe.elf passed, UsedFr delta = +0 frames ({used_before} -> {used_after})")

        # 2. Launch desktop + --auto-test of player, imgview, and emu
        used_gui_before = v73.parse_used_frames(qmp)
        check_desktop(qmp)

        hwmon_out = v73.run_cli_cmd(qmp, "cat /sys/fipsos/hwmon", "Intel HDA PCM")
        assert "vol=75%" in hwmon_out and "mute=OFF" in hwmon_out, f"Missing vol=75% in hwmon:\n{hwmon_out}"

        used_gui_after = v73.parse_used_frames(qmp)
        assert used_gui_after == used_gui_before, f"GUI UsedFr leak: {used_gui_before} -> {used_gui_after}"
        print(f"[PASS] Desktop apps --auto-test + hwmon vol=75%, UsedFr delta = +0 frames ({used_gui_before} -> {used_gui_after})")

    finally:
        stop_qemu(proc, qmp)
    check_diskless()
    return 0


if __name__ == "__main__":
    sys.exit(main())
