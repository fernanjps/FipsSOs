#!/usr/bin/env python3
"""
FipSOs v8.5 End-to-End Verification Suite:
  - uname -r >= (8, 5, 0) & /api/status version >= (8, 5, 0)
  - Real Intel HDA PCM DMA playback (/dev/dsp + `audio test`), verified LPIB > 0,
    /sys/fipsos/hwmon & GET /api/status audio telemetry, UsedFr delta = +0 frames
  - Optional Graphical Login (`gui --login`): invalid password rejected, valid password accepted
  - Multi-Volume File Explorer (/mnt/usb0 over xHCI BOT/SCSI via Super+U)
  - Real PTY Graphical Terminal (/dev/ptmx + /dev/pts/N): interactive `sleep 30`,
    live `Ctrl+C` (SIGINT) interruption, shell survival, clean reap on exit
  - Compositor Dirty Rects telemetry (`dirty_blits > 0`, `saved_bytes > 0`)
  - Clean return to TTY with strict UsedFr delta = +0 frames
"""

import http.client
import json
import os
import re
import socket
import struct
import subprocess
import time
import tempfile

import test_v51_layer3_suite as base

REPO_DIR = base.REPO_DIR
ISO_PATH = base.ISO_PATH
SATA_DISK = os.path.join(REPO_DIR, "build", "v85_test_sata.img")
USB_DISK = os.path.join(REPO_DIR, "build", "v85_usb_stick.img")
LOG_PREFIX = os.path.join(REPO_DIR, "build", os.environ.get("FIPSOS_V85_LOG_PREFIX", "v851_e2e"))
SERIAL_LOG = f"{LOG_PREFIX}_serial.log"
QEMU_LOG = f"{LOG_PREFIX}_qemu.log"
MINIMUM_VERSION = (8, 5, 0)
SEED_TEXT = b"FipSOs v8.5 USB Multi-Volume Explorer Seed OK\n"


def _version_at_least(text: str, pattern: str, minimum: tuple[int, int, int]) -> bool:
    match = re.search(pattern, text)
    if match is None:
        return False
    major, minor, patch = (int(value or "0") for value in match.groups())
    return (major, minor, patch) >= minimum


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def create_blank_disk(path: str, size_mib: int = 32) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.truncate(size_mib * 1024 * 1024)


def create_fat32_usb_image(path: str, seed_content: bytes) -> None:
    """Builds a 36 MiB MBR + FAT32 raw USB image with `USB_SEED.TXT` in the root directory."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    total_sectors = 73728  # 36 MiB
    part_start = 2048
    part_sectors = total_sectors - part_start
    reserved = 32
    num_fats = 2
    fat_sectors = 560
    root_cluster = 2

    img = bytearray(total_sectors * 512)
    mbr_part = struct.pack("<BBBBBBBBII", 0x00, 0, 0, 0, 0x0C, 0, 0, 0, part_start, part_sectors)
    img[446:462] = mbr_part
    img[510:512] = b"\x55\xAA"

    vbr_off = part_start * 512
    vbr = bytearray(512)
    vbr[0:3] = b"\xEB\x58\x90"
    vbr[3:11] = b"FIPSOS85"
    struct.pack_into("<H", vbr, 11, 512)
    vbr[13] = 1
    struct.pack_into("<H", vbr, 14, reserved)
    vbr[16] = num_fats
    vbr[21] = 0xF8
    struct.pack_into("<I", vbr, 28, part_start)
    struct.pack_into("<I", vbr, 32, part_sectors)
    struct.pack_into("<I", vbr, 36, fat_sectors)
    struct.pack_into("<I", vbr, 44, root_cluster)
    struct.pack_into("<H", vbr, 48, 1)
    struct.pack_into("<H", vbr, 50, 6)
    vbr[66] = 0x29
    struct.pack_into("<I", vbr, 67, 0x8500_2026)
    vbr[71:82] = b"FIPSOS_USB0"
    vbr[82:90] = b"FAT32   "
    vbr[510:512] = b"\x55\xAA"
    img[vbr_off:vbr_off + 512] = vbr

    fsi_off = (part_start + 1) * 512
    struct.pack_into("<I", img, fsi_off + 0, 0x41615252)
    struct.pack_into("<I", img, fsi_off + 484, 0x61417272)
    struct.pack_into("<I", img, fsi_off + 488, 0xFFFFFFFF)
    struct.pack_into("<I", img, fsi_off + 492, 4)
    img[fsi_off + 510:fsi_off + 512] = b"\x55\xAA"

    for fidx in range(num_fats):
        fat_off = (part_start + reserved + fidx * fat_sectors) * 512
        struct.pack_into("<IIII", img, fat_off, 0x0FFFFFF8, 0x0FFFFFFF, 0x0FFFFFFF, 0x0FFFFFFF)

    data_start = part_start + reserved + num_fats * fat_sectors
    root_off = data_start * 512
    entry = bytearray(32)
    entry[0:11] = b"USB_SEEDTXT"
    entry[11] = 0x20
    struct.pack_into("<H", entry, 20, 0)
    struct.pack_into("<H", entry, 26, 3)
    struct.pack_into("<I", entry, 28, len(seed_content))
    img[root_off:root_off + 32] = entry

    file_off = (data_start + 1) * 512
    img[file_off:file_off + len(seed_content)] = seed_content

    # Keep test credentials on the disposable USB. Provisioning never types them on COM1.
    files = [(b"LOGIN   CFG", b"fipsos:desk851\n"),
             (b"CORRUPT CFG", b"fipsos:desk851\ninvalid\x00record\n"),
             (b"LARGE   CFG", b"fipsos:desk851\n#" + b"x" * 1024)]
    cluster = 4
    for index, (name, data) in enumerate(files, start=1):
        entry = bytearray(32)
        entry[:11] = name
        entry[11] = 0x20
        struct.pack_into("<H", entry, 26, cluster)
        struct.pack_into("<I", entry, 28, len(data))
        img[root_off + index * 32:root_off + (index + 1) * 32] = entry
        for offset in range(0, len(data), 512):
            chunk = data[offset:offset + 512]
            address = (data_start + cluster - 2) * 512
            img[address:address + len(chunk)] = chunk
            link = cluster + 1 if offset + 512 < len(data) else 0x0FFFFFFF
            for fat in range(num_fats):
                struct.pack_into("<I", img, (part_start + reserved + fat * fat_sectors) * 512 + cluster * 4, link)
            cluster += 1

    with open(path, "wb") as f:
        f.write(img)


def read_log(path: str) -> str:
    if not os.path.exists(path):
        return ""
    with open(path, "r", errors="replace") as f:
        return base.strip_ansi(f.read())


def wait_log(path: str, needle: str, timeout: float = 40.0, start_pos: int = 0) -> int:
    deadline = time.time() + timeout
    while time.time() < deadline:
        txt = read_log(path)
        idx = txt.find(needle, start_pos)
        if idx != -1:
            return idx + len(needle)
        time.sleep(0.25)
    tail = read_log(path)[-1500:]
    raise TimeoutError(f"Timeout waiting for '{needle}' in {path}.\nTail:\n{tail}")


def query_used_frames(qmp: base.QmpClient, serial_log: str, tag: str) -> int:
    pos = len(read_log(serial_log))
    qmp.send_text("cat /proc/meminfo\n")
    time.sleep(0.6)
    qmp.send_text(f"echo {tag}\n")
    end_pos = wait_log(serial_log, tag, timeout=20.0, start_pos=pos)
    snippet = read_log(serial_log)[pos:end_pos]
    m_tot = re.search(r"MemTotal:\s+(\d+)\s+kB", snippet)
    m_free = re.search(r"MemFree:\s+(\d+)\s+kB", snippet)
    quarantine = re.search(r"QuarantinedFr:\s+(\d+)", snippet)
    assert quarantine and int(quarantine.group(1)) == 0, f"Invalid quarantine for {tag}:\n{snippet}"
    print(f"[PASS] {tag} QuarantinedFr = 0")
    assert m_tot and m_free, f"MemTotal/MemFree not found for {tag} in:\n{snippet}"
    return (int(m_tot.group(1)) - int(m_free.group(1))) // 4


def http_get_json(port: int, path: str, token: str, timeout: float = 15.0) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Authorization": f"Bearer {token}"})
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        return resp.status, json.loads(body) if resp.status == 200 else {"raw": body}
    finally:
        conn.close()


def send_combo(qmp: base.QmpClient, keys: list[str]) -> None:
    qmp.cmd(
        "send-key",
        {"keys": [{"type": "qcode", "data": k} for k in keys]},
    )


def run_vm(with_hda: bool) -> None:
    serial = SERIAL_LOG if with_hda else SERIAL_LOG.replace("serial", "no_hda_serial")
    qemu_log = QEMU_LOG if with_hda else QEMU_LOG.replace("qemu", "no_hda_qemu")
    for p in (serial, qemu_log):
        if os.path.exists(p):
            os.remove(p)

    create_blank_disk(SATA_DISK, 32)
    create_fat32_usb_image(USB_DISK, SEED_TEXT)
    qmp_port = pick_free_port()
    http_port = pick_free_port()

    qemu_cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "max",
        "-smp", "2",
        "-m", "512M",
        "-display", "none",
        "-no-reboot",
        "-no-shutdown",
        "-cdrom", ISO_PATH,
        "-drive", f"id=satadisk,file={SATA_DISK},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-device", "qemu-xhci,id=xhci",
        "-device", "usb-kbd,bus=xhci.0",
        "-device", "usb-mouse,bus=xhci.0",
        *(["-drive", f"id=usbdisk,file={USB_DISK},format=raw,if=none",
           "-device", "usb-storage,drive=usbdisk,bus=xhci.0"] if with_hda else []),
        *(["-audiodev", "none,id=aud0", "-device", "intel-hda",
           "-device", "hda-duplex,audiodev=aud0"] if with_hda else []),
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{http_port}-:8080",
        "-device", "e1000e,netdev=net0",
        "-serial", f"file:{serial}",
        "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
    ]

    print(f"[v8.5] Launching QEMU (QMP={qmp_port}, HTTP={http_port})...")
    with open(qemu_log, "wb") as qlog:
        proc = subprocess.Popen(qemu_cmd, stdout=qlog, stderr=subprocess.STDOUT)

    try:
        qmp = base.QmpClient(qmp_port, timeout=25.0)
        wait_log(serial, "fipsos:/#", timeout=50.0)
        print("[v8.5] Shell prompt reached.")

        if not with_hda:
            pos = len(read_log(serial))
            qmp.send_text("audio test\n")
            wait_log(serial, "errno=19)", start_pos=pos)
            wait_log(serial, "fipsos:/#", start_pos=pos)
            print("[PASS] /dev/dsp returned ENODEV without Intel HDA")
            pos = len(read_log(serial))
            qmp.send_text("gui\n")
            wait_log(serial, "Split Dock Window Server Compositor", start_pos=pos)
            for key in ("u", "e"):
                send_combo(qmp, ["meta_l", key])
                time.sleep(0.3)
            send_combo(qmp, ["meta_l", "q"])
            wait_log(serial, "Sesion de escritorio cerrada", start_pos=pos)
            print("[PASS] Unmounted USB/ext2 paths leave desktop responsive")
            return

        # 1. Verify uname -r >= (8, 5, 0)
        pos = len(read_log(serial))
        qmp.send_text("uname -r\n")
        end_pos = wait_log(serial, "-FipSOs", timeout=15.0, start_pos=pos)
        uname_out = read_log(serial)[pos:end_pos + 32]
        assert _version_at_least(uname_out, r"\b(\d+)\.(\d+)(?:\.(\d+))?-FipSOs\b", MINIMUM_VERSION), (
            f"uname -r < {MINIMUM_VERSION}: {uname_out}"
        )
        print("[v8.5] PASS: uname -r >= 8.5.0-FipSOs")

        # 2. Intel HDA PCM DMA real playback + hwmon + /api/status + UsedFr delta = +0
        # Warm up meminfo once so shell history/stdio buffers are steady
        _ = query_used_frames(qmp, serial, "WARMUP_V85")
        used_before_hda = query_used_frames(qmp, serial, "BEFORE_HDA")

        pos = len(read_log(serial))
        qmp.send_text("/bin/beep --check-dsp\n")
        wait_log(serial, "[audio] DSP checks passed", timeout=15, start_pos=pos)
        pos = len(read_log(serial))
        qmp.send_text("audio test\n")
        end_pos = wait_log(serial, "[audio] Intel HDA PCM:", timeout=20.0, start_pos=pos)
        time.sleep(0.4)
        audio_snip = read_log(serial)[pos:end_pos + 200]
        assert "PLAYED" in audio_snip, f"Expected Intel HDA PCM PLAYED:\n{audio_snip}"
        m_lpib = re.search(r"LPIB=(\d+)", audio_snip)
        m_frames = re.search(r"frames=(\d+)", audio_snip)
        assert m_lpib and int(m_lpib.group(1)) > 0, f"Expected LPIB > 0 in:\n{audio_snip}"
        assert m_frames and int(m_frames.group(1)) > 0, f"Expected frames > 0 in:\n{audio_snip}"
        print(f"[v8.5] PASS: Intel HDA PCM DMA played (frames={m_frames.group(1)}, LPIB={m_lpib.group(1)})")

        pos = len(read_log(serial))
        qmp.send_text("cat /sys/fipsos/hwmon\n")
        time.sleep(0.5)
        qmp.send_text("echo HWMON_HDA_DONE\n")
        end_pos = wait_log(serial, "HWMON_HDA_DONE", timeout=20.0, start_pos=pos)
        hwmon_txt = read_log(serial)[pos:end_pos]
        assert "Intel HDA PCM" in hwmon_txt and "PLAYED" in hwmon_txt, (
            f"hwmon missing Intel HDA PCM PLAYED:\n{hwmon_txt}"
        )
        print("[v8.5] PASS: /sys/fipsos/hwmon reports Intel HDA PCM: PLAYED")

        # Web Panel /api/status check
        token = "fipsos_v85_tok"
        pos = len(read_log(serial))
        qmp.send_text(f"webpanel token {token}\n")
        wait_log(serial, "Token rotado", timeout=15.0, start_pos=pos)

        pos = len(read_log(serial))
        qmp.send_text("webpanel start\n")
        wait_log(serial, "ACTIVO en el puerto", timeout=15.0, start_pos=pos)
        time.sleep(0.5)
        st_code, st_json = http_get_json(http_port, "/api/status", token)
        assert st_code == 200, f"GET /api/status failed: {st_code} {st_json}"
        assert _version_at_least(st_json.get("version", ""), r"^(\d+)\.(\d+)(?:\.(\d+))?-FipSOs$", MINIMUM_VERSION), (
            f"/api/status version < {MINIMUM_VERSION}: {st_json.get('version')}"
        )
        aud = st_json.get("audio", {})
        assert aud.get("present") is True and aud.get("state") == "PLAYED" and aud.get("last_lpib", 0) > 0, (
            f"Unexpected /api/status audio payload: {aud}"
        )
        print(f"[v8.5] PASS: GET /api/status reports version={st_json['version']} audio={aud}")

        pos = len(read_log(serial))
        qmp.send_text("webpanel stop\n")
        wait_log(serial, "detenido", timeout=15.0, start_pos=pos)
        time.sleep(0.4)

        used_after_hda = query_used_frames(qmp, serial, "AFTER_HDA")
        hda_delta = used_after_hda - used_before_hda
        print(f"[v8.5] HDA+WebPanel UsedFr: before={used_before_hda} after={used_after_hda} delta={hda_delta:+d}")
        assert hda_delta == 0, f"Memory leak after HDA+WebPanel: delta={hda_delta:+d} frames"

        # 3. Graphical session with --login, multi-volume /mnt/usb0 explorer, real PTY terminal + Ctrl+C, Dirty Rects
        for source, password in [(None, "fipsos"), ("empty", "fipsos"),
                                 ("corrupt.cfg", "desk851"), ("large.cfg", "desk851")]:
            if source:
                pos = len(read_log(serial))
                if source == "empty":
                    qmp.send_text("touch /etc/fipsos/users.conf\n")
                    wait_log(serial, "fipsos:/#", start_pos=pos)
                else:
                    qmp.send_text(f"cat /mnt/usb0/{source} > /etc/fipsos/users.conf\n")
                    wait_log(serial, "salida redirigida", start_pos=pos)
            pos = len(read_log(serial))
            qmp.send_text("gui --login\n")
            wait_log(serial, "Login screen active", start_pos=pos)
            qmp.send_text(password + "\n")
            wait_log(serial, "Authentication failed", start_pos=pos)
            qmp.send_key("esc")
            wait_log(serial, "Sesion de escritorio cerrada", start_pos=pos)

        pos = len(read_log(serial))
        qmp.send_text("cat /mnt/usb0/login.cfg > /etc/fipsos/users.conf\n")
        wait_log(serial, "salida redirigida", start_pos=pos)
        used_before_gui = query_used_frames(qmp, serial, "BEFORE_GUI")
        pos = len(read_log(serial))
        qmp.send_text("gui --login\n")
        wait_log(serial, "[ui_login] Login screen active", timeout=25.0, start_pos=pos)
        time.sleep(0.4)

        locked = len(read_log(serial))
        with tempfile.TemporaryDirectory(dir=os.path.dirname(serial)) as directory:
            def screen():
                path = os.path.join(directory, "locked.ppm")
                qmp.cmd("screendump", {"filename": path})
                with open(path, "rb") as fb:
                    return fb.read()
            initial = screen()
            for keys in (["meta_l"], ["meta_l", "u"], ["meta_l", "t"], ["meta_l", "q"]):
                send_combo(qmp, keys)
                time.sleep(0.2)
                assert screen() == initial, f"Locked desktop changed after {keys}"
        qmp.click_at(640, 768)
        time.sleep(0.2)
        locked_log = read_log(serial)[locked:]
        assert not any(t in locked_log for t in ("[ui_explorer]", "[ui_pty_term]", "[ui_ipc_server]", "Sesion de escritorio cerrada")), locked_log

        # 3a. Wrong password must fail
        pos_fail = len(read_log(serial))
        qmp.send_text("wrongpass\n")
        wait_log(serial, "[ui_login] Authentication failed", timeout=15.0, start_pos=pos_fail)
        print("[v8.5] PASS: Graphical login rejected invalid password")

        # 3b. Valid password must succeed and enter desktop
        pos_ok = len(read_log(serial))
        qmp.send_text("desk851\n")
        wait_log(serial, "[ui_login] Authentication succeeded", timeout=15.0, start_pos=pos_ok)
        end_banner = wait_log(serial, "Split Dock Window Server Compositor", timeout=20.0, start_pos=pos_ok)
        banner = read_log(serial)[pos_ok:end_banner]
        assert _version_at_least(banner, r"\[desktop_ui\.elf\] FipSOs v(\d+)\.(\d+)(?:\.(\d+))?\b", MINIMUM_VERSION), (
            f"Desktop banner < {MINIMUM_VERSION}: {banner}"
        )
        time.sleep(0.6)
        print("[v8.5] PASS: Graphical login succeeded -> Desktop v8.5 active")

        login_log = read_log(serial)[locked:]
        assert "wrongpass" not in login_log and "desk851" not in login_log, "Login echoed input"

        # 3c. Multi-volume File Explorer on /mnt/usb0 via Super+U
        pos_usb = len(read_log(serial))
        send_combo(qmp, ["meta_l", "u"])
        end_usb = wait_log(serial, "[ui_explorer] dir=/mnt/usb0", timeout=20.0, start_pos=pos_usb)
        time.sleep(0.4)
        usb_line = read_log(serial)[pos_usb:end_usb + 120]
        assert "USB_SEED" in usb_line.upper(), f"Expected USB_SEED.TXT in /mnt/usb0 explorer:\n{usb_line}"
        print(f"[v8.5] PASS: Multi-volume Explorer opened /mnt/usb0 ({usb_line.splitlines()[-1]})")

        # 3d. Open real PTY graphical terminal via Super+T
        pos_pty = len(read_log(serial))
        send_combo(qmp, ["meta_l", "t"])
        wait_log(serial, "[ui_pty_term] PTY active on /dev/pts/", timeout=20.0, start_pos=pos_pty)
        time.sleep(1.0)
        print("[v8.5] PASS: Graphical Terminal connected to real /dev/pts/N")

        # 3e. Run interactive command `sleep 30` and interrupt with Ctrl+C
        pos_cmd = len(read_log(serial))
        qmp.send_text("sleep 30\n", delay=0.12)
        wait_log(serial, "[ui_terminal::exec] sleep 30", timeout=15.0, start_pos=pos_cmd)
        time.sleep(0.8)

        pos_sig = len(read_log(serial))
        send_combo(qmp, ["ctrl", "c"])
        wait_log(serial, "[ui_pty_term] sent Ctrl+C (SIGINT)", timeout=15.0, start_pos=pos_sig)
        wait_log(serial, "(sig=2)", timeout=10, start_pos=pos_sig)

        # Verify shell is still responsive after Ctrl+C
        pos_alive = len(read_log(serial))
        time.sleep(0.2)  # Let the PTY settle after SIGINT and release each QMP key before the next.
        qmp.send_text("echo V85_PTY_ALIVE\n", delay=0.12)
        wait_log(serial, "[ui_terminal::exec] echo V85_PTY_ALIVE", timeout=15.0, start_pos=pos_alive)
        time.sleep(0.6)
        print("[v8.5] PASS: PTY interactive sleep interrupted by Ctrl+C and shell survived")

        for action in ("exit", "close"):
            pos = len(read_log(serial))
            if action == "exit":
                qmp.send_text("exit\n", delay=0.12)
            else:
                qmp.click_at(846, 112)
            wait_log(serial, "PTY closed and child reaped cleanly", timeout=15, start_pos=pos)
            pos = len(read_log(serial))
            send_combo(qmp, ["meta_l", "t"])
            wait_log(serial, "PTY active on /dev/pts/0", timeout=15, start_pos=pos)
            time.sleep(0.5)

        # 3f. Clean exit from desktop via Super+Q -> check dirty_blits > 0 and PTY reap
        pos_exit = len(read_log(serial))
        send_combo(qmp, ["meta_l", "q"])
        wait_log(serial, "[ui_pty_term] PTY closed and child reaped cleanly", timeout=20.0, start_pos=pos_exit)
        dirty_end = wait_log(serial, "[desktop_ui::dirty]", timeout=20.0, start_pos=pos_exit)
        wait_log(serial, "Sesion de escritorio cerrada", timeout=20.0, start_pos=pos_exit)
        time.sleep(0.6)

        dirty_snip = read_log(serial)[pos_exit:dirty_end + 120]
        m_dirty = re.search(r"dirty_blits=(\d+)\s+full_blits=(\d+)\s+saved_bytes=(\d+)", dirty_snip)
        assert m_dirty, f"Missing dirty rect telemetry in:\n{dirty_snip}"
        dirty_blits = int(m_dirty.group(1))
        full_blits = int(m_dirty.group(2))
        saved_bytes = int(m_dirty.group(3))
        assert dirty_blits > 0 and saved_bytes > 0, (
            f"Expected dirty_blits > 0 and saved_bytes > 0, got dirty={dirty_blits} full={full_blits} saved={saved_bytes}"
        )
        print(f"[v8.5] PASS: Dirty Rects verified (dirty_blits={dirty_blits}, full_blits={full_blits}, saved_bytes={saved_bytes})")

        used_after_gui = query_used_frames(qmp, serial, "AFTER_GUI")
        gui_delta = used_after_gui - used_before_gui
        print(f"[v8.5] GUI+PTY+Login UsedFr: before={used_before_gui} after={used_after_gui} delta={gui_delta:+d}")
        assert gui_delta == 0, f"Memory leak after GUI+PTY session: delta={gui_delta:+d} frames"

        pos = len(read_log(serial))
        qmp.send_text("dmesg\n")
        wait_log(serial, "fipsos:/#", start_pos=pos)
        output = read_log(serial)
        assert not any(secret in output for secret in ("desk851", "wrongpass")), "Secret in COM1/dmesg"
        print("\n=== ALL FipSOs v8.5 E2E CHECKS PASSED (UsedFr delta = +0 frames) ===")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    run_vm(False)
    run_vm(True)
