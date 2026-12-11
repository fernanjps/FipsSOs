#!/usr/bin/env python3
"""
FipSOs v9.5.1 E2E Verification Suite (PROFILE=release, QEMU SMP):
  1. uname -r >= (9, 5, 1) (-FipSOs) & existence of /dev/fb0, /dev/input/event0..1
  2. /bin/v95_linux_bridge_probe.elf: FBIOGET_*, mmap(MAP_SHARED), munmap, OOB reject,
     O_NONBLOCK -EAGAIN, EVIOCG*, real QMP send-key down/up + EV_SYN,
     16 KiB clipboard IPC channel round trip and UsedFr delta = +0
  3. Desktop session: Unified live-search launcher ([ui_launcher] filter=edi),
     Terminal PTY Ctrl+Shift+C ([ui_clipboard] set len=...), Explorer sidebar navigation
     ([ui_explorer] sidebar=/usr/share/examples) & association open_assoc=fips_editor,
     Editor Ctrl+V ([ui_clipboard] get len=...), clean exit & UsedFr delta = +0
"""

import os
import re
import socket
import subprocess
import time

import test_v51_layer3_suite as base

REPO_DIR = base.REPO_DIR
ISO_PATH = base.ISO_PATH
LOG_PREFIX = os.environ.get("FIPSOS_V95_LOG_PREFIX", "v951_v95")
SERIAL_LOG = os.path.join(REPO_DIR, "build", f"{LOG_PREFIX}_serial.log")
QEMU_LOG = os.path.join(REPO_DIR, "build", f"{LOG_PREFIX}_qemu.log")
MIN_VERSION = (9, 5, 1)


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def read_log(path: str) -> str:
    if not os.path.exists(path):
        return ""
    with open(path, "r", errors="replace") as f:
        return base.strip_ansi(f.read())


def wait_log(path: str, needle: str, timeout: float = 45.0, start_pos: int = 0) -> int:
    deadline = time.time() + timeout
    while time.time() < deadline:
        txt = read_log(path)
        idx = txt.find(needle, start_pos)
        if idx != -1:
            return idx + len(needle)
        time.sleep(0.15)
    tail = read_log(path)[-1800:]
    raise TimeoutError(f"Timeout waiting for '{needle}' in {path}.\nTail:\n{tail}")


def query_used_frames(qmp: base.QmpClient, serial_log: str, tag: str) -> int:
    pos = len(read_log(serial_log))
    qmp.send_text("cat /proc/meminfo\n")
    time.sleep(0.4)
    qmp.send_text(f"echo {tag}\n")
    end_pos = wait_log(serial_log, tag, timeout=20.0, start_pos=pos)
    snippet = read_log(serial_log)[pos:end_pos]
    m_tot = re.search(r"MemTotal:\s+(\d+)\s+kB", snippet)
    m_free = re.search(r"MemFree:\s+(\d+)\s+kB", snippet)
    assert m_tot and m_free, f"MemTotal/MemFree missing for {tag}:\n{snippet}"
    return (int(m_tot.group(1)) - int(m_free.group(1))) // 4


def run_suite() -> None:
    assert os.path.exists(ISO_PATH), f"ISO not found: {ISO_PATH}"
    for p in (SERIAL_LOG, QEMU_LOG):
        if os.path.exists(p):
            os.remove(p)

    qmp_port = pick_free_port()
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
        "-device", "qemu-xhci,id=xhci",
        "-device", "usb-kbd,bus=xhci.0",
        "-device", "usb-mouse,bus=xhci.0",
        "-netdev", "user,id=net0",
        "-device", "e1000e,netdev=net0",
        "-serial", f"file:{SERIAL_LOG}",
        "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
    ]

    print(f"[v9.5.1 E2E] Launching QEMU SMP (QMP={qmp_port})...")
    with open(QEMU_LOG, "wb") as qlog:
        proc = subprocess.Popen(qemu_cmd, stdout=qlog, stderr=subprocess.STDOUT)

    try:
        qmp = base.QmpClient(qmp_port, timeout=25.0)
        wait_log(SERIAL_LOG, "fipsos:/#", timeout=55.0)

        # 1. Verify the audited kernel release.
        pos = len(read_log(SERIAL_LOG))
        qmp.send_text("uname -r\n")
        end_pos = wait_log(SERIAL_LOG, "fipsos:/#", timeout=20.0, start_pos=pos)
        uname_out = read_log(SERIAL_LOG)[pos:end_pos]
        m = re.search(r"(\d+)\.(\d+)\.(\d+)-FipSOs", uname_out)
        assert m, f"Missing uname release in:\n{uname_out}"
        ver = tuple(int(g) for g in m.groups())
        assert ver >= MIN_VERSION, f"Expected >= {MIN_VERSION}, got {ver}"
        release = ".".join(map(str, ver))
        print(f"[PASS] uname -r = {release}-FipSOs")

        # 2. Verify /dev/fb0 and /dev/input/event0..1 exist
        pos = len(read_log(SERIAL_LOG))
        qmp.send_text("ls /dev/input\n")
        end_pos = wait_log(SERIAL_LOG, "fipsos:/#", timeout=15.0, start_pos=pos)
        dev_out = read_log(SERIAL_LOG)[pos:end_pos]
        assert "event0" in dev_out and "event1" in dev_out, f"Missing evdev nodes:\n{dev_out}"
        pos = len(read_log(SERIAL_LOG))
        qmp.send_text("ls /dev/fb0\n")
        end_pos = wait_log(SERIAL_LOG, "fipsos:/#", timeout=15.0, start_pos=pos)
        fb_out = read_log(SERIAL_LOG)[pos:end_pos]
        assert "fb0" in fb_out, f"Missing /dev/fb0:\n{fb_out}"
        print("[PASS] /dev/fb0, /dev/input/event0 and /dev/input/event1 present")

        # 3. Warm up meminfo and run /bin/v95_linux_bridge_probe.elf
        _ = query_used_frames(qmp, SERIAL_LOG, "V95_WARMUP")
        used_before_probe = query_used_frames(qmp, SERIAL_LOG, "V95_BEFORE_PROBE")

        pos = len(read_log(SERIAL_LOG))
        qmp.send_text("/bin/v95_linux_bridge_probe.elf\n")
        wait_log(SERIAL_LOG, "[v95_probe] FB0 OK", timeout=20.0, start_pos=pos)
        if ver >= (9, 6, 1):
            wait_log(SERIAL_LOG, "[v95_probe] VT ownership, CAP_RAW_FB, FB pan and FIONBIO OK", start_pos=pos)
            wait_log(SERIAL_LOG, "[v95_probe] Mice partial reads, sign and poll OK", start_pos=pos)
            print("[PASS] VT released after exit, SIGKILL, CPU fault and exec. Framebuffer capability gates verified")
        wait_log(SERIAL_LOG, "[v95_probe] EVDEV_READY wait_keys", timeout=20.0, start_pos=pos)
        time.sleep(0.2)
        qmp.send_key("a")
        time.sleep(0.2)
        qmp.send_key("backspace")
        wait_log(SERIAL_LOG, "[v95_probe] EVDEV OK", timeout=20.0, start_pos=pos)
        wait_log(SERIAL_LOG, "[v95_probe] CLIPBOARD IPC OK len=16384", timeout=15.0, start_pos=pos)
        wait_log(SERIAL_LOG, "[v95_probe] PASS", timeout=15.0, start_pos=pos)
        p_end = wait_log(SERIAL_LOG, "fipsos:/#", timeout=15.0, start_pos=pos)
        qmp.send_key("ret")
        wait_log(SERIAL_LOG, "fipsos:/#", timeout=10.0, start_pos=p_end)

        used_after_probe = query_used_frames(qmp, SERIAL_LOG, "V95_AFTER_PROBE")
        probe_delta = used_after_probe - used_before_probe
        print(f"[INFO] Probe UsedFr: {used_before_probe} -> {used_after_probe} (delta={probe_delta:+d})")
        assert probe_delta == 0, f"Probe UsedFr leak! delta={probe_delta:+d}"
        print("[PASS] /bin/v95_linux_bridge_probe.elf + UsedFr delta = +0")

        # 4. Launch Desktop & verify Unified Launcher, Explorer Sidebar, Cross-App Clipboard
        used_before_gui = query_used_frames(qmp, SERIAL_LOG, "V95_BEFORE_GUI")
        pos = len(read_log(SERIAL_LOG))
        qmp.send_text("gui\n")
        wait_log(SERIAL_LOG, f"[desktop_ui.elf] FipSOs v{release} Split Dock", timeout=25.0, start_pos=pos)
        time.sleep(0.6)

        # 4a. Unified launcher open + live filter
        lpos = len(read_log(SERIAL_LOG))
        qmp.send_key("meta_l")
        time.sleep(0.35)
        for ch in ("e", "d", "i"):
            qmp.send_key(ch)
            time.sleep(0.12)
        wait_log(SERIAL_LOG, "[ui_launcher] filter=edi", timeout=15.0, start_pos=lpos)
        qmp.send_key("esc")
        time.sleep(0.35)
        print("[PASS] Unified launcher search filter '[ui_launcher] filter=edi' verified")

        # 4b. Terminal PTY copy via Ctrl+Shift+C
        tpos = len(read_log(SERIAL_LOG))
        qmp.send_combo(["meta_l", "t"])
        wait_log(SERIAL_LOG, "[ui_pty_term] PTY active on /dev/pts/", timeout=20.0, start_pos=tpos)
        time.sleep(0.7)
        qmp.send_text("echo V95_CLIP_TOKEN\n", delay=0.10)
        wait_log(SERIAL_LOG, "[ui_terminal::exec] echo V95_CLIP_TOKEN", timeout=15.0, start_pos=tpos)
        time.sleep(0.5)
        cpos = len(read_log(SERIAL_LOG))
        qmp.send_combo(["ctrl", "shift", "c"])
        wait_log(SERIAL_LOG, "[ui_clipboard] set len=", timeout=15.0, start_pos=cpos)
        print("[PASS] Terminal PTY Ctrl+Shift+C set IPC clipboard")

        # 4c. Explorer sidebar (/usr/share/examples) + extension association (fips_editor) + Ctrl+V
        epos = len(read_log(SERIAL_LOG))
        qmp.send_combo(["meta_l", "e"])
        wait_log(SERIAL_LOG, "[ui_explorer] dir=/", timeout=15.0, start_pos=epos)
        time.sleep(0.35)
        spos = len(read_log(SERIAL_LOG))
        qmp.click_at(106, 611)
        wait_log(SERIAL_LOG, "[ui_explorer] sidebar=/usr/share/examples", timeout=15.0, start_pos=spos)
        wait_log(SERIAL_LOG, "[ui_explorer] dir=/usr/share/examples", timeout=15.0, start_pos=spos)
        time.sleep(0.35)
        apos = len(read_log(SERIAL_LOG))
        qmp.send_key("ret")
        wait_log(SERIAL_LOG, "[ui_explorer] open_assoc=fips_editor path=/usr/share/examples/hello_sdk.c", timeout=15.0, start_pos=apos)
        wait_log(SERIAL_LOG, "[ui_ipc_server] Ventana externa wid=", timeout=15.0, start_pos=apos)
        time.sleep(0.5)
        ppos = len(read_log(SERIAL_LOG))
        qmp.send_combo(["ctrl", "v"])
        wait_log(SERIAL_LOG, "[ui_clipboard] get len=", timeout=15.0, start_pos=ppos)
        wait_log(SERIAL_LOG, "[fips_editor.elf] CLIP_GET text=V95_CLIP_TOKEN", timeout=15.0, start_pos=ppos)
        print("[PASS] Explorer sidebar + extension assoc + cross-app clipboard Terminal -> Editor verified")

        # 4d. Return cleanly to TTY & check UsedFr delta = +0
        xpos = len(read_log(SERIAL_LOG))
        qmp.send_combo(["meta_l", "q"])
        wait_log(SERIAL_LOG, "Retornando a TTY", timeout=25.0, start_pos=xpos)
        wait_log(SERIAL_LOG, "fipsos:/#", timeout=20.0, start_pos=xpos)
        time.sleep(0.4)

        used_after_gui = query_used_frames(qmp, SERIAL_LOG, "V95_AFTER_GUI")
        gui_delta = used_after_gui - used_before_gui
        print(f"[INFO] GUI UsedFr: {used_before_gui} -> {used_after_gui} (delta={gui_delta:+d})")
        assert gui_delta == 0, f"GUI UsedFr leak! delta={gui_delta:+d}"
        print("[PASS] GUI session clean exit + UsedFr delta = +0 frames")

        qmp.cmd("quit")
        proc.wait(timeout=15.0)
        print(f"[SUCCESS] ALL FipSOs v{release} E2E CHECKS PASSED")
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5.0)


if __name__ == "__main__":
    run_suite()
