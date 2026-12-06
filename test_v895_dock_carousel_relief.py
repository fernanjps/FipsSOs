#!/usr/bin/env python3
"""
FipSOs v8.9.5 End-to-End Verification Suite:
  - uname -r >= (8, 9, 5) in QEMU SMP (PROFILE=release)
  - Split Dock 2.5D hover relief animation ([ui_relief] hover_anim_frames=...)
    and DirtyRectList growth without unnecessary full blits
  - Symmetrical right chevron '^' click -> TV/console horizontal quick carousel
    ([ui_carousel] opened, focus=..., launch=..., closed)
  - Persistent carousel customization in /mnt/fat0/quick_carousel.cfg
  - Diskless fallback ([ui_carousel] config=default) without blocking or leaks
  - Strict physical memory accounting: UsedFr delta = +0 frames in both phases
"""

import os
import re
import socket
import subprocess
import time

import test_v51_layer3_suite as base

REPO_DIR = base.REPO_DIR
ISO_PATH = base.ISO_PATH
SATA_DISK = os.path.join(REPO_DIR, "build", "v895_test_sata.img")
SERIAL_A = os.path.join(REPO_DIR, "build", "v895_phase_a_serial.log")
QEMU_A = os.path.join(REPO_DIR, "build", "v895_phase_a_qemu.log")
SERIAL_B = os.path.join(REPO_DIR, "build", "v895_phase_b_serial.log")
QEMU_B = os.path.join(REPO_DIR, "build", "v895_phase_b_qemu.log")
MIN_VERSION = (8, 9, 5)


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def create_blank_disk(path: str, size_mib: int = 32) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.truncate(size_mib * 1024 * 1024)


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
        time.sleep(0.2)
    tail = read_log(path)[-1500:]
    raise TimeoutError(f"Timeout waiting for '{needle}' in {path}.\nTail:\n{tail}")


def query_used_frames(qmp: base.QmpClient, serial_log: str, tag: str) -> int:
    pos = len(read_log(serial_log))
    qmp.send_text("cat /proc/meminfo\n")
    time.sleep(0.5)
    qmp.send_text(f"echo {tag}\n")
    end_pos = wait_log(serial_log, tag, timeout=20.0, start_pos=pos)
    snippet = read_log(serial_log)[pos:end_pos]
    m_tot = re.search(r"MemTotal:\s+(\d+)\s+kB", snippet)
    m_free = re.search(r"MemFree:\s+(\d+)\s+kB", snippet)
    assert m_tot and m_free, f"MemTotal/MemFree not found for {tag} in:\n{snippet}"
    return (int(m_tot.group(1)) - int(m_free.group(1))) // 4


def move_mouse_to(qmp: base.QmpClient, x: int, y: int) -> None:
    dx = x - qmp.mouse_x
    dy = y - qmp.mouse_y
    while dx != 0 or dy != 0:
        sx = max(-24, min(24, dx))
        sy = max(-24, min(24, dy))
        qmp.cmd(
            "input-send-event",
            {
                "events": [
                    {"type": "rel", "data": {"axis": "x", "value": sx}},
                    {"type": "rel", "data": {"axis": "y", "value": sy}},
                ]
            },
        )
        dx -= sx
        dy -= sy
        qmp.mouse_x += sx
        qmp.mouse_y += sy
        time.sleep(0.02)


def run_phase_a() -> None:
    for p in (SERIAL_A, QEMU_A):
        if os.path.exists(p):
            os.remove(p)
    create_blank_disk(SATA_DISK, 32)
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
        "-drive", f"id=satadisk,file={SATA_DISK},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-device", "qemu-xhci,id=xhci",
        "-device", "usb-kbd,bus=xhci.0",
        "-device", "usb-mouse,bus=xhci.0",
        "-netdev", "user,id=net0",
        "-device", "e1000e,netdev=net0",
        "-serial", f"file:{SERIAL_A}",
        "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
    ]

    print(f"[v8.9.5 Phase A] Launching QEMU SMP (QMP={qmp_port})...")
    with open(QEMU_A, "wb") as qlog:
        proc = subprocess.Popen(qemu_cmd, stdout=qlog, stderr=subprocess.STDOUT)

    try:
        qmp = base.QmpClient(qmp_port, timeout=25.0)
        wait_log(SERIAL_A, "fipsos:/#", timeout=50.0)

        pos = len(read_log(SERIAL_A))
        qmp.send_text("uname -r\n")
        end_pos = wait_log(SERIAL_A, "fipsos:/#", timeout=20.0, start_pos=pos)
        uname_out = read_log(SERIAL_A)[pos:end_pos]
        m = re.search(r"(\d+)\.(\d+)\.(\d+)-FipSOs", uname_out)
        assert m, f"Version not found in uname -r: {uname_out}"
        ver = tuple(int(g) for g in m.groups())
        assert ver >= MIN_VERSION, f"Expected >= {MIN_VERSION}, got {ver}"
        print(f"[PASS] uname -r = {ver[0]}.{ver[1]}.{ver[2]}-FipSOs")

        used_before = query_used_frames(qmp, SERIAL_A, "V895_A_BEFORE")

        pos = len(read_log(SERIAL_A))
        qmp.send_text("gui\n")
        wait_log(SERIAL_A, "[desktop_ui.elf] FipSOs v8.9.5", timeout=25.0, start_pos=pos)
        rdy_end = wait_log(SERIAL_A, "[ui_carousel] ready ", timeout=15.0, start_pos=pos)
        line_end = wait_log(SERIAL_A, "\n", timeout=10.0, start_pos=rdy_end)
        rdy_txt = read_log(SERIAL_A)[pos:line_end]

        cm = re.search(r"chevron=\((\d+),(\d+),(\d+),(\d+)\)\s+dock0=\((\d+),(\d+),(\d+),(\d+)\)", rdy_txt)
        assert cm, f"Could not parse chevron/dock0 bounds in:\n{rdy_txt}"
        cx, cy, cw, ch, d0x, d0y, d0w, d0h = (int(v) for v in cm.groups())
        print(f"[INFO] Parsed bounds: chevron=({cx},{cy},{cw},{ch}) dock0=({d0x},{d0y},{d0w},{d0h})")

        # 1. Hover 2.5D relief animation + micro-parallax
        hpos = len(read_log(SERIAL_A))
        move_mouse_to(qmp, d0x + d0w // 2, d0y + d0h // 2)
        time.sleep(0.25)
        move_mouse_to(qmp, d0x + d0w // 2 + 6, d0y + d0h // 2 - 3)
        time.sleep(0.25)
        move_mouse_to(qmp, d0x + d0w // 2 + 50, d0y + d0h // 2)
        wait_log(SERIAL_A, "[ui_relief] hover_anim_frames=", timeout=15.0, start_pos=hpos)
        print("[PASS] 2.5D dock hover relief animation observed")

        # 2. Click right chevron '^' to open carousel
        cpos = len(read_log(SERIAL_A))
        qmp.click_at(cx + cw // 2, cy + ch // 2)
        wait_log(SERIAL_A, "[ui_carousel] opened ", timeout=15.0, start_pos=cpos)
        print("[PASS] Right chevron '^' opened horizontal quick carousel")

        # 3. Navigate left/right with arrow keys
        fpos = len(read_log(SERIAL_A))
        qmp.send_key("right")
        wait_log(SERIAL_A, "[ui_carousel] focus=1", timeout=10.0, start_pos=fpos)
        qmp.send_key("right")
        wait_log(SERIAL_A, "[ui_carousel] focus=2", timeout=10.0, start_pos=fpos)
        qmp.send_key("left")
        wait_log(SERIAL_A, "[ui_carousel] focus=1", timeout=10.0, start_pos=fpos)
        print("[PASS] Carousel horizontal navigation verified")

        # 4. Pin/unpin persistence to /mnt/fat0/quick_carousel.cfg
        ppos = len(read_log(SERIAL_A))
        qmp.send_key("minus")
        wait_log(SERIAL_A, "[ui_carousel] unpin=", timeout=10.0, start_pos=ppos)
        wait_log(SERIAL_A, "[ui_carousel] saved=/mnt/fat0/quick_carousel.cfg", timeout=10.0, start_pos=ppos)
        qmp.send_key("a")
        wait_log(SERIAL_A, "[ui_carousel] pin=", timeout=10.0, start_pos=ppos)
        print("[PASS] Carousel customization persisted to /mnt/fat0/quick_carousel.cfg")

        # 5. Launch focused app from carousel via Enter
        lpos = len(read_log(SERIAL_A))
        qmp.send_key("ret")
        wait_log(SERIAL_A, "[ui_carousel] launch=", timeout=10.0, start_pos=lpos)
        print("[PASS] Launched app from carousel")

        # 6. Re-open with Super+C and close with Esc
        time.sleep(0.5)
        epos = len(read_log(SERIAL_A))
        qmp.send_combo(["meta_l", "c"])
        wait_log(SERIAL_A, "[ui_carousel] opened ", timeout=10.0, start_pos=epos)
        qmp.send_key("esc")
        wait_log(SERIAL_A, "[ui_carousel] closed", timeout=10.0, start_pos=epos)
        print("[PASS] Carousel Super+C open and Esc close verified")

        # 7. Exit GUI and check DirtyRects
        xpos = len(read_log(SERIAL_A))
        qmp.send_combo(["meta_l", "q"])
        wait_log(SERIAL_A, "Retornando a TTY", timeout=20.0, start_pos=xpos)
        wait_log(SERIAL_A, "fipsos:/#", timeout=15.0, start_pos=xpos)
        exit_txt = read_log(SERIAL_A)[xpos:]
        dm = re.search(r"\[desktop_ui::dirty\]\s+dirty_blits=(\d+)\s+full_blits=(\d+)", exit_txt)
        assert dm, f"DirtyRect telemetry missing in:\n{exit_txt}"
        dirty_blits, full_blits = int(dm.group(1)), int(dm.group(2))
        assert dirty_blits >= 6, f"Expected dirty_blits >= 6, got {dirty_blits}"
        print(f"[PASS] DirtyRects verified: dirty_blits={dirty_blits} full_blits={full_blits}")

        # 8. Verify config file exists and reloads on next GUI start
        cat_pos = len(read_log(SERIAL_A))
        qmp.send_text("cat /mnt/fat0/quick_carousel.cfg\n")
        wait_log(SERIAL_A, "files", timeout=10.0, start_pos=cat_pos)
        wait_log(SERIAL_A, "fipsos:/#", timeout=10.0, start_pos=cat_pos)

        rpos = len(read_log(SERIAL_A))
        qmp.send_text("gui\n")
        wait_log(SERIAL_A, "[ui_carousel] config=/mnt/fat0/quick_carousel.cfg", timeout=20.0, start_pos=rpos)
        qmp.send_key("q")
        wait_log(SERIAL_A, "fipsos:/#", timeout=20.0, start_pos=rpos)

        used_after = query_used_frames(qmp, SERIAL_A, "V895_A_AFTER")
        delta = used_after - used_before
        assert delta == 0, f"Phase A UsedFr leak! before={used_before}, after={used_after}, delta={delta}"
        print(f"[PASS] Phase A UsedFr delta = +0 frames ({used_before} -> {used_after})")

        qmp.cmd("quit")
        proc.wait(timeout=15.0)
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5.0)


def run_phase_b_diskless() -> None:
    for p in (SERIAL_B, QEMU_B):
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
        "-serial", f"file:{SERIAL_B}",
        "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
    ]

    print(f"[v8.9.5 Phase B] Launching diskless QEMU SMP (QMP={qmp_port})...")
    with open(QEMU_B, "wb") as qlog:
        proc = subprocess.Popen(qemu_cmd, stdout=qlog, stderr=subprocess.STDOUT)

    try:
        qmp = base.QmpClient(qmp_port, timeout=25.0)
        wait_log(SERIAL_B, "fipsos:/#", timeout=50.0)
        used_before = query_used_frames(qmp, SERIAL_B, "V895_B_BEFORE")

        pos = len(read_log(SERIAL_B))
        qmp.send_text("gui\n")
        wait_log(SERIAL_B, "[ui_carousel] config=default", timeout=20.0, start_pos=pos)
        qmp.send_combo(["meta_l", "c"])
        wait_log(SERIAL_B, "[ui_carousel] opened ", timeout=10.0, start_pos=pos)
        qmp.send_key("esc")
        wait_log(SERIAL_B, "[ui_carousel] closed", timeout=10.0, start_pos=pos)
        qmp.send_key("q")
        wait_log(SERIAL_B, "fipsos:/#", timeout=20.0, start_pos=pos)

        used_after = query_used_frames(qmp, SERIAL_B, "V895_B_AFTER")
        delta = used_after - used_before
        assert delta == 0, f"Phase B UsedFr leak! before={used_before}, after={used_after}, delta={delta}"
        print(f"[PASS] Phase B diskless fallback UsedFr delta = +0 frames ({used_before} -> {used_after})")

        qmp.cmd("quit")
        proc.wait(timeout=15.0)
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5.0)


def main() -> None:
    run_phase_a()
    run_phase_b_diskless()
    print("[PASS] ALL FipSOs v8.9.5 E2E CHECKS PASSED (UsedFr delta = +0 frames)")


if __name__ == "__main__":
    main()
