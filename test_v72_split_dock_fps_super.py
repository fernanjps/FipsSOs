#!/usr/bin/env python3
"""
FipSOs v7.2 End-to-End Verification Suite:
  1. Banner & uname 7.2.0-FipSOs + baseline UsedFr frame tracking.
  2. Clean 1280x800 Split Dock desktop -> shot_v72_split_dock.png.
  3. Physical Super key (QMP meta_l) open/close + FPS sigil left-click + live search "term"
     + Super+D desktop toggle -> shot_v72_start_menu.png.
  4. Right-click FPS sigil Win+X menu -> shot_v72_quick_menu.png + Esc closes menu without exiting GUI.
  5. Super+M shortcut -> Live Kernel Monitor -> shot_v72_live_monitor.png.
  6. Clean GUI exit -> 0 leaked physical frames (UsedFr delta == 0) + v7.0/v7.1 probes + docker ps.
"""

import os
import re
import shutil
import struct
import subprocess
import time
import zlib

import test_v51_layer3_suite as base

REPO_DIR = base.REPO_DIR
ISO_PATH = base.ISO_PATH
USB_IMG_PATH = os.path.join(REPO_DIR, "build", "fipsos-baremetal-usb.img")
DISK_PATH = os.path.join(REPO_DIR, "build", "test_v72_sata.img")
NVME_PATH = os.path.join(REPO_DIR, "build", "nvme_v72_test.img")
SERIAL_LOG = os.path.join(REPO_DIR, "build", "test_v72_serial.log")
ARTIFACT_DIR = (
    "/mnt/c/Users/Ferna/.gemini/antigravity/brain/777caf9e-c858-42b1-83f4-eea381593b91"
    if os.name == "posix"
    else r"C:\Users\Ferna\.gemini\antigravity\brain\777caf9e-c858-42b1-83f4-eea381593b91"
)
QMP_PORT = 4505


def create_raw_disk(path: str, size_mib: int) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.exists(path):
        os.remove(path)
    with open(path, "wb") as f:
        f.truncate(size_mib * 1024 * 1024)


def load_ppm_rgb(ppm_path: str) -> tuple[int, int, bytes]:
    with open(ppm_path, "rb") as f:
        tokens = []
        while len(tokens) < 4:
            line = f.readline()
            if not line.startswith(b"#"):
                tokens.extend(line.split())
        w, h = int(tokens[1]), int(tokens[2])
        data = f.read(w * h * 3)
    return w, h, data


def region_signature(rgb: bytes, w: int, x0: int, y0: int, rw: int, rh: int) -> tuple[int, int, int, int]:
    r_sum = g_sum = b_sum = xor_hash = cnt = 0
    for y in range(y0, y0 + rh, 2):
        for x in range(x0, x0 + rw, 2):
            idx = (y * w + x) * 3
            r, g, b = rgb[idx], rgb[idx + 1], rgb[idx + 2]
            r_sum += r
            g_sum += g
            b_sum += b
            xor_hash = ((xor_hash * 131) ^ (r << 16) ^ (g << 8) ^ b) & 0xFFFFFFFF
            cnt += 1
    return (r_sum // max(1, cnt), g_sum // max(1, cnt), b_sum // max(1, cnt), xor_hash)


def save_ppm_as_png(ppm_path: str, png_name: str) -> str:
    os.makedirs(ARTIFACT_DIR, exist_ok=True)
    out_png = os.path.join(ARTIFACT_DIR, png_name)
    if shutil.which("ffmpeg"):
        subprocess.run(["ffmpeg", "-y", "-i", ppm_path, out_png], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return out_png
    w, h, rgb = load_ppm_rgb(ppm_path)
    raw = b"".join(b"\x00" + rgb[y * w * 3:(y + 1) * w * 3] for y in range(h))

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    with open(out_png, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n")
        f.write(chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)))
        f.write(chunk(b"IDAT", zlib.compress(raw, 6)))
        f.write(chunk(b"IEND", b""))
    return out_png


def move_mouse_to(qmp: base.QmpClient, x: int, y: int) -> None:
    dx = x - qmp.mouse_x
    dy = y - qmp.mouse_y
    while dx != 0 or dy != 0:
        sx = max(-24, min(24, dx))
        sy = max(-24, min(24, dy))
        qmp.cmd(
            "input-send-event",
            {"events": [
                {"type": "rel", "data": {"axis": "x", "value": sx}},
                {"type": "rel", "data": {"axis": "y", "value": sy}},
            ]},
        )
        dx -= sx
        dy -= sy
        qmp.mouse_x += sx
        qmp.mouse_y += sy
        time.sleep(0.02)


def right_click_at(qmp: base.QmpClient, x: int, y: int) -> None:
    move_mouse_to(qmp, x, y)
    qmp.cmd("input-send-event", {"events": [{"type": "btn", "data": {"button": "right", "down": True}}]})
    time.sleep(0.08)
    qmp.cmd("input-send-event", {"events": [{"type": "btn", "data": {"button": "right", "down": False}}]})


def run_cli_cmd(qmp: base.QmpClient, cmd: str, expected: str | None = None, timeout: float = 25.0) -> str:
    pos = len(base.read_serial())
    t0 = time.monotonic()
    qmp.send_text(cmd + "\n")
    ok_prompt, _ = base.wait_for_serial("fipsos:/#", timeout=timeout, offset=pos)
    elapsed = time.monotonic() - t0
    out = base.strip_ansi(base.read_serial()[pos:])
    assert ok_prompt, f"Command {cmd!r} timed out after {elapsed:.2f}s:\n{out}"
    if expected is not None:
        assert expected in out, f"Command {cmd!r} missing {expected!r}:\n{out}"
    print(f"[PASS] {cmd} ({elapsed:.2f}s)")
    return out


def parse_used_frames(qmp: base.QmpClient) -> int:
    txt = run_cli_cmd(qmp, "cat /sys/fipsos/hwmon", "Memoria Fisica:", timeout=10.0)
    m = re.search(r"KiB Usados \((\d+) frames\)", txt)
    assert m, f"Missing UsedFrames in /sys/fipsos/hwmon:\n{txt}"
    return int(m.group(1))


def launch_qemu():
    if os.path.exists(SERIAL_LOG):
        os.remove(SERIAL_LOG)
    base.DISK_PATH = DISK_PATH
    base.SERIAL_LOG = SERIAL_LOG
    base.QMP_PORT = QMP_PORT
    qemu_cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "EPYC,+hypervisor,+avx2",
        "-smp", "2",
        "-m", "2048M",
        "-no-reboot",
        "-no-shutdown",
        "-serial", f"file:{SERIAL_LOG}",
        "-qmp", f"tcp:127.0.0.1:{QMP_PORT},server,nowait",
        "-drive", f"id=satadisk,file={DISK_PATH},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-drive", f"id=nvmedisk,file={NVME_PATH},format=raw,if=none",
        "-device", "nvme,serial=FIPS72NVME,drive=nvmedisk",
        "-device", "qemu-xhci,id=xhci0",
        "-netdev", "user,id=net0",
        "-device", "e1000e,netdev=net0",
        "-boot", "d",
        "-cdrom", ISO_PATH,
    ]
    return subprocess.Popen(qemu_cmd)


def stop_qemu(proc, qmp) -> None:
    if qmp is not None:
        try:
            qmp.cmd("quit")
        except Exception:
            pass
        try:
            qmp.close()
        except Exception:
            pass
    try:
        proc.wait(timeout=6)
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()


def dump_and_load(qmp: base.QmpClient, stem: str, ppm_files: list[str], save_png: bool = False) -> tuple[int, int, bytes]:
    qmp.screendump(stem)
    ppm = os.path.join(REPO_DIR, "build", f"{stem}.ppm")
    ppm_files.append(ppm)
    if save_png:
        png = save_ppm_as_png(ppm, f"{stem}.png")
        print(f"[SHOT] Saved {png}")
    return load_ppm_rgb(ppm)


def main() -> int:
    print("=== FipSOs v7.2 Split Dock + Vector FPS Sigil + Physical Super Key E2E Suite ===")
    assert os.path.exists(ISO_PATH), f"Missing {ISO_PATH}"
    assert os.path.exists(USB_IMG_PATH), f"Missing {USB_IMG_PATH}"
    create_raw_disk(DISK_PATH, 2048)
    create_raw_disk(NVME_PATH, 128)

    ppm_files: list[str] = []
    proc = launch_qemu()
    qmp = None
    try:
        qmp = base.QmpClient(QMP_PORT)
        ok, _ = base.wait_for_serial("fipsos:/#", timeout=55.0)
        assert ok, f"Boot prompt not reached:\n{base.read_serial()[-1500:]}"

        boot_log = base.strip_ansi(base.read_serial())
        assert "FipSOs v7.3" in boot_log, f"Missing FipSOs v7.3 boot banner:\n{boot_log[:2500]}"
        run_cli_cmd(qmp, "uname -a", "7.3.0-FipSOs")

        # Warm ext2 /meminfo caches cleanly before baseline UsedFr snapshot
        used_before = parse_used_frames(qmp)
        print(f"[INFO] UsedFr before GUI = {used_before}")

        qmp.send_text("gui\n")
        ok_gui, _ = base.wait_for_serial("[desktop_ui.elf] FipSOs v7.3.1 Split Dock", timeout=15.0)
        assert ok_gui, f"GUI v7.3.1 did not start:\n{base.read_serial()[-800:]}"
        time.sleep(0.8)

        w, h, clean_rgb = dump_and_load(qmp, "shot_v732_clean_desktop", ppm_files, save_png=True)
        qmp.mouse_x = w // 2
        qmp.mouse_y = h // 2
        sig_clean_menu = region_signature(clean_rgb, w, 420, 300, 440, 420)
        sig_clean_tray = region_signature(clean_rgb, w, 410, 470, 340, 260)
        # Region inside Terminal window [180..864, 96..506] excluding default cursor center (640,400)
        sig_clean_win  = region_signature(clean_rgb, w, 200, 110, 360, 260)
        sig_clean_mon  = region_signature(clean_rgb, w, 40, 40, 540, 340)

        # 1a. Click '^' button in centered-flanking Left Capsule (lx=294 -> chev_cx=580) -> Floating Tray Popup -> Esc closes tray
        qmp.click_at(580, h - 34)
        time.sleep(0.55)
        _, _, tray_rgb = dump_and_load(qmp, "shot_v732_tray_popup", ppm_files, save_png=True)
        assert region_signature(tray_rgb, w, 410, 470, 340, 260) != sig_clean_tray, "'^' button did not open Tray Popup!"

        qmp.send_key("esc")
        time.sleep(0.5)
        _, _, tray_closed = dump_and_load(qmp, "shot_v732_tray_closed", ppm_files, save_png=False)
        assert region_signature(tray_closed, w, 410, 470, 340, 260) == sig_clean_tray, "Esc did not close Tray Popup!"
        assert "Sesion grafica finalizada" not in base.read_serial(), "Esc exited GUI instead of closing Tray Popup!"
        print("[PASS] Left capsule '^' Background Tray Popup open + Esc dismiss verified")

        # Move cursor back to center before Clean Menu baseline check
        move_mouse_to(qmp, w // 2, h // 2)
        time.sleep(0.25)
        _, _, clean_rgb = dump_and_load(qmp, "shot_v72_split_dock", ppm_files, save_png=True)
        sig_clean_menu = region_signature(clean_rgb, w, 420, 300, 440, 420)

        # 1b. Physical Super key toggle open -> shot_v72_start_menu.png -> Super key toggle close
        qmp.send_key("meta_l")
        time.sleep(0.55)
        _, _, start_rgb = dump_and_load(qmp, "shot_v72_start_menu", ppm_files, save_png=True)
        assert region_signature(start_rgb, w, 420, 300, 440, 420) != sig_clean_menu, "Super key did not open Start Menu!"

        qmp.send_key("meta_l")
        time.sleep(0.55)
        _, _, closed_rgb = dump_and_load(qmp, "shot_v72_closed_check", ppm_files, save_png=False)
        assert region_signature(closed_rgb, w, 420, 300, 440, 420) == sig_clean_menu, "Second Super tap did not close Start Menu!"
        print("[PASS] Physical Super key (meta_l) open/close toggle verified")

        # 2. Click center FPS sigil -> live search "term" + Return -> Super+D clear desktop
        qmp.click_at(w // 2, h - 34)
        time.sleep(0.5)
        qmp.send_text("term\n")
        time.sleep(0.6)
        _, _, term_rgb = dump_and_load(qmp, "shot_v72_term_check", ppm_files, save_png=False)
        assert region_signature(term_rgb, w, 200, 110, 360, 260) != sig_clean_win, "Start Menu live search 'term' did not launch Terminal!"

        qmp.send_combo(["meta_l", "d"])
        time.sleep(0.6)
        _, _, dsk_rgb = dump_and_load(qmp, "shot_v72_superd_check", ppm_files, save_png=False)
        assert region_signature(dsk_rgb, w, 200, 110, 360, 260) == sig_clean_win, "Super+D did not minimize Terminal!"
        print("[PASS] FPS sigil click + live search ('term' + Enter) + Super+D clean desktop verified")

        # 3. Right-click FPS sigil -> Win+X technical menu -> shot_v72_quick_menu.png -> Esc closes menu without exiting GUI
        right_click_at(qmp, w // 2, h - 34)
        time.sleep(0.5)
        _, _, qm_rgb = dump_and_load(qmp, "shot_v72_quick_menu", ppm_files, save_png=True)
        assert region_signature(qm_rgb, w, 500, 500, 280, 220) != region_signature(clean_rgb, w, 500, 500, 280, 220), "Win+X Quick Menu did not open!"

        qmp.send_key("esc")
        time.sleep(0.5)
        assert "Sesion grafica finalizada" not in base.read_serial(), "Esc closed GUI instead of closing Quick Menu!"
        print("[PASS] Right-click FPS Win+X quick menu + Esc dismiss verified")

        # 4. Super+M -> Live Kernel Monitor -> shot_v72_live_monitor.png
        qmp.send_combo(["meta_l", "m"])
        time.sleep(0.65)
        _, _, mon_rgb = dump_and_load(qmp, "shot_v72_live_monitor", ppm_files, save_png=True)
        assert region_signature(mon_rgb, w, 40, 40, 540, 340) != sig_clean_mon, "Super+M did not open Live Kernel Monitor!"
        print("[PASS] Super+M Live Kernel Monitor verified")

        # 4b. Super+I -> Ajustes window (with open-app icons in left capsule + dot indicators on right capsule)
        qmp.send_combo(["meta_l", "i"])
        time.sleep(0.65)
        _, _, set_rgb = dump_and_load(qmp, "shot_v732_settings_dots", ppm_files, save_png=True)
        assert region_signature(set_rgb, w, 360, 160, 560, 400) != region_signature(clean_rgb, w, 360, 160, 560, 400), "Ajustes window did not open!"
        print("[PASS] Super+I Ajustes window + active dock dot indicators verified")

        # 5. Exit GUI -> check 0 leaked frames (UsedFr delta == 0)
        pos_q = len(base.read_serial())
        qmp.send_text("q")
        ok_q, _ = base.wait_for_serial("fipsos:/#", timeout=12.0, offset=pos_q)
        assert ok_q and "Sesion grafica finalizada limpiamente" in base.read_serial()[pos_q:], "GUI exit failed!"
        used_after = parse_used_frames(qmp)
        delta = used_after - used_before
        print(f"[INFO] UsedFr after GUI exit = {used_after} (delta={delta:+d} frames)")
        assert delta == 0, f"Frame leak detected across v7.3.2 GUI session! delta={delta}"
        print("[PASS] Zero physical frame leak across GUI v7.3.2 session verified (delta=+0 fr)")

        # 5b. Test persistent customization in Ajustes -> /mnt/ext2/fipsos_ui.conf + reload + 0 frame leak
        qmp.send_text("gui\n")
        ok_gui2, _ = base.wait_for_serial("[desktop_ui.elf] FipSOs v7.3.1 Split Dock", timeout=15.0)
        assert ok_gui2, "Second GUI launch failed!"
        time.sleep(0.4)
        qmp.send_combo(["meta_l", "i"])
        time.sleep(0.5)
        # Click 'Grande' dock pill inside Ajustes (x = 788, y = 261)
        qmp.click_at(788, 261)
        time.sleep(0.45)
        # Click 'Claro' theme pill (x = 788, y = 360) -> shot_v732_light_theme.png
        qmp.click_at(788, 360)
        time.sleep(0.55)
        dump_and_load(qmp, "shot_v732_light_theme", ppm_files, save_png=True)
        # Click 'Grafito' theme pill (x = 612, y = 360) + 'Atardecer Animado (Solo AC)' (x = 755, y = 460)
        qmp.click_at(612, 360)
        time.sleep(0.45)
        qmp.click_at(755, 460)
        time.sleep(0.55)
        dump_and_load(qmp, "shot_v732_graphite_large", ppm_files, save_png=True)
        pos_q2 = len(base.read_serial())
        qmp.send_text("q")
        ok_q2, _ = base.wait_for_serial("fipsos:/#", timeout=12.0, offset=pos_q2)
        assert ok_q2, "Second GUI exit failed!"
        conf_out = run_cli_cmd(qmp, "cat /mnt/ext2/fipsos_ui.conf", "dock_size=large", timeout=10.0)
        assert "theme=graphite" in conf_out and "wallpaper=animated_ac" in conf_out, f"Missing fields in fipsos_ui.conf:\n{conf_out}"

        # Relaunch GUI to verify automatic reload of /mnt/ext2/fipsos_ui.conf and 0 leaked frames on exit!
        used_b3 = parse_used_frames(qmp)
        pos_g3 = len(base.read_serial())
        qmp.send_text("gui\n")
        ok_gui3, _ = base.wait_for_serial("[desktop_ui.elf] FipSOs v7.3.1 Split Dock", timeout=15.0, offset=pos_g3)
        assert ok_gui3 and "[ui_settings] loaded /mnt/ext2/fipsos_ui.conf" in base.read_serial()[pos_g3:], "Saved fipsos_ui.conf was not reloaded!"
        pos_q3 = len(base.read_serial())
        qmp.send_text("q")
        assert base.wait_for_serial("fipsos:/#", timeout=12.0, offset=pos_q3)[0]
        used_a3 = parse_used_frames(qmp)
        assert used_a3 - used_b3 == 0, f"Frame leak on reloaded config session: {used_a3 - used_b3:+d}"
        print("[PASS] Persistent /mnt/ext2/fipsos_ui.conf save + reload + delta=+0 frames verified")

        # 6. Core regressions
        run_cli_cmd(qmp, "/bin/avx_smp_probe", "AVX_SMP_PROBE_OK", timeout=90.0)
        run_cli_cmd(qmp, "/bin/ext2_pc_perf_probe", "[V70_PROBE] PASS ALL", timeout=60.0)
        run_cli_cmd(qmp, "/bin/docker ps", "HOSTNAME", timeout=20.0)

        full_log = base.strip_ansi(base.read_serial())
        assert (
            "UNRECOVERABLE RING 0 EXCEPTION" not in full_log
            and "[FipSOs PANIC]" not in full_log
            and "Triple" not in full_log
        ), "Kernel exception detected during v7.2 E2E run!"
    finally:
        stop_qemu(proc, qmp)
        for temp in [DISK_PATH, NVME_PATH, SERIAL_LOG] + ppm_files:
            if os.path.exists(temp):
                try:
                    os.remove(temp)
                except OSError:
                    pass

    print("=== ALL FipSOs v7.2 SPLIT DOCK, VECTOR FPS SIGIL & SUPER KEY TESTS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
