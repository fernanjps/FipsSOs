#!/usr/bin/env python3
"""
FipSOs v10.17.0 End-to-End Wayland Compositor & Container `--wayland` Verification Suite:
  1. Stages an Alpine v3.24 ext2 NVMe image with `wayland-libs-client`, a tiny real
     `libwayland-client.so.0` dynamic musl test client (`wl_display_connect(NULL)` +
     `wl_display_roundtrip`), and `/bin/v101_wayland_client_probe.elf`.
  2. Boots QEMU SMP (`PROFILE=release`), verifies `uname -r >= (10, 9, 0)`,
     and records baseline `UsedFr` and `QuarantinedFr == 0`.
  3. Launches `gui` compositor (`desktop_ui.elf`), verifies `/run/user/0/wayland-0` active.
  4. Runs `/bin/v101_wayland_client_probe.elf` in interactive mode:
     - Verifies globals, `wl_shm` formats, XKB keymap via `SCM_RIGHTS`, `wl_shm_pool::resize`,
       `xdg_toplevel`, `wl_callback::done`, `wl_buffer::release`.
     - Captures `shot_v101_wayland_phase1.png` and verifies vivid rendered pixels + Split Dock.
     - Sends real mouse click (`BTN_LEFT=0x110`) and key `'a'` (`evdev=30`), verifies
       `INPUT_VERIFIED`, captures `shot_v101_wayland_phase2.png` (gold/emerald updated frame),
       opens overlapping popups, clicks the submenu outside the window, checks Escape and repaint,
       then clicks the window close button and checks `GOT_CLOSE` and `CLEAN_EXIT`.
  5. Verifies `--bad-wire` defensive rejection (`wl_display::error` + clean disconnect) and
     `--hold-kill` abrupt `SIGKILL` (`Super+K`) cleanup without crashing compositor.
  6. Tests Alpine container isolation & `--wayland` bridge:
     - Without `--wayland`: `/run/user/0/wayland-0` is NOT visible/connectable.
     - With `docker run --wayland`: verifies `XDG_RUNTIME_DIR=/run/user/0`, `WAYLAND_DISPLAY=wayland-0`,
       `stat` returns `S_IFSOCK`, host `/dev/shm` canary is NOT visible (strict isolation),
       `unlink("/run/user/0/wayland-0")` is denied (`-EACCES`), creates a real Wayland window
       via `/bin/v101_wayland_client_probe.elf --smoke`, AND runs a real dynamic `libwayland-client.so.0`
       client through three cycles of object creation, requests and destruction.
  7. Exits `gui` (`Super+Q`), verifies `/run/user/0/wayland-0` unlinked, `UsedFr delta == +0`,
     and `QuarantinedFr == 0`.
"""

from __future__ import annotations

import os
import re
import shutil
import struct
import subprocess
import tempfile
import time
import uuid
import zlib

import test_v51_layer3_suite as base
import test_v72_split_dock_fps_super as v72
import test_v73_alpine_musl_container as v73
import test_v88_git_posix_compat as v88

REPO_DIR = base.REPO_DIR
BUILD_DIR = os.path.join(REPO_DIR, "build")
LOG_PREFIX = os.environ.get("FIPSOS_V101_LOG_PREFIX", "v101")
MIN_VERSION = (10, 9, 0)

SATA_IMG = os.path.join(BUILD_DIR, "test_v101_sata.img")
NVME_IMG = os.path.join(BUILD_DIR, "test_v101_nvme.img")
ALPINE_TAR = v88.ALPINE_TAR
SERIAL_LOG = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_serial.log")
QMP_PORT = 4622

def parse_version_tuple(text: str) -> tuple[int, int, int]:
    m = re.search(r"\b(\d+)\.(\d+)(?:\.(\d+))?-FipSOs\b", text)
    assert m is not None, f"Could not parse FipSOs version from:\n{text}"
    return tuple(int(g or "0") for g in m.groups())


def assert_quarantine_zero(qmp: base.QmpClient, tag: str) -> None:
    out = v73.run_cli_cmd(qmp, "cat /proc/meminfo", "QuarantinedFr:", timeout=15.0)
    m = re.search(r"QuarantinedFr:\s+(\d+)", out)
    assert m is not None and int(m.group(1)) == 0, f"{tag}: QuarantinedFr != 0:\n{out}"
    timeouts = re.search(r"TlbTimeouts:\s+(\d+)", out)
    assert timeouts and int(timeouts[1]) == 0, f"{tag}: TLB timeout:\n{out}"


def left_click_at(qmp: base.QmpClient, x: int, y: int) -> None:
    v72.move_mouse_to(qmp, x, y)
    qmp.cmd("input-send-event", {"events": [{"type": "btn", "data": {"button": "left", "down": True}}]})
    time.sleep(0.09)
    qmp.cmd("input-send-event", {"events": [{"type": "btn", "data": {"button": "left", "down": False}}]})
    time.sleep(0.18)


def open_nested_menus(qmp: base.QmpClient) -> int:
    start = len(base.read_serial())
    for down in (True, False):
        qmp.cmd("input-send-event", {"events": [
            {"type": "btn", "data": {"button": "right", "down": down}}]})
        time.sleep(0.18)
    assert base.wait_for_serial("[v108_wl] POPUPS_MAPPED", timeout=12, offset=start)[0]
    return start


def dump_rgb(qmp: base.QmpClient, name: str, ppm_files: list[str], save_png: bool = False) -> tuple[int, int, bytes]:
    ppm = os.path.join(BUILD_DIR, f"{name}.ppm")
    ppm_files.append(ppm)
    qmp.cmd("screendump", {"filename": ppm})
    time.sleep(0.25)
    if save_png:
        out_png = v73.save_ppm_as_png(ppm, f"{name}.png")
        print(f"[PASS] Screenshot captured: {out_png}")
    return v72.load_ppm_rgb(ppm)


def sample_region_colors(rgb: bytes, fb_w: int, rx: int, ry: int, rw: int, rh: int) -> set[tuple[int, int, int]]:
    colors: set[tuple[int, int, int]] = set()
    for y in range(ry, ry + rh, 6):
        row = y * fb_w * 3
        for x in range(rx, rx + rw, 6):
            off = row + x * 3
            colors.add((rgb[off], rgb[off + 1], rgb[off + 2]))
    return colors


def build_alpine_wayland_nvme(nvme_path: str) -> None:
    """Stage the native probe and the dynamic Alpine libwayland client on ext2."""
    v73.inspect_and_unpack_alpine(ALPINE_TAR)
    apk_files: list[str] = []
    pkgs = v88.resolve_apk_closure(["wayland-libs-client"])
    for name, ver in pkgs:
        fname = f"{name}-{ver}.apk"
        apk_files.append(
            v88.fetch_cached(f"{v88.ALPINE_MAIN_URL}/{fname}", os.path.join(v88.CACHE_DIR, fname))
        )
    print(f"[PASS] Resolved & cached {len(apk_files)} Alpine packages for wayland-libs-client")

    os.makedirs(os.path.dirname(nvme_path), exist_ok=True)
    with tempfile.TemporaryDirectory() as tmpdir:
        stage_dir = os.path.join(tmpdir, "ext2_root")
        rootfs = os.path.join(stage_dir, "containers", "alpine_v101-rootfs")
        os.makedirs(rootfs, exist_ok=True)
        import tarfile
        with tarfile.open(ALPINE_TAR, "r:") as tf:
            tf.extractall(rootfs, filter="tar")
        for apk in apk_files:
            v88.extract_apk_into(apk, rootfs)
        for sub in ("tmp", "dev", "etc", "run"):
            os.makedirs(os.path.join(rootfs, sub), exist_ok=True)

        probe_bin = os.path.join(BUILD_DIR, "v101_wayland_client_probe.elf")
        assert os.path.exists(probe_bin), f"Missing {probe_bin}"
        shutil.copy2(probe_bin, os.path.join(rootfs, "bin", "v101_wayland_client_probe.elf"))
        os.chmod(os.path.join(rootfs, "bin", "v101_wayland_client_probe.elf"), 0o755)

        os.symlink("/run/user/0/host_canary", os.path.join(rootfs, "tmp", "host_link"))
        iso_sh = os.path.join(rootfs, "bin", "ctr_iso_test.sh")
        with open(iso_sh, "w", encoding="utf-8") as fh:
            fh.write(
                "#!/bin/sh\n"
                "set -e\n"
                "test ! -e /run/user/0/wayland-0\n"
                "test ! -e /dev/shm/host_canary\n"
                "echo CTR_ISOLATED_OK\n"
            )
        os.chmod(iso_sh, 0o755)

        libwl_so = os.path.join(rootfs, "usr", "lib", "libwayland-client.so.0")
        musl_so = os.path.join(rootfs, "lib", "ld-musl-x86_64.so.1")
        src_c = os.path.join(REPO_DIR, "tests", "host", "test_v101_libwayland.c")
        out_elf = os.path.join(rootfs, "bin", "libwl_check")
        rc = subprocess.run(
            [
                "gcc", "-std=c11", "-O2", "-fPIC", "-pie", "-nostdlib",
                "-fno-stack-protector", "-mno-red-zone",
                "-Wl,--dynamic-linker=/lib/ld-musl-x86_64.so.1",
                "-Wl,-rpath,/usr/lib:/lib",
                "-Wall", "-Wextra", "-Werror", "-Wl,-e,_start",
                "-Wl,-rpath-link," + os.path.dirname(libwl_so),
                src_c, libwl_so, musl_so, "-o", out_elf,
            ],
            capture_output=True,
            text=True,
        )
        assert rc.returncode == 0, rc.stderr
        os.chmod(out_elf, 0o755)
        print("[PASS] Built real dynamic musl client linked against Alpine libwayland-client.so.0")

        wl_sh = os.path.join(rootfs, "bin", "ctr_wl_test.sh")
        with open(wl_sh, "w", encoding="utf-8") as fh:
            fh.write(
                "#!/bin/sh\n"
                "set -e\n"
                "test \"$XDG_RUNTIME_DIR\" = \"/run/user/0\"\n"
                "test \"$WAYLAND_DISPLAY\" = \"wayland-0\"\n"
                "test -S /run/user/0/wayland-0\n"
                "ls /run/user/0 | grep -qx wayland-0\n"
                "test ! -e /dev/shm/host_canary\n"
                "if rm -f /run/user/0/wayland-0 2>/dev/null; then exit 9; fi\n"
                "test -S /run/user/0/wayland-0\n"
                "/bin/v101_wayland_client_probe.elf --smoke\n"
                "/bin/libwl_check\n"
                "echo CTR_WAYLAND_ALL_OK\n"
            )
        os.chmod(wl_sh, 0o755)

        ext2_part = os.path.join(tmpdir, "p2.ext2")
        subprocess.run(
            [
                "/usr/sbin/mke2fs", "-q", "-F", "-t", "ext2", "-b", "4096", "-I", "128",
                "-N", "8192", "-O", "^has_journal,^ext_attr,^dir_index,^resize_inode,^64bit",
                "-d", stage_dir, ext2_part, "48M",
            ],
            check=True,
        )

        p1_start = 2048
        p1_end = p1_start + 8 * 2048 - 1
        p2_start = p1_end + 1
        ext2_bytes = os.path.getsize(ext2_part)
        p2_sectors = (ext2_bytes + 511) // 512
        total_sectors = p2_start + p2_sectors + 64

        with open(nvme_path, "wb") as disk:
            disk.truncate(total_sectors * 512)
            disk.seek(446)
            disk.write(
                b"\x00\x00\x02\x00\xEE\xFF\xFF\xFF\x01\x00\x00\x00"
                + (total_sectors - 1).to_bytes(4, "little")
            )
            disk.seek(510)
            disk.write(b"\x55\xAA")
            entries = bytearray(128 * 128)
            esp_guid = uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7").bytes_le
            linux_guid = uuid.UUID("0FC63DAF-8483-4772-8E79-3D69D8477DE4").bytes_le
            struct.pack_into(
                "<16s16sQQQ72s", entries, 0, esp_guid, uuid.uuid4().bytes_le,
                p1_start, p1_end, 0, "FAT32".encode("utf-16le"),
            )
            struct.pack_into(
                "<16s16sQQQ72s", entries, 128, linux_guid, uuid.uuid4().bytes_le,
                p2_start, p2_start + p2_sectors - 1, 0, "EXT2".encode("utf-16le"),
            )
            entries_crc = zlib.crc32(entries) & 0xFFFFFFFF
            hdr = bytearray(92)
            struct.pack_into(
                "<8sIIIIQQQQ16sQIII", hdr, 0,
                b"EFI PART", 0x00010000, 92, 0, 0,
                1, total_sectors - 1, 34, total_sectors - 34,
                uuid.uuid4().bytes_le, 2, 128, 128, entries_crc,
            )
            struct.pack_into("<I", hdr, 16, zlib.crc32(hdr) & 0xFFFFFFFF)
            disk.seek(512)
            disk.write(hdr)
            disk.seek(1024)
            disk.write(entries)
            disk.seek(p2_start * 512)
            with open(ext2_part, "rb") as ef:
                shutil.copyfileobj(ef, disk)

    print(f"[PASS] Staged Alpine Wayland NVMe ext2 volume at {nvme_path}")


def run_term_cmd(qmp: base.QmpClient, cmd: str, needle: str, timeout: float = 25.0) -> str:
    off = len(base.read_serial())
    v73.send_text_ext(qmp, cmd + "\n")
    ok, _ = base.wait_for_serial(needle, timeout=timeout, offset=off)
    out = base.strip_ansi(base.read_serial()[off:])
    assert ok, f"Timeout waiting for {needle!r} after `{cmd}`.\nTail:\n{out[-2000:]}"
    return out


def main() -> int:
    print("=== FipSOs v10.17.0 Wayland Compositor & Container --wayland E2E Suite ===")
    assert os.path.exists(base.ISO_PATH), f"Missing {base.ISO_PATH}"
    v72.ARTIFACT_DIR = BUILD_DIR
    v73.ARTIFACT_DIR = BUILD_DIR
    v73.DISK_PATH = SATA_IMG
    v73.NVME_PATH = NVME_IMG
    v73.SERIAL_LOG = SERIAL_LOG
    v73.QMP_PORT = QMP_PORT
    base.SERIAL_LOG = SERIAL_LOG

    v73.create_raw_disk(SATA_IMG, 2048)
    build_alpine_wayland_nvme(NVME_IMG)

    ppm_files: list[str] = []
    proc = v73.launch_qemu("EPYC,+hypervisor,+avx2", smp=4, headless=True)
    qmp = None
    try:
        qmp = base.QmpClient(QMP_PORT)
        ok, _ = base.wait_for_serial("fipsos:/#", timeout=55.0)
        assert ok, f"Boot prompt not reached:\n{base.read_serial()[-1500:]}"

        uname_out = v73.run_cli_cmd(qmp, "uname -a", "-FipSOs")
        ver = parse_version_tuple(uname_out)
        assert ver >= MIN_VERSION, f"Expected >= {MIN_VERSION}, got {ver}:\n{uname_out}"
        print(f"[PASS] uname release verified: {ver}")

        v73.run_cli_cmd(qmp, "/bin/v101_wayland_client_probe.elf --no-gui", "WAYLAND_CAP_DENIED_OK")
        print("[PASS] CAP_GUI denied for Wayland metadata")
        # The interactive shell does not implement sh -c. Read back the
        # files separately so a matching command echo cannot pass the test.
        canaries = {"/run/user/0/host_canary": "PRIVATE", "/dev/shm/host_canary": "HOST_SHM_SECRET"}
        for path, secret in canaries.items():
            v73.run_cli_cmd(qmp, f"echo {secret} > {path}", "salida redirigida")
            assert secret in v73.run_cli_cmd(qmp, f"cat {path}").splitlines()

        # Warmup GUI + Alpine ext2 BlockCache once before steady-state UsedFr delta == +0 audits
        off_warm = len(base.read_serial())
        v73.send_text_ext(qmp, "gui\n")
        assert base.wait_for_serial("Servidor Wayland nativo", timeout=15.0, offset=off_warm)[0]
        time.sleep(0.4)
        # This disposable Alpine root contains libwayland but no Gecko.
        qmp.send_combo(["meta_l", "f"])
        assert base.wait_for_serial("[fips_firefox] Firefox oficial de Alpine no esta instalado",
                                    timeout=12, offset=off_warm)[0]
        print("[PASS] Super+F invoked the official launcher on the minimal fixture")
        qmp.send_combo(["meta_l", "t"])
        time.sleep(0.5)
        run_term_cmd(
            qmp,
            "docker run --wayland --name wl_warm /mnt/ext2/containers/alpine_v101-rootfs /bin/ctr_wl_test.sh > /dev/tty0",
            "CTR_WAYLAND_ALL_OK",
            timeout=45.0,
        )
        run_term_cmd(qmp, "docker rm wl_warm > /dev/tty0", "eliminado", timeout=15.0)
        off_wexit = len(base.read_serial())
        qmp.send_combo(["meta_l", "q"])
        assert base.wait_for_serial("fipsos:/#", timeout=15.0, offset=off_wexit)[0]
        time.sleep(0.4)

        used_before = v73.parse_used_frames(qmp)
        assert_quarantine_zero(qmp, "baseline")
        print(f"[INFO] Steady-state baseline UsedFr = {used_before}")

        # 1. Start desktop_ui.elf compositor with Wayland server
        off_gui = len(base.read_serial())
        v73.send_text_ext(qmp, "gui\n")
        assert base.wait_for_serial("Split Dock Window Server Compositor", timeout=15.0, offset=off_gui)[0]
        assert base.wait_for_serial(
            "[wayland] Servidor Wayland nativo (wl_shm + xdg_wm_base + wl_seat + wl_output) activo en /run/user/0/wayland-0",
            timeout=10.0,
            offset=off_gui,
        )[0], base.read_serial()[off_gui:]
        time.sleep(0.5)

        w, h, _ = dump_rgb(qmp, "shot_v101_desktop_clean", ppm_files, save_png=False)
        qmp.mouse_x = w // 2
        qmp.mouse_y = h // 2
        print(f"[PASS] Wayland compositor active on {w}x{h}")

        # Open integrated PTY terminal to drive Wayland clients against the live compositor
        qmp.send_combo(["meta_l", "t"])
        time.sleep(0.6)

        # 2. Interactive real Wayland client probe (host): render, input, redraw, close
        off_wl1 = len(base.read_serial())
        v73.send_text_ext(qmp, "/bin/v101_wayland_client_probe.elf & > /dev/tty0\n")
        assert base.wait_for_serial("[wayland] Ventana Wayland wid=8", timeout=15.0, offset=off_wl1)[0], (
            f"Wayland window did not map:\n{base.read_serial()[off_wl1:]}"
        )
        assert base.wait_for_serial("[v101_wl] READY_FOR_INPUT", timeout=15.0, offset=off_wl1)[0], (
            f"Probe did not reach READY_FOR_INPUT:\n{base.read_serial()[off_wl1:]}"
        )
        time.sleep(0.35)

        _, _, rgb_p1 = dump_rgb(qmp, "shot_v101_wayland_phase1", ppm_files, save_png=True)
        # Window wid=8 (idx=0) sits at wx=196, wy=88, client at (197, 122, 320, 200)
        cols_p1 = sample_region_colors(rgb_p1, w, 197, 122, 320, 200)
        has_cyan = any(r < 30 and g > 200 and b > 220 for r, g, b in cols_p1)
        has_magenta = any(r > 220 and g < 30 and b > 140 for r, g, b in cols_p1)
        assert has_cyan and has_magenta, f"Phase 1 Wayland surface pixels missing! colors={list(cols_p1)[:12]}"
        print("[PASS] Wayland surface Phase 1 rendered (cyan + magenta verified in screendump)")

        # Send left click inside client area + key 'a' (evdev 30)
        off_inp = len(base.read_serial())
        left_click_at(qmp, 357, 222)
        time.sleep(0.2)
        v73.send_text_ext(qmp, "a")
        assert base.wait_for_serial("[v101_wl] INPUT_VERIFIED btn=0x110 key=30", timeout=12.0, offset=off_inp)[0], (
            f"Wayland pointer/keyboard input failed:\n{base.read_serial()[off_inp:]}"
        )
        time.sleep(0.35)
        _, _, rgb_p2 = dump_rgb(qmp, "shot_v101_wayland_phase2", ppm_files, save_png=True)
        cols_p2 = sample_region_colors(rgb_p2, w, 197, 122, 320, 200)
        has_gold = any(r > 220 and g > 190 and b < 30 for r, g, b in cols_p2)
        has_emerald = any(r < 30 and g > 220 and b > 70 and b < 140 for r, g, b in cols_p2)
        assert has_gold and has_emerald, f"Phase 2 updated frame pixels missing! colors={list(cols_p2)[:12]}"
        print("[PASS] Wayland pointer + keyboard input verified & Phase 2 frame (gold + emerald) rendered")

        # A right click opens a menu at (457,222) and a submenu at (557,250).
        # Their overlap and most of the submenu are outside the toplevel.
        off_popup = open_nested_menus(qmp)
        _, _, menus = dump_rgb(qmp, "shot_v108_popups", ppm_files, save_png=True)

        def pixel(image, x, y):
            i = (y * w + x) * 3
            return image[i:i + 3]

        probes = [(490, 235), (534, 280), (578, 280), (624, 284)]
        assert [pixel(menus, *p) for p in probes] == [bytes.fromhex("e05a14")] * 2 + [
            bytes.fromhex("612cd6")] * 2
        left_click_at(qmp, 593, 279)
        assert base.wait_for_serial("[v108_wl] SUBMENU_CLICK", timeout=10, offset=off_popup)[0]
        qmp.send_key("esc")
        assert base.wait_for_serial("[v108_wl] POPUPS_CLOSED", timeout=10, offset=off_popup)[0]
        _, _, restored = dump_rgb(qmp, "shot_v108_restored", ppm_files)
        assert all(pixel(restored, *p) == pixel(rgb_p2, *p) for p in probes)
        print("[PASS] Nested popup Z order, submenu click outside the frame, Escape, reverse done and repaint")

        # Click window close button (x) at (wx + w - 18, wy + 16) = (196 + 322 - 18, 88 + 16) = (500, 104)
        off_cls = len(base.read_serial())
        left_click_at(qmp, 500, 104)
        assert base.wait_for_serial("[v101_wl] GOT_CLOSE", timeout=10.0, offset=off_cls)[0], (
            f"xdg_toplevel::close not received:\n{base.read_serial()[off_cls:]}"
        )
        assert base.wait_for_serial("[v101_wl] CLEAN_EXIT", timeout=10.0, offset=off_cls)[0]
        print("[PASS] xdg_toplevel::close on frame button (x) -> clean client exit verified")

        # Repeat the menu interaction with a keyboard focus change instead
        # of Escape. The probe requires both popup_done events in LIFO order.
        qmp.send_combo(["meta_l", "t"])
        time.sleep(0.35)
        off_keys = len(base.read_serial())
        run_term_cmd(qmp, "/bin/v101_wayland_client_probe.elf & > /dev/tty0", "[v101_wl] READY_FOR_INPUT")
        left_click_at(qmp, 357, 222)
        qmp.send_key("a")
        assert base.wait_for_serial("[v101_wl] INPUT_VERIFIED", timeout=10, offset=off_keys)[0]
        open_nested_menus(qmp)
        left_click_at(qmp, 593, 279)
        assert base.wait_for_serial("[v108_wl] SUBMENU_CLICK", timeout=10, offset=off_keys)[0]
        qmp.send_combo(["alt", "tab"])
        assert base.wait_for_serial("[v108_wl] POPUPS_CLOSED", timeout=10, offset=off_keys)[0]
        _, _, terminal = dump_rgb(qmp, "shot_v109_terminal", ppm_files)
        points = [(250, 175), (350, 215), (430, 262)]
        assert all(pixel(terminal, *p) != pixel(rgb_p2, *p) for p in points)
        qmp.send_combo(["meta_l", "t"])
        time.sleep(0.3)
        assert base.read_serial()[off_gui:].count("PTY active on") == 1
        qmp.send_combo(["alt", "shift", "tab"])
        time.sleep(0.4)
        _, _, raised = dump_rgb(qmp, "shot_v109_raised", ppm_files)
        assert all(pixel(raised, *p) == pixel(rgb_p2, *p) for p in points)
        qmp.send_combo(["alt", "f4"])
        assert base.wait_for_serial("[v101_wl] GOT_CLOSE", timeout=10, offset=off_keys)[0]
        assert base.wait_for_serial("[v101_wl] CLEAN_EXIT", timeout=10, offset=off_keys)[0]
        print("[PASS] Alt+Tab dismissed nested grabs, single PTY, Alt+Shift+Tab and Alt+F4 clean exit")

        # 3. Malformed wire framing (--bad-wire) must emit wl_display::error and keep compositor alive
        qmp.send_combo(["meta_l", "t"])
        time.sleep(0.35)
        run_term_cmd(
            qmp,
            "/bin/v101_wayland_client_probe.elf --bad-wire > /dev/tty0",
            "[v101_wl] BAD_WIRE_OK",
        )
        print("[PASS] Defensive wire rejection (--bad-wire -> wl_display::error + disconnect) verified")

        # 4. Abrupt SIGKILL (Super+K) on active Wayland client
        off_kill = len(base.read_serial())
        v73.send_text_ext(qmp, "/bin/v101_wayland_client_probe.elf --hold-kill & > /dev/tty0\n")
        assert base.wait_for_serial("[v101_wl] HOLD_KILL_READY", timeout=15.0, offset=off_kill)[0]
        time.sleep(0.25)
        qmp.send_combo(["meta_l", "k"])
        assert base.wait_for_serial("[wayland] SIGKILL enviado a cliente Wayland pid=", timeout=10.0, offset=off_kill)[0]
        assert base.wait_for_serial("desconectado (", timeout=10.0, offset=off_kill)[0]
        time.sleep(0.35)
        print("[PASS] Abrupt Wayland client SIGKILL (Super+K) -> clean unmap & teardown verified")

        # 5. Container isolation (WITHOUT --wayland: no host wayland-0, no host /dev/shm)
        qmp.send_combo(["meta_l", "t"])
        time.sleep(0.35)
        run_term_cmd(
            qmp,
            "docker run --name wl_no /mnt/ext2/containers/alpine_v101-rootfs /bin/ctr_iso_test.sh > /dev/tty0",
            "CTR_ISOLATED_OK",
            timeout=30.0,
        )
        run_term_cmd(qmp, "docker rm wl_no > /dev/tty0", "eliminado", timeout=15.0)
        print("[PASS] Container without --wayland stays isolated from host wayland-0 and /dev/shm")

        # 6. Container WITH --wayland: env, S_IFSOCK, /dev/shm isolation, unlink blocked, Wayland window + libwayland-client
        ctr_out = run_term_cmd(
            qmp,
            "docker run --wayland --name wl_yes /mnt/ext2/containers/alpine_v101-rootfs /bin/ctr_wl_test.sh > /dev/tty0",
            "CTR_WAYLAND_ALL_OK",
            timeout=45.0,
        )
        assert "[v101_wl] SMOKE_OK" in ctr_out, f"Container Wayland window probe failed:\n{ctr_out}"
        assert "ALPINE_LIBWAYLAND_OK" in ctr_out, f"Real Alpine libwayland-client failed:\n{ctr_out}"
        print("[PASS] Real Alpine libwayland-client.so.0 connect, registry, cursor, transform, "
              "subsurface, data source/device and roundtrips verified")
        run_term_cmd(qmp, "docker rm wl_yes > /dev/tty0", "eliminado", timeout=15.0)
        print("[PASS] Container --wayland bridge, S_IFSOCK, /dev/shm isolation, and unlink defense verified")

        # 7. Exit compositor (Super+Q), verify socket unlinked & UsedFr delta == +0
        off_exit = len(base.read_serial())
        qmp.send_combo(["meta_l", "q"])
        assert base.wait_for_serial("[wayland] Servidor Wayland detenido", timeout=15.0, offset=off_exit)[0]
        assert base.wait_for_serial("fipsos:/#", timeout=15.0, offset=off_exit)[0]
        time.sleep(0.3)
        ls_out = v73.run_cli_cmd(qmp, "ls /run/user/0", "fipsos:/#")
        assert "wayland-0" not in ls_out, f"Stale wayland-0 still in /run/user/0:\n{ls_out}"
        print("[PASS] /run/user/0/wayland-0 cleanly unlinked on compositor exit")

        time.sleep(0.4)
        used_after = v73.parse_used_frames(qmp)
        delta = used_after - used_before
        assert_quarantine_zero(qmp, "post-wayland")
        print(f"[INFO] UsedFr after Wayland GUI + container session = {used_after} (delta={delta:+d} frames)")
        assert delta == 0, f"Physical frame leak detected! delta={delta:+d} frames"
        print("[PASS] Strict zero physical frame leak (UsedFr delta = +0 frames, QuarantinedFr = 0, TlbTimeouts = 0)")
        for path, secret in canaries.items():
            assert secret in v73.run_cli_cmd(qmp, f"cat {path}").splitlines()
            v73.run_cli_cmd(qmp, f"rm {path}", "eliminado correctamente")

        # The default ISO is Live RO. Dedicated writable QA media are
        # explicitly selected through FIPSOS_ISO_PATH for other regressions.
        if "FIPSOS_ISO_PATH" not in os.environ:
            from test_v106_baremetal_readiness import no_internal_writes
            no_internal_writes(qmp, ("satadisk", "nvmedisk"))

        full_log = base.strip_ansi(base.read_serial())
        assert (
            "UNRECOVERABLE RING 0 EXCEPTION" not in full_log
            and "[FipSOs PANIC]" not in full_log
            and "Triple" not in full_log
        ), "Kernel panic/exception detected during v10.1 Wayland suite!"
    except Exception:
        try:
            print("[SERIAL_TAIL_ON_FAIL]\n" + base.strip_ansi(base.read_serial())[-3500:])
        except Exception:
            pass
        raise
    finally:
        v73.stop_qemu(proc, qmp)
        for temp in [SATA_IMG, NVME_IMG] + ppm_files:
            if os.path.exists(temp):
                try:
                    os.remove(temp)
                except OSError:
                    pass

    print("=== ALL FipSOs v10.17.0 WAYLAND COMPOSITOR & CONTAINER TESTS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
