#!/usr/bin/env python3
"""
FipSOs v7.6 End-to-End Verification Suite:
  1. Verifies the FipSOs v7.6.0+ banner and uname release, `/etc/fipsos/apps.conf`,
     and records baseline UsedFr.
  2. Launches `gui` compositor (`fipsos.wm.v1` proto v2), runs pure C11 client
     `/bin/fips_c_demo.elf --clip-set FIPSOS_V76_CLIP_MAGIC` (using `fipsos_wm.h`).
  3. Opens Start Menu, verifies dynamic discovery from `/etc/fipsos/apps.conf`
     (`Manifiesto cargado: 3+ apps externas`), and spawns decoupled `/bin/fips_editor.elf`
     with independent PID and CR3.
  4. Verifies dynamic multi-resize with VMO renegotiation (`FIPS_EV_CONFIGURE` via
     `Super+G` / `Super+H`, `ATTACH_BUFFER` + `CAP_VMO_INFO` + RO+NX + `ACK_RESIZE`).
  5. Verifies bidirectional multi-process IPC clipboard (`Ctrl+V` into `/bin/fips_editor.elf`,
     then `_ED` + `Ctrl+C` read back by independent pure C11 client `--clip-get`).
  6. Verifies pure C11 `--resize-stress` (3 sequential VMO renegotiations) and abrupt
     `SIGKILL` (`Super+K`) during active `--resize-loop`.
  7. Exits `gui` (`Super+Q`) and asserts strict physical memory accounting
     (`UsedFr delta == +0 frames`).
"""

import os
import re
import time

import test_v51_layer3_suite as base
import test_v72_split_dock_fps_super as v72
import test_v73_alpine_musl_container as v73

REPO_DIR = base.REPO_DIR
ISO_PATH = base.ISO_PATH
DISK_PATH = os.path.join(REPO_DIR, "build", "v761_test_sata.img")
NVME_PATH = os.path.join(REPO_DIR, "build", "v761_test_nvme.img")
LOG_PREFIX = os.environ.get("FIPSOS_V76_LOG_PREFIX", "v761")
SERIAL_LOG = os.path.join(REPO_DIR, "build", f"{LOG_PREFIX}_serial.log")
QMP_PORT = 4509
ARTIFACT_DIR = os.path.join(REPO_DIR, "build")
MINIMUM_VERSION = (7, 6, 0)


def _version_at_least(text: str, pattern: str, minimum: tuple[int, int, int]) -> bool:
    match = re.search(pattern, text)
    if match is None:
        return False
    major, minor, patch = (int(value or "0") for value in match.groups())
    return (major, minor, patch) >= minimum


def parse_spawn_record(log_slice: str, prog_substr: str) -> tuple[int, int, int]:
    pat = re.compile(
        r'\[linux_abi::spawn\] sys_fips_spawn\("[^"]*' + re.escape(prog_substr) +
        r'[^"]*"\) -> PID=(\d+) \(Slot=\d+\)(?: \| caps=0x[0-9a-fA-F]+)? '
        r'\| CR3=(0x[0-9a-fA-F]+) \(ParentCR3=(0x[0-9a-fA-F]+)\)'
    )
    m = pat.search(log_slice)
    assert m, f"Missing sys_fips_spawn record for {prog_substr!r} in:\n{log_slice}"
    return int(m.group(1)), int(m.group(2), 16), int(m.group(3), 16)


def dump_rgb(qmp: base.QmpClient, name: str, ppm_files: list[str], save_png: bool = False) -> tuple[int, int, bytes]:
    ppm = os.path.join(REPO_DIR, "build", f"{name}.ppm")
    ppm_files.append(ppm)
    qmp.cmd("screendump", {"filename": ppm})
    time.sleep(0.22)
    if save_png:
        out_png = v73.save_ppm_as_png(ppm, f"{name}.png")
        print(f"[PASS] Screenshot captured: {out_png}")
    return v72.load_ppm_rgb(ppm)


def main() -> int:
    print("=== FipSOs v7.6 libfipsos v2, Manifest & Decoupled Editor E2E Suite ===")
    assert os.path.exists(ISO_PATH), f"Missing {ISO_PATH}"
    v72.ARTIFACT_DIR = ARTIFACT_DIR
    v73.ARTIFACT_DIR = ARTIFACT_DIR
    v73.DISK_PATH = DISK_PATH
    v73.NVME_PATH = NVME_PATH
    v73.SERIAL_LOG = SERIAL_LOG
    v73.QMP_PORT = QMP_PORT

    alpine_tar = os.path.join(REPO_DIR, "build", "v761_alpine-minirootfs.tar")
    v73.inspect_and_unpack_alpine(alpine_tar)
    v73.create_raw_disk(DISK_PATH, 2048)
    v73.build_nvme_with_alpine_ext2(NVME_PATH, alpine_tar)

    ppm_files: list[str] = []
    proc = v73.launch_qemu("EPYC,+hypervisor,+avx2")
    qmp = None
    try:
        qmp = base.QmpClient(QMP_PORT)
        ok, _ = base.wait_for_serial("fipsos:/#", timeout=55.0)
        assert ok, f"Boot prompt not reached:\n{base.read_serial()[-1500:]}"

        boot_log = base.strip_ansi(base.read_serial())
        assert _version_at_least(
            boot_log, r"FipSOs v(\d+)\.(\d+)(?:\.(\d+))?", MINIMUM_VERSION
        ), f"Missing FipSOs v7.6.0+ banner:\n{boot_log[:2500]}"
        uname_out = v73.run_cli_cmd(qmp, "uname -a", "-FipSOs")
        uname_pattern = r"\b(\d+)\.(\d+)(?:\.(\d+))?-FipSOs\b"
        assert _version_at_least(uname_out, uname_pattern, MINIMUM_VERSION), (
            f"Unexpected uname release:\n{uname_out}"
        )
        v73.run_cli_cmd(qmp, "cat /etc/fipsos/apps.conf", "/bin/fips_editor.elf")

        used_before = v73.parse_used_frames(qmp)
        print(f"[INFO] Baseline UsedFr before v7.6 IPC GUI session = {used_before}")

        off_gui = len(base.read_serial())
        v73.send_text_ext(qmp, "gui\n")
        assert base.wait_for_serial("Split Dock Window Server Compositor", timeout=15.0, offset=off_gui)[0]
        assert base.wait_for_serial("proto v2: resize + clipboard", timeout=10.0, offset=off_gui)[0]
        time.sleep(0.5)

        # 1. Pure C11 client (`fipsos_wm.h`) writes to IPC clipboard
        qmp.send_combo(["meta_l", "t"])
        time.sleep(0.45)
        off_cset = len(base.read_serial())
        v73.send_text_ext(qmp, "/bin/fips_c_demo.elf --clip-set FIPSOS_V76_CLIP_MAGIC & > /dev/tty0\n")
        assert base.wait_for_serial("[fips_c_demo.elf] C_CLIP_SET_OK", timeout=12.0, offset=off_cset)[0], (
            f"Pure C11 --clip-set failed:\n{base.read_serial()[off_cset:]}"
        )
        assert base.wait_for_serial("[ui_ipc_server] Slot wid=8", timeout=10.0, offset=off_cset)[0]
        assert "[ui_ipc_server] Clipboard SET" in base.read_serial()[off_cset:]
        time.sleep(0.15)
        print("[PASS] Pure C11 client (`fipsos_wm.h`) wrote IPC clipboard `FIPSOS_V76_CLIP_MAGIC`")

        # 2. Manifest discovery + decoupled /bin/fips_editor.elf spawn with independent PID/CR3
        manifest_seen, _ = base.wait_for_serial(
            "[ui_start_menu] Manifiesto cargado:",
            timeout=10.0,
            offset=off_gui,
        )
        manifest_log = base.read_serial()[off_gui:]
        manifest_match = re.search(
            r"\[ui_start_menu\] Manifiesto cargado:\s*(\d+)\s+apps externas",
            manifest_log,
        )
        assert manifest_seen and manifest_match and int(manifest_match.group(1)) >= 3, (
            f"Expected at least 3 external apps in manifest:\n{manifest_log}"
        )
        off_ed = len(base.read_serial())
        qmp.send_key("meta_l")
        time.sleep(0.35)
        v73.send_text_ext(qmp, "editor\n")
        assert base.wait_for_serial("[ui_ipc_server] Ventana externa wid=8", timeout=15.0, offset=off_ed)[0]
        assert base.wait_for_serial("[fips_editor.elf] PID=", timeout=15.0, offset=off_ed)[0]
        ed_log = base.read_serial()[off_ed:]
        ed_pid, ed_cr3, parent_cr3 = parse_spawn_record(ed_log, "fips_editor.elf")
        assert ed_pid > 0 and ed_cr3 != parent_cr3, (ed_pid, ed_cr3, parent_cr3)
        print(f"[PASS] Manifest discovered & /bin/fips_editor.elf spawned: PID={ed_pid}, CR3={ed_cr3:#x} != {parent_cr3:#x}")

        # 3. Dynamic multi-resize of /bin/fips_editor.elf via compositor CONFIGURE (Super+G / Super+H)
        off_rsz = len(base.read_serial())
        qmp.send_combo(["meta_l", "g"])
        assert base.wait_for_serial("[ui_ipc_server] Resize wid=8 -> 620x400 OK", timeout=10.0, offset=off_rsz)[0]
        assert base.wait_for_serial("[fips_editor.elf] RESIZE 620x400 OK", timeout=10.0, offset=off_rsz)[0]

        off_rsz2 = len(base.read_serial())
        qmp.send_combo(["meta_l", "g"])
        assert base.wait_for_serial("[ui_ipc_server] Resize wid=8 -> 700x460 OK", timeout=10.0, offset=off_rsz2)[0]
        assert base.wait_for_serial("[fips_editor.elf] RESIZE 700x460 OK", timeout=10.0, offset=off_rsz2)[0]

        off_rsz3 = len(base.read_serial())
        qmp.send_combo(["meta_l", "h"])
        assert base.wait_for_serial("[ui_ipc_server] Resize wid=8 -> 620x400 OK", timeout=10.0, offset=off_rsz3)[0]
        print("[PASS] Dynamic multi-resize (`540x340 -> 620x400 -> 700x460 -> 620x400`) verified")

        # 4. Cross-process IPC clipboard into focused /bin/fips_editor.elf (`Ctrl+V` -> `_ED` -> `Ctrl+C`)
        off_paste = len(base.read_serial())
        qmp.send_combo(["ctrl", "v"])
        assert base.wait_for_serial("[fips_editor.elf] CLIP_GET text=FIPSOS_V76_CLIP_MAGIC", timeout=10.0, offset=off_paste)[0], (
            f"Editor Ctrl+V IPC clipboard paste failed:\n{base.read_serial()[off_paste:]}"
        )
        print("[PASS] Cross-process clipboard: Pure C11 client -> `/bin/fips_editor.elf` (`Ctrl+V`) exact match")

        off_copy = len(base.read_serial())
        v73.send_text_ext(qmp, "_ED")
        time.sleep(0.15)
        qmp.send_combo(["ctrl", "c"])
        assert base.wait_for_serial("[fips_editor.elf] CLIP_SET text=FIPSOS_V76_CLIP_MAGIC_ED", timeout=10.0, offset=off_copy)[0], (
            f"Editor Ctrl+C IPC clipboard copy failed:\n{base.read_serial()[off_copy:]}"
        )
        time.sleep(0.2)
        dump_rgb(qmp, "v761_editor_resized", ppm_files, save_png=True)

        # 5. Reverse clipboard read + resize-stress + SIGKILL-during-resize from Pure C11 client
        qmp.send_combo(["meta_l", "t"])
        time.sleep(0.35)
        off_cget = len(base.read_serial())
        v73.send_text_ext(qmp, "/bin/fips_c_demo.elf --clip-get & > /dev/tty0\n")
        assert base.wait_for_serial("[fips_c_demo.elf] C_CLIP_GET=FIPSOS_V76_CLIP_MAGIC_ED", timeout=12.0, offset=off_cget)[0], (
            f"Reverse clipboard mismatch:\n{base.read_serial()[off_cget:]}"
        )
        assert base.wait_for_serial("[ui_ipc_server] Slot wid=9", timeout=10.0, offset=off_cget)[0]
        time.sleep(0.15)
        print("[PASS] Reverse cross-process clipboard: `/bin/fips_editor.elf` (`Ctrl+C`) -> Pure C11 client exact match")

        off_cstr = len(base.read_serial())
        v73.send_text_ext(qmp, "/bin/fips_c_demo.elf --resize-stress & > /dev/tty0\n")
        assert base.wait_for_serial("[fips_c_demo.elf] C_RESIZE_STRESS_OK", timeout=15.0, offset=off_cstr)[0], (
            f"Pure C11 --resize-stress failed:\n{base.read_serial()[off_cstr:]}"
        )
        assert base.wait_for_serial("[ui_ipc_server] Slot wid=9", timeout=10.0, offset=off_cstr)[0]
        time.sleep(0.15)
        print("[PASS] Pure C11 client `--resize-stress` (3 sequential VMO renegotiations) verified")

        off_kill = len(base.read_serial())
        v73.send_text_ext(qmp, "/bin/fips_c_demo.elf --resize-loop & > /dev/tty0\n")
        assert base.wait_for_serial("[fips_c_demo.elf] C_RESIZE_LOOP_ACTIVE", timeout=12.0, offset=off_kill)[0], (
            f"Pure C11 --resize-loop did not start:\n{base.read_serial()[off_kill:]}"
        )
        time.sleep(0.18)
        qmp.send_combo(["meta_l", "k"])
        assert base.wait_for_serial("[ui_ipc_server] SIGKILL enviado a pid=", timeout=10.0, offset=off_kill)[0]
        assert base.wait_for_serial("[ui_ipc_server] Slot wid=9", timeout=10.0, offset=off_kill)[0], (
            f"Server did not reclaim killed resize-loop client:\n{base.read_serial()[off_kill:]}"
        )
        print("[PASS] Abrupt `SIGKILL` during active VMO resize loop reclaimed cleanly")

        # 6. Exit compositor (`Super+Q`) and verify zero leaked physical frames
        off_exit = len(base.read_serial())
        qmp.send_combo(["meta_l", "q"])
        ok_tty, _ = base.wait_for_serial("fipsos:/#", timeout=15.0, offset=off_exit)
        tty_log = base.read_serial()[off_exit:]
        tty_pattern = r"Retornando a TTY fipsos@v(\d+)\.(\d+)(?:\.(\d+))?"
        assert ok_tty and _version_at_least(tty_log, tty_pattern, MINIMUM_VERSION), (
            f"Compositor shutdown incomplete:\n{base.read_serial()[off_exit:]}"
        )
        used_after = v73.parse_used_frames(qmp)
        out = v73.run_cli_cmd(qmp, "cat /proc/meminfo", "QuarantinedFr:", timeout=15.0)
        q = re.search(r"QuarantinedFr:\s+(\d+)", out)
        assert q and int(q.group(1)) == 0, out
        print("[PASS] QuarantinedFr = 0")
        delta = used_after - used_before
        print(f"[INFO] UsedFr after v7.6 IPC GUI session = {used_after} (delta={delta:+d} frames)")
        assert delta == 0, f"Physical frame leak detected! delta={delta}"
        print("[PASS] Strict physical memory accounting (`UsedFr delta = +0 frames`) verified")

        full_log = base.strip_ansi(base.read_serial())
        assert (
            "UNRECOVERABLE RING 0 EXCEPTION" not in full_log
            and "[FipSOs PANIC]" not in full_log
            and "Triple" not in full_log
        ), "Kernel exception detected during v7.6 E2E run!"
    except Exception:
        try:
            print("[SERIAL_TAIL_ON_FAIL]\n" + base.strip_ansi(base.read_serial())[-3000:])
        except Exception:
            pass
        raise
    finally:
        v73.stop_qemu(proc, qmp)
        for temp in [DISK_PATH, NVME_PATH, alpine_tar] + ppm_files:
            if os.path.exists(temp):
                try:
                    os.remove(temp)
                except OSError:
                    pass

    print("=== ALL FipSOs v7.6 LIBFIPSOS V2, MANIFEST & DECOUPLED EDITOR TESTS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
