#!/usr/bin/env python3
"""
FipSOs v7.4 End-to-End Window Server IPC & Shared VMO Verification Suite:
  1. Verifies the v7.4.0+ banner and uname release, and records baseline UsedFr.
  2. Launches `gui` compositor (`fipsos.wm.v1` IPC server over VMO + Channel).
  3. Launches external `/bin/fips_calc.elf` via Start Menu (`SYS_FIPS_SPAWN`),
     checks distinct PID/CR3, clicks real buttons `7 * 6 =`, asserts `EVAL: 7 * 6 = 42`,
     and captures `shot_v74_external_app.png`.
  4. Launches simultaneous `/bin/fips_hello_win.elf` (`wid=9`, distinct PID/CR3),
     kills it abruptly with `Super+K` (`SIGKILL`), and asserts `-EPIPE` cleanup while
     `/bin/fips_calc.elf` continues responding (`c9+1=` -> `EVAL: 9 + 1 = 10`).
  5. Probes invalid protocol bounds (`--bad-proto`), exits `gui` via `Super+Q`,
     confirms `UsedFr delta == 0` frames, and runs Alpine musl + v7.0/v7.1 regressions.
"""

import os
import re
import time

import test_v51_layer3_suite as base
import test_v72_split_dock_fps_super as v72
import test_v73_alpine_musl_container as v73

REPO_DIR = base.REPO_DIR
ISO_PATH = base.ISO_PATH
DISK_PATH = os.path.join(REPO_DIR, "build", "test_v74_sata.img")
NVME_PATH = os.path.join(REPO_DIR, "build", "nvme_v74_test.img")
LOG_PREFIX = os.environ.get("FIPSOS_V74_LOG_PREFIX", "v851_v74")
SERIAL_LOG = os.path.join(REPO_DIR, "build", f"{LOG_PREFIX}_serial.log")
QMP_PORT = 4507
ARTIFACT_DIR = os.path.join(REPO_DIR, "build")
MINIMUM_VERSION = (7, 4, 0)


def _version_at_least(text: str, pattern: str, minimum: tuple[int, int, int]) -> bool:
    match = re.search(pattern, text)
    if match is None:
        return False
    major, minor, patch = (int(value or "0") for value in match.groups())
    return (major, minor, patch) >= minimum


def left_click_at(qmp: base.QmpClient, x: int, y: int) -> None:
    v72.move_mouse_to(qmp, x, y)
    qmp.cmd("input-send-event", {"events": [{"type": "btn", "data": {"button": "left", "down": True}}]})
    time.sleep(0.09)
    qmp.cmd("input-send-event", {"events": [{"type": "btn", "data": {"button": "left", "down": False}}]})
    time.sleep(0.16)


def dump_rgb(qmp: base.QmpClient, name: str, ppm_files: list[str], save_png: bool = False) -> tuple[int, int, bytes]:
    ppm = os.path.join(REPO_DIR, "build", f"{name}.ppm")
    ppm_files.append(ppm)
    qmp.cmd("screendump", {"filename": ppm})
    time.sleep(0.22)
    if save_png:
        out_png = v73.save_ppm_as_png(ppm, f"{name}.png")
        print(f"[PASS] Screenshot captured: {out_png}")
    return v72.load_ppm_rgb(ppm)


def parse_spawn_record(log_slice: str, prog_substr: str) -> tuple[int, int, int]:
    pat = re.compile(
        r'\[linux_abi::spawn\] sys_fips_spawn\("[^"]*' + re.escape(prog_substr) +
        r'[^"]*"\) -> PID=(\d+) \(Slot=\d+\)(?: \| caps=0x[0-9a-fA-F]+)? '
        r'\| CR3=(0x[0-9a-fA-F]+) \(ParentCR3=(0x[0-9a-fA-F]+)\)'
    )
    m = pat.search(log_slice)
    assert m, f"Missing sys_fips_spawn record for {prog_substr!r} in:\n{log_slice}"
    return int(m.group(1)), int(m.group(2), 16), int(m.group(3), 16)


def main() -> int:
    print("=== FipSOs v7.4 IPC Window Server & Shared VMO E2E Suite ===")
    assert os.path.exists(ISO_PATH), f"Missing {ISO_PATH}"
    v72.ARTIFACT_DIR = ARTIFACT_DIR
    v73.ARTIFACT_DIR = ARTIFACT_DIR
    v73.DISK_PATH = DISK_PATH
    v73.NVME_PATH = NVME_PATH
    v73.SERIAL_LOG = SERIAL_LOG
    v73.QMP_PORT = QMP_PORT

    alpine_tar = os.path.join(REPO_DIR, "build", "alpine-minirootfs.tar")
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
        ), f"Missing FipSOs v7.4.0+ banner:\n{boot_log[:2500]}"
        uname_out = v73.run_cli_cmd(qmp, "uname -a", "-FipSOs")
        uname_pattern = r"\b(\d+)\.(\d+)(?:\.(\d+))?-FipSOs\b"
        assert _version_at_least(uname_out, uname_pattern, MINIMUM_VERSION), (
            f"Unexpected uname release:\n{uname_out}"
        )

        used_before = v73.parse_used_frames(qmp)
        print(f"[INFO] Baseline UsedFr before IPC GUI session = {used_before}")

        off_gui = len(base.read_serial())
        v73.send_text_ext(qmp, "gui\n")
        ok_gui, _ = base.wait_for_serial(
            "Split Dock Window Server Compositor",
            timeout=15.0,
            offset=off_gui,
        )
        assert ok_gui, f"GUI v7.4 compositor failed to start:\n{base.read_serial()[off_gui:]}"
        ok_ipc, _ = base.wait_for_serial(
            "[ui_ipc_server] Servicio IPC 'fipsos.wm.v1' activo",
            timeout=10.0,
            offset=off_gui,
        )
        assert ok_ipc, f"IPC service listener not active:\n{base.read_serial()[off_gui:]}"
        time.sleep(0.7)

        w, h, clean_rgb = dump_rgb(qmp, "shot_v74_clean_check", ppm_files, save_png=False)
        qmp.mouse_x = w // 2
        qmp.mouse_y = h // 2
        sig_clean_calc = v72.region_signature(clean_rgb, w, 180, 84, 282, 391)
        sig_clean_dock = v72.region_signature(clean_rgb, w, 290, 736, 320, 56)
        sig_clean_hello = v72.region_signature(clean_rgb, w, 504, 116, 302, 255)

        # 1. Spawn external client #1 (/bin/fips_calc.elf) via Start Menu
        off_calc = len(base.read_serial())
        qmp.send_key("meta_l")
        time.sleep(0.5)
        v73.send_text_ext(qmp, "calc\n")
        assert base.wait_for_serial("[ui_ipc_server] Ventana externa wid=8", timeout=15.0, offset=off_calc)[0]
        assert base.wait_for_serial("ventana externa lista", timeout=15.0, offset=off_calc)[0]

        calc_log = base.read_serial()[off_calc:]
        calc_pid, calc_cr3, parent_cr3 = parse_spawn_record(calc_log, "fips_calc.elf")
        assert calc_cr3 != parent_cr3 and calc_pid > 0, (calc_pid, calc_cr3, parent_cr3)
        print(f"[PASS] External /bin/fips_calc.elf spawned: PID={calc_pid}, CR3={calc_cr3:#x} != ParentCR3={parent_cr3:#x}")

        # Real mouse clicks on `7`, `*`, `6`, `=` (client origin = 181, 118 -> centers below)
        off_eval = len(base.read_serial())
        for bx, by in [(223, 245), (418, 307), (353, 307), (353, 431)]:
            left_click_at(qmp, bx, by)
        assert base.wait_for_serial("[fips_calc.elf] EVAL: 7 * 6 = 42", timeout=10.0, offset=off_eval)[0], (
            f"Calc mouse evaluation failed:\n{base.read_serial()[off_eval:]}"
        )
        time.sleep(0.35)
        _, _, calc_rgb = dump_rgb(qmp, "shot_v74_external_app", ppm_files, save_png=True)
        assert v72.region_signature(calc_rgb, w, 180, 84, 282, 391) != sig_clean_calc, "External calc window not painted!"
        assert v72.region_signature(calc_rgb, w, 290, 736, 320, 56) != sig_clean_dock, "Split Dock capsule missing external app!"
        print("[PASS] External /bin/fips_calc.elf click evaluation `7 * 6 = 42` + screenshot verified")

        # 2. Spawn simultaneous client #2 (/bin/fips_hello_win.elf), verify animation, then kill abruptly (Super+K)
        off_hello = len(base.read_serial())
        qmp.send_key("meta_l")
        time.sleep(0.5)
        v73.send_text_ext(qmp, "hola\n")
        assert base.wait_for_serial("[ui_ipc_server] Ventana externa wid=9", timeout=15.0, offset=off_hello)[0]
        assert base.wait_for_serial("animando en VMO compartido", timeout=15.0, offset=off_hello)[0]

        hello_log = base.read_serial()[off_hello:]
        hello_pid, hello_cr3, _ = parse_spawn_record(hello_log, "fips_hello_win.elf")
        assert hello_pid != calc_pid and hello_cr3 != calc_cr3 and hello_cr3 != parent_cr3
        print(f"[PASS] Simultaneous /bin/fips_hello_win.elf spawned: PID={hello_pid}, CR3={hello_cr3:#x}")

        time.sleep(0.45)
        _, _, two_rgb = dump_rgb(qmp, "shot_v74_two_clients_check", ppm_files, save_png=False)
        assert v72.region_signature(two_rgb, w, 504, 116, 302, 255) != sig_clean_hello, "Second external window not rendered!"

        off_kill = len(base.read_serial())
        qmp.send_combo(["meta_l", "k"])
        assert base.wait_for_serial("[ui_ipc_server] SIGKILL enviado a pid=", timeout=10.0, offset=off_kill)[0]
        assert base.wait_for_serial("[ui_ipc_server] Slot wid=9", timeout=10.0, offset=off_kill)[0]
        time.sleep(0.35)
        print("[PASS] Abrupt client kill (`Super+K` -> SIGKILL -> compositor cleanup) verified")

        # Confirm compositor & surviving client (/bin/fips_calc.elf wid=8) still process keyboard events
        off_kcalc = len(base.read_serial())
        v73.send_text_ext(qmp, "c9+1=")
        assert base.wait_for_serial("[fips_calc.elf] EVAL: 9 + 1 = 10", timeout=10.0, offset=off_kcalc)[0], (
            f"Surviving external client did not respond after peer kill:\n{base.read_serial()[off_kcalc:]}"
        )
        off_fcalc = len(base.read_serial())
        v73.send_text_ext(qmp, "c85/7=")
        assert base.wait_for_serial("[fips_calc.elf] EVAL: 85 / 7 = 12.142857", timeout=10.0, offset=off_fcalc)[0], (
            f"Decimal division in fips_calc failed:\n{base.read_serial()[off_fcalc:]}"
        )
        off_dcalc = len(base.read_serial())
        v73.send_text_ext(qmp, "c1.5+2.25=")
        assert base.wait_for_serial("[fips_calc.elf] EVAL: 1.5 + 2.25 = 3.75", timeout=10.0, offset=off_dcalc)[0], (
            f"Decimal input in fips_calc failed:\n{base.read_serial()[off_dcalc:]}"
        )
        print("[PASS] Surviving external client responsive (`9 + 1 = 10`, `85 / 7 = 12.142857`, `1.5 + 2.25 = 3.75`)")

        # 3. Run `--bad-proto` security probe against live compositor via UI Terminal before exit
        off_bad = len(base.read_serial())
        qmp.send_combo(["meta_l", "t"])
        time.sleep(0.5)
        v73.send_text_ext(qmp, "/bin/fips_hello_win.elf --bad-proto\n")
        assert base.wait_for_serial("cerrado (CREATE_WINDOW invalido)", timeout=10, offset=off_bad)[0]
        rejected = re.search(r"Slot wid=\d+ pid=(\d+) cerrado \(CREATE_WINDOW invalido\)",
                             base.read_serial()[off_bad:])
        assert rejected, base.read_serial()[off_bad:]
        # The foreground client writes to the PTY and exits zero only on OP_ERROR.
        collected = f"Recolectado hijo PID={rejected[1]} con status=0x0 (exit=0)"
        assert base.wait_for_serial(collected, timeout=10, offset=off_bad)[0], base.read_serial()[off_bad:]
        print("[PASS] Invalid bounds/VMO (`--bad-proto`) safely rejected without crashing compositor")

        # 4. Exit compositor (`Super+Q`) and verify zero leaked physical frames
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
        print(f"[INFO] UsedFr after IPC compositor exit = {used_after} (delta={delta:+d} frames)")
        assert delta == 0, f"Physical frame leak across multi-process VMO GUI session! delta={delta}"
        print("[PASS] Zero physical frame leak (`UsedFr delta = +0 frames`) verified")

        # 5. Kernel, SMP AVX2, PageCache/ext2, and Alpine 3.24.4 musl regressions
        v73.run_cli_cmd(qmp, "/bin/v71_soundness_probe", "V71_SOUNDNESS_PROBE_OK", timeout=60.0)
        v73.run_cli_cmd(qmp, "/bin/avx_smp_probe", "AVX_SMP_PROBE_OK", timeout=90.0)
        v73.run_cli_cmd(qmp, "/bin/ext2_pc_perf_probe", "[V70_PROBE] PASS ALL", timeout=60.0)

        v73.run_cli_cmd(qmp, "docker import /mnt/ext2/alpine.tar alpine:mini", "Importado 'alpine:mini'", timeout=120.0)
        alp_out = v73.run_cli_cmd(
            qmp,
            'docker run --name alp74 alpine:mini /bin/sh -c "sleep 1 && cat /etc/alpine-release && uname -a"',
            "3.24.4",
            timeout=45.0,
        )
        assert _version_at_least(alp_out, uname_pattern, MINIMUM_VERSION), (
            f"Unexpected Alpine uname:\n{alp_out}"
        )
        v73.run_cli_cmd(qmp, "docker rm alp74", "eliminado", timeout=15.0)

        full_log = base.strip_ansi(base.read_serial())
        assert (
            "UNRECOVERABLE RING 0 EXCEPTION" not in full_log
            and "[FipSOs PANIC]" not in full_log
            and "Triple" not in full_log
        ), "Kernel exception detected during v7.4 E2E run!"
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

    print("=== ALL FipSOs v7.4 WINDOW SERVER IPC & LIBFIPSOS TESTS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
