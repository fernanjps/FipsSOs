#!/usr/bin/env python3
"""
FipSOs v6.7 End-to-End Verification:
  1. Real SMP Preemptive Ring 3 Scheduler across BSP + AP (`CORES_MASK=0x3`, `PREEMPT_OK=1`).
  2. Multithreading (`CLONE_VM | CLONE_THREAD | CLONE_SETTLS | CLONE_CHILD_CLEARTID`), `TLS_OK=1`.
  3. Contended `SYS_FUTEX` mutex (`FUTEX_SUM=20000`), timeout `-ETIMEDOUT` (`FUTEX_TMO_OK=1`), & `CLEARTID_JOIN_OK=1`.
  4. Real Ring 3 `FipsosRtSigFrame` signal delivery + `SA_RESTORER` + `SYS_RT_SIGRETURN` (`SIGRETURN_OK=1`).
  5. Concurrent `fipsos_sh` background spawn (`cmd &` via `CLONE_DETACHED`), `/proc/interrupts` `0x46`,
     `/bin/vm_cow_probe`, `/bin/dyn_hello.elf`, `fault`, `sensors`, and v6.7 GUI live monitor check.
"""

import os
import re
import subprocess
import time

import test_v51_layer3_suite as base

REPO_DIR = base.REPO_DIR
ISO_PATH = base.ISO_PATH
USB_IMG_PATH = os.path.join(REPO_DIR, "build", "fipsos-baremetal-usb.img")
DISK_PATH = os.path.join(REPO_DIR, "build", "test_v67_sata.img")
NVME_PATH = os.path.join(REPO_DIR, "build", "test_v67_nvme.img")
SERIAL_LOG = os.path.join(REPO_DIR, "build", "test_v67_serial.log")
QMP_PORT = 4501

base.DISK_PATH = DISK_PATH
base.SERIAL_LOG = SERIAL_LOG
base.QMP_PORT = QMP_PORT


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


def send_text_with_amp(qmp: base.QmpClient, text: str) -> None:
    parts = text.split("&")
    for idx, part in enumerate(parts):
        if part:
            qmp.send_text(part)
        if idx + 1 < len(parts):
            qmp.send_combo(["shift", "7"])
            time.sleep(0.04)


def run_cli_cmd(
    qmp: base.QmpClient,
    cmd: str,
    expected_substr: str | None = None,
    timeout: float = 16.0,
    prompt: str = "fipsos:/#",
) -> str:
    pos = len(base.read_serial())
    t0 = time.monotonic()
    send_text_with_amp(qmp, cmd + "\n")
    ok_prompt, _ = base.wait_for_serial(prompt, timeout=timeout, offset=pos)
    elapsed = time.monotonic() - t0
    out = base.strip_ansi(base.read_serial()[pos:])
    assert ok_prompt, f"Command {cmd!r} timed out waiting for {prompt!r} after {elapsed:.2f}s:\n{out}"
    if expected_substr is not None:
        assert expected_substr in out, f"Command {cmd!r} missing {expected_substr!r}:\n{out}"
    print(f"[PASS] {cmd} ({elapsed:.2f}s)")
    return out


def main() -> int:
    print("=== FipSOs v6.7 SMP Preempt + CLONE_THREAD + Futex + Signals E2E Suite ===")
    assert os.path.exists(ISO_PATH), f"Missing {ISO_PATH}"
    assert os.path.exists(USB_IMG_PATH), f"Missing {USB_IMG_PATH}"
    create_raw_disk(DISK_PATH, 2048)
    create_raw_disk(NVME_PATH, 128)
    if os.path.exists(SERIAL_LOG):
        os.remove(SERIAL_LOG)

    qemu_cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "EPYC,+hypervisor",
        "-smp", "2",
        "-m", "2048M",
        "-no-reboot",
        "-no-shutdown",
        "-serial", f"file:{SERIAL_LOG}",
        "-qmp", f"tcp:127.0.0.1:{QMP_PORT},server,nowait",
        "-drive", f"id=satadisk,file={DISK_PATH},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-drive", f"id=nvmedisk,file={NVME_PATH},format=raw,if=none",
        "-device", "nvme,serial=FIPS67NVME,drive=nvmedisk",
        "-device", "qemu-xhci,id=xhci0",
        "-netdev", "user,id=net0",
        "-device", "e1000e,netdev=net0",
        "-boot", "d",
        "-cdrom", ISO_PATH,
    ]
    proc = subprocess.Popen(qemu_cmd)
    qmp = None
    ppm_files: list[str] = []
    try:
        qmp = base.QmpClient(QMP_PORT)
        ok, _ = base.wait_for_serial("fipsos:/#", timeout=50.0)
        assert ok, f"Shell prompt not reached. Tail:\n{base.read_serial()[-1500:]}"

        boot_log = base.strip_ansi(base.read_serial())
        assert "FipSOs v6.7" in boot_log, f"Missing FipSOs v6.7 boot banner:\n{boot_log[:2000]}"
        print("[PASS] Booted FipSOs v6.7 cleanly")

        run_cli_cmd(qmp, "uname -a", "6.7.0-FipSOs")

        # 1. Run /bin/smp_thread_probe (4 threads on 2 cores, futex mutex/timeout, cleartid join, rt_sigreturn)
        probe_out = run_cli_cmd(qmp, "/bin/smp_thread_probe", "[smp_thread_probe]", timeout=25.0)
        m = re.search(
            r"\[smp_thread_probe\]\s+CORES_MASK=0x([0-9a-fA-F]+)\s+PREEMPT_OK=(\d+)\s+TLS_OK=(\d+)\s+"
            r"FUTEX_SUM=(\d+)\s+FUTEX_TMO_OK=(\d+)\s+CLEARTID_JOIN_OK=(\d+)\s+SIGRETURN_OK=(\d+)\s+PASS",
            probe_out,
        )
        assert m is not None, f"smp_thread_probe did not pass:\n{probe_out}"
        cores_mask = int(m.group(1), 16)
        assert (cores_mask & 0x3) == 0x3, f"Expected both BSP(0) and AP(1) in CORES_MASK, got 0x{cores_mask:x}"
        assert m.group(2) == "1", f"PREEMPT_OK failed:\n{probe_out}"
        assert m.group(3) == "1", f"TLS_OK failed:\n{probe_out}"
        assert m.group(4) == "20000", f"Expected FUTEX_SUM=20000, got {m.group(4)}"
        assert m.group(5) == "1", f"FUTEX_TMO_OK failed:\n{probe_out}"
        assert m.group(6) == "1", f"CLEARTID_JOIN_OK failed:\n{probe_out}"
        assert m.group(7) == "1", f"SIGRETURN_OK failed:\n{probe_out}"
        print(f"[PASS] smp_thread_probe verified: CORES_MASK=0x{cores_mask:x}, FUTEX_SUM={m.group(4)}, SIGRETURN_OK=1")

        # 2. Verify concurrent '&' background process execution via CLONE_DETACHED
        run_cli_cmd(qmp, "/bin/sample_tool.elf &", "[bg] PID=", timeout=12.0)
        time.sleep(0.4)

        # 3. Regression suite: vm_cow_probe, dyn_hello.elf, and fault
        run_cli_cmd(qmp, "/bin/vm_cow_probe", "PASS", timeout=20.0)
        run_cli_cmd(qmp, "/bin/dyn_hello.elf", "TLS_SO=1 OK", timeout=12.0)
        run_cli_cmd(qmp, "fault", None, timeout=12.0)

        # 4. Telemetry checks: /proc/interrupts (0x40, 0x45, 0x46), /proc/meminfo, sensors
        intr = run_cli_cmd(qmp, "cat /proc/interrupts", "smp-resched", timeout=10.0)
        m_resched = re.search(r"0x46:\s+(\d+)\s+LAPIC-IPI\s+SMP\s+smp-resched", intr)
        m_ap = re.search(r"0x40:\s+(\d+)\s+LAPIC-Timer\s+AP1", intr)
        m_tlb = re.search(r"0x45:\s+(\d+)\s+LAPIC-IPI\s+SMP\s+tlb-shootdown", intr)
        assert m_resched is not None and int(m_resched.group(1)) > 0, f"Vector 0x46 smp-resched missing:\n{intr}"
        assert m_ap is not None and int(m_ap.group(1)) > 0, f"Vector 0x40 AP timer missing:\n{intr}"
        assert m_tlb is not None and int(m_tlb.group(1)) > 0, f"Vector 0x45 TLB IPI missing:\n{intr}"
        print(f"[PASS] /proc/interrupts verified: AP1={m_ap.group(1)}, TLB={m_tlb.group(1)}, RESCHED={m_resched.group(1)}")

        meminfo = run_cli_cmd(qmp, "cat /proc/meminfo", "SmpSwitches:", timeout=10.0)
        assert "FutexWakes:" in meminfo, f"Missing FutexWakes in /proc/meminfo:\n{meminfo}"
        run_cli_cmd(qmp, "sensors", "Planificador SMP & Hilos:", timeout=10.0)

        # 5. GUI v6.7 smoke test & clean exit
        time.sleep(0.2)
        qmp.send_text("gui\n")
        ok_gui, _ = base.wait_for_serial("[desktop_ui.elf] FipSOs v6.7", timeout=15.0)
        assert ok_gui, f"GUI v6.7 did not launch:\n{base.read_serial()[-800:]}"
        time.sleep(0.6)

        qmp.screendump("shot_v67_clean_desktop")
        ppm_clean = os.path.join(REPO_DIR, "build", "shot_v67_clean_desktop.ppm")
        ppm_files.append(ppm_clean)
        w, h, clean_rgb = load_ppm_rgb(ppm_clean)
        qmp.mouse_x = w // 2
        qmp.mouse_y = h // 2

        taskbar_y = h - 48
        dock_x0 = (w - 384) // 2
        qmp.click_at(dock_x0 + 48 + 20, taskbar_y + 24)
        time.sleep(0.6)

        shot_mon = qmp.screendump("shot_v67_live_monitor")
        ppm_mon = os.path.join(REPO_DIR, "build", "shot_v67_live_monitor.ppm")
        ppm_files.append(ppm_mon)
        _, _, mon_rgb = load_ppm_rgb(ppm_mon)
        assert region_signature(clean_rgb, w, 40, 40, 620, 380) != region_signature(
            mon_rgb, w, 40, 40, 620, 380
        ), "Live Kernel Monitor did not open!"
        print(f"[PASS] GUI v6.7 verified -> {shot_mon}")

        pos_q = len(base.read_serial())
        qmp.send_text("q")
        ok_q, _ = base.wait_for_serial("fipsos:/#", timeout=12.0, offset=pos_q)
        assert ok_q and "Sesion grafica finalizada limpiamente" in base.read_serial()[pos_q:], "Clean GUI exit failed"
        print("[PASS] Exited GUI cleanly back to fipsos:/#")

        full_log = base.strip_ansi(base.read_serial())
        assert (
            "UNRECOVERABLE RING 0 EXCEPTION" not in full_log
            and "[FipSOs PANIC]" not in full_log
            and "Triple" not in full_log
        ), "Unexpected kernel panic/fault found in serial log!"
        print("=== ALL FipSOs v6.7 SMP PREEMPT + CLONE_THREAD + FUTEX + SIGNALS TESTS PASSED ===")
        return 0
    finally:
        if qmp is not None:
            try:
                qmp.close()
            except Exception:
                pass
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        for temp in [DISK_PATH, NVME_PATH, SERIAL_LOG] + ppm_files:
            if os.path.exists(temp):
                try:
                    os.remove(temp)
                except OSError:
                    pass


if __name__ == "__main__":
    raise SystemExit(main())
