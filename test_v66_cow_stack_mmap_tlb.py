#!/usr/bin/env python3
"""
FipSOs v6.6 End-to-End Verification:
  1. Zero-Copy CoW fork() with atomic per-frame refcounting (`COW_FORK_DELTA_KB < 256`, `PARENT_INTACT=1`).
  2. Hardware `#PF` CoW copy/promotion + invalid `#PF` (`fault`) regression safety.
  3. Demand user stack growth (`192 KiB > 16 KiB` initial stack, `STACK_192K_OK=1`).
  4. `MAP_FIXED` (`0x55000000`) + `MAP_PRIVATE` file-backed `mmap()` preserving `/etc/motd.txt`.
  5. Live SMP `TLB Shootdown` IPIs (`vector 0x45` in `/proc/interrupts` + `TlbShootdowns` in `/proc/meminfo`).
  6. Dynamic ELF64 (`/bin/dyn_hello.elf`), `sensors`, and clean GUI click + `q` exit.
"""

import os
import re
import subprocess
import sys
import time

import test_v51_layer3_suite as base

REPO_DIR = base.REPO_DIR
ISO_PATH = base.ISO_PATH
USB_IMG_PATH = os.path.join(REPO_DIR, "build", "fipsos-baremetal-usb.img")
DISK_PATH = os.path.join(REPO_DIR, "build", "test_v66_sata.img")
NVME_PATH = os.path.join(REPO_DIR, "build", "test_v66_nvme.img")
SERIAL_LOG = os.path.join(REPO_DIR, "build", "test_v66_serial.log")
QMP_PORT = 4500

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


def run_cli_cmd(
    qmp: base.QmpClient,
    cmd: str,
    expected_substr: str | None = None,
    timeout: float = 14.0,
    prompt: str = "fipsos:/#",
) -> str:
    pos = len(base.read_serial())
    t0 = time.monotonic()
    qmp.send_text(cmd + "\n")
    ok_prompt, _ = base.wait_for_serial(prompt, timeout=timeout, offset=pos)
    elapsed = time.monotonic() - t0
    out = base.strip_ansi(base.read_serial()[pos:])
    assert ok_prompt, f"Command {cmd!r} timed out waiting for {prompt!r} after {elapsed:.2f}s:\n{out}"
    if expected_substr is not None:
        assert expected_substr in out, f"Command {cmd!r} missing {expected_substr!r}:\n{out}"
    print(f"[PASS] {cmd} ({elapsed:.2f}s)")
    return out


def main() -> int:
    print("=== FipSOs v6.6 CoW #PF + Refcount + Demand Stack + MAP_FIXED + SMP TLB Shootdown Suite ===")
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
        "-device", "nvme,serial=FIPS66NVME,drive=nvmedisk",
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
        assert "FipSOs v6.6" in boot_log, f"Missing FipSOs v6.6 boot banner:\n{boot_log[:2000]}"
        print("[PASS] Booted FipSOs v6.6 cleanly")

        run_cli_cmd(qmp, "uname -a", "6.6.0-FipSOs")

        # 1. Run vm_cow_probe (CoW fork + Demand 192K Stack + MAP_FIXED|MAP_PRIVATE + SMP TLB IPI)
        probe_out = run_cli_cmd(qmp, "/bin/vm_cow_probe", "[vm_cow_probe]", timeout=20.0)
        m = re.search(
            r"\[vm_cow_probe\]\s+COW_FORK_DELTA_KB=(-?\d+)\s+PARENT_INTACT=(\d+)\s+"
            r"STACK_192K_OK=(\d+)\s+MAP_FIXED_PRIV_OK=(\d+)\s+COW_FAULTS=(\d+)\s+TLB_IPI=(\d+)\s+PASS",
            probe_out,
        )
        assert m is not None, f"vm_cow_probe did not pass:\n{probe_out}"
        delta_kb = int(m.group(1))
        cow_faults = int(m.group(5))
        tlb_ipi = int(m.group(6))
        assert 0 <= delta_kb < 256, f"fork() copied too much RAM ({delta_kb} KiB) instead of CoW!"
        assert cow_faults >= 6, f"Expected >= 6 CoW faults, got {cow_faults}"
        assert tlb_ipi > 0, f"Expected TLB_IPI > 0, got {tlb_ipi}"
        print(f"[PASS] vm_cow_probe verified: fork_delta={delta_kb} KiB, cow_faults={cow_faults}, tlb_ipi={tlb_ipi}")

        # 2. Verify invalid Ring 3 #PF still triggers clean recovery (not misclassified as CoW/Stack)
        run_cli_cmd(qmp, "fault", None, timeout=12.0)

        # 3. Verify dynamic ELF64 PT_INTERP regression
        run_cli_cmd(qmp, "/bin/dyn_hello.elf", "TLS_SO=1 OK", timeout=12.0)

        # 4. Inspect /proc/meminfo, /proc/interrupts (0x45 SMP TLB IPI > 0), and sensors
        meminfo = run_cli_cmd(qmp, "cat /proc/meminfo", "CoWFaults:", timeout=10.0)
        assert "DemandStackKb:" in meminfo and "TlbShootdowns:" in meminfo, f"Missing VM fields:\n{meminfo}"
        intr = run_cli_cmd(qmp, "cat /proc/interrupts", "tlb-shootdown", timeout=10.0)
        m_ipi = re.search(r"0x45:\s+(\d+)\s+LAPIC-IPI\s+SMP\s+tlb-shootdown", intr)
        assert m_ipi is not None and int(m_ipi.group(1)) > 0, f"SMP TLB shootdown vector 0x45 did not fire:\n{intr}"
        print(f"[PASS] Vector 0x45 SMP TLB shootdown IPI count={m_ipi.group(1)}")

        run_cli_cmd(qmp, "sensors", "Memoria Virtual MMU: CoW Faults=", timeout=10.0)

        # 5. GUI v6.6 smoke test & clean exit
        time.sleep(0.2)
        qmp.send_text("gui\n")
        ok_gui, _ = base.wait_for_serial("[desktop_ui.elf] FipSOs v6.6", timeout=15.0)
        assert ok_gui, f"GUI v6.6 did not launch:\n{base.read_serial()[-800:]}"
        time.sleep(0.6)

        qmp.screendump("shot_v66_clean_desktop")
        ppm_clean = os.path.join(REPO_DIR, "build", "shot_v66_clean_desktop.ppm")
        ppm_files.append(ppm_clean)
        w, h, clean_rgb = load_ppm_rgb(ppm_clean)
        qmp.mouse_x = w // 2
        qmp.mouse_y = h // 2

        taskbar_y = h - 48
        dock_x0 = (w - 384) // 2
        qmp.click_at(dock_x0 + 48 + 20, taskbar_y + 24)
        time.sleep(0.6)

        shot_mon = qmp.screendump("shot_v66_live_monitor")
        ppm_mon = os.path.join(REPO_DIR, "build", "shot_v66_live_monitor.ppm")
        ppm_files.append(ppm_mon)
        _, _, mon_rgb = load_ppm_rgb(ppm_mon)
        assert region_signature(clean_rgb, w, 40, 40, 620, 380) != region_signature(
            mon_rgb, w, 40, 40, 620, 380
        ), "Live Kernel Monitor did not open!"
        print(f"[PASS] GUI v6.6 verified -> {shot_mon}")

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
        print("=== ALL FipSOs v6.6 CoW + DEMAND STACK + MAP_FIXED + SMP TLB TESTS PASSED ===")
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
    sys.exit(main())
