#!/usr/bin/env python3
"""
FipSOs v6.5 End-to-End Verification:
  1. ACPI MADT Interrupt Source Overrides (ISO: IRQ0 -> GSI2), MCFG (PCIe ECAM 4096B MMIO),
     and HPET monotonic counter (LEG_RT_CNF=0).
  2. Real I/O APIC routing with Legacy 8259 PIC completely masked (0xFF/0xFF) & Local APIC EOI.
  3. Real PCIe MSI (e1000e vector 0x41, AHCI vector 0x42) and MSI-X (NVMe vector 0x43).
  4. Live `/proc/interrupts` and `/sys/fipsos/hwmon` (`sensors`) verification + strict monotonic
     progression of PIT (`0x20`), PS/2 Keyboard (`0x21`), PS/2 Mouse (`0x2C`), HPET, and MSI IRQs.
  5. Clean GUI session using I/O APIC mouse delivery (`IRQ12 -> GSI 12 -> 0x2C`) + clean `q` exit.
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
DISK_PATH = os.path.join(REPO_DIR, "build", "test_v65_sata.img")
NVME_PATH = os.path.join(REPO_DIR, "build", "test_v65_nvme.img")
SERIAL_LOG = os.path.join(REPO_DIR, "build", "test_v65_serial.log")
QMP_PORT = 4499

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
    timeout: float = 12.0,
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


def parse_irq_table(text: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for line in text.splitlines():
        m = re.match(r"^(0x[0-9a-fA-F]+):\s+(\d+)\s+", line.strip())
        if m:
            counts[m.group(1).lower()] = int(m.group(2))
    m_hpet = re.search(r"HPET=ON\s+\(\d+\s+Hz,\s+cnt=(\d+)\)", text)
    if m_hpet:
        counts["hpet"] = int(m_hpet.group(1))
    return counts


def main() -> int:
    print("=== FipSOs v6.5 IOAPIC + MADT ISO + HPET + PCIe ECAM + Live MSI/MSI-X Suite ===")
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
        "-device", "nvme,serial=FIPS65NVME,drive=nvmedisk",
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
        for needle in [
            "FipSOs v6.5",
            "[ostd::acpi]",
            "MCFG@",
            "HPET@",
            "[ostd::ioapic] I/O APIC@",
            "8259_PIC=MASKED",
            "PIT:GSI 2->0x20",
            "[ostd::hpet] HPET activo@",
            "[ostd::bus::ecam] PCIe ECAM (MCFG) activo@",
            "(e1000e-nic) -> Msi vector=0x41",
            "(ahci-sata) -> Msi vector=0x42",
            "(nvme-io) -> MsiX vector=0x43",
        ]:
            assert needle in boot_log, f"Missing boot log marker {needle!r}:\n{boot_log[:4000]}"
        print("[PASS] Booted FipSOs v6.5 with IOAPIC + 8259_MASKED + HPET + ECAM + e1000e(MSI) + AHCI(MSI) + NVMe(MSI-X)")

        run_cli_cmd(qmp, "uname -a", "6.5.0-FipSOs")
        run_cli_cmd(qmp, "sensors", "Interrupciones & Bus: IO-APIC=ACTIVO (8259 Masked=ON)")

        # Trigger live AHCI DMA write + e1000e network TX/RX before inspecting /proc/interrupts
        run_cli_cmd(qmp, "sync", None, timeout=12.0)
        run_cli_cmd(qmp, "ping", None, timeout=15.0)
        time.sleep(0.5)

        intr1 = run_cli_cmd(qmp, "cat /proc/interrupts", "Controller=IO-APIC (8259_MASKED=true", timeout=10.0)
        assert "ECAM=ON" in intr1 and "HPET=ON" in intr1, f"Missing ECAM/HPET active flags:\n{intr1}"
        assert "PCI-MSI" in intr1 and "PCI-MSI-X" in intr1, f"Missing PCI-MSI / PCI-MSI-X bindings:\n{intr1}"
        c1 = parse_irq_table(intr1)
        assert c1.get("0x20", 0) > 0, f"PIT timer IRQ (0x20 via IOAPIC GSI 2) did not fire: {c1}"
        assert c1.get("0x21", 0) > 0, f"PS/2 Keyboard IRQ (0x21 via IOAPIC GSI 1) did not fire: {c1}"
        assert c1.get("0x41", 0) > 0, f"e1000e MSI vector 0x41 did not fire: {c1}"
        assert c1.get("0x42", 0) > 0, f"AHCI MSI vector 0x42 did not fire: {c1}"
        assert c1.get("0x43", 0) > 0, f"NVMe MSI-X vector 0x43 did not fire: {c1}"
        assert c1.get("hpet", 0) > 0, f"HPET counter was 0: {c1}"
        print(f"[PASS] /proc/interrupts #1 counts: {c1}")

        # Open GUI, move mouse cursor + open Live Monitor using I/O APIC IRQ12 (vector 0x2C), screenshot, exit with q
        time.sleep(0.2)
        qmp.send_text("gui\n")
        ok_gui, _ = base.wait_for_serial("[desktop_ui.elf] FipSOs v6.5", timeout=15.0)
        assert ok_gui, f"GUI v6.5 did not launch:\n{base.read_serial()[-800:]}"
        time.sleep(0.6)

        shot_clean = qmp.screendump("shot_v65_clean_desktop")
        ppm_clean = os.path.join(REPO_DIR, "build", "shot_v65_clean_desktop.ppm")
        ppm_files.append(ppm_clean)
        w, h, clean_rgb = load_ppm_rgb(ppm_clean)
        qmp.mouse_x = w // 2
        qmp.mouse_y = h // 2

        taskbar_y = h - 48
        dock_x0 = (w - 384) // 2
        qmp.click_at(dock_x0 + 48 + 20, taskbar_y + 24)
        time.sleep(0.6)

        shot_mon = qmp.screendump("shot_v65_live_monitor")
        ppm_mon = os.path.join(REPO_DIR, "build", "shot_v65_live_monitor.ppm")
        ppm_files.append(ppm_mon)
        _, _, mon_rgb = load_ppm_rgb(ppm_mon)
        assert region_signature(clean_rgb, w, 40, 40, 620, 380) != region_signature(
            mon_rgb, w, 40, 40, 620, 380
        ), "Live Kernel Monitor did not open via I/O APIC mouse IRQ12!"
        print(f"[PASS] GUI opened Live Monitor via IOAPIC PS/2 Mouse -> {shot_mon}")

        pos_q = len(base.read_serial())
        qmp.send_text("q")
        ok_q, _ = base.wait_for_serial("fipsos:/#", timeout=12.0, offset=pos_q)
        assert ok_q and "Sesion grafica finalizada limpiamente" in base.read_serial()[pos_q:], "Clean GUI exit failed"
        print("[PASS] Exited GUI cleanly back to fipsos:/#")

        intr2 = run_cli_cmd(qmp, "cat /proc/interrupts", "i8042-aux", timeout=10.0)
        c2 = parse_irq_table(intr2)
        assert c2.get("0x20", 0) > c1.get("0x20", 0), f"PIT timer ticks did not advance ({c1} -> {c2})"
        assert c2.get("0x2c", 0) > 0, f"PS/2 Mouse IRQ12 (vector 0x2C via IOAPIC GSI 12) stayed 0: {c2}"
        assert c2.get("hpet", 0) > c1.get("hpet", 0), f"HPET counter did not advance ({c1} -> {c2})"
        print(f"[PASS] /proc/interrupts #2 monotonic + Mouse IRQ12={c2.get('0x2c')}: {c2}")

        full_log = base.strip_ansi(base.read_serial())
        assert (
            "UNRECOVERABLE RING 0 EXCEPTION" not in full_log
            and "[FipSOs PANIC]" not in full_log
            and "Triple" not in full_log
        ), "Unexpected kernel panic/fault found in serial log!"
        print("=== ALL FipSOs v6.5 IOAPIC + ECAM + HPET + MSI/MSI-X TESTS PASSED ===")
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
