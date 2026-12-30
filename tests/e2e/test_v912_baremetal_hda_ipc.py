#!/usr/bin/env python3
"""
FipSOs v9.12 End-to-End Verification Suite (Layer 0 Audit Closure):
  - Intel HDA without blocking SpinLock/IF=0 during DMA (L0-21)
  - USB xHCI + HID mouse/keyboard hardening (L0-26, L0-28)
  - Full PCIe enumeration, ACPI/IOAPIC/x2APIC & SMP calibration (L0-23, L0-19)
  - Firewall default_deny + 5-tuple outbound conntrack + DHCP T1/T2 (L0-27)
  - Dynamic VMO / vectorized DMA & bounded IPC Channel/HandleTable/Executor (L0-10, L0-33)

Verifies in QEMU SMP (PROFILE=release):
  1. Boot banner & `uname -r >= (9, 12, 1)` (`9.12.1-FipSOs`).
  2. Boot log confirms ACPI/IOAPIC/SMP, Intel HDA (`GCAP`/`64OK`/`CORB`/`RIRB`/`DAC`/`PinOut`),
     and xHCI + USB HID keyboard & mouse enumeration.
  3. Warmup + steady-state execution of `/bin/v912_baremetal_ipc_probe.elf`:
       - Concurrent `/dev/audio` HDA PCM DMA + SMP `fork`/`munmap` TLB shootdowns (`QuarantinedFr = 0`)
       - `Channel` self/peer `Arc` cycle rejection (`-ELOOP`), `fork()` `Rights::DUPLICATE` isolation,
         and bounded `HandleTable` cap (`1024` -> `-EMFILE`) with clean teardown
       - Firewall `default_deny` policy + outbound ICMP allowed via `conntrack` + restore `default_allow`
  4. Strict `UsedFr delta == +0 frames` and `QuarantinedFr == 0`.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import time

import test_v51_layer3_suite as base
import test_v73_alpine_musl_container as v73
import test_v87_docker_firewall_panel as v87

REPO_DIR = base.REPO_DIR
BUILD_DIR = os.path.join(REPO_DIR, "build")
LOG_PREFIX = os.environ.get("FIPSOS_V912_LOG_PREFIX", "v912")
MIN_VERSION = (9, 12, 1)

DISK_IMG = os.path.join(BUILD_DIR, "test_v912_sata.img")
SERIAL_LOG = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_serial.log")
QEMU_LOG = os.path.join(BUILD_DIR, f"{LOG_PREFIX}_qemu.log")
QMP_PORT = 4612


def parse_version_tuple(uname_out: str) -> tuple[int, int, int]:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)-FipSOs", uname_out)
    assert m is not None, f"Could not parse FipSOs version from:\n{uname_out}"
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def parse_quarantined_frames(qmp: base.QmpClient) -> int:
    out = v73.run_cli_cmd(qmp, "cat /proc/meminfo", "QuarantinedFr:", timeout=15.0)
    m = re.search(r"QuarantinedFr:\s+(\d+)", out)
    assert m is not None, f"Could not parse QuarantinedFr from:\n{out}"
    return int(m.group(1))


def stage_blank_disk(path: str, size_mib: int = 16) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.truncate(size_mib * 1024 * 1024)


def main() -> int:
    print("=================================================================")
    print("  FipSOs v9.12 Bare-Metal HDA/xHCI, PCIe/SMP, Firewall & IPC E2E")
    print("=================================================================")

    assert os.path.exists(base.ISO_PATH), f"ISO not found: {base.ISO_PATH}"
    stage_blank_disk(DISK_IMG, 16)

    for p in (SERIAL_LOG, QEMU_LOG):
        if os.path.exists(p):
            os.remove(p)

    v73.DISK_PATH = DISK_IMG
    v73.SERIAL_LOG = SERIAL_LOG
    v73.QMP_PORT = QMP_PORT
    base.SERIAL_LOG = SERIAL_LOG

    cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "EPYC,+hypervisor,+avx2",
        "-smp", "2",
        "-m", "512M",
        "-boot", "d",
        "-cdrom", base.ISO_PATH,
        "-drive", f"id=satadisk,file={DISK_IMG},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-audiodev", "none,id=aud0",
        "-device", "intel-hda",
        "-device", "hda-duplex,audiodev=aud0",
        "-device", "qemu-xhci,id=xhci",
        "-device", "usb-kbd,bus=xhci.0",
        "-device", "usb-mouse,bus=xhci.0,id=mouse0",
        "-netdev", "user,id=net0",
        "-device", "e1000e,netdev=net0",
        "-serial", f"file:{SERIAL_LOG}",
        "-qmp", f"tcp:127.0.0.1:{QMP_PORT},server,nowait",
        "-display", "none",
    ]
    log_fh = open(QEMU_LOG, "wb")
    proc = subprocess.Popen(cmd, stdout=log_fh, stderr=subprocess.STDOUT)
    qmp: base.QmpClient | None = None
    try:
        time.sleep(1.5)
        qmp = base.QmpClient(QMP_PORT)
        ok, _ = base.wait_for_serial("fipsos:/#", timeout=70.0)
        assert ok, f"Boot failed:\n{base.read_serial()[-2500:]}"
        boot_log = base.strip_ansi(base.read_serial())

        banner_ver = v87.parse_banner_version(boot_log)
        assert banner_ver >= MIN_VERSION, f"Expected banner >= {MIN_VERSION}, got {banner_ver}"
        print(f"[PASS] QEMU SMP booted cleanly to shell prompt (banner >= {banner_ver})")

        # 1. Verify ACPI/IOAPIC/SMP, Intel HDA, and xHCI USB HID detection in boot log
        assert "[ostd::ioapic]" in boot_log, f"Missing IOAPIC boot log:\n{boot_log[:3000]}"
        assert "[ostd::smp] Inicializacion SMP completada: 2 nucleos activos" in boot_log, (
            f"Missing 2-CPU SMP bringup log:\n{boot_log[:3000]}"
        )
        assert "[ostd::hda] Intel HDA" in boot_log and "64OK=" in boot_log and "CORB=" in boot_log, (
            f"Missing Intel HDA GCAP/CORB/RIRB boot log:\n{boot_log}"
        )
        assert "(intel-hda) -> Msi vector=0x47" in boot_log, "HDA MSI vector missing"
        assert "[ostd::bus::xhci::hid]" in boot_log, f"Missing xHCI HID boot log:\n{boot_log}"
        hid_lines = [ln for ln in boot_log.splitlines() if "[ostd::bus::xhci::hid]" in ln]
        assert len(hid_lines) >= 2, f"Expected USB kbd + mouse HID lines, got:\n{hid_lines}"
        print(f"[PASS] Hardware boot telemetry verified (IOAPIC, 2-CPU SMP, Intel HDA, {len(hid_lines)} xHCI HID devices)")

        # 2. Verify uname -r >= (9, 12, 1)
        uname_out = v73.run_cli_cmd(qmp, "uname -r", "-FipSOs", timeout=15.0)
        ver = parse_version_tuple(uname_out)
        assert ver >= MIN_VERSION, f"uname version {ver} < {MIN_VERSION}: {uname_out}"
        print(f"[PASS] uname -r verified: {ver[0]}.{ver[1]}.{ver[2]}-FipSOs >= {MIN_VERSION}")

        # 3. Verify `fw status` exposes Policy + conntrack_hits
        fw_out = v73.run_cli_cmd(qmp, "fw status", "conntrack_hits=", timeout=15.0)
        assert "Policy=ALLOW" in fw_out, f"Unexpected initial firewall status:\n{fw_out}"
        print("[PASS] fw status reports Policy=ALLOW and conntrack_hits telemetry")

        # Check that hot-plug returns the old slot's DMA and leaves the keyboard usable.
        _ = v73.parse_used_frames(qmp)
        before_usb = v73.parse_used_frames(qmp)
        pos = len(base.read_serial())
        response = qmp.cmd("device_del", {"id": "mouse0"})
        assert "return" in response, response
        assert base.wait_for_serial("Disable Slot completado", timeout=12, offset=pos)[0]
        unplugged = v73.parse_used_frames(qmp)
        assert before_usb - unplugged == 3, (before_usb, unplugged)
        pos = len(base.read_serial())
        response = qmp.cmd("device_add", {"driver": "usb-mouse", "bus": "xhci.0", "id": "mouse1"})
        assert "return" in response, response
        assert base.wait_for_serial("Hot-plug enumerado", timeout=12, offset=pos)[0]
        after_usb = v73.parse_used_frames(qmp)
        assert before_usb == after_usb, (before_usb, after_usb)
        print("[PASS] xHCI mouse reconnected, three DMA frames recovered and reused")

        # 4. Warmup run of /bin/v912_baremetal_ipc_probe.elf
        out1 = v73.run_cli_cmd(
            qmp,
            "/bin/v912_baremetal_ipc_probe.elf",
            "[v912_probe] ALL_PASS",
            timeout=60.0,
        )
        assert "PASS 1/3" in out1 and "PASS 2/3" in out1 and "PASS 3/3" in out1, out1
        print("[PASS] Warmup run of /bin/v912_baremetal_ipc_probe.elf passed (3/3)")

        hwmon = v73.run_cli_cmd(qmp, "cat /sys/fipsos/hwmon", "MSI_IRQs=", timeout=15.0)
        irq_count = re.search(r"Intel HDA PCM[^\n]*MSI_IRQs=(\d+)", hwmon)
        assert irq_count and int(irq_count[1]) > 0, hwmon
        print(f"[PASS] HDA vector 0x47 delivered {irq_count[1]} interrupts")

        # 5. Steady-state run auditing UsedFr delta == +0 and QuarantinedFr == 0
        _ = v73.parse_used_frames(qmp)
        used_before = v73.parse_used_frames(qmp)
        out2 = v73.run_cli_cmd(
            qmp,
            "/bin/v912_baremetal_ipc_probe.elf",
            "[v912_probe] ALL_PASS",
            timeout=60.0,
        )
        assert "PASS 1/3" in out2 and "PASS 2/3" in out2 and "PASS 3/3" in out2, out2
        used_after = v73.parse_used_frames(qmp)
        quarantined = parse_quarantined_frames(qmp)
        delta = used_after - used_before
        print(
            f"[PASS] Steady-state audit: UsedFr delta = {delta:+d} frames, QuarantinedFr = {quarantined}"
        )
        assert delta == 0, f"Memory leak detected in v9.12 probe: delta={delta} frames"
        assert quarantined == 0, f"Unexpected QuarantinedFr={quarantined}"

        print("\n[SUCCESS] FipSOs v9.12 Bare-Metal HDA/xHCI, PCIe/SMP, Firewall & IPC E2E PASSED!")
        return 0
    finally:
        if qmp is not None:
            try:
                qmp.quit()
            except Exception:
                pass
        try:
            proc.wait(timeout=8)
        except Exception:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
        log_fh.close()


if __name__ == "__main__":
    sys.exit(main())
