#!/usr/bin/env python3
"""
FipSOs v6.8 End-to-End Verification:
  1. Multi-Disk Block Layer (/dev/sda SATA AHCI + /dev/nvme0n1 PCIe NVMe + /proc/partitions + lsblk).
  2. Hardware MSI IRQ delivery verification on ALL THREE vectors: 0x41 (e1000e), 0x42 (AHCI), 0x43 (NVMe).
  3. In-kernel Loopback (127.0.0.1 UDP + SMP TCP) and real wire RFC 1035 UDP DNS resolution (/bin/io_net_probe).
  4. /proc/net/dev telemetry, regressions (/bin/smp_thread_probe, /bin/vm_cow_probe, /bin/dyn_hello.elf, sensors),
     and v6.8 GUI + Live Kernel Monitor inspection.
"""

import os
import re
import socket
import struct
import subprocess
import threading
import time

import test_v51_layer3_suite as base

REPO_DIR = base.REPO_DIR
ISO_PATH = base.ISO_PATH
USB_IMG_PATH = os.path.join(REPO_DIR, "build", "fipsos-baremetal-usb.img")
DISK_PATH = os.path.join(REPO_DIR, "build", "test_v68_sata.img")
NVME_PATH = os.path.join(REPO_DIR, "build", "test_v68_nvme.img")
SERIAL_LOG = os.path.join(REPO_DIR, "build", "test_v68_serial.log")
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


class MockDnsServer:
    """Minimal RFC 1035 UDP DNS responder returning A=93.184.216.34 for fipsos.test."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("0.0.0.0", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.stop_ev = threading.Event()
        self.queries: list[bytes] = []
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.stop_ev.set()
        self.thread.join(timeout=2.0)
        self.sock.close()

    def _serve(self) -> None:
        while not self.stop_ev.is_set():
            try:
                data, addr = self.sock.recvfrom(1024)
            except TimeoutError:
                continue
            except OSError:
                break
            if len(data) < 12:
                continue
            self.queries.append(data)
            txid = data[0:2]
            # Standard response (QR=1, RD=1, RA=1), QDCOUNT=1, ANCOUNT=1
            hdr = txid + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
            question = data[12:]
            # Answer using RFC 1035 compression pointer 0xC00C -> offset 12, TYPE=A(1), CLASS=IN(1), TTL=120, RDLEN=4
            answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x78\x00\x04" + bytes([93, 184, 216, 34])
            self.sock.sendto(hdr + question + answer, addr)


def run_cli_cmd(
    qmp: base.QmpClient,
    cmd: str,
    expected_substr: str | None = None,
    timeout: float = 16.0,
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
    print("=== FipSOs v6.8 Multi-Disk IRQ/MSI + UDP + DNS + Loopback E2E Suite ===")
    assert os.path.exists(ISO_PATH), f"Missing {ISO_PATH}"
    assert os.path.exists(USB_IMG_PATH), f"Missing {USB_IMG_PATH}"
    create_raw_disk(DISK_PATH, 2048)
    create_raw_disk(NVME_PATH, 128)
    if os.path.exists(SERIAL_LOG):
        os.remove(SERIAL_LOG)

    dns_srv = MockDnsServer()
    dns_srv.start()
    print(f"[INFO] Host RFC 1035 Mock DNS listening on UDP :{dns_srv.port}")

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
        "-device", "nvme,serial=FIPS68NVME,drive=nvmedisk",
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
        assert "FipSOs v6.8" in boot_log, f"Missing FipSOs v6.8 boot banner:\n{boot_log[:2000]}"
        print("[PASS] Booted FipSOs v6.8 cleanly")

        run_cli_cmd(qmp, "uname -a", "6.8.0-FipSOs")

        # 1. Verify /proc/partitions and shell lsblk expose BOTH SATA sda & PCIe nvme0n1
        parts = run_cli_cmd(qmp, "cat /proc/partitions", "nvme0n1")
        assert "sda" in parts, f"Missing sda in /proc/partitions:\n{parts}"
        run_cli_cmd(qmp, "lsblk", "nvme0n1")

        # 2. Run /bin/io_net_probe (simultaneous SATA/NVMe DMA R/W, UDP & TCP loopback, wire DNS)
        probe_out = run_cli_cmd(qmp, f"/bin/io_net_probe 10.0.2.2 {dns_srv.port}", "[io_net_probe]", timeout=25.0)
        expected = "SATA_OK=1 NVME_OK=1 UDP_LO_OK=1 TCP_LO_OK=1 DNS_WIRE_OK=1 RESOLVED=93.184.216.34 PASS"
        assert expected in probe_out, f"io_net_probe failed ({expected!r}):\n{probe_out}"
        assert len(dns_srv.queries) >= 1, "Mock DNS server did not receive real UDP wire packet from QEMU!"
        print(f"[PASS] io_net_probe + real wire DNS packet count={len(dns_srv.queries)}")

        # 3. Verify hardware MSI counts > 0 on e1000e (0x41), AHCI (0x42), NVMe (0x43) + SMP vectors
        intr = run_cli_cmd(qmp, "cat /proc/interrupts", "nvme-io", timeout=10.0)
        m_nic = re.search(r"0x41:\s+(\d+)\s+PCI-MSI\s+\S+\s+e1000e-nic", intr)
        m_ahci = re.search(r"0x42:\s+(\d+)\s+PCI-MSI\s+\S+\s+ahci-sata", intr)
        m_nvme = re.search(r"0x43:\s+(\d+)\s+PCI-MSI-X\s+\S+\s+nvme-io", intr)
        m_ap = re.search(r"0x40:\s+(\d+)\s+LAPIC-Timer\s+AP1", intr)
        m_tlb = re.search(r"0x45:\s+(\d+)\s+LAPIC-IPI\s+SMP\s+tlb-shootdown", intr)
        assert m_nic and int(m_nic.group(1)) > 0, f"Vector 0x41 e1000e MSI count == 0:\n{intr}"
        assert m_ahci and int(m_ahci.group(1)) > 0, f"Vector 0x42 AHCI MSI count == 0:\n{intr}"
        assert m_nvme and int(m_nvme.group(1)) > 0, f"Vector 0x43 NVMe MSI-X count == 0:\n{intr}"
        assert m_ap and int(m_ap.group(1)) > 0 and m_tlb and int(m_tlb.group(1)) > 0, f"SMP vectors missing:\n{intr}"
        print(
            f"[PASS] Hardware MSI verified: e1000e(0x41)={m_nic.group(1)}, "
            f"ahci(0x42)={m_ahci.group(1)}, nvme(0x43)={m_nvme.group(1)}"
        )

        # 4. Verify /proc/net/dev & sensors
        net_dev = run_cli_cmd(qmp, "cat /proc/net/dev", "lo:", timeout=10.0)
        assert "eth0:" in net_dev and "udp_tx=" in net_dev and "dns_q=" in net_dev, f"Missing telemetry in /proc/net/dev:\n{net_dev}"
        run_cli_cmd(qmp, "sensors", "[HWMON] FipSOs v6.8", timeout=10.0)

        # 5. Regression checks
        run_cli_cmd(qmp, "/bin/smp_thread_probe", "SIGRETURN_OK=1 PASS", timeout=25.0)
        run_cli_cmd(qmp, "/bin/vm_cow_probe", "PASS", timeout=20.0)
        run_cli_cmd(qmp, "/bin/dyn_hello.elf", "TLS_SO=1 OK", timeout=12.0)

        # 6. GUI v6.8 smoke test & clean exit
        time.sleep(0.2)
        qmp.send_text("gui\n")
        ok_gui, _ = base.wait_for_serial("[desktop_ui.elf] FipSOs v6.8", timeout=15.0)
        assert ok_gui, f"GUI v6.8 did not launch:\n{base.read_serial()[-800:]}"
        time.sleep(0.6)

        qmp.screendump("shot_v68_clean_desktop")
        ppm_clean = os.path.join(REPO_DIR, "build", "shot_v68_clean_desktop.ppm")
        ppm_files.append(ppm_clean)
        w, h, clean_rgb = load_ppm_rgb(ppm_clean)
        qmp.mouse_x = w // 2
        qmp.mouse_y = h // 2

        taskbar_y = h - 48
        dock_x0 = (w - 384) // 2
        qmp.click_at(dock_x0 + 48 + 20, taskbar_y + 24)
        time.sleep(0.6)

        shot_mon = qmp.screendump("shot_v68_live_monitor")
        ppm_mon = os.path.join(REPO_DIR, "build", "shot_v68_live_monitor.ppm")
        ppm_files.append(ppm_mon)
        _, _, mon_rgb = load_ppm_rgb(ppm_mon)
        assert region_signature(clean_rgb, w, 40, 40, 620, 380) != region_signature(
            mon_rgb, w, 40, 40, 620, 380
        ), "Live Kernel Monitor did not open!"
        print(f"[PASS] GUI v6.8 verified -> {shot_mon}")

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
        print("=== ALL FipSOs v6.8 MULTI-DISK + UDP + DNS + LOOPBACK TESTS PASSED ===")
        return 0
    finally:
        dns_srv.stop()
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
