#!/usr/bin/env python3
"""
FipSOs v6.9 End-to-End Verification:
  1. Unified 1024-slot LRU + Writeback Block Cache & /proc/meminfo cache metrics.
  2. UEFI GPT Partitioning on /dev/nvme0n1 (/dev/nvme0n1p1) + Multi-Volume FAT32 (/mnt/fat0 + /mnt/nvme0).
  3. Event-driven epoll (EPOLLET + EPOLLONESHOT), poll (POLLHUP), select + UDP loopback (/bin/cache_gpt_epoll_probe).
  4. Direct host binary audit of NVME raw disk verifying Protective MBR, Primary/Backup GPT CRC32, and FAT32 VBR at LBA 2048.
  5. Regressions (/bin/io_net_probe, /bin/smp_thread_probe, /bin/vm_cow_probe, /bin/dyn_hello.elf, sensors, GUI v6.9).
"""

import os
import re
import socket
import struct
import subprocess
import threading
import time
import zlib

import test_v51_layer3_suite as base

REPO_DIR = base.REPO_DIR
ISO_PATH = base.ISO_PATH
USB_IMG_PATH = os.path.join(REPO_DIR, "build", "fipsos-baremetal-usb.img")
DISK_PATH = os.path.join(REPO_DIR, "build", "test_v69_sata.img")
NVME_PATH = os.path.join(REPO_DIR, "build", "test_v69_nvme.img")
SERIAL_LOG = os.path.join(REPO_DIR, "build", "test_v69_serial.log")
QMP_PORT = 4502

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
            hdr = txid + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
            question = data[12:]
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


def verify_nvme_gpt_on_host(path: str) -> None:
    total_bytes = os.path.getsize(path)
    total_sectors = total_bytes // 512
    assert total_sectors == 128 * 1024 * 2, f"Unexpected NVMe size sectors={total_sectors}"

    with open(path, "rb") as f:
        lba0 = f.read(512)
        assert lba0[510:512] == b"\x55\xaa", "Missing Protective MBR signature 0x55AA"
        assert lba0[446 + 4] == 0xEE, f"Expected PMBR OSType 0xEE, got {lba0[450]:#x}"

        lba1 = f.read(512)
        assert lba1[0:8] == b"EFI PART", "Missing primary GPT signature"
        hdr_sz = struct.unpack_from("<I", lba1, 12)[0]
        hdr_crc = struct.unpack_from("<I", lba1, 16)[0]
        zeroed = bytearray(lba1[:hdr_sz])
        zeroed[16:20] = b"\x00\x00\x00\x00"
        assert (zlib.crc32(zeroed) & 0xFFFFFFFF) == hdr_crc, "Primary GPT header CRC32 mismatch"

        part_lba, num_entries, entry_sz, entries_crc = struct.unpack_from("<QIII", lba1, 72)
        assert part_lba == 2 and num_entries == 128 and entry_sz == 128
        f.seek(part_lba * 512)
        entries = f.read(num_entries * entry_sz)
        assert (zlib.crc32(entries) & 0xFFFFFFFF) == entries_crc, "Primary GPT entries CRC32 mismatch"
        first_lba, last_lba = struct.unpack_from("<QQ", entries, 32)
        assert first_lba == 2048 and last_lba == total_sectors - 34, (
            f"Unexpected p1 bounds {first_lba}..{last_lba}"
        )

        # Backup GPT header at last LBA
        f.seek((total_sectors - 1) * 512)
        bak_hdr = f.read(512)
        assert bak_hdr[0:8] == b"EFI PART", "Missing backup GPT header"
        bak_crc = struct.unpack_from("<I", bak_hdr, 16)[0]
        bak_zeroed = bytearray(bak_hdr[:hdr_sz])
        bak_zeroed[16:20] = b"\x00\x00\x00\x00"
        assert (zlib.crc32(bak_zeroed) & 0xFFFFFFFF) == bak_crc, "Backup GPT header CRC32 mismatch"

        # FAT32 VBR at LBA 2048
        f.seek(2048 * 512)
        vbr = f.read(512)
        assert vbr[510:512] == b"\x55\xaa" and vbr[0x52:0x5A] == b"FAT32   ", "Invalid FAT32 VBR at LBA 2048"
    print("[PASS] Host raw image GPT Primary/Backup CRC32 + FAT32 VBR verified")


def main() -> int:
    print("=== FipSOs v6.9 LRU Cache + GPT NVMe FAT32 + epoll E2E Suite ===")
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
        "-device", "nvme,serial=FIPS69NVME,drive=nvmedisk",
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
        assert "FipSOs v6.9" in boot_log, f"Missing FipSOs v6.9 boot banner:\n{boot_log[:2000]}"
        print("[PASS] Booted FipSOs v6.9 cleanly")

        run_cli_cmd(qmp, "uname -a", "6.9.0-FipSOs")

        # 1. Multi-disk + GPT partition table + multi-volume FAT32 mounts
        try:
            parts = run_cli_cmd(qmp, "cat /proc/partitions", "nvme0n1p1")
        except AssertionError:
            print("[DEBUG BOOT LOG]\n" + base.strip_ansi(base.read_serial())[:3500])
            raise
        assert "sda" in parts and "nvme0n1" in parts, f"Missing disks in /proc/partitions:\n{parts}"
        run_cli_cmd(qmp, "lsblk", "nvme0n1p1")
        mounts = run_cli_cmd(qmp, "cat /proc/mounts", "/mnt/nvme0")
        assert "/mnt/fat0" in mounts, f"Missing /mnt/fat0 in /proc/mounts:\n{mounts}"
        run_cli_cmd(qmp, "ls /mnt/nvme0", "nvme_ready.txt")

        # 2. Core v6.9 Ring 3 Probe: GPT + NVMe FAT32 + LRU Cache + Writeback sync + epoll/poll/select
        probe_out = run_cli_cmd(qmp, "/bin/cache_gpt_epoll_probe", "[cache_gpt_epoll_probe]", timeout=30.0)
        expected_v69 = (
            "GPT_OK=1 NVME_FS_OK=1 CACHE_LRU_OK=1 WRITEBACK_SYNC_OK=1 "
            "EPOLL_PIPE_ET_OK=1 EPOLL_ONESHOT_OK=1 POLL_HUP_OK=1 EPOLL_UDP_SELECT_OK=1 PASS"
        )
        assert expected_v69 in probe_out, f"cache_gpt_epoll_probe failed:\n{probe_out}"

        # 3. Verify /proc/meminfo cache stats & MSI counts across all hardware vectors
        mem = run_cli_cmd(qmp, "cat /proc/meminfo", "BlockCacheHits:", timeout=10.0)
        assert "BlockCacheWb:" in mem and "BlockCacheDirty:" in mem, f"Missing cache telemetry:\n{mem}"

        # 4. Run v6.8 network/multi-disk probe (DNS wire packet + loopback + SATA/NVMe)
        net_out = run_cli_cmd(qmp, f"/bin/io_net_probe 10.0.2.2 {dns_srv.port}", "[io_net_probe]", timeout=25.0)
        expected_net = "SATA_OK=1 NVME_OK=1 UDP_LO_OK=1 TCP_LO_OK=1 DNS_WIRE_OK=1 RESOLVED=93.184.216.34 PASS"
        assert expected_net in net_out, f"io_net_probe failed:\n{net_out}"
        assert len(dns_srv.queries) >= 1, "Mock DNS server did not receive real UDP wire packet!"

        intr = run_cli_cmd(qmp, "cat /proc/interrupts", "nvme-io", timeout=10.0)
        m_nic = re.search(r"0x41:\s+(\d+)\s+PCI-MSI\s+\S+\s+e1000e-nic", intr)
        m_ahci = re.search(r"0x42:\s+(\d+)\s+PCI-MSI\s+\S+\s+ahci-sata", intr)
        m_nvme = re.search(r"0x43:\s+(\d+)\s+PCI-MSI-X\s+\S+\s+nvme-io", intr)
        m_ap = re.search(r"0x40:\s+(\d+)\s+LAPIC-Timer\s+AP1", intr)
        m_tlb = re.search(r"0x45:\s+(\d+)\s+LAPIC-IPI\s+SMP\s+tlb-shootdown", intr)
        assert m_nic and int(m_nic.group(1)) > 0, f"0x41 MSI == 0:\n{intr}"
        assert m_ahci and int(m_ahci.group(1)) > 0, f"0x42 MSI == 0:\n{intr}"
        assert m_nvme and int(m_nvme.group(1)) > 0, f"0x43 MSI == 0:\n{intr}"
        assert m_ap and int(m_ap.group(1)) > 0 and m_tlb and int(m_tlb.group(1)) > 0, f"SMP vectors missing:\n{intr}"
        print(
            f"[PASS] Hardware MSI verified: e1000e(0x41)={m_nic.group(1)}, "
            f"ahci(0x42)={m_ahci.group(1)}, nvme(0x43)={m_nvme.group(1)}"
        )

        # 5. Sensors + Core regressions
        run_cli_cmd(qmp, "sensors", "[HWMON] FipSOs v6.9", timeout=10.0)
        run_cli_cmd(qmp, "/bin/smp_thread_probe", "SIGRETURN_OK=1 PASS", timeout=25.0)
        run_cli_cmd(qmp, "/bin/vm_cow_probe", "PASS", timeout=20.0)
        run_cli_cmd(qmp, "/bin/dyn_hello.elf", "TLS_SO=1 OK", timeout=12.0)

        # 6. GUI v6.9 verification
        time.sleep(0.2)
        qmp.send_text("gui\n")
        ok_gui, _ = base.wait_for_serial("[desktop_ui.elf] FipSOs v6.9", timeout=15.0)
        assert ok_gui, f"GUI v6.9 did not launch:\n{base.read_serial()[-800:]}"
        time.sleep(0.6)

        qmp.screendump("shot_v69_clean_desktop")
        ppm_clean = os.path.join(REPO_DIR, "build", "shot_v69_clean_desktop.ppm")
        ppm_files.append(ppm_clean)
        w, h, clean_rgb = load_ppm_rgb(ppm_clean)
        qmp.mouse_x = w // 2
        qmp.mouse_y = h // 2

        taskbar_y = h - 48
        dock_x0 = (w - 384) // 2
        qmp.click_at(dock_x0 + 48 + 20, taskbar_y + 24)
        time.sleep(0.6)

        shot_mon = qmp.screendump("shot_v69_live_monitor")
        ppm_mon = os.path.join(REPO_DIR, "build", "shot_v69_live_monitor.ppm")
        ppm_files.append(ppm_mon)
        _, _, mon_rgb = load_ppm_rgb(ppm_mon)
        assert region_signature(clean_rgb, w, 40, 40, 620, 380) != region_signature(
            mon_rgb, w, 40, 40, 620, 380
        ), "Live Kernel Monitor did not open!"
        print(f"[PASS] GUI v6.9 verified -> {shot_mon}")

        pos_q = len(base.read_serial())
        qmp.send_text("q")
        ok_q, _ = base.wait_for_serial("fipsos:/#", timeout=12.0, offset=pos_q)
        assert ok_q and "Sesion grafica finalizada limpiamente" in base.read_serial()[pos_q:], "Clean GUI exit failed"
        print("[PASS] Exited GUI cleanly back to fipsos:/#")

        # Flush dirty sectors cleanly via shell sync before shutting down QEMU
        run_cli_cmd(qmp, "sync", "Cache de bloques", timeout=12.0)

        full_log = base.strip_ansi(base.read_serial())
        assert (
            "UNRECOVERABLE RING 0 EXCEPTION" not in full_log
            and "[FipSOs PANIC]" not in full_log
            and "Triple" not in full_log
        ), "Unexpected kernel panic/fault found in serial log!"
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

    try:
        verify_nvme_gpt_on_host(NVME_PATH)
    finally:
        for temp in [DISK_PATH, NVME_PATH, SERIAL_LOG] + ppm_files:
            if os.path.exists(temp):
                try:
                    os.remove(temp)
                except OSError:
                    pass

    print("=== ALL FipSOs v6.9 CACHE + GPT NVMe + EPOLL TESTS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
