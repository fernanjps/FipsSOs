#!/usr/bin/env python3
"""
FipSOs v7.0 End-to-End Verification Suite:
  1. UEFI GPT dual-partition NVMe (p1 FAT32 + p2 ext2) & modular R/W ext2 (/mnt/ext2, >12 single-indirect blocks).
  2. VFS & ext2 Hard Links (nlink=2->1) + Fast/Slow Symlinks (lstat vs stat, readlink, -ELOOP, chroot jail).
  3. Unified 4 KiB Page Cache w/ MAP_SHARED + fork() live RAM coherence + msync writeback + 0-frame leak.
  4. Event Profiler (/bin/perf stat, perf top, SYS_PERF_EVENT_OPEN=298, /proc/perf, GUI Live Monitor).
  5. Regressions (cache_gpt_epoll_probe, io_net_probe, smp_thread_probe, dyn_hello.elf, docker) + GUI v7.0 screenshots.
  6. Cold Reboot Persistence verification reusing the same NVMe raw disk image.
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
DISK_PATH = os.path.join(REPO_DIR, "build", "test_v70_sata.img")
NVME_PATH = os.path.join(REPO_DIR, "build", "nvme_v70_test.img")
SERIAL_LOG_1 = os.path.join(REPO_DIR, "build", "test_v70_serial1.log")
SERIAL_LOG_2 = os.path.join(REPO_DIR, "build", "test_v70_serial2.log")
QMP_PORT = 4503

GUID_MS_BASIC_DATA = bytes([0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7])
GUID_LINUX_FS      = bytes([0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4])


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
    """Minimal RFC 1035 UDP DNS responder returning A=93.184.216.34."""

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
            hdr = data[0:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
            answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x78\x00\x04" + bytes([93, 184, 216, 34])
            self.sock.sendto(hdr + data[12:] + answer, addr)


def run_cli_cmd(
    qmp: base.QmpClient,
    cmd: str,
    expected_substr: str | None = None,
    timeout: float = 20.0,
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


def verify_nvme_dual_gpt_host(path: str) -> None:
    total_bytes = os.path.getsize(path)
    total_sectors = total_bytes // 512
    assert total_sectors == 128 * 1024 * 2, f"Unexpected NVMe size sectors={total_sectors}"

    with open(path, "rb") as f:
        lba0 = f.read(512)
        assert lba0[510:512] == b"\x55\xaa" and lba0[446 + 4] == 0xEE, "Invalid PMBR"

        lba1 = f.read(512)
        assert lba1[0:8] == b"EFI PART", "Missing primary GPT signature"
        hdr_sz = struct.unpack_from("<I", lba1, 12)[0]
        hdr_crc = struct.unpack_from("<I", lba1, 16)[0]
        zeroed = bytearray(lba1[:hdr_sz])
        zeroed[16:20] = b"\x00\x00\x00\x00"
        assert (zlib.crc32(zeroed) & 0xFFFFFFFF) == hdr_crc, "Primary GPT header CRC32 mismatch"

        part_lba, num_entries, entry_sz, entries_crc = struct.unpack_from("<QIII", lba1, 72)
        f.seek(part_lba * 512)
        entries = f.read(num_entries * entry_sz)
        assert (zlib.crc32(entries) & 0xFFFFFFFF) == entries_crc, "GPT entries CRC32 mismatch"

        p1_guid = entries[0:16]
        p1_first, p1_last = struct.unpack_from("<QQ", entries, 32)
        assert p1_guid == GUID_MS_BASIC_DATA and p1_first == 2048 and p1_last == (total_sectors // 2) - 1

        p2_guid = entries[128:128 + 16]
        p2_first, p2_last = struct.unpack_from("<QQ", entries, 128 + 32)
        assert p2_guid == GUID_LINUX_FS and p2_first == total_sectors // 2 and p2_last == total_sectors - 34

        # Check ext2 superblock magic 0xEF53 at partition 2 byte offset 1024
        f.seek(p2_first * 512 + 1024)
        sb = f.read(128)
        magic = struct.unpack_from("<H", sb, 56)[0]
        assert magic == 0xEF53, f"Expected ext2 magic 0xEF53 on p2, got {magic:#x}"

    print(f"[PASS] Host dual GPT verified: p1 FAT32 ({p1_first}..{p1_last}) + p2 ext2 0xEF53 ({p2_first}..{p2_last})")


def launch_qemu(serial_log: str):
    if os.path.exists(serial_log):
        os.remove(serial_log)
    base.DISK_PATH = DISK_PATH
    base.SERIAL_LOG = serial_log
    base.QMP_PORT = QMP_PORT
    qemu_cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "EPYC,+hypervisor",
        "-smp", "2",
        "-m", "2048M",
        "-no-reboot",
        "-no-shutdown",
        "-serial", f"file:{serial_log}",
        "-qmp", f"tcp:127.0.0.1:{QMP_PORT},server,nowait",
        "-drive", f"id=satadisk,file={DISK_PATH},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-drive", f"id=nvmedisk,file={NVME_PATH},format=raw,if=none",
        "-device", "nvme,serial=FIPS70NVME,drive=nvmedisk",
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


def main() -> int:
    print("=== FipSOs v7.0 ext2 + VFS Links + Page Cache (MAP_SHARED) + perf E2E Suite ===")
    assert os.path.exists(ISO_PATH), f"Missing {ISO_PATH}"
    assert os.path.exists(USB_IMG_PATH), f"Missing {USB_IMG_PATH}"
    create_raw_disk(DISK_PATH, 2048)
    create_raw_disk(NVME_PATH, 128)

    dns_srv = MockDnsServer()
    dns_srv.start()
    print(f"[INFO] Host RFC 1035 Mock DNS listening on UDP :{dns_srv.port}")

    ppm_files: list[str] = []
    # Boot #1: Format/mount, full probes, perf stat, regressions, GUI v7.0 screenshots, sync
    proc = launch_qemu(SERIAL_LOG_1)
    qmp = None
    try:
        qmp = base.QmpClient(QMP_PORT)
        ok, _ = base.wait_for_serial("fipsos:/#", timeout=55.0)
        assert ok, f"Boot #1 prompt not reached. Tail:\n{base.read_serial()[-1500:]}"

        boot_log = base.strip_ansi(base.read_serial())
        assert "FipSOs v7.0" in boot_log, f"Missing FipSOs v7.0 banner:\n{boot_log[:2000]}"
        assert "[ext2] Montado /dev/nvme0n1p2 en /mnt/ext2" in boot_log, "ext2 mount log missing"
        print("[PASS] Boot #1 FipSOs v7.0 + /mnt/ext2 auto-init verified")

        run_cli_cmd(qmp, "uname -a", "7.0.0-FipSOs")
        parts = run_cli_cmd(qmp, "cat /proc/partitions", "nvme0n1p2")
        assert "nvme0n1p1" in parts and "sda" in parts, f"Unexpected partitions:\n{parts}"
        mounts = run_cli_cmd(qmp, "cat /proc/mounts", "/mnt/ext2")
        assert "/mnt/fat0" in mounts and "/mnt/nvme0" in mounts, f"Unexpected mounts:\n{mounts}"

        # 1. Core v7.0 probe (ext2 R/W >12 indirect blocks, hardlinks, symlinks/-ELOOP/chroot, MAP_SHARED+msync+0 leak, perf)
        v70_out = run_cli_cmd(qmp, "/bin/ext2_pc_perf_probe", "[V70_PROBE] PASS ALL", timeout=35.0)
        for tag in ["[V70_EXT2]", "[V70_LINKS]", "[V70_PAGECACHE]", "[V70_PERF]"]:
            assert tag in v70_out, f"Missing {tag} in probe output:\n{v70_out}"

        # 2. /bin/perf stat /bin/vm_cow_probe & /bin/perf top
        pstat = run_cli_cmd(qmp, "/bin/perf stat /bin/vm_cow_probe", "[perf_stat]", timeout=25.0)
        assert "PASS" in pstat and "cow-faults" in pstat and "syscalls" in pstat, f"perf stat failed:\n{pstat}"
        m_sys = re.search(r"(\d+)\s+syscalls", pstat)
        m_cow = re.search(r"(\d+)\s+cow-faults", pstat)
        assert m_sys and int(m_sys.group(1)) > 5 and m_cow and int(m_cow.group(1)) > 0, (
            f"Expected positive deltas in perf stat:\n{pstat}"
        )
        run_cli_cmd(qmp, "/bin/perf top", "FipSOs v7.0 perf top", timeout=10.0)

        # 3. Core regressions
        cache_out = run_cli_cmd(qmp, "/bin/cache_gpt_epoll_probe", "EPOLL_UDP_SELECT_OK=1 PASS", timeout=30.0)
        assert "GPT_OK=1" in cache_out
        net_out = run_cli_cmd(qmp, f"/bin/io_net_probe 10.0.2.2 {dns_srv.port}", "DNS_WIRE_OK=1", timeout=25.0)
        assert "RESOLVED=93.184.216.34 PASS" in net_out and len(dns_srv.queries) >= 1
        run_cli_cmd(qmp, "/bin/smp_thread_probe", "SIGRETURN_OK=1 PASS", timeout=25.0)
        run_cli_cmd(qmp, "/bin/dyn_hello.elf", "TLS_SO=1 OK", timeout=12.0)
        run_cli_cmd(qmp, "/bin/docker ps", "HOSTNAME", timeout=10.0)

        # 4. GUI v7.0 verification & screendumps
        time.sleep(0.2)
        qmp.send_text("gui\n")
        ok_gui, _ = base.wait_for_serial("[desktop_ui.elf] FipSOs v7.0", timeout=15.0)
        assert ok_gui, f"GUI v7.0 did not launch:\n{base.read_serial()[-800:]}"
        time.sleep(0.6)

        qmp.screendump("shot_v70_clean_desktop")
        ppm_clean = os.path.join(REPO_DIR, "build", "shot_v70_clean_desktop.ppm")
        ppm_files.append(ppm_clean)
        w, h, clean_rgb = load_ppm_rgb(ppm_clean)
        qmp.mouse_x = w // 2
        qmp.mouse_y = h // 2

        taskbar_y = h - 48
        dock_x0 = (w - 384) // 2
        qmp.click_at(dock_x0 + 48 + 20, taskbar_y + 24)
        time.sleep(0.6)

        shot_mon = qmp.screendump("shot_v70_live_monitor")
        ppm_mon = os.path.join(REPO_DIR, "build", "shot_v70_live_monitor.ppm")
        ppm_files.append(ppm_mon)
        _, _, mon_rgb = load_ppm_rgb(ppm_mon)
        assert region_signature(clean_rgb, w, 40, 40, 620, 400) != region_signature(
            mon_rgb, w, 40, 40, 620, 400
        ), "Live Kernel Monitor did not open!"
        print(f"[PASS] GUI v7.0 verified -> {shot_mon}")

        pos_q = len(base.read_serial())
        qmp.send_text("q")
        ok_q, _ = base.wait_for_serial("fipsos:/#", timeout=12.0, offset=pos_q)
        assert ok_q and "Sesion grafica finalizada limpiamente" in base.read_serial()[pos_q:], "GUI quit failed"

        run_cli_cmd(qmp, "sync", "Cache de bloques", timeout=12.0)

        full_log = base.strip_ansi(base.read_serial())
        assert (
            "UNRECOVERABLE RING 0 EXCEPTION" not in full_log
            and "[FipSOs PANIC]" not in full_log
            and "Triple" not in full_log
        ), "Kernel fault in Boot #1!"
    finally:
        dns_srv.stop()
        stop_qemu(proc, qmp)

    # Host binary verification on NVMe image before cold reboot
    verify_nvme_dual_gpt_host(NVME_PATH)

    # Boot #2: Cold reboot persistence reusing exact same NVME_PATH and DISK_PATH
    proc2 = launch_qemu(SERIAL_LOG_2)
    qmp2 = None
    try:
        qmp2 = base.QmpClient(QMP_PORT)
        ok2, _ = base.wait_for_serial("fipsos:/#", timeout=55.0)
        assert ok2, f"Boot #2 prompt not reached:\n{base.read_serial()[-1500:]}"

        boot2_log = base.strip_ansi(base.read_serial())
        assert "[ext2] Superbloque existente 0xEF53 detectado" in boot2_log, (
            f"ext2 superblock was not detected on cold reboot:\n{boot2_log[:2500]}"
        )
        run_cli_cmd(qmp2, "/bin/ext2_pc_perf_probe --verify-persist", "[V70_PERSIST_OK]", timeout=20.0)
        print("[PASS] Boot #2 cold reboot ext2 + indirect + hardlink + symlink + msync persistence verified!")
    finally:
        stop_qemu(proc2, qmp2)
        for temp in [DISK_PATH, NVME_PATH, SERIAL_LOG_1, SERIAL_LOG_2] + ppm_files:
            if os.path.exists(temp):
                try:
                    os.remove(temp)
                except OSError:
                    pass

    print("=== ALL FipSOs v7.0 EXT2 + LINKS + PAGE CACHE + PERF TESTS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
