#!/usr/bin/env python3
"""
FipSOs v8.0.1 End-to-End Verification Suite:
  - Simultaneous xHCI 3.0 coexistence: usb-kbd + usb-mouse + usb-storage (BOT/SCSI)
  - Auto-mount of USB Mass Storage at /mnt/usb0 (read seed file, write new file + sync)
  - Multi-sector write and host-side raw disk persistence after QEMU shutdown
  - DMA reclamation on detach, native 4 KiB sectors and rejection above 4 KiB
  - Unified telemetry (/sys/fipsos/hwmon & GET /api/status) for usb_msc, xhci_hid, and r8169_self_test
  - Strict physical memory accounting: UsedFr delta = +0 frames
"""

import http.client
import json
import os
import re
import socket
import struct
import subprocess
import time

import test_v51_layer3_suite as base

REPO_DIR = base.REPO_DIR
ISO_PATH = base.ISO_PATH
SATA_DISK = os.path.join(REPO_DIR, "build", "v80_test_sata.img")
USB_DISK = os.path.join(REPO_DIR, "build", "v80_usb_stick.img")
SERIAL_LOG = os.path.join(REPO_DIR, "build", "v106_v801_e2e_serial.log")
QEMU_LOG = os.path.join(REPO_DIR, "build", "v106_v801_e2e_qemu.log")
BAD_SECTOR_LOG = os.path.join(REPO_DIR, "build", "v106_v801_e2e_bad_sector_serial.log")
MINIMUM_VERSION = (8, 0, 1)
BANNER_VERSION_PATTERN = r"FipSOs v(\d+)\.(\d+)(?:\.(\d+))? Framekernel"
UNAME_VERSION_PATTERN = r"\b(\d+)\.(\d+)(?:\.(\d+))?-FipSOs\b"
STATUS_VERSION_PATTERN = r"^(\d+)\.(\d+)(?:\.(\d+))?-FipSOs$"
SEED_TEXT = "FipSOs v8.0.1 USB Mass Storage Seed OK"
WRITTEN_TEXT = "FipSOs_v80_USB_PERSIST_OK_2026"
BULK_PAYLOAD = bytes(range(256)) * 32
BULK_COPY = b'''local src = assert(io.open("/mnt/usb0/bulk_in.bin", "rb"))
local payload = src:read(8192)
src:close()
assert(#payload == 8192)
local dst = assert(io.open("/mnt/usb0/bulk_out.bin", "wb"))
dst:write(payload)
dst:close()
print("V801_BULK_COPIED")
'''


def _version_at_least(text: str, pattern: str, minimum: tuple[int, int, int]) -> bool:
    match = re.search(pattern, text)
    if match is None:
        return False
    major, minor, patch = (int(value or "0") for value in match.groups())
    return (major, minor, patch) >= minimum


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def create_blank_disk(path: str, size_mib: int = 32) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.truncate(size_mib * 1024 * 1024)


def create_fat32_usb_image(path: str, seed_content: bytes) -> None:
    """Builds a 36 MiB MBR + FAT32 raw USB image with `usb_seed.txt` in the root directory."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    total_sectors = 73728  # 36 MiB
    part_start = 2048
    part_sectors = total_sectors - part_start  # 71680
    reserved = 32
    num_fats = 2
    fat_sectors = 560
    root_cluster = 2

    img = bytearray(total_sectors * 512)

    # 1. MBR partition 1 (type 0x0C FAT32 LBA)
    mbr_part = struct.pack("<BBBBBBBBII", 0x00, 0, 0, 0, 0x0C, 0, 0, 0, part_start, part_sectors)
    img[446:462] = mbr_part
    img[510:512] = b"\x55\xAA"

    # 2. FAT32 BPB at LBA 2048
    vbr_off = part_start * 512
    vbr = bytearray(512)
    vbr[0:3] = b"\xEB\x58\x90"
    vbr[3:11] = b"FIPSOS80"
    struct.pack_into("<H", vbr, 11, 512)           # bytes_per_sector
    vbr[13] = 1                                    # sectors_per_cluster (512B)
    struct.pack_into("<H", vbr, 14, reserved)      # reserved_sectors
    vbr[16] = num_fats                             # num_fats
    vbr[21] = 0xF8                                 # media
    struct.pack_into("<I", vbr, 28, part_start)    # hidden_sectors
    struct.pack_into("<I", vbr, 32, part_sectors)  # total_sectors_32
    struct.pack_into("<I", vbr, 36, fat_sectors)   # fat_size_32
    struct.pack_into("<I", vbr, 44, root_cluster)  # root_cluster
    struct.pack_into("<H", vbr, 48, 1)             # fsinfo_sector
    struct.pack_into("<H", vbr, 50, 6)             # backup_boot_sector
    vbr[66] = 0x29
    struct.pack_into("<I", vbr, 67, 0x8020_2026)
    vbr[71:82] = b"FIPSOS_USB0"
    vbr[82:90] = b"FAT32   "
    vbr[510:512] = b"\x55\xAA"
    img[vbr_off:vbr_off + 512] = vbr

    # FSInfo at LBA 2049
    fsi_off = (part_start + 1) * 512
    struct.pack_into("<I", img, fsi_off + 0, 0x41615252)
    struct.pack_into("<I", img, fsi_off + 484, 0x61417272)
    struct.pack_into("<I", img, fsi_off + 488, 0xFFFFFFFF)
    struct.pack_into("<I", img, fsi_off + 492, 4)
    img[fsi_off + 510:fsi_off + 512] = b"\x55\xAA"

    # 3. FAT tables: cluster 0,1 reserved; cluster 2 = root EOC; cluster 3 = usb_seed.txt EOC
    for fidx in range(num_fats):
        fat_off = (part_start + reserved + fidx * fat_sectors) * 512
        struct.pack_into("<IIII", img, fat_off, 0x0FFFFFF8, 0x0FFFFFFF, 0x0FFFFFFF, 0x0FFFFFFF)

    # 4. Root directory and contiguous source data for a multi-sector copy.
    data_start = part_start + reserved + num_fats * fat_sectors
    root_off = data_start * 512
    entry = bytearray(32)
    entry[0:11] = b"USB_SEEDTXT"
    entry[11] = 0x20  # Archive
    struct.pack_into("<H", entry, 20, 0)           # cluster_hi
    struct.pack_into("<H", entry, 26, 3)           # cluster_lo = 3
    struct.pack_into("<I", entry, 28, len(seed_content))
    img[root_off:root_off + 32] = entry

    file_off = (data_start + 1) * 512
    img[file_off:file_off + len(seed_content)] = seed_content

    entry[:11] = b"BULK_IN BIN"
    struct.pack_into("<H", entry, 26, 4)
    struct.pack_into("<I", entry, 28, len(BULK_PAYLOAD))
    img[root_off + 32:root_off + 64] = entry
    chunk_count = len(BULK_PAYLOAD) // 512
    for fidx in range(num_fats):
        fat_off = (part_start + reserved + fidx * fat_sectors) * 512
        for cluster in range(4, 4 + chunk_count):
            next_cluster = cluster + 1 if cluster < 3 + chunk_count else 0x0FFFFFFF
            struct.pack_into("<I", img, fat_off + cluster * 4, next_cluster)
    bulk_off = (data_start + 2) * 512
    img[bulk_off:bulk_off + len(BULK_PAYLOAD)] = BULK_PAYLOAD

    script_cluster = 4 + chunk_count
    entry[:11] = b"BULKCOPYLUA"
    struct.pack_into("<H", entry, 26, script_cluster)
    struct.pack_into("<I", entry, 28, len(BULK_COPY))
    img[root_off + 64:root_off + 96] = entry
    for fidx in range(num_fats):
        fat_off = (part_start + reserved + fidx * fat_sectors) * 512
        struct.pack_into("<I", img, fat_off + script_cluster * 4, 0x0FFFFFFF)
    struct.pack_into("<I", img, fsi_off + 492, script_cluster + 1)
    script_off = bulk_off + len(BULK_PAYLOAD)
    img[script_off:script_off + len(BULK_COPY)] = BULK_COPY

    with open(path, "wb") as f:
        f.write(img)


def read_fat32_root_files_host(path: str) -> dict[str, bytes]:
    """Reads all regular files (supporting LFN and 8.3) from the FAT32 root directory on the host."""
    with open(path, "rb") as f:
        img = f.read()
    part_start = struct.unpack_from("<I", img, 446 + 8)[0]
    vbr_off = part_start * 512
    bps = struct.unpack_from("<H", img, vbr_off + 11)[0]
    spc = img[vbr_off + 13]
    reserved = struct.unpack_from("<H", img, vbr_off + 14)[0]
    num_fats = img[vbr_off + 16]
    fat_sz = struct.unpack_from("<I", img, vbr_off + 36)[0]
    root_clus = struct.unpack_from("<I", img, vbr_off + 44)[0] & 0x0FFFFFFF
    fat_off = (part_start + reserved) * bps
    data_lba = part_start + reserved + num_fats * fat_sz
    clus_bytes = bps * spc

    def read_chain(start_c: int) -> bytes:
        out = bytearray()
        c = start_c
        seen = set()
        while 2 <= c < 0x0FFFFFF8 and c not in seen:
            seen.add(c)
            off = (data_lba + (c - 2) * spc) * bps
            out.extend(img[off:off + clus_bytes])
            c = struct.unpack_from("<I", img, fat_off + c * 4)[0] & 0x0FFFFFFF
        return bytes(out)

    root_data = read_chain(root_clus)
    files: dict[str, bytes] = {}
    lfn_parts: list[tuple[int, str]] = []
    for pos in range(0, len(root_data), 32):
        ent = root_data[pos:pos + 32]
        if ent[0] == 0x00:
            break
        if ent[0] == 0xE5:
            lfn_parts.clear()
            continue
        attr = ent[11]
        if attr == 0x0F:
            seq = ent[0] & 0x3F
            raw_u16 = ent[1:11] + ent[14:26] + ent[28:32]
            chars = []
            for j in range(0, len(raw_u16), 2):
                code = struct.unpack_from("<H", raw_u16, j)[0]
                if code in (0x0000, 0xFFFF):
                    break
                chars.append(chr(code))
            lfn_parts.append((seq, "".join(chars)))
            continue
        if (attr & 0x18) != 0:
            lfn_parts.clear()
            continue
        if lfn_parts:
            lfn_parts.sort(key=lambda x: x[0])
            name = "".join(p[1] for p in lfn_parts).lower()
            lfn_parts.clear()
        else:
            stem = ent[0:8].decode("ascii", errors="ignore").strip()
            ext = ent[8:11].decode("ascii", errors="ignore").strip()
            name = (f"{stem}.{ext}" if ext else stem).lower()
        clus_hi = struct.unpack_from("<H", ent, 20)[0]
        clus_lo = struct.unpack_from("<H", ent, 26)[0]
        size = struct.unpack_from("<I", ent, 28)[0]
        clus = (clus_hi << 16) | clus_lo
        data = read_chain(clus)[:size] if clus >= 2 and size > 0 else b""
        files[name] = data
    return files


def read_log(path: str = SERIAL_LOG) -> str:
    if not os.path.exists(path):
        return ""
    with open(path, "r", errors="replace") as f:
        return base.strip_ansi(f.read())


def wait_log(needle: str, timeout: float = 40.0, start_pos: int = 0, path: str = SERIAL_LOG) -> int:
    deadline = time.time() + timeout
    while time.time() < deadline:
        txt = read_log(path)
        idx = txt.find(needle, start_pos)
        if idx != -1:
            return idx + len(needle)
        time.sleep(0.25)
    tail = read_log(path)[-1200:]
    raise TimeoutError(f"Timeout waiting for '{needle}' in {path}.\nTail:\n{tail}")


def query_used_frames(qmp: base.QmpClient, tag: str) -> int:
    pos = len(read_log())
    qmp.send_text("cat /proc/meminfo\n")
    time.sleep(0.8)
    qmp.send_text(f"echo {tag}\n")
    end_pos = wait_log(tag, timeout=20.0, start_pos=pos)
    snippet = read_log()[pos:end_pos]
    m_tot = re.search(r"MemTotal:\s+(\d+)\s+kB", snippet)
    m_free = re.search(r"MemFree:\s+(\d+)\s+kB", snippet)
    assert m_tot and m_free, f"MemTotal/MemFree not found for {tag} in:\n{snippet}"
    return (int(m_tot.group(1)) - int(m_free.group(1))) // 4


def http_req(port: int, method: str, path: str, headers: dict[str, str] | None = None) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15.0)
    try:
        conn.request(method, path, headers=dict(headers or {}))
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def run_qemu(command: list[str], qmp_port: int, run, serial_log: str = SERIAL_LOG) -> None:
    if os.path.exists(serial_log):
        os.remove(serial_log)
    with open(QEMU_LOG, "a") as qlog:
        proc = subprocess.Popen(command, stdout=qlog, stderr=subprocess.STDOUT)
    try:
        qmp = base.QmpClient(qmp_port, timeout=25.0)
        try:
            run(qmp)
            assert "return" in qmp.cmd("quit")
        finally:
            qmp.close()
        assert proc.wait(timeout=15) == 0, "QEMU did not shut down cleanly"
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def main() -> int:
    assert os.path.exists(ISO_PATH), f"Missing ISO: {ISO_PATH}"
    create_blank_disk(SATA_DISK, 32)
    create_fat32_usb_image(USB_DISK, (SEED_TEXT + "\n").encode("ascii"))
    with open(QEMU_LOG, "w"):
        pass

    qmp_port = pick_free_port()
    host_port = pick_free_port()
    while host_port == qmp_port:
        host_port = pick_free_port()

    qemu_cmd = [
        "qemu-system-x86_64",
        "-M", "q35,usb=off",
        "-device", "qemu-xhci,id=xhci",
        "-device", "usb-kbd,bus=xhci.0",
        "-device", "usb-mouse,bus=xhci.0",
        "-drive", f"id=usbstick,file={USB_DISK},format=raw,if=none,cache=writeback",
        "-device", "usb-storage,id=usb0,bus=xhci.0,drive=usbstick",
        "-cpu", "max",
        "-smp", "2",
        "-m", "512M",
        "-cdrom", ISO_PATH,
        "-boot", "d",
        "-drive", f"id=satadisk,file={SATA_DISK},if=none,format=raw",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{host_port}-:8080",
        "-device", "e1000e,netdev=net0",
        "-serial", f"file:{SERIAL_LOG}",
        "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
        "-display", "none",
        "-no-reboot",
    ]
    print(f"[v8.0.1] Launching QEMU (xHCI kbd+mouse+usb-storage, hostfwd 127.0.0.1:{host_port} -> :8080)...")

    def exercise_mounted_usb(qmp: base.QmpClient) -> None:
        wait_log(" Framekernel", timeout=45.0)
        wait_log("fipsos:/#", timeout=30.0)
        boot = read_log()
        assert _version_at_least(boot, BANNER_VERSION_PATTERN, MINIMUM_VERSION), (
            f"Missing minimum-version Framekernel banner:\n{boot[-2500:]}"
        )
        assert "Teclado USB HID" in boot, "Missing USB HID Keyboard on xHCI"
        assert "Raton USB HID" in boot, "Missing USB HID Mouse on xHCI"
        assert "[ostd::bus::xhci::msc]" in boot, "Missing USB Mass Storage enumeration on xHCI"
        assert "montado en /mnt/usb0" in boot, "USB Mass Storage did not auto-mount at /mnt/usb0"
        print("[v8.0.1] Coexistence Boot PASS: xHCI enumerated kbd + mouse + usb-storage -> /mnt/usb0.")

        # 1. uname -a meets the minimum supported version.
        pos = len(read_log())
        qmp.send_text("uname -a\n")
        end_pos = wait_log("-FipSOs", timeout=15.0, start_pos=pos)
        uname_output = read_log()[pos:end_pos]
        assert _version_at_least(uname_output, UNAME_VERSION_PATTERN, MINIMUM_VERSION), uname_output
        print(f"[v8.0.1] uname -a PASS: {uname_output.strip()}")

        # 2. Read seed file from /mnt/usb0/usb_seed.txt
        pos = len(read_log())
        qmp.send_text("cat /mnt/usb0/usb_seed.txt\n")
        wait_log(SEED_TEXT, timeout=15.0, start_pos=pos)
        print("[v8.0.1] USB MSC Read PASS: /mnt/usb0/usb_seed.txt verified.")

        # 3. Write new file /mnt/usb0/fipsos_v80_written.txt + sync + read back
        qmp.send_text(f"echo {WRITTEN_TEXT} > /mnt/usb0/fipsos_v80_written.txt\n")
        time.sleep(0.6)
        pos = len(read_log())
        qmp.send_text("lua /mnt/usb0/bulkcopy.lua\n")
        wait_log("V801_BULK_COPIED", timeout=20.0, start_pos=pos)
        pos = len(read_log())
        qmp.send_text("sync\n")
        wait_log("sync: Cache de bloques LRU volcada", timeout=15.0, start_pos=pos)
        pos = len(read_log())
        qmp.send_text("cat /mnt/usb0/fipsos_v80_written.txt\n")
        wait_log(WRITTEN_TEXT, timeout=15.0, start_pos=pos)
        print("[v8.0.1] USB MSC Write+Sync PASS: /mnt/usb0/fipsos_v80_written.txt written and read back.")

        # 4. Exercise USB HID mouse after MSC I/O to verify zero disruption
        qmp.cmd("input-send-event", {"events": [{"type": "rel", "data": {"axis": "x", "value": 16}}]})
        time.sleep(0.2)

        # 5. Check /sys/fipsos/hwmon for [USB-MSC] and r8169_self_test=PASS 10/10
        pos = len(read_log())
        qmp.send_text("cat /sys/fipsos/hwmon\n")
        time.sleep(0.6)
        qmp.send_text("echo V80_HW_END\n")
        end_pos = wait_log("V80_HW_END", timeout=15.0, start_pos=pos)
        hw = read_log()[pos:end_pos]
        assert "[USB-MSC]" in hw and "/mnt/usb0" in hw, f"USB-MSC missing in hwmon:\n{hw}"
        assert "r8169_self_test=PASS 10/10" in hw, f"r8169_self_test missing/failed in hwmon:\n{hw}"
        print("[v8.0.1] hwmon PASS: [USB-MSC] (/mnt/usb0) and r8169_self_test=PASS 10/10 verified.")

        # 6. Warmup UsedFr, start webpanel, verify GET /api/status, stop webpanel, check UsedFr delta = +0
        _ = query_used_frames(qmp, "V80_WARMUP")
        used_before = query_used_frames(qmp, "V80_BEFORE")
        print(f"[v8.0.1] Baseline UsedFr (before webpanel): {used_before}")

        pos = len(read_log())
        qmp.send_text("webpanel start\n")
        panel_end = wait_log(" ACTIVO", timeout=15.0, start_pos=pos)
        panel_output = read_log()[pos:panel_end]
        panel_version_pattern = r"Panel Web Hibrido FipSOs v(\d+)\.(\d+)(?:\.(\d+))? ACTIVO"
        assert _version_at_least(panel_output, panel_version_pattern, MINIMUM_VERSION), panel_output
        tok_pos = wait_log("Token activo: ", timeout=15.0, start_pos=pos)
        deadline = time.monotonic() + 5.0
        token_line = ""
        while time.monotonic() < deadline:
            token_line, nl, _ = read_log()[tok_pos:].partition("\n")
            if nl:
                break
            time.sleep(0.05)
        token = token_line.strip()
        assert re.fullmatch(r"[a-f0-9]{48}", token), f"Bad token: {token!r}"

        st, data = http_req(host_port, "GET", "/api/status", {"Authorization": f"Bearer {token}"})
        assert st == 200, f"GET /api/status status={st}"
        js = json.loads(data.decode("utf-8"))
        status_version = js.get("version")
        assert isinstance(status_version, str) and _version_at_least(
            status_version, STATUS_VERSION_PATTERN, MINIMUM_VERSION
        ), js
        drv = js["drivers"]
        assert drv["r8169_self_test"] == {"passed": True, "checks": 10, "total": 10}, drv
        msc = drv["usb_msc"]
        assert msc["present"] is True and msc["mounted"] is True and msc["mount_point"] == "/mnt/usb0", msc
        assert msc["capacity_mib"] >= 30, msc
        hid = drv["xhci_hid"]
        assert hid["kbd"] >= 1 and hid["mouse"] >= 1 and hid["events"] > 0, hid
        print(
            f"[v8.0.1] GET /api/status PASS: usb_msc={msc['vendor']} {msc['product']} "
            f"({msc['capacity_mib']} MiB @ {msc['mount_point']}), r8169_self_test=PASS (10/10), "
            f"xhci_hid=kbd:{hid['kbd']}/mouse:{hid['mouse']}/ev:{hid['events']}"
        )

        pos = len(read_log())
        qmp.send_text("webpanel stop\n")
        wait_log("Panel Web detenido limpiamente", timeout=15.0, start_pos=pos)
        used_after = query_used_frames(qmp, "V80_AFTER")
        delta = used_after - used_before
        print(f"[v8.0.1] UsedFr before={used_before}, after={used_after}, delta={delta:+d} frames")
        assert delta == 0, f"Memory leak detected: UsedFr delta = {delta:+d}"
        pos = len(read_log())
        assert "return" in qmp.cmd("device_del", {"id": "usb0"})
        wait_log("Disable Slot completado", timeout=15.0, start_pos=pos)
        used_detached = query_used_frames(qmp, "V801_DETACHED")
        dma_frames = 8  # Output/input contexts, EP0, bulk ring and four bounce pages.
        detach_delta = used_detached - (used_after - dma_frames)
        print(f"[v8.0.1] USB detach: {used_after - used_detached} DMA frames reclaimed, UsedFr delta = {detach_delta:+d} frames")
        assert detach_delta == 0, f"USB detach leaked frames: {detach_delta:+d}"
        pos = len(read_log())
        qmp.send_text("cat /mnt/usb0/usb_seed.txt\n")
        wait_log("fipsos:/#", timeout=15.0, start_pos=pos)
        assert SEED_TEXT not in read_log()[pos:], "Detached FAT32 volume still exposes cached storage"

    run_qemu(qemu_cmd, qmp_port, exercise_mounted_usb)

    # 7. Host-side persistence verification on raw USB disk image
    host_files = read_fat32_root_files_host(USB_DISK)
    assert "fipsos_v80_written.txt" in host_files, (
        f"Written file missing from host USB image! Found: {list(host_files.keys())}"
    )
    persisted = host_files["fipsos_v80_written.txt"].decode("ascii", errors="replace").strip()
    assert persisted == WRITTEN_TEXT, f"Host-side content mismatch: expected {WRITTEN_TEXT!r}, got {persisted!r}"
    print(f"[v8.0.1] Host Persistence PASS: fipsos_v80_written.txt == {persisted!r} on raw USB image!")

    assert host_files.get("bulk_out.bin") == BULK_PAYLOAD, "Multi-sector copy corrupted on disk"
    print("[v8.0.1] Host Persistence PASS: 8 KiB binary copy verified after shutdown.")

    def with_sectors(size: int, log: str) -> list[str]:
        command = [
            arg + f",logical_block_size={size},physical_block_size={size}"
            if arg.startswith("usb-storage,") else arg for arg in qemu_cmd
        ]
        command[command.index("-serial") + 1] = f"file:{log}"
        return command

    native_log = os.path.join(REPO_DIR, "build", "v106_v801_4k_serial.log")

    def check_native_4k(qmp: base.QmpClient) -> None:
        pos = wait_log("fipsos:/#", timeout=45.0, path=native_log)
        boot = read_log(native_log)
        assert "blk x 4096 B" in boot and "montado en /mnt/usb0" in boot, boot[-1200:]
        qmp.send_text("cat /mnt/usb0/fipsos_v80_written.txt\n")
        wait_log(WRITTEN_TEXT, timeout=15.0, start_pos=pos, path=native_log)

    run_qemu(with_sectors(4096, native_log), qmp_port, check_native_4k, serial_log=native_log)
    print("[v8.0.1] Read back the persisted file using native 4 KiB sectors.")

    def reject_unsupported_sector_size(qmp: base.QmpClient) -> None:
        wait_log("fipsos:/#", timeout=45.0, path=BAD_SECTOR_LOG)
        boot = read_log(BAD_SECTOR_LOG)
        assert "tamano de bloque SCSI no soportado" in boot, boot[-1200:]
        assert "Disable Slot completado durante enumeracion" in boot, boot[-1200:]
        assert "montado en /mnt/usb0" not in boot, "Unsupported disk was mounted"
        assert "Teclado USB HID" in boot and "Raton USB HID" in boot
        pos = len(boot)
        qmp.send_text("uname -r\n")
        end_pos = wait_log("-FipSOs", timeout=15.0, start_pos=pos, path=BAD_SECTOR_LOG)
        uname_output = read_log(BAD_SECTOR_LOG)[pos:end_pos]
        assert _version_at_least(uname_output, UNAME_VERSION_PATTERN, MINIMUM_VERSION), uname_output

    unsupported_cmd = with_sectors(8192, BAD_SECTOR_LOG)
    run_qemu(unsupported_cmd, qmp_port, reject_unsupported_sector_size, serial_log=BAD_SECTOR_LOG)
    print("[v8.0.1] Unsupported 8 KiB sectors rejected and slot disabled. HID stayed available.")

    print("\n=== FipSOs v8.0.1 E2E Suite (xHCI USB MSC + HID + r8169 Self-Test): ALL PASS ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
