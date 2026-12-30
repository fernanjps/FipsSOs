#!/usr/bin/env python3
"""
FipSOs v7.1 End-to-End Verification Suite:
  1. Boot diagnostics: kernel_objects::Executor async Channel+Handle test, DiskFS anti-wipe guard,
     XSAVE64 AVX2, RDSEED/RDRAND ChaCha20 entropy, and uname 7.1.0-FipSOs.
  2. /bin/avx_smp_probe: 2-thread SMP AVX2 YMM0..YMM15 preservation across preemption & rt_sigreturn + munmap/TLB stress.
  3. /bin/v71_soundness_probe: SYS_FIPS_CAP=501 (rights, transfer, fork/exec), AF_UNIX IPC, ChaCha20 getrandom.
  4. DiskFS anti-wipe negative test: boot with non-zero foreign LBA 0/1 SATA image, verify zero sector mutation.
  5. Core regressions (ext2_pc_perf_probe, cache_gpt_epoll_probe, smp_thread_probe, dyn_hello.elf) & GUI screenshots.
"""

import hashlib
import os
import shutil
import subprocess
import time

import test_v51_layer3_suite as base

REPO_DIR = base.REPO_DIR
ISO_PATH = base.ISO_PATH
USB_IMG_PATH = os.path.join(REPO_DIR, "build", "fipsos-baremetal-usb.img")
DISK_PATH = os.path.join(REPO_DIR, "build", "test_v71_sata.img")
SENTINEL_DISK = os.path.join(REPO_DIR, "build", "test_v71_sata_sentinel.img")
NVME_PATH = os.path.join(REPO_DIR, "build", "nvme_v71_test.img")
SERIAL_LOG_1 = os.path.join(REPO_DIR, "build", "test_v71_serial1.log")
SERIAL_LOG_2 = os.path.join(REPO_DIR, "build", "test_v71_serial2.log")
ARTIFACT_DIR = (
    "/mnt/c/Users/Ferna/.gemini/antigravity/brain/4ef4b43d-91a0-44a4-aefe-f8b38846bd63"
    if os.name == "posix"
    else r"C:\Users\Ferna\.gemini\antigravity\brain\4ef4b43d-91a0-44a4-aefe-f8b38846bd63"
)
QMP_PORT = 4504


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


def run_cli_cmd(qmp: base.QmpClient, cmd: str, expected: str | None = None, timeout: float = 25.0) -> str:
    pos = len(base.read_serial())
    t0 = time.monotonic()
    qmp.send_text(cmd + "\n")
    ok_prompt, _ = base.wait_for_serial("fipsos:/#", timeout=timeout, offset=pos)
    elapsed = time.monotonic() - t0
    out = base.strip_ansi(base.read_serial()[pos:])
    assert ok_prompt, f"Command {cmd!r} timed out after {elapsed:.2f}s:\n{out}"
    if expected is not None:
        assert expected in out, f"Command {cmd!r} missing {expected!r}:\n{out}"
    print(f"[PASS] {cmd} ({elapsed:.2f}s)")
    return out


def launch_qemu(serial_log: str, sata_img: str):
    if os.path.exists(serial_log):
        os.remove(serial_log)
    base.DISK_PATH = sata_img
    base.SERIAL_LOG = serial_log
    base.QMP_PORT = QMP_PORT
    qemu_cmd = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cpu", "EPYC,+hypervisor,+avx2",
        "-smp", "2",
        "-m", "2048M",
        "-no-reboot",
        "-no-shutdown",
        "-serial", f"file:{serial_log}",
        "-qmp", f"tcp:127.0.0.1:{QMP_PORT},server,nowait",
        "-drive", f"id=satadisk,file={sata_img},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-drive", f"id=nvmedisk,file={NVME_PATH},format=raw,if=none",
        "-device", "nvme,serial=FIPS71NVME,drive=nvmedisk",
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


def ppm_to_png_artifact(ppm_path: str, png_name: str) -> str:
    os.makedirs(ARTIFACT_DIR, exist_ok=True)
    out_png = os.path.join(ARTIFACT_DIR, png_name)
    # Use PIL or ffmpeg/convert if available; otherwise keep QMP ppm & copy
    try:
        from PIL import Image  # type: ignore
        with Image.open(ppm_path) as im:
            im.save(out_png)
        return out_png
    except Exception:
        pass
    if shutil.which("ffmpeg"):
        subprocess.run(["ffmpeg", "-y", "-i", ppm_path, out_png], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return out_png
    # Pure-Python PNG encoder fallback (RGB8, zlib) so screenshots are always inspectable.
    import struct
    import zlib
    w, h, rgb = load_ppm_rgb(ppm_path)
    raw = b"".join(b"\x00" + rgb[y * w * 3:(y + 1) * w * 3] for y in range(h))

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    with open(out_png, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n")
        f.write(chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)))
        f.write(chunk(b"IDAT", zlib.compress(raw, 6)))
        f.write(chunk(b"IEND", b""))
    return out_png


def run_sentinel_anti_wipe_check() -> None:
    create_raw_disk(SENTINEL_DISK, 32)
    sentinel_lba0 = (b"FIPSOS_V71_ANTI_WIPE_SENTINEL_LBA0!!" + b"\xA5" * 480)[:512]
    sentinel_lba1 = (b"FOREIGN_METADATA_LBA1_UNTOUCHED!!" + b"\x5A" * 480)[:512]
    with open(SENTINEL_DISK, "r+b") as f:
        f.write(sentinel_lba0)
        f.write(sentinel_lba1)
    with open(SENTINEL_DISK, "rb") as f:
        before_hash = hashlib.sha256(f.read(4096)).hexdigest()

    proc = launch_qemu(SERIAL_LOG_2, SENTINEL_DISK)
    qmp = None
    try:
        qmp = base.QmpClient(QMP_PORT)
        ok, _ = base.wait_for_serial("fipsos:/#", timeout=55.0)
        assert ok, f"Sentinel boot prompt not reached:\n{base.read_serial()[-1200:]}"
        boot_log = base.strip_ansi(base.read_serial())
        assert "[DiskFS::guard] Anti-wipe guard verified" in boot_log
        assert "Modo Protegido (Sin formateo)" in boot_log, f"Did not enter Protected Mode:\n{boot_log}"
        assert "[DiskFS] Formateando" not in boot_log, "DiskFS unexpectedly formatted sentinel disk!"
        run_cli_cmd(qmp, "sync", "Cache de bloques", timeout=12.0)
    finally:
        stop_qemu(proc, qmp)

    with open(SENTINEL_DISK, "rb") as f:
        after_head = f.read(4096)
    after_hash = hashlib.sha256(after_head).hexdigest()
    assert after_hash == before_hash, "Sentinel SATA disk sectors LBA 0..7 were mutated!"
    assert after_head[:512] == sentinel_lba0 and after_head[512:1024] == sentinel_lba1
    print("[PASS] DiskFS negative anti-wipe check: non-zero LBA 0/1 completely untouched (SHA-256 identical)")


def main() -> int:
    print("=== FipSOs v7.1 Soundness + XSAVE64 + CAP + DiskFS + AF_UNIX E2E Suite ===")
    assert os.path.exists(ISO_PATH), f"Missing {ISO_PATH}"
    assert os.path.exists(USB_IMG_PATH), f"Missing {USB_IMG_PATH}"
    create_raw_disk(DISK_PATH, 2048)
    create_raw_disk(NVME_PATH, 128)

    ppm_files: list[str] = []
    proc = launch_qemu(SERIAL_LOG_1, DISK_PATH)
    qmp = None
    try:
        qmp = base.QmpClient(QMP_PORT)
        ok, _ = base.wait_for_serial("fipsos:/#", timeout=55.0)
        assert ok, f"Boot prompt not reached:\n{base.read_serial()[-1500:]}"

        boot_log = base.strip_ansi(base.read_serial())
        for needle in [
            "FipSOs v7.1",
            "[kernel_objects::executor] Verificado:",
            "[DiskFS::guard] Anti-wipe guard verified",
            "XSAVE64_MODE=true",
            "[ostd::arch::entropy] ChaCha20 CSPRNG active",
        ]:
            assert needle in boot_log, f"Missing boot check {needle!r}:\n{boot_log[:3500]}"
        print("[PASS] Boot diagnostics verified (v7.1, Executor, DiskFS guard, XSAVE64, ChaCha20 entropy)")

        run_cli_cmd(qmp, "uname -a", "7.1.0-FipSOs")
        run_cli_cmd(qmp, "/bin/avx_smp_probe", "AVX_SMP_PROBE_OK", timeout=35.0)
        cap_out = run_cli_cmd(qmp, "/bin/v71_soundness_probe", "V71_SOUNDNESS_PROBE_OK", timeout=30.0)
        assert "[V71_CAP_CHILD] PASS" in cap_out, f"exec child capability check missing:\n{cap_out}"

        # Core regressions
        v70_out = run_cli_cmd(qmp, "/bin/ext2_pc_perf_probe", "[V70_PROBE] PASS ALL", timeout=35.0)
        assert "[V70_EXT2]" in v70_out and "[V70_PAGECACHE]" in v70_out
        run_cli_cmd(qmp, "/bin/perf top", "FipSOs v7.1 perf top", timeout=10.0)
        run_cli_cmd(qmp, "/bin/cache_gpt_epoll_probe", "EPOLL_UDP_SELECT_OK=1 PASS", timeout=30.0)
        run_cli_cmd(qmp, "/bin/smp_thread_probe", "SIGRETURN_OK=1 PASS", timeout=25.0)
        run_cli_cmd(qmp, "/bin/dyn_hello.elf", "TLS_SO=1 OK", timeout=12.0)

        # GUI v7.1 verification + artifact PNGs
        time.sleep(0.2)
        qmp.send_text("gui\n")
        ok_gui, _ = base.wait_for_serial("[desktop_ui.elf] FipSOs v7.1", timeout=15.0)
        assert ok_gui, f"GUI v7.1 did not launch:\n{base.read_serial()[-800:]}"
        time.sleep(0.6)

        qmp.screendump("shot_v71_clean_desktop")
        ppm_clean = os.path.join(REPO_DIR, "build", "shot_v71_clean_desktop.ppm")
        ppm_files.append(ppm_clean)
        w, h, clean_rgb = load_ppm_rgb(ppm_clean)
        qmp.mouse_x = w // 2
        qmp.mouse_y = h // 2

        taskbar_y = h - 48
        dock_x0 = (w - 384) // 2
        qmp.click_at(dock_x0 + 48 + 20, taskbar_y + 24)
        time.sleep(0.6)

        qmp.screendump("shot_v71_live_monitor")
        ppm_mon = os.path.join(REPO_DIR, "build", "shot_v71_live_monitor.ppm")
        ppm_files.append(ppm_mon)
        _, _, mon_rgb = load_ppm_rgb(ppm_mon)
        assert region_signature(clean_rgb, w, 40, 40, 620, 400) != region_signature(
            mon_rgb, w, 40, 40, 620, 400
        ), "Live Kernel Monitor did not open!"
        p_clean = ppm_to_png_artifact(ppm_clean, "shot_v71_clean_desktop.png")
        p_mon = ppm_to_png_artifact(ppm_mon, "shot_v71_live_monitor.png")
        print(f"[PASS] GUI v7.1 verified -> {p_clean}, {p_mon}")

        pos_q = len(base.read_serial())
        qmp.send_text("q")
        ok_q, _ = base.wait_for_serial("fipsos:/#", timeout=12.0, offset=pos_q)
        assert ok_q and "Sesion grafica finalizada limpiamente" in base.read_serial()[pos_q:], "GUI quit failed"

        full_log = base.strip_ansi(base.read_serial())
        assert (
            "UNRECOVERABLE RING 0 EXCEPTION" not in full_log
            and "[FipSOs PANIC]" not in full_log
            and "Triple" not in full_log
        ), "Kernel fault during v7.1 E2E run!"
    finally:
        stop_qemu(proc, qmp)

    run_sentinel_anti_wipe_check()

    for temp in [DISK_PATH, SENTINEL_DISK, NVME_PATH, SERIAL_LOG_1, SERIAL_LOG_2] + ppm_files:
        if os.path.exists(temp):
            try:
                os.remove(temp)
            except OSError:
                pass

    print("=== ALL FipSOs v7.1 SOUNDNESS, AVX2 XSAVE64, CAP & DISKFS TESTS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
