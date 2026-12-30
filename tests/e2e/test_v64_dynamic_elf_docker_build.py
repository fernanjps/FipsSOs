#!/usr/bin/env python3
"""
FipSOs v6.4 End-to-End Verification:
  1. Dynamic ELF64 loader: PT_INTERP (/lib/ld-fipsos.so), ET_DYN PIE relocation,
     System V ABI auxv (AT_PHDR, AT_BASE=0x70000000, AT_ENTRY, AT_RANDOM),
     and TLS SYS_ARCH_PRCTL (ARCH_SET_FS / ARCH_GET_FS + %fs:0) with /lib/libfips_dyn.so.
  2. Real `docker build -t custom/app:1.0 /mnt/fat0/Dockerfile` (FROM, HOSTNAME, MEMLIMIT, ENV, COPY, CMD)
     and `docker import <tar> tar/box:1.0`, followed by `docker run` executing dynamic ELF64 inside chroot.
  3. GUI Live Kernel Monitor container control (`Lanzar Contenedor` button & active counter) + clean `q` exit.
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
DISK_PATH = os.path.join(REPO_DIR, "build", "test_v64_sata.img")
SERIAL_LOG = os.path.join(REPO_DIR, "build", "test_v64_serial.log")
QMP_PORT = 4498

base.DISK_PATH = DISK_PATH
base.SERIAL_LOG = SERIAL_LOG
base.QMP_PORT = QMP_PORT


def create_2g_disk(path: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.exists(path):
        os.remove(path)
    with open(path, "wb") as f:
        f.truncate(2048 * 1024 * 1024)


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


def verify_dyn_hello(out: str, tag: str) -> None:
    assert "[linux_abi::elf] PT_INTERP=\"/lib/ld-fipsos.so\"" in out, f"[{tag}] Missing PT_INTERP load log:\n{out}"
    m = re.search(
        r"\[dyn_hello\] ELF64 ET_DYN PT_INTERP=/lib/ld-fipsos\.so AT_BASE=0x70000000 "
        r"AT_PHDR=0x([0-9a-f]+) AT_ENTRY=0x([0-9a-f]+) AT_RANDOM=0x([0-9a-f]+) "
        r"ARCH_GET_FS=0x([0-9a-f]+) FS0=0xf1956400cafebabe SO=fipsos-dyn-so-6\.4 "
        r"ADD=64 TLS_SO=1 OK",
        out,
    )
    assert m is not None, f"[{tag}] Missing valid dyn_hello telemetry:\n{out}"
    assert int(m.group(3), 16) != 0, f"[{tag}] AT_RANDOM was 0"
    assert int(m.group(4), 16) != 0, f"[{tag}] ARCH_GET_FS was 0"


def main() -> int:
    print("=== FipSOs v6.4 Dynamic ELF64 PT_INTERP + TLS + docker build/import + GUI Suite ===")
    assert os.path.exists(ISO_PATH), f"Missing {ISO_PATH}"
    assert os.path.exists(USB_IMG_PATH), f"Missing {USB_IMG_PATH}"
    create_2g_disk(DISK_PATH)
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
        "-device", "qemu-xhci,id=xhci0",
        "-device", "usb-kbd,bus=xhci0.0",
        "-device", "usb-mouse,bus=xhci0.0",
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
        assert ok, f"Shell prompt not reached. Tail:\n{base.read_serial()[-1200:]}"

        boot_log = base.strip_ansi(base.read_serial())
        assert "FipSOs v6.4" in boot_log, "Missing FipSOs v6.4 boot banner"
        print("[PASS] Booted FipSOs v6.4 cleanly")

        run_cli_cmd(qmp, "uname -a", "6.4.0-FipSOs")

        # 1. Dynamic ELF64 PT_INTERP + ET_DYN + auxv + ARCH_SET_FS / ARCH_GET_FS + libfips_dyn.so
        dyn_host_out = run_cli_cmd(qmp, "/bin/dyn_hello.elf", "TLS_SO=1 OK", timeout=12.0)
        verify_dyn_hello(dyn_host_out, "host_dyn_hello")

        # 2. docker build from real /mnt/fat0/Dockerfile & execution of dynamic ELF64 in isolated chroot
        run_cli_cmd(qmp, "echo FROM fipsos/base:6.4 > /mnt/fat0/Dockerfile")
        run_cli_cmd(qmp, "echo HOSTNAME dyn-ctr >> /mnt/fat0/Dockerfile")
        run_cli_cmd(qmp, "echo MEMLIMIT 16 >> /mnt/fat0/Dockerfile")
        run_cli_cmd(qmp, "echo ENV APP_MODE=v64dyn >> /mnt/fat0/Dockerfile")
        run_cli_cmd(qmp, "echo COPY /mnt/fat0/fipsos.txt /etc/app_info.txt >> /mnt/fat0/Dockerfile")
        run_cli_cmd(qmp, "echo CMD /bin/dyn_hello.elf >> /mnt/fat0/Dockerfile")

        run_cli_cmd(qmp, "docker build -t custom/app:1.0 /mnt/fat0/Dockerfile", "[docker build] Imagen", timeout=15.0)
        imgs = run_cli_cmd(qmp, "docker images", "custom/app")
        assert "Dockerfile" in imgs, f"docker images missing Dockerfile mode:\n{imgs}"

        ctr_dyn_out = run_cli_cmd(qmp, "docker run --name app-box custom/app:1.0", "TLS_SO=1 OK", timeout=15.0)
        verify_dyn_hello(ctr_dyn_out, "docker_build_run")
        run_cli_cmd(qmp, "docker run custom/app:1.0 /bin/cat /etc/app_info.txt", "FipSOs v6.4 FAT32 OK", timeout=12.0)
        run_cli_cmd(qmp, "docker run custom/app:1.0 /bin/uname -a", "dyn-ctr", timeout=12.0)

        # 3. Real .tar archive creation & docker import -> docker run
        run_cli_cmd(
            qmp,
            "busybox tar -cf /mnt/fat0/rootfs_v64.tar -C / bin/dyn_hello.elf lib/ld-fipsos.so lib/libfips_dyn.so",
            timeout=12.0,
        )
        run_cli_cmd(qmp, "docker import /mnt/fat0/rootfs_v64.tar tar/box:1.0", "Importado", timeout=15.0)
        imgs_tar = run_cli_cmd(qmp, "docker images", "tar/box")
        assert "TarRootFS" in imgs_tar, f"docker images missing TarRootFS mode:\n{imgs_tar}"
        tar_dyn_out = run_cli_cmd(qmp, "docker run tar/box:1.0 /bin/dyn_hello.elf", "TLS_SO=1 OK", timeout=15.0)
        verify_dyn_hello(tar_dyn_out, "docker_import_run")

        # 4. GUI v6.4 Live Kernel Monitor container control (`Lanzar Contenedor`) + clean exit
        time.sleep(0.2)
        qmp.send_text("gui\n")
        ok_gui, _ = base.wait_for_serial("[desktop_ui.elf] FipSOs v6.4", timeout=15.0)
        assert ok_gui, f"GUI v6.4 did not launch:\n{base.read_serial()[-800:]}"
        time.sleep(0.8)

        shot_clean = qmp.screendump("shot_v64_clean_desktop")
        ppm_clean = os.path.join(REPO_DIR, "build", "shot_v64_clean_desktop.ppm")
        ppm_files.append(ppm_clean)
        w, h, clean_rgb = load_ppm_rgb(ppm_clean)
        qmp.mouse_x = w // 2
        qmp.mouse_y = h // 2

        taskbar_y = h - 48
        dock_x0 = (w - 384) // 2
        qmp.click_at(dock_x0 + 48 + 20, taskbar_y + 24)
        time.sleep(0.6)
        shot_mon = qmp.screendump("shot_v64_live_monitor")
        ppm_mon = os.path.join(REPO_DIR, "build", "shot_v64_live_monitor.ppm")
        ppm_files.append(ppm_mon)
        _, _, mon_rgb = load_ppm_rgb(ppm_mon)
        assert region_signature(clean_rgb, w, 40, 40, 620, 380) != region_signature(
            mon_rgb, w, 40, 40, 620, 380
        ), "Live Kernel Monitor window did not open!"

        # Click "Lanzar Contenedor" (button at x=24+264..416, y=24+420-36..+26 -> center (364, 421))
        pos_ctr = len(base.read_serial())
        qmp.click_at(364, 421)
        ok_gui_ctr, _ = base.wait_for_serial("[ui_live_monitor] ctr=", timeout=15.0, offset=pos_ctr)
        gui_ctr_tail = base.strip_ansi(base.read_serial()[pos_ctr:])
        assert ok_gui_ctr and "gui-box-1 rc=0 [dyn_hello]" in gui_ctr_tail, (
            f"GUI 'Lanzar Contenedor' did not report clean container output:\n{gui_ctr_tail}"
        )
        time.sleep(0.5)

        shot_ctr = qmp.screendump("shot_v64_gui_container")
        ppm_ctr = os.path.join(REPO_DIR, "build", "shot_v64_gui_container.ppm")
        ppm_files.append(ppm_ctr)
        print(f"[PASS] GUI 'Lanzar Contenedor' ran isolated dynamic ELF -> {shot_ctr}")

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
        print("=== ALL FipSOs v6.4 TESTS PASSED ===")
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
        for temp in [DISK_PATH, SERIAL_LOG] + ppm_files:
            if os.path.exists(temp):
                try:
                    os.remove(temp)
                except OSError:
                    pass


if __name__ == "__main__":
    sys.exit(main())
