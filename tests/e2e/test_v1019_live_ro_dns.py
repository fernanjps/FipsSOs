#!/usr/bin/env python3
"""
FipSOs v10.19.1 End-to-End Live RO Container DNS Overlay, `ps` Pipelines & Volume Hotkeys Suite
(QEMU SMP -smp 4, PROFILE=release, Live RO + USB FAT32 RW + Intel HDA):
  1. Verifies `10.19.1-FipSOs` on 4 CPUs with `/mnt/ext2` mounted Live RO and `/mnt/usb0` RW.
     Runs the QA descriptor lifecycle, /proc cursor and ioctl probe on WITH_PROBES=1 media.
  2. Live RO container `/etc/resolv.conf` & `/etc/hosts` RAM overlay:
     - Updates DNS live via `netcfg static ... 192.168.100.181 200.63.105.194`.
     - Verifies host path `/mnt/ext2/containers/alpine_firefox-rootfs/etc/resolv.conf` AND
       active container chroot `/etc/resolv.conf` & `/etc/hosts` reflect the new DNS immediately
       with exact `st_size` (53 bytes) and NO stale `10.0.2.3`.
     - Verifies write attempts to container `/etc/resolv.conf` fail cleanly (`-EROFS`) on Live RO.
     - Hot-switches DNS again to `1.1.1.1` + `9.9.9.9` and verifies instant reflection (`st_size` 38)
       inside a new container chroot with 0 bytes written to internal SATA/NVMe (QMP + SHA-256).
  3. Verifies `ps` emits structured `PID PPID STAT COMMAND` on `stdout` (`fd 1`) in POSIX pipelines:
     `ps | head -n 1`, `ps | grep fips | wc -l >= 1`, `ps | grep fipsos_sh | wc -l >= 1`,
     and inside desktop PTY `ps | grep desktop | wc -l >= 1`.
  4. Verifies exact Split Dock volume hotkey sequence via QMP PS/2 scancodes:
     `100% -> Super+F2 -> 95% -> Super+F2 -> 90% -> Super+F3 -> 95% -> Super+F1 -> MUTE`
     (plus restore `Super+F1 -> unmute`, `Super+F3 -> 100%`) matching `/proc/fipsos/audio`.
  5. Enforces 0 internal disk writes (QMP + SHA-256), `UsedFr delta = +0`, `QuarantinedFr = 0`,
     `TlbTimeouts = 0`, and zero `[ENOSYS]` / `[USER FAULT]` / panics.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

import test_v102_firefox_wayland as ff
from test_v102_firefox_wayland import base, v72, v73
from test_v106_baremetal_readiness import digest, no_internal_writes
from test_v1013_daily_firefox import create_fat32_usb_128m

EXPECTED_VERSION = "10.19.1-FipSOs"
FF_ROOT = "/mnt/ext2/containers/alpine_firefox-rootfs"
FF_RESOLV = f"{FF_ROOT}/etc/resolv.conf"


def parse_single_int(output: str) -> int:
    nums = [int(ln.strip()) for ln in base.strip_ansi(output).splitlines() if ln.strip().isdigit()]
    assert nums, f"Expected numeric count in output:\n{output}"
    return nums[-1]


def run_suite(iso: str) -> None:
    assert os.path.isfile(iso), f"Missing Live ISO: {iso}"
    assert os.path.isfile(ff.NVME_IMG), f"Missing NVMe disk: {ff.NVME_IMG}"

    with tempfile.TemporaryDirectory(dir="/tmp", prefix="fips_v1019_") as tmp:
        usb_img = os.path.join(tmp, "usb_v1019.img")
        create_fat32_usb_128m(usb_img)
        nvme_img = os.path.join(tmp, "nvme_ro.img")
        shutil.copyfile(ff.NVME_IMG, nvme_img)
        sata_img = os.path.join(tmp, "sata_ro.img")
        v73.create_raw_disk(sata_img, 2048)
        wav_path = os.path.join(tmp, "hda_v1019.wav")
        serial_log = os.path.join(ff.BUILD_DIR, "v1019_live_ro_dns_serial.log")
        if os.path.exists(serial_log):
            os.remove(serial_log)

        nvme_sha0 = digest(Path(nvme_img))
        sata_sha0 = digest(Path(sata_img))
        qmp_port = ff.pick_free_port()
        base.SERIAL_LOG = v73.SERIAL_LOG = ff.SERIAL_LOG = serial_log
        base.QMP_PORT = v73.QMP_PORT = ff.QMP_PORT = qmp_port
        base.DISK_PATH = v73.DISK_PATH = ff.SATA_IMG = sata_img
        v72.ARTIFACT_DIR = v73.ARTIFACT_DIR = ff.BUILD_DIR

        cmd = [
            "qemu-system-x86_64", "-M", "q35,usb=off", "-cpu", "EPYC,+hypervisor,+avx2",
            "-smp", "4", "-m", "2048M", "-display", "none", "-no-reboot", "-no-shutdown",
            "-serial", f"file:{serial_log}",
            "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
            "-device", "qemu-xhci,id=xhci",
            "-drive", f"id=usbstick,file={usb_img},format=raw,if=none",
            "-device", "usb-storage,id=usb0,bus=xhci.0,drive=usbstick",
            "-drive", f"id=satadisk,file={sata_img},format=raw,if=none",
            "-device", "ide-hd,drive=satadisk,bus=ide.0",
            "-drive", f"id=nvmedisk,file={nvme_img},format=raw,if=none",
            "-device", "nvme,serial=FIPS1019NVME,drive=nvmedisk",
            "-netdev", "user,id=net0", "-device", "e1000e,netdev=net0",
            "-audiodev", f"wav,id=audio0,out.frequency=48000,path={wav_path}",
            "-device", "intel-hda", "-device", "hda-duplex,audiodev=audio0",
            "-boot", "d", "-cdrom", iso,
        ]
        proc = subprocess.Popen(cmd)
        qmp = None
        try:
            assert base.wait_for_serial("fipsos:/#", timeout=90.0)[0], base.read_serial()[-1500:]
            qmp = base.QmpClient(qmp_port)
            cli = lambda c, pat="fipsos:/#", t=45.0: v73.run_cli_cmd(qmp, c, pat, timeout=t)

            cli("uname -a", EXPECTED_VERSION)
            mounts = cli("cat /proc/mounts", "/mnt/usb0 vfat rw")
            assert "/dev/nvme0n1p2 /mnt/ext2 ext2 ro" in mounts, mounts
            print("[PASS] Booted 10.19.1-FipSOs SMP 4 in Live RO mode (/mnt/ext2 ro, /mnt/usb0 rw)")

            # Warm up ext2 container chroot + desktop_ui once before steady-state UsedFr baseline.
            cli(f"docker run --name warm1019 {FF_ROOT} /bin/sh -c 'cat /etc/resolv.conf'")
            cli("docker rm -f warm1019")
            off_w = len(base.read_serial())
            v73.send_text_ext(qmp, "gui\n")
            assert base.wait_for_serial("activo en /run/user/0/wayland-0", timeout=30.0, offset=off_w)[0]
            time.sleep(0.4)
            off_we = len(base.read_serial())
            qmp.send_combo(["meta_l", "q"])
            assert base.wait_for_serial("fipsos:/#", timeout=30.0, offset=off_we)[0]
            time.sleep(0.4)

            used_base = v73.parse_used_frames(qmp)
            ff.assert_quarantine_zero(qmp, "pre-test")

            def run_ctr(cmd_str: str, marker: str, timeout: float = 45.0) -> str:
                off = len(base.read_serial())
                v73.send_text_ext(qmp, cmd_str + "\n")
                ok, _ = base.wait_for_serial(marker, timeout=timeout, offset=off)
                assert ok, f"Missing marker {marker!r} for {cmd_str!r}:\n{base.read_serial()[off:][-1200:]}"
                tail_off = base.read_serial().find(marker, off) + len(marker)
                ok2, _ = base.wait_for_serial("fipsos:/#", timeout=20.0, offset=tail_off)
                assert ok2, f"Missing prompt after {marker!r}:\n{base.read_serial()[off:][-1200:]}"
                return base.strip_ansi(base.read_serial()[off:])

            # The release QA ISO contains the syscall probe. Slim media can still run
            # the shell/desktop checks by setting FIPSOS_LIVE_SLIM=1.
            if os.environ.get("FIPSOS_LIVE_SLIM") != "1":
                probe = cli("/bin/v10191_overlay_probe.elf", t=90.0)
                assert "V10191_OVERLAY PASS" in probe, probe[-1600:]
                delta = v73.parse_used_frames(qmp) - used_base
                assert delta == 0, f"overlay FD lifecycle leaked {delta:+d} frames"
                print("[PASS] overlay openat/statx/pread/dup/fork/exec/SIGKILL, /proc and ioctl, UsedFr +0")

            # 1. Live RO dynamic DNS/hosts RAM overlay (host view + chroot view + -EROFS + hot update)
            cli("netcfg static 10.0.2.15 255.255.255.0 10.0.2.2 192.168.100.181 200.63.105.194")
            host_resolv = base.strip_ansi(cli(f"cat {FF_RESOLV}"))
            assert "nameserver 192.168.100.181" in host_resolv, host_resolv
            assert "nameserver 200.63.105.194" in host_resolv, host_resolv
            assert "10.0.2.3" not in host_resolv, host_resolv

            ctr1 = run_ctr(
                f"docker run --name d1 {FF_ROOT} /bin/sh -c "
                "'stat -c SZ=%s /etc/resolv.conf; cat /etc/resolv.conf; cat /etc/hosts; echo D1_DONE'",
                "\nD1_DONE",
            )
            assert "SZ=53" in ctr1, ctr1
            assert "nameserver 192.168.100.181" in ctr1, ctr1
            assert "nameserver 200.63.105.194" in ctr1, ctr1
            assert "10.0.2.3" not in ctr1, ctr1
            assert "127.0.0.1 localhost" in ctr1 and "10.0.2.2 host" in ctr1, ctr1
            cli("docker rm -f d1")

            # Verify Live RO rejects mutating opens on container /etc/resolv.conf (-EROFS)
            ro_host = base.strip_ansi(cli(f"echo hacked > {FF_RESOLV}; echo HOST_RC=$?"))
            assert "HOST_RC=1" in ro_host, ro_host
            ro_ctr = run_ctr(
                f"docker run --name d2 {FF_ROOT} /bin/sh -c "
                "'echo hacked > /etc/resolv.conf 2>&1; echo CTR_RC=$?'",
                "\nCTR_RC=",
            )
            assert "CTR_RC=1" in ro_ctr or "CTR_RC=2" in ro_ctr, ro_ctr
            cli("docker rm -f d2")

            # Second hot DNS switch -> must reflect immediately inside chroot with exact new st_size (38)
            cli("netcfg static 10.0.2.15 255.255.255.0 10.0.2.2 1.1.1.1 9.9.9.9")
            ctr2 = run_ctr(
                f"docker run --name d3 {FF_ROOT} /bin/sh -c "
                "'stat -c SZ=%s /etc/resolv.conf; cat /etc/resolv.conf; echo D3_DONE'",
                "\nD3_DONE",
            )
            assert "SZ=38" in ctr2, ctr2
            assert "nameserver 1.1.1.1" in ctr2 and "nameserver 9.9.9.9" in ctr2, ctr2
            assert "192.168.100.181" not in ctr2 and "10.0.2.3" not in ctr2, ctr2
            cli("docker rm -f d3")
            cli("netcfg dhcp", "DHCP")
            print("[PASS] Live RO container /etc/resolv.conf & /etc/hosts RAM overlay verified (host + chroot + hot DNS + -EROFS)")

            # 2. `ps` stdout output in POSIX pipelines
            ps_hdr = base.strip_ansi(cli("ps | head -n 1"))
            assert "PID" in ps_hdr and "PPID" in ps_hdr and "STAT" in ps_hdr and "COMMAND" in ps_hdr, ps_hdr
            n_fips = parse_single_int(cli("ps | grep fips | wc -l"))
            n_sh = parse_single_int(cli("ps | grep fipsos_sh | wc -l"))
            n_none = parse_single_int(cli("ps | grep __no_such_proc_1019__ | wc -l"))
            assert n_fips >= 1 and n_sh >= 1 and n_none == 0, (n_fips, n_sh, n_none)
            print(f"[PASS] POSIX `ps` pipelines on stdout: fips={n_fips}, fipsos_sh={n_sh}, unmatched={n_none}")

            # 3. Desktop UI: `ps | grep desktop | wc -l` in PTY + exact volume hotkey sequence
            paudio0 = cli("cat /proc/fipsos/audio", "volume=100")
            assert "volume=100" in paudio0 and "mute=0" in paudio0, paudio0

            off_g = len(base.read_serial())
            v73.send_text_ext(qmp, "gui\n")
            assert base.wait_for_serial("activo en /run/user/0/wayland-0", timeout=30.0, offset=off_g)[0]
            time.sleep(0.5)

            # Open integrated PTY terminal and verify `ps | grep desktop | wc -l` writes to stdout
            qmp.send_combo(["meta_l", "t"])
            time.sleep(0.7)
            v73.send_text_ext(qmp, "ps | grep desktop | wc -l > /tmp/ps_desk.out\n")
            time.sleep(0.6)

            # Exact volume sequence: 100% -> Super+F2 -> 95% -> Super+F2 -> 90% -> Super+F3 -> 95% -> Super+F1 -> MUTE
            steps = [
                (["meta_l", "f2"], "[ui_audio] vol=95 mute=0"),
                (["meta_l", "f2"], "[ui_audio] vol=90 mute=0"),
                (["meta_l", "f3"], "[ui_audio] vol=95 mute=0"),
                (["meta_l", "f1"], "[ui_audio] vol=95 mute=1"),
                (["meta_l", "f1"], "[ui_audio] vol=95 mute=0"),
                (["meta_l", "f3"], "[ui_audio] vol=100 mute=0"),
            ]
            for combo, expected_log in steps:
                off_v = len(base.read_serial())
                qmp.send_combo(combo)
                assert base.wait_for_serial(expected_log, timeout=10.0, offset=off_v)[0], (
                    f"Missing '{expected_log}' after {combo}; tail:\n{base.read_serial()[off_v:][-600:]}"
                )
            print("[PASS] Volume hotkeys verified: 100% -> Super+F2(95%) -> Super+F2(90%) -> Super+F3(95%) -> Super+F1(MUTE) -> restore")

            off_ex = len(base.read_serial())
            qmp.send_combo(["meta_l", "q"])
            assert base.wait_for_serial("fipsos:/#", timeout=30.0, offset=off_ex)[0]
            time.sleep(0.4)

            n_desk = parse_single_int(cli("cat /tmp/ps_desk.out"))
            assert n_desk >= 1, f"Expected desktop process count >= 1, got {n_desk}"
            cli("rm /tmp/ps_desk.out")
            paudio1 = cli("cat /proc/fipsos/audio", "volume=100")
            assert "volume=100" in paudio1 and "mute=0" in paudio1, paudio1
            print(f"[PASS] Desktop PTY `ps | grep desktop | wc -l` = {n_desk} and /proc/fipsos/audio restored")

            # 4. Strict zero internal writes + UsedFr +0 + QuarantinedFr 0 + TlbTimeouts 0
            cli("sync")
            no_internal_writes(qmp, ("satadisk", "nvmedisk"))
            used_end = v73.parse_used_frames(qmp)
            delta = used_end - used_base
            assert delta == 0, f"Expected UsedFr delta == 0, got {delta:+d} (base={used_base}, end={used_end})"
            ff.assert_quarantine_zero(qmp, "final")
            hw = cli("cat /sys/fipsos/hwmon")
            tlb_m = re.search(r"TlbTimeouts=(\d+)", hw)
            assert not tlb_m or int(tlb_m.group(1)) == 0, hw

            full = base.strip_ansi(base.read_serial())
            assert "[ENOSYS]" not in full and "[USER FAULT" not in full, full[-1500:]
            assert "[FipSOs PANIC]" not in full and "UNRECOVERABLE RING 0" not in full, full[-1500:]
            print(f"[PASS] Live RO invariants: 0 internal disk writes, UsedFr delta={delta:+d}, QuarantinedFr=0")
        finally:
            v73.stop_qemu(proc, qmp)

        assert digest(Path(nvme_img)) == nvme_sha0, "NVMe image SHA-256 changed in Live RO!"
        assert digest(Path(sata_img)) == sata_sha0, "SATA image SHA-256 changed in Live RO!"
        print("[PASS] NVMe & SATA SHA-256 bit-identical after full v10.19.1 E2E run")


def main() -> int:
    print("=== FipSOs v10.19.1 Live RO DNS Overlay, `ps` Pipelines & Volume Hotkeys E2E Suite (SMP 4) ===")
    iso = os.environ.get("FIPSOS_LIVE_ISO", base.ISO_PATH)
    run_suite(iso)
    print("=== ALL FipSOs v10.19.1 LIVE RO DNS, PS & VOLUME E2E TESTS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
