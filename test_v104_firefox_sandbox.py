#!/usr/bin/env python3
"""
FipSOs v10.15.1 End-to-End Firefox 160 Sandbox & Seccomp-BPF Verification Suite (4 CPU SMP):
  1. Boots QEMU SMP (`-smp 4`, `-m 4096M`, `PROFILE=release`) on a disposable copy of the cached
     Alpine Firefox disk image (`build/v102_firefox_disk.img`, never modified/regenerated).
  2. Verifies `uname -a` reports `10.15.1-FipSOs` and 4 online CPUs.
  3. Runs `/bin/v104_seccomp_probe.elf`: verifies cBPF verifier rejections, `SECCOMP_RET_ERRNO`,
     `SECCOMP_RET_TRAP` (`SIGSYS`/`ucontext_t` + `rt_sigreturn`), multithreaded `TSYNC`,
     `SECCOMP_RET_KILL_PROCESS` (0 leaked frames), namespaces + `/proc/self/{uid_map,gid_map,setgroups}`,
     `capget`/`capset`, and `wait4`/`SIGCHLD` stress with zero premature `ECHILD`.
  4. Launches real Firefox 160 in Wayland (`desktop_ui.elf` + `/bin/fips_firefox`) with the real
     Linux content sandbox active (`security.sandbox.content.level = 4`, no `MOZ_DISABLE_*_SANDBOX`):
       - Verifies `[seccomp::ns]` user/PID namespace probes + `[seccomp] filter installed ... tsync=true`
         + a positive delta of the SIGSYS broker counter in /proc/perf.
       - Verifies HTML5+CSS+JS rendering + `shot_v104_firefox_sandbox.png` with NO yellow disabled-sandbox bar.
       - Verifies zero `Tab crash reporter`, zero unhandled `SIGSYS`, zero `waiting for process ... failed with error 10`,
         zero `[ENOSYS]`, zero `[USER FAULT]`.
       - Clean `Ctrl+Q` shutdown (`Firefox exit=0`), `UsedFr delta == +0`, `QuarantinedFr == 0`, `TlbTimeouts == 0`.
  5. Runs `e2fsck -fn` on the ext2 partition after shutdown to verify clean disk integrity.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import time

import test_v102_firefox_wayland as ff
from test_v102_firefox_wayland import base, v72, v73


def has_yellow_sandbox_banner(rgb: bytes, w: int, h: int) -> bool:
    """Checks the Firefox chrome/infobar band (below URL bar, above page orange banner) for a yellow warning bar."""
    yellow_hits = 0
    total = 0
    # Firefox window starts around y=48; URL bar ends ~y=145; an infobar sits around y=148..188.
    # The test page's orange banner is #ff9900 (R>240, G~153, B<20), whereas Firefox's warning
    # infobar is pale/bright yellow (R>220, G>200, B<140).
    for y in range(145, 195, 2):
        row = y * w * 3
        for x in range(w // 4, (3 * w) // 4, 4):
            off = row + x * 3
            r, g, b = rgb[off], rgb[off + 1], rgb[off + 2]
            total += 1
            if r > 220 and g > 200 and b < 140:
                yellow_hits += 1
    return total > 0 and (yellow_hits / total) > 0.25


def main() -> int:
    print("=== FipSOs v10.15.1 Real Firefox 160 Sandbox + Seccomp-BPF E2E Suite ===")
    if not os.path.isfile(ff.NVME_IMG) or os.path.getsize(ff.NVME_IMG) <= 512 * 1024 * 1024:
        raise FileNotFoundError(f"Missing cached Firefox disk image: {ff.NVME_IMG}")
    # Inspect the launch script on the disposable ext2 copy, never on the template.
    if "FIPSOS_ISO_PATH" not in os.environ:
        base.ISO_PATH = os.path.join(ff.BUILD_DIR, "v106_qa_rw.iso")
    assert os.path.exists(base.ISO_PATH), f"Missing {base.ISO_PATH}"

    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        disk = os.path.join(tmp, "v104_firefox_copy.img")
        shutil.copyfile(ff.NVME_IMG, disk)
        ff.SATA_IMG = os.path.join(tmp, "v104_sata.img")
        ff.QMP_PORT = 4634
        ff.SERIAL_LOG = os.path.join(ff.BUILD_DIR, "v10151_sandbox_serial.log")
        v73.SERIAL_LOG = ff.SERIAL_LOG
        v73.QMP_PORT = ff.QMP_PORT
        v73.DISK_PATH = ff.SATA_IMG
        v72.ARTIFACT_DIR = ff.BUILD_DIR
        v73.ARTIFACT_DIR = ff.BUILD_DIR
        base.SERIAL_LOG = ff.SERIAL_LOG

        v73.create_raw_disk(ff.SATA_IMG, 2048)
        httpd, port, reqs = ff.start_test_http_server()
        url = f"http://10.0.2.2:{port}/"
        ppm_files: list[str] = []
        proc = ff.launch_qemu(disk, 4096, 4, daily_copy=True)
        qmp = None
        try:
            ok, _ = base.wait_for_serial("fipsos:/#", timeout=90.0)
            assert ok, f"Boot prompt not reached:\n{base.read_serial()[-1500:]}"

            qmp = base.QmpClient(ff.QMP_PORT)
            uname_out = v73.run_cli_cmd(qmp, "uname -a", "10.15.1-FipSOs", timeout=20.0)
            assert "10.15.1-FipSOs" in uname_out, uname_out
            cpus = v73.run_cli_cmd(qmp, "cat /proc/cpuinfo", "fipsos:/#", timeout=20.0)
            assert re.findall(r"processor\s*:\s*(\d+)", cpus) == ["0", "1", "2", "3"], cpus
            ff.assert_quarantine_zero(qmp, "boot")
            print("[PASS] Booted 10.15.1-FipSOs on 4 CPUs")

            # --- 1. Native Linux seccomp-bpf + SIGSYS + TSYNC + namespaces + wait4/SIGCHLD probe ---
            used_probe_base = v73.parse_used_frames(qmp)
            probe_out = v73.run_cli_cmd(qmp, "/bin/v104_seccomp_probe.elf", "V104_SECCOMP_PROBE PASS", timeout=90.0)
            assert "V104_SECCOMP_PROBE PASS" in probe_out, probe_out[-2000:]
            assert "V104_SECCOMP_PROBE FAIL" not in probe_out, probe_out[-2000:]
            used_probe_after = v73.parse_used_frames(qmp)
            ff.assert_quarantine_zero(qmp, "post-probe")
            assert used_probe_after - used_probe_base == 0, (
                f"v104_seccomp_probe leaked frames: delta={used_probe_after - used_probe_base:+d}"
            )
            print("[PASS] /bin/v104_seccomp_probe.elf PASS (UsedFr delta = +0, QuarantinedFr = 0)")

            # Warm up ext2 + desktop_ui once before steady-state Firefox UsedFr baseline
            v73.run_cli_cmd(
                qmp,
                "ls /mnt/ext2/containers/alpine_firefox-rootfs/usr/lib/firefox",
                "libxul.so",
                timeout=20.0,
            )
            off_w = len(base.read_serial())
            v73.send_text_ext(qmp, "gui\n")
            assert base.wait_for_serial("activo en /run/user/0/wayland-0", timeout=25.0, offset=off_w)[0]
            time.sleep(0.5)
            off_we = len(base.read_serial())
            qmp.send_combo(["meta_l", "q"])
            assert base.wait_for_serial("fipsos:/#", timeout=25.0, offset=off_we)[0]
            time.sleep(0.5)

            def trap_count() -> int:
                report = v73.run_cli_cmd(qmp, "cat /proc/perf", "fipsos:/#", timeout=20.0)
                match = re.search(r"seccomp_traps:\s+(\d+)", report)
                assert match, report[-1000:]
                return int(match[1])

            traps_before = trap_count()
            used_ff_base = v73.parse_used_frames(qmp)
            ff.assert_quarantine_zero(qmp, "pre-firefox")

            # --- 2. Graphical Wayland Firefox 160 with real sandbox active ---
            off_gui = len(base.read_serial())
            v73.send_text_ext(qmp, "gui\n")
            assert base.wait_for_serial("activo en /run/user/0/wayland-0", timeout=25.0, offset=off_gui)[0]
            time.sleep(0.5)

            w, h, _ = ff.dump_rgb(qmp, "shot_v104_pre", ppm_files, save_png=False)
            qmp.mouse_x = w // 2
            qmp.mouse_y = h // 2
            qmp.send_combo(["meta_l", "t"])
            time.sleep(0.6)

            reqs_start = len(reqs)
            off_ff = len(base.read_serial())
            v73.send_text_ext(qmp, f"/bin/fips_firefox --window-size 960,620 {url} & > /dev/tty0\n")
            assert base.wait_for_serial("[wayland] Ventana Wayland wid=", timeout=240.0, offset=off_ff)[0], (
                base.read_serial()[off_ff:][-2500:]
            )
            window = re.search(r"Ventana Wayland wid=\d+ pid=(\d+)", base.read_serial()[off_ff:])
            assert window, "Missing Wayland window PID"
            ff_pid = window.group(1)

            deadline = time.monotonic() + 240.0
            rendered = False
            rgb_ff = b""
            while time.monotonic() < deadline:
                if any(p.startswith("/js-ok?") and "Firefox/160." in ua for p, ua in reqs[reqs_start:]):
                    time.sleep(2.5)
                    _, _, rgb_ff = ff.dump_rgb(qmp, "shot_v104_firefox_sandbox", ppm_files, save_png=True)
                    em, org, cy = ff.has_firefox_page_colors(rgb_ff, w, h)
                    if em and org and cy:
                        rendered = True
                        break
                time.sleep(1.5)
            assert rendered, f"Firefox sandboxed page did not render! reqs={reqs[reqs_start:]}"
            assert not has_yellow_sandbox_banner(rgb_ff, w, h), (
                "Detected yellow disabled-sandbox warning banner in shot_v104_firefox_sandbox.png!"
            )
            print("[PASS] Sandboxed Firefox Wayland rendered HTML+CSS+JS without yellow warning banner")

            ff.verify_wayland_input(qmp, w, h, reqs, reqs_start, ppm_files)

            # Clean shutdown via Ctrl+Q
            off_cls = len(base.read_serial())
            qmp.send_combo(["ctrl", "q"])
            assert base.wait_for_serial(f"Cliente pid={ff_pid} desconectado (EOF)", timeout=240.0, offset=off_cls)[0], (
                base.read_serial()[off_cls:][-2000:]
            )
            assert base.wait_for_serial("[fips_firefox] Firefox exit=0", timeout=120.0, offset=off_cls)[0], (
                base.read_serial()[off_cls:][-2000:]
            )

            off_exit = len(base.read_serial())
            qmp.send_combo(["meta_l", "q"])
            assert base.wait_for_serial("fipsos:/#", timeout=45.0, offset=off_exit)[0]
            time.sleep(1.5)

            # Confirm generated launch script contains NO MOZ_DISABLE_*_SANDBOX
            launch_cat = v73.run_cli_cmd(
                qmp,
                "cat /mnt/ext2/containers/alpine_firefox-rootfs/tmp/fips_ff_launch.sh",
                "fipsos:/#",
                timeout=20.0,
            )
            assert "ALSA_CONFIG_PATH=/tmp/fips_alsa.conf" in launch_cat, launch_cat
            assert not re.search(r"MOZ_DISABLE_\w*SANDBOX", launch_cat), launch_cat

            used_ff_after = v73.parse_used_frames(qmp)
            ff.assert_quarantine_zero(qmp, "post-firefox")
            assert used_ff_after - used_ff_base == 0, (
                f"Sandboxed Firefox frame leak: delta={used_ff_after - used_ff_base:+d}"
            )
            print("[PASS] Sandboxed Firefox exit=0, UsedFr delta = +0 frames, QuarantinedFr = 0, TlbTimeouts = 0")

            ff_log = base.strip_ansi(base.read_serial()[off_ff:])
            assert "[seccomp::ns] clone_ns" in ff_log, "Missing CLONE_NEWUSER probe in Firefox log"
            assert "[seccomp::ns] unshare" in ff_log, "Missing unshare(CLONE_NEWPID) probe in Firefox log"
            assert re.search(r"\[seccomp\] filter installed pid=\d+ .*tsync=true", ff_log), (
                f"Firefox did not install seccomp-bpf TSYNC filter!\n{ff_log[-2500:]}"
            )
            assert "Tab crash reporter" not in ff_log, ff_log[-2000:]
            assert "failed with error 10" not in ff_log, ff_log[-2000:]
            assert "The security sandbox is disabled" not in ff_log, ff_log[-2000:]

            full_log = base.strip_ansi(base.read_serial())
            traps = trap_count() - traps_before
            assert traps > 0, "No broker SIGSYS while Firefox was running"
            assert "[seccomp] SIGSYS trap #" not in full_log
            assert "[seccomp] SIGSYS fatal" not in ff_log and "SIGSYS undeliverable" not in ff_log
            assert "[seccomp] KILL_" not in ff_log
            print(f"[PASS] Firefox SIGSYS delta={traps}, routine serial traps=0")
            assert "[ENOSYS]" not in full_log and "[USER FAULT" not in full_log, full_log[-2500:]
            assert "[FipSOs PANIC]" not in full_log and "UNRECOVERABLE RING 0" not in full_log
            print("[PASS] Real Firefox 160 seccomp-bpf (TSYNC + SIGSYS broker + namespaces) & zero ECHILD verified")
        finally:
            httpd.shutdown()
            v73.stop_qemu(proc, qmp)
            for p in ppm_files:
                if os.path.exists(p):
                    try:
                        os.remove(p)
                    except OSError:
                        pass

        # --- 3. Verify ext2 filesystem integrity with e2fsck -fn ---
        part = os.path.join(tmp, "ext2.img")
        subprocess.run(
            ["dd", f"if={disk}", f"of={part}", "bs=1M", "skip=9", "count=2048", "conv=sparse", "status=none"],
            check=True,
        )
        subprocess.run(["e2fsck", "-fn", part], check=True)
        print("[PASS] e2fsck -fn clean on ext2 volume after sandboxed Firefox session")
        profile = "/containers/alpine_firefox-rootfs/root/.mozilla/firefox/fipsos.default/user.js"
        prefs = subprocess.run(["debugfs", "-R", f"cat {profile}", part],
                               check=True, capture_output=True, text=True).stdout
        levels = re.findall(r'user_pref\("security\.sandbox\.content\.level",\s*(\d+)\)', prefs)
        assert levels == ["4"], levels
        print("[PASS] Firefox 160 profile has content sandbox level 4")

    print("=== ALL FipSOs v10.15.1 FIREFOX SANDBOX & SECCOMP-BPF E2E TESTS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
