#!/usr/bin/env python3
"""
FipSOs v10.19.0 End-to-End POSIX Shell & /bin/fips_pkg Ecosystem Suite
(QEMU SMP -smp 4, PROFILE=release, Live RO + USB FAT32 RW, 2 sequential boots):
  - Boot 1:
    1. Verifies new POSIX shell pipelines, redirections, conditionals, and commands:
       `find | grep | sort | wc`, `head`, `tail`, `cut`, `env`/`export`/`unset`, `which`,
       `df`, `free`, `ps`, `chmod`, `>`, `>>`, `<`, `2>`, `$?`, `&&`, `||`, `;`.
    2. Runs `fips_pkg update` and `fips_pkg search` against a local HTTP mirror serving
       real compiled x86_64 `.apk` packages.
    3. Verifies strict rejection of tampered SHA-256 (`bad-sha`), path traversal (`bad-trav`),
       and symlink escape (`bad-sym`) with zero partial extraction.
    4. Installs `fips-hello` (auto-resolving direct `D:fips-data` dependency) and `fips-wldemo`
       (Wayland GUI app with `.desktop`) into `/mnt/usb0/fips_apps`.
    5. Runs `fips_hello` directly from `fipsos_sh`, launches `wl_demo` in the Wayland desktop
       (verifying real compositor window + Start Menu manifest detection + clean exit),
       and compiles/runs a local C program in `/tmp` with `/bin/tcc`.
  - Boot 2 (cold reboot):
    1. Confirms both packages persist in `fips_pkg list` (USB RW) and execute across reboot.
    2. Verifies `fips_pkg remove` removes files cleanly and updates `fips_pkg list`.
    3. Verifies `--ephemeral` install/run/remove in RAM (`/tmp/fips_apps`).
    4. Enforces 0 bytes written on internal SATA/NVMe (QMP + SHA-256), `UsedFr delta = +0`,
       `QuarantinedFr = 0`, `TlbTimeouts = 0`, and zero `[ENOSYS]` / `[USER FAULT]`.
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

import test_v102_firefox_wayland as ff
from test_v102_firefox_wayland import base, v72, v73
from test_v106_baremetal_readiness import digest, no_internal_writes
from test_v1013_daily_firefox import create_fat32_usb_128m
from v1018_pkg_fixtures import build_apk_repo, start_repo_server

EXPECTED_VERSION = "10.19.0-FipSOs"


def launch_live_usb_qemu(iso: str, usb_img: str, sata_img: str, nvme_img: str,
                         serial_log: str, qmp_port: int) -> subprocess.Popen:
    if os.path.exists(serial_log):
        os.remove(serial_log)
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
        "-device", "nvme,serial=FIPS1018NVME,drive=nvmedisk",
        "-netdev", "user,id=net0", "-device", "e1000e,netdev=net0",
        "-boot", "d", "-cdrom", iso,
    ]
    return subprocess.Popen(cmd)


def run_boot1(iso: str, usb_img: str, sata_img: str, nvme_img: str, repo_url: str, port: int) -> None:
    print("\n=== Boot 1: POSIX shell + fips_pkg update/search/security/install/CLI/Wayland + tcc ===")
    serial_log = os.path.join(ff.BUILD_DIR, "v1018_boot1_serial.log")
    qmp_port = ff.pick_free_port()
    proc = launch_live_usb_qemu(iso, usb_img, sata_img, nvme_img, serial_log, qmp_port)
    qmp = None
    try:
        assert base.wait_for_serial("fipsos:/#", timeout=90.0)[0], base.read_serial()[-1500:]
        qmp = base.QmpClient(qmp_port)
        cli = lambda c, pat="fipsos:/#", t=45.0: v73.run_cli_cmd(qmp, c, pat, timeout=t)

        cli("uname -a", EXPECTED_VERSION)
        mounts = cli("cat /proc/mounts", "/mnt/usb0 vfat rw")
        assert "/dev/nvme0n1p2 /mnt/ext2 ext2 ro" in mounts, mounts

        # 1. POSIX shell commands, multi-stage pipelines, redirections, conditionals, $?, env
        pipe_out = cli("find /bin -type f | grep fips_ | sort -r | wc -l")
        assert any(line.strip().isdigit() and int(line.strip()) >= 5 for line in pipe_out.splitlines()), pipe_out

        cli("echo 'z:3:end' > /tmp/sh18.txt && echo 'a:1:top' >> /tmp/sh18.txt && echo 'a:1:top' >> /tmp/sh18.txt")
        cut_out = cli("cat < /tmp/sh18.txt | sort -u | cut -d : -f 1,3 | head -n 1")
        assert "a:top" in cut_out, cut_out
        tail_out = cli("cat /tmp/sh18.txt | grep -i -n z | tail -n 1")
        assert "1:z:3:end" in tail_out, tail_out
        cond_out = cli("false && echo NO || echo COND_OK; false; echo RC=$?")
        assert "COND_OK" in cond_out and "RC=1" in cond_out, cond_out
        err_out = cli("cat /tmp/does_not_exist_1018 2> /tmp/sh18.err; cat /tmp/sh18.err")
        assert "No existe" in err_out, err_out
        env_out = cli("export V1018_ENV=shell_ok && env | grep V1018_ENV && unset V1018_ENV")
        assert "V1018_ENV=shell_ok" in env_out, env_out
        which_out = cli("which fips_pkg")
        assert "/bin/fips_pkg" in which_out, which_out
        df_out = cli("df -h")
        assert "/mnt/usb0" in df_out, df_out
        free_out = cli("free -m")
        assert "Mem:" in free_out, free_out
        ps_out = cli("ps")
        assert "PID" in ps_out or "fipsos_sh" in ps_out, ps_out
        cli("chmod 755 /tmp/sh18.txt && rm /tmp/sh18.txt && rm /tmp/sh18.err")
        print("[PASS] Boot 1: POSIX shell commands, pipes (find|grep|sort|wc), redirects, &&/||/$?, env/df/free/ps/chmod")

        # 2. fips_pkg update + search
        upd = cli(f"fips_pkg update --repo {repo_url}", "Indice actualizado", t=60.0)
        assert "/mnt/usb0/fips_apps [USB RW]" in upd, upd
        srch = cli("fips_pkg search wayland", "fips-wldemo")
        assert "fips-wldemo" in srch, srch
        print("[PASS] Boot 1: fips_pkg update & search on USB RW")

        # 3. Security rejections: tampered SHA-256, path traversal, symlink escape
        r_sha = cli(f"fips_pkg install bad-sha --repo {repo_url}", "SHA256_MISMATCH")
        assert "SHA256_MISMATCH" in r_sha, r_sha
        r_trv = cli(f"fips_pkg install bad-trav --repo {repo_url}", "PATH_TRAVERSAL")
        assert "PATH_TRAVERSAL" in r_trv, r_trv
        r_sym = cli(f"fips_pkg install bad-sym --repo {repo_url}", "PATH_TRAVERSAL")
        assert "PATH_TRAVERSAL" in r_sym, r_sym
        chk = cli("ls /mnt/usb0/fips_apps/usr/bin")
        assert "bad_sha_bin" not in chk and "trap_partial" not in chk and "trap_sym_partial" not in chk, chk
        print("[PASS] Boot 1: fips_pkg rejected tampered SHA-256, ../ traversal & symlink escape (0 partial files)")

        # 4. Install real CLI (with D: dependency) + real Wayland GUI package to USB RW
        ins_cli = cli(f"fips_pkg install fips-hello --repo {repo_url}", "Instalado fips-hello", t=60.0)
        assert "Instalado fips-data" in ins_cli and "[USB RW]" in ins_cli, ins_cli
        ins_gui = cli(f"fips_pkg install fips-wldemo --repo {repo_url}", "Instalado fips-wldemo", t=60.0)
        assert "[GUI Wayland]" in ins_gui and "[USB RW]" in ins_gui, ins_gui

        # 5. Execute installed CLI directly from shell (PATH + /mnt/usb0/fips_apps/usr/bin lookup)
        hello_out = cli("fips_hello boot1_direct")
        assert "FIPS_HELLO_CLI_OK arg=boot1_direct dep=FIPS_DEP_DATA_1018" in hello_out, hello_out
        which_cli = cli("which fips_hello")
        assert "/mnt/usb0/fips_apps/usr/bin/fips_hello" in which_cli, which_cli
        print("[PASS] Boot 1: installed CLI fips_hello + D: dep executed directly from shell")

        # 6. Verify Wayland GUI package in real desktop compositor + Start Menu manifest detection
        off_g = len(base.read_serial())
        v73.send_text_ext(qmp, "gui\n")
        assert base.wait_for_serial("activo en /run/user/0/wayland-0", timeout=30.0, offset=off_g)[0]
        time.sleep(0.5)

        # Open Start Menu (Super) -> confirms reload picked up WL Demo App from /mnt/usb0/fips_apps/apps.conf
        off_m = len(base.read_serial())
        qmp.send_key("meta_l")
        assert base.wait_for_serial("[ui_start_menu] Manifiesto cargado: 10 apps externas", timeout=15.0, offset=off_m)[0], (
            base.read_serial()[off_m:][-1000:]
        )
        # Filter for "wldemo" and press Enter -> launches via /bin/fips_pkg run!
        off_wl = len(base.read_serial())
        v73.send_text_ext(qmp, "wldemo\n")
        assert base.wait_for_serial("[wayland] Ventana Wayland wid=", timeout=30.0, offset=off_wl)[0], (
            base.read_serial()[off_wl:][-1500:]
        )
        assert base.wait_for_serial("[wl_demo] WINDOW_ACTIVE_OK", timeout=20.0, offset=off_wl)[0]
        assert base.wait_for_serial("[wl_demo] CLEAN_EXIT", timeout=20.0, offset=off_wl)[0]
        assert base.wait_for_serial("desconectado (EOF)", timeout=20.0, offset=off_wl)[0]

        off_ex = len(base.read_serial())
        qmp.send_combo(["meta_l", "q"])
        assert base.wait_for_serial("fipsos:/#", timeout=30.0, offset=off_ex)[0]
        print("[PASS] Boot 1: Wayland GUI .apk launched via Start Menu -> /bin/fips_pkg run, window created & closed cleanly")

        # 7. Compile and run local C program in /tmp with /bin/tcc
        cli(f"/bin/fips_fetch.elf http://10.0.2.2:{port}/local_tcc.c > /tmp/local_tcc.c", "salida redirigida")
        cli("/bin/tcc /tmp/local_tcc.c -o /tmp/local_tcc.elf")
        tcc_out = cli("/tmp/local_tcc.elf", "TCC_LOCAL_V1018_OK")
        assert "TCC_LOCAL_V1018_OK sum=55" in tcc_out, tcc_out
        cli("rm /tmp/local_tcc.c && rm /tmp/local_tcc.elf")
        print("[PASS] Boot 1: /bin/tcc compiled and ran local C program in /tmp")

        cli("sync")
        no_internal_writes(qmp, ("satadisk", "nvmedisk"))
        ff.assert_quarantine_zero(qmp, "boot1")
        full1 = base.strip_ansi(base.read_serial())
        assert "[ENOSYS]" not in full1 and "[USER FAULT" not in full1
        assert "[FipSOs PANIC]" not in full1 and "UNRECOVERABLE RING 0" not in full1
    finally:
        v73.stop_qemu(proc, qmp)


def run_boot2(iso: str, usb_img: str, sata_img: str, nvme_img: str, repo_url: str) -> None:
    print("\n=== Boot 2 (Cold Reboot): USB persistence, fips_pkg remove, --ephemeral RAM & UsedFr +0 ===")
    serial_log = os.path.join(ff.BUILD_DIR, "v1018_boot2_serial.log")
    qmp_port = ff.pick_free_port()
    proc = launch_live_usb_qemu(iso, usb_img, sata_img, nvme_img, serial_log, qmp_port)
    qmp = None
    try:
        assert base.wait_for_serial("fipsos:/#", timeout=90.0)[0], base.read_serial()[-1500:]
        qmp = base.QmpClient(qmp_port)
        cli = lambda c, pat="fipsos:/#", t=45.0: v73.run_cli_cmd(qmp, c, pat, timeout=t)

        cli("uname -a", EXPECTED_VERSION)
        cli("cat /proc/mounts", "/mnt/usb0 vfat rw")

        # 1. Confirm USB persistence across cold reboot
        lst = cli("fips_pkg list", "fips-wldemo")
        assert "fips-hello" in lst and "fips-wldemo" in lst and "USB RW" in lst, lst
        h2 = cli("fips_hello boot2_persist")
        assert "FIPS_HELLO_CLI_OK arg=boot2_persist dep=FIPS_DEP_DATA_1018" in h2, h2

        # Confirm GUI app still launches cleanly after reboot
        off_g = len(base.read_serial())
        v73.send_text_ext(qmp, "gui\n")
        assert base.wait_for_serial("activo en /run/user/0/wayland-0", timeout=30.0, offset=off_g)[0]
        time.sleep(0.5)
        qmp.send_combo(["meta_l", "t"])
        time.sleep(0.6)
        off_r = len(base.read_serial())
        v73.send_text_ext(qmp, "fips_pkg run wl_demo\n")
        assert base.wait_for_serial("[wayland] Ventana Wayland wid=", timeout=30.0, offset=off_r)[0]
        assert base.wait_for_serial("desconectado (EOF)", timeout=20.0, offset=off_r)[0]
        assert "status=0x0 (exit=0)" in base.read_serial()[off_r:], base.read_serial()[off_r:][-800:]
        off_ex = len(base.read_serial())
        qmp.send_combo(["meta_l", "q"])
        assert base.wait_for_serial("fipsos:/#", timeout=30.0, offset=off_ex)[0]
        print("[PASS] Boot 2: fips-hello & fips-wldemo persisted across reboot on USB FAT32 RW")

        # Steady-state baseline for UsedFr delta = +0 check across remove + ephemeral RAM lifecycle
        used_base = v73.parse_used_frames(qmp)
        ff.assert_quarantine_zero(qmp, "boot2-base")

        # 2. Clean uninstall from USB RW
        rm1 = cli("fips_pkg remove fips-hello", "Eliminado 'fips-hello'")
        assert "USB RW" in rm1, rm1
        rm2 = cli("fips_pkg remove fips-wldemo", "Eliminado 'fips-wldemo'")
        assert "USB RW" in rm2, rm2
        rm3 = cli("fips_pkg remove fips-data", "Eliminado 'fips-data'")
        assert "USB RW" in rm3, rm3
        lst_after = cli("fips_pkg list")
        assert "fips-hello" not in lst_after and "fips-wldemo" not in lst_after, lst_after
        print("[PASS] Boot 2: fips_pkg remove cleanly removed packages from USB RW")

        # 3. Verify --ephemeral in RAM (/tmp/fips_apps) + clean removal -> UsedFr delta = +0
        eph_ins = cli(f"fips_pkg install fips-hello --ephemeral --repo {repo_url}", "Instalado fips-hello", t=60.0)
        assert "/tmp/fips_apps [RAM]" in eph_ins, eph_ins
        eph_lst = cli("fips_pkg list --ephemeral", "fips-hello")
        assert "RAM" in eph_lst, eph_lst
        eph_run = cli("fips_pkg run --ephemeral fips_hello ram_ok")
        assert "FIPS_HELLO_CLI_OK arg=ram_ok dep=FIPS_DEP_DATA_1018" in eph_run, eph_run
        cli("fips_pkg remove --ephemeral fips-hello", "Eliminado 'fips-hello'")
        cli("fips_pkg remove --ephemeral fips-data", "Eliminado 'fips-data'")
        # A wrapped input line redraws the prompt before the command runs.
        # Keep each cleanup command short and verify its own completion.
        for name in ("db/APKINDEX", "db/repo.url", "db/installed.idx", "apps.conf"):
            cli(f"rm /tmp/fips_apps/{name}", "eliminado correctamente")
        # remove already prunes the empty usr/bin after removing fips_hello.
        for suffix in ("/db/files", "/db", "/usr/lib", "/usr", ""):
            cli(f"rmdir /tmp/fips_apps{suffix}", "eliminado correctamente")
        print("[PASS] Boot 2: --ephemeral install/list/run/remove in RAM verified")

        cli("sync")
        no_internal_writes(qmp, ("satadisk", "nvmedisk"))
        ff.assert_quarantine_zero(qmp, "boot2-final")
        used_after = v73.parse_used_frames(qmp)
        delta = used_after - used_base
        assert delta == 0, f"Frame leak detected in Boot 2: {used_base} -> {used_after} (delta={delta:+d})"
        full2 = base.strip_ansi(base.read_serial())
        assert "[ENOSYS]" not in full2 and "[USER FAULT" not in full2
        assert "[FipSOs PANIC]" not in full2 and "UNRECOVERABLE RING 0" not in full2
        print(f"[PASS] Boot 2: Live RO 0 internal writes, UsedFr delta = {delta:+d}, QuarantinedFr = 0, TlbTimeouts = 0")
    finally:
        v73.stop_qemu(proc, qmp)


def main() -> int:
    print("=== FipSOs v10.19.0 Userland Shell & /bin/fips_pkg E2E Suite (Live RO + USB RW + SMP 4) ===")
    iso = os.environ.get("FIPSOS_LIVE_ISO", base.ISO_PATH)
    assert os.path.isfile(iso), f"Missing Live ISO: {iso}"
    assert os.path.isfile(ff.NVME_IMG), f"Missing NVMe disk: {ff.NVME_IMG}"

    with tempfile.TemporaryDirectory(dir="/tmp", prefix="fips_v1018_") as tmp:
        repo_files = build_apk_repo(tmp)
        srv, port = start_repo_server(repo_files)
        repo_url = f"http://10.0.2.2:{port}"
        try:
            usb_img = os.path.join(tmp, "usb_v1018.img")
            create_fat32_usb_128m(usb_img)
            nvme_img = os.path.join(tmp, "nvme_ro.img")
            shutil.copyfile(ff.NVME_IMG, nvme_img)
            sata_img = os.path.join(tmp, "sata_ro.img")
            v73.create_raw_disk(sata_img, 2048)

            nvme_sha0 = digest(Path(nvme_img))
            sata_sha0 = digest(Path(sata_img))

            run_boot1(iso, usb_img, sata_img, nvme_img, repo_url, port)
            assert digest(Path(nvme_img)) == nvme_sha0, "Boot 1 modified NVMe!"
            assert digest(Path(sata_img)) == sata_sha0, "Boot 1 modified SATA!"

            run_boot2(iso, usb_img, sata_img, nvme_img, repo_url)
            assert digest(Path(nvme_img)) == nvme_sha0, "Boot 2 modified NVMe!"
            assert digest(Path(sata_img)) == sata_sha0, "Boot 2 modified SATA!"
            print("[PASS] Internal NVMe & SATA SHA-256 unchanged across both boots (0 bytes written)")
        finally:
            srv.shutdown()

    print("=== ALL FipSOs v10.19.0 USERLAND SHELL & FIPS_PKG E2E TESTS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
