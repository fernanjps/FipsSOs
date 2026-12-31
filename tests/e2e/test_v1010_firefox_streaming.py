#!/usr/bin/env python3
"""
FipSOs v10.18.0 End-to-End Firefox 160 Streaming, Dual-Stream Audio & Live RO Suite:
  1. Stage 1 (Tab 1 foreground): WebAssembly 1.0 (`add_mul`, `fib(20)`, `mem_sum(100)`,
     guard-page OOB `SIGSEGV` -> `WebAssembly.RuntimeError`), JS + RegExp under strict W^X
     (`content_process_write_protect_code = true`) and Sandbox Level 4, rapid ad -> video
     reopens (`22.05 kHz` mono -> `44.1 kHz` stereo), and real H.264 Baseline + 440 Hz
     44.1 kHz AAC MP4 playback verified through Intel HDA WAV capture.
  2. Stage 2 (2-Tab Simultaneous Unmuted Audio + Multi-Endpoint Stress):
     - Tab 1 loops unmuted `44.1 kHz` (`440 Hz`) AAC video + heavy JS/WASM + cross-origin iframe
       while Tab 2 (`window.open`) concurrently plays unmuted `48 kHz` (`660 Hz`) fMP4/MSE
       across Ports B & C.
     - Verifies 0 `OpenCubeb() failed`, 0 `[OnMediaSinkAudioError]`, 0 `[alsa] fips_pcm err`,
       clean Tab 2 close with Tab 1 audio/video continuity preserved, and BOTH 440 Hz + 660 Hz
       (including simultaneous mixed windows) in the captured QEMU Intel HDA WAV!
  3. Exercises `/tmp` dynamic paged VMO lifecycle (`ftruncate`, `O_TRUNC`, `unlink` open FD)
     and checks `UsedFr delta == +0`, `QuarantinedFr == 0`, `TlbTimeouts == 0`, zero `[ENOSYS]`.
  4. Runs BOTH Persistent RW (with `e2fsck -fn`) AND Live RO (`BOOT_MODE=LIVE`, 0 bytes written
     to NVMe/SATA + unchanged SHA-256).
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
from test_v104_firefox_sandbox import has_yellow_sandbox_banner
from test_v106_baremetal_readiness import digest, no_internal_writes
from v1010_streaming_fixtures import (
    MultiEndpointRig,
    build_test_wasm,
    check_hda_dual_tones,
    generate_ad_mono_mp4,
    generate_fmp4_mse_segments,
    generate_h264_aac_mp4,
)


def parse_perf_metrics(perf_text: str) -> dict[str, int]:
    keys = (
        "tlb_shootdowns",
        "page_faults",
        "context_switches",
        "seccomp_traps",
        "firewall_auto_bans",
        "mprotect_calls",
        "mprotect_noops",
        "mprotect_single",
        "mprotect_twophase",
    )
    out: dict[str, int] = {}
    for k in keys:
        m = re.search(rf"{k}:\s+(\d+)", perf_text)
        if m:
            out[k] = int(m.group(1))
    return out


def verify_tmp_paged_lifecycle(qmp: base.QmpClient, cli, mode: str, http_port: int) -> None:
    """Tests `/tmp` dynamic paged VMO grow, MAP_SHARED, shrink, O_TRUNC zeroing, unlink open FD -> UsedFr +0."""
    used0 = v73.parse_used_frames(qmp)
    cli(f"/bin/fips_fetch.elf http://10.0.2.2:{http_port}/t.c > /tmp/t.c", "salida redirigida")
    cli("/bin/tcc /tmp/t.c -o /tmp/t.elf")
    out = cli("/tmp/t.elf", "TMP_PAGED_RING0_OK")
    assert "TMP_PAGED_RING0_OK" in out, out
    cli("rm /tmp/t.c")
    cli("rm /tmp/t.elf")
    used1 = v73.parse_used_frames(qmp)
    delta = used1 - used0
    assert delta == 0, f"[{mode}] /tmp paged VMO lifecycle leaked frames: delta={delta:+d}"
    print(f"[PASS] [{mode}] /tmp paged ftruncate+MAP_SHARED+O_TRUNC+unlink-open-FD verified (UsedFr delta=+0)")


def run_phase(
    mode: str,
    iso_path: str,
    nvme_disk: str,
    mp4_bytes: bytes,
    ad_bytes: bytes,
    wasm_bytes: bytes,
    init_seg: bytes,
    frags: list[bytes],
    avc1_codec: str,
    tmp: str,
    expected_version: str = "10.18.0-FipSOs",
) -> dict[str, object]:
    print(f"\n=== Phase [{mode}] (ISO={os.path.basename(iso_path)}) ===")
    live_ro = (mode == "live_ro")
    serial_log = os.path.join(ff.BUILD_DIR, f"v10151_v1010_streaming_{mode}_serial.log")
    if os.path.exists(serial_log):
        os.remove(serial_log)
    sata_img = os.path.join(tmp, f"sata_{mode}.img")
    v73.create_raw_disk(sata_img, 2048)
    wav_path = os.path.join(tmp, f"hda_{mode}.wav")
    qmp_port = ff.pick_free_port()

    base.SERIAL_LOG = v73.SERIAL_LOG = ff.SERIAL_LOG = serial_log
    base.QMP_PORT = v73.QMP_PORT = ff.QMP_PORT = qmp_port
    base.DISK_PATH = v73.DISK_PATH = ff.SATA_IMG = sata_img
    v72.ARTIFACT_DIR = v73.ARTIFACT_DIR = ff.BUILD_DIR

    nvme_before = digest(Path(nvme_disk)) if live_ro else ""
    sata_before = digest(Path(sata_img)) if live_ro else ""

    rig = MultiEndpointRig(mp4_bytes, ad_bytes, wasm_bytes, init_seg, frags, avc1_codec)
    url = f"http://10.0.2.2:{rig.port_a}/"
    cmd = [
        "qemu-system-x86_64", "-M", "q35", "-cpu", "EPYC,+hypervisor,+avx2",
        "-smp", "4", "-m", "4096M", "-display", "none", "-no-reboot", "-no-shutdown",
        "-serial", f"file:{serial_log}",
        "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
        "-drive", f"id=satadisk,file={sata_img},format=raw,if=none",
        "-device", "ide-hd,drive=satadisk,bus=ide.0",
        "-drive", f"id=nvmedisk,file={nvme_disk},format=raw,if=none",
        "-device", "nvme,serial=FIPS1010NVME,drive=nvmedisk",
        "-netdev", "user,id=net0", "-device", "e1000e,netdev=net0",
        "-audiodev", f"wav,id=audio0,out.frequency=48000,path={wav_path}",
        "-device", "intel-hda", "-device", "hda-duplex,audiodev=audio0",
        "-boot", "d", "-cdrom", iso_path,
    ]
    proc = subprocess.Popen(cmd)
    qmp = None
    ppm_files: list[str] = []
    summary: dict[str, object] = {}
    try:
        assert base.wait_for_serial("fipsos:/#", timeout=90.0)[0], base.read_serial()[-1500:]
        qmp = base.QmpClient(qmp_port)
        cli = lambda c, pat="fipsos:/#", t=45.0: v73.run_cli_cmd(qmp, c, pat, timeout=t)

        uname_out = cli("uname -a", expected_version)
        assert expected_version in uname_out, uname_out
        print(f"[INFO] [{mode}] uname: {uname_out.splitlines()[0] if uname_out else uname_out}")
        expected_mnt = "/dev/nvme0n1p2 /mnt/ext2 ext2 ro" if live_ro else "/dev/nvme0n1p2 /mnt/ext2 ext2 rw"
        cli("cat /proc/mounts", expected_mnt)
        ff.assert_quarantine_zero(qmp, f"{mode}-boot")

        if expected_version != "10.10.0-FipSOs":
            verify_tmp_paged_lifecycle(qmp, cli, mode, rig.port_a)

        # Warm up ext2 + desktop_ui once before baseline UsedFr
        cli("ls /mnt/ext2/containers/alpine_firefox-rootfs/usr/lib", "libavcodec.so.62")
        off_w = len(base.read_serial())
        v73.send_text_ext(qmp, "gui\n")
        assert base.wait_for_serial("activo en /run/user/0/wayland-0", timeout=30.0, offset=off_w)[0]
        time.sleep(0.5)
        off_we = len(base.read_serial())
        qmp.send_combo(["meta_l", "q"])
        assert base.wait_for_serial("fipsos:/#", timeout=30.0, offset=off_we)[0]
        time.sleep(0.5)

        used_base = v73.parse_used_frames(qmp)
        hw_before = cli("cat /sys/fipsos/hwmon", "DMA_Bytes=")
        dma_before = int(re.search(r"DMA_Bytes=(\d+)", hw_before)[1])
        perf_before = parse_perf_metrics(cli("cat /proc/perf", "seccomp_traps:"))

        # Launch Wayland desktop + Firefox 160
        off_gui = len(base.read_serial())
        v73.send_text_ext(qmp, "gui\n")
        assert base.wait_for_serial("activo en /run/user/0/wayland-0", timeout=30.0, offset=off_gui)[0]
        time.sleep(0.5)
        w, h, _ = ff.dump_rgb(qmp, f"shot_v1010_{mode}_pre", ppm_files, save_png=False)
        qmp.mouse_x, qmp.mouse_y = w // 2, h // 2
        qmp.send_combo(["meta_l", "t"])
        time.sleep(0.6)

        t_launch = time.monotonic()
        off_ff = len(base.read_serial())
        v73.send_text_ext(qmp, f"/bin/fips_firefox --window-size 960,620 {url} & > /dev/tty0\n")
        assert base.wait_for_serial("[wayland] Ventana Wayland wid=", timeout=240.0, offset=off_ff)[0], (
            base.read_serial()[off_ff:][-2500:]
        )
        win = re.search(r"Ventana Wayland wid=\d+ pid=(\d+)", base.read_serial()[off_ff:])
        assert win, "Missing Wayland PID"
        ff_pid = win.group(1)

        def wait_ev(name: str, timeout: float = 240.0) -> dict[str, str]:
            dl = time.monotonic() + timeout
            while time.monotonic() < dl:
                log = base.read_serial()[off_ff:]
                assert "Tab crash reporter" not in log, f"Tab crashed waiting for {name}:\n{log[-2000:]}"
                assert "[USER FAULT" not in log, f"USER FAULT waiting for {name}:\n{log[-2000:]}"
                with rig.lock:
                    if "wasm_err" in rig.events:
                        raise AssertionError(f"WASM error: {rig.events['wasm_err']}")
                    if "video_err" in rig.events:
                        raise AssertionError(f"Video error: {rig.events['video_err']}")
                    if "tab2_err" in rig.events:
                        raise AssertionError(f"Tab 2 MSE error: {rig.events['tab2_err']}")
                    if name in rig.events:
                        return dict(rig.events[name])
                time.sleep(0.4)
            raise AssertionError(
                f"Timeout waiting for {name}; events={rig.events}; reqs={rig.requests_log[-25:]}\n"
                f"{base.read_serial()[off_ff:][-2500:]}"
            )

        def click_center() -> None:
            v72.move_mouse_to(qmp, w // 2, h // 2)
            for down in (True, False):
                qmp.cmd("input-send-event", {"events": [{"type": "btn", "data": {"button": "left", "down": down}}]})
                time.sleep(0.4)

        # Stage 1: WebAssembly + JS + OOB guard-page SIGSEGV + H.264/AAC MP4 + Intel HDA
        wasm_res = wait_ev("wasm", 260.0)
        t_wasm = time.monotonic() - t_launch
        print(f"[PASS] [{mode}] Stage 1 WASM+MSE ({t_wasm:.1f}s): {wasm_res}")
        assert wasm_res.get("addMul") == "294" and wasm_res.get("fib20") == "6765", wasm_res
        assert wasm_res.get("memSum") == "5050" and wasm_res.get("inBounds") == "1", wasm_res
        assert wasm_res.get("oobCaught") == "1", f"WASM OOB SIGSEGV not caught: {wasm_res}"
        assert wasm_res.get("reOk") == "1010streaming" and wasm_res.get("mse") == "1", wasm_res

        meta = wait_ev("video_meta", 180.0)
        assert meta.get("w") == "320" and meta.get("h") == "240", meta
        click_center()
        wait_ev("clicked", 60.0)
        wait_ev("play_started", 90.0)
        vid_ok = wait_ev("video_ok", 180.0)
        print(f"[PASS] [{mode}] Stage 1 H.264+AAC playback: {vid_ok}")
        assert int(vid_ok["w"]) == 320 and int(vid_ok["h"]) == 240
        assert float(vid_ok["t"]) > 0.0 and int(vid_ok["frames"]) > 0

        _, _, rgb = ff.dump_rgb(qmp, f"shot_v1010_streaming_{mode}", ppm_files, save_png=True)
        assert not has_yellow_sandbox_banner(rgb, w, h), "Yellow disabled-sandbox banner detected!"
        wait_ev("video_ended", 180.0)

        # Stage 2: 2-Tab Concurrent Dual-Stream Audio (Tab 1 44.1kHz + Tab 2 unmuted 48kHz fMP4/MSE)
        t_stress0 = time.monotonic()
        click_center()
        opened = wait_ev("tab2_opened", 60.0)
        assert opened.get("ok") == "1", f"window.open blocked: {opened}"
        wait_ev("tab2_loaded", 90.0)
        wait_ev("tab2_ready", 120.0)
        click_center()
        tab2_mse = wait_ev("tab2_mse_ok", 180.0)
        tab1_stress = wait_ev("tab1_stress_ok", 180.0)
        iframe_res = wait_ev("iframe_ok", 120.0)
        post_close = wait_ev("post_close_ok", 120.0)
        t_stress = time.monotonic() - t_stress0
        print(
            f"[PASS] [{mode}] Stage 2 2-Tab Dual-Stream Audio + Stress ({t_stress:.1f}s): "
            f"tab2_mse={tab2_mse} tab1_stress={tab1_stress} iframe={iframe_res} post_close={post_close}"
        )
        assert int(tab2_mse["w"]) == 320 and int(tab2_mse["h"]) == 240, tab2_mse
        assert float(tab2_mse["t"]) > 1.0 and int(tab2_mse["frames"]) > 0, tab2_mse
        assert int(tab2_mse["frags"]) == len(frags), tab2_mse
        assert int(tab1_stress["iters"]) == 14 and int(tab1_stress["fetchOk"]) == 8, tab1_stress
        assert int(iframe_res["bytes"]) == 3 * 16384, iframe_res
        assert post_close.get("closed") == "1" and post_close.get("postFib") == "6765", post_close
        assert post_close.get("vidAlive") == "1", f"Tab 1 audio/video stalled after Tab 2 close: {post_close}"
        assert int(post_close["postFetch"]) == 16384, post_close
        time.sleep(1.0)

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

        # Verify Sandbox Level 4, HDA DMA bytes, mprotect/TLB counters, Live RO 0 writes, UsedFr delta = +0
        ff_log = base.strip_ansi(base.read_serial()[off_ff:])
        assert "[seccomp::ns] clone_ns" in ff_log and "[seccomp::ns] unshare" in ff_log
        assert re.search(r"\[seccomp\] filter installed pid=\d+ .*tsync=true", ff_log)
        if live_ro:
            assert "Live RO perfil RAM /tmp/fips_live_profile" in ff_log
        perf_after = parse_perf_metrics(cli("cat /proc/perf", "seccomp_traps:"))
        d_traps = perf_after["seccomp_traps"] - perf_before["seccomp_traps"]
        d_tlb = perf_after["tlb_shootdowns"] - perf_before["tlb_shootdowns"]
        d_bans = perf_after.get("firewall_auto_bans", 0) - perf_before.get("firewall_auto_bans", 0)
        d_mp = perf_after.get("mprotect_calls", 0) - perf_before.get("mprotect_calls", 0)
        d_mp_noop = perf_after.get("mprotect_noops", 0) - perf_before.get("mprotect_noops", 0)
        d_mp_1cpu = perf_after.get("mprotect_single", 0) - perf_before.get("mprotect_single", 0)
        d_mp_2p = perf_after.get("mprotect_twophase", 0) - perf_before.get("mprotect_twophase", 0)
        assert d_traps > 0, f"Expected SIGSYS broker traps > 0, got {d_traps}"
        assert d_bans == 0, f"Unexpected firewall auto-bans during multi-tab streaming: +{d_bans}"
        if expected_version != "10.10.0-FipSOs":
            assert d_tlb < 65000, f"TLB shootdown regression: +{d_tlb} (expected < 65000)"
            assert int(tab2_mse["maxLagMs"]) < 15000, f"Event-loop freeze: {tab2_mse}"

        hw_after = cli("cat /sys/fipsos/hwmon", "DMA_Bytes=")
        dma_after = int(re.search(r"DMA_Bytes=(\d+)", hw_after)[1])
        assert dma_after - dma_before >= 48000 * 4, f"HDA DMA_Bytes too small: {dma_before} -> {dma_after}"
        print(
            f"[METRIC] [{mode}] launch_wasm={t_wasm:.1f}s stress2tab={t_stress:.1f}s "
            f"tab2_maxLagMs={tab2_mse['maxLagMs']} tlb_shootdowns=+{d_tlb} "
            f"mprotect=+{d_mp} (noop=+{d_mp_noop} single_cpu=+{d_mp_1cpu} two_phase=+{d_mp_2p}) "
            f"hda_dma=+{dma_after - dma_before} seccomp_traps=+{d_traps} auto_bans=+{d_bans}"
        )
        summary = {
            "mode": mode,
            "launch_wasm_s": round(t_wasm, 2),
            "stress_2tab_s": round(t_stress, 2),
            "tab2_mse_ms": int(tab2_mse["elapsedMs"]),
            "tab2_max_lag_ms": int(tab2_mse["maxLagMs"]),
            "tab1_stress_ms": int(tab1_stress["elapsedMs"]),
            "tlb_shootdowns": d_tlb,
            "mprotect_calls": d_mp,
            "mprotect_noops": d_mp_noop,
            "mprotect_single": d_mp_1cpu,
            "mprotect_twophase": d_mp_2p,
            "auto_bans": d_bans,
        }

        if live_ro:
            cli("sync")
            no_internal_writes(qmp, ("satadisk", "nvmedisk"))

        used_after = v73.parse_used_frames(qmp)
        ff.assert_quarantine_zero(qmp, f"{mode}-post")
        delta = used_after - used_base
        assert delta == 0, f"[{mode}] Frame leak: UsedFr delta={delta:+d}"
        full_log = base.strip_ansi(base.read_serial())
        assert "OpenCubeb() failed" not in full_log, full_log[-2500:]
        assert "[OnMediaSinkAudioError]" not in full_log, full_log[-2500:]
        assert "[alsa] fips_pcm err" not in full_log, full_log[-2500:]
        assert "[ENOSYS]" not in full_log and "[USER FAULT" not in full_log, full_log[-2500:]
        assert "[FipSOs PANIC]" not in full_log and "UNRECOVERABLE RING 0" not in full_log
        print(f"[PASS] [{mode}] 0 OpenCubeb/AudioError, UsedFr delta = +0, QuarantinedFr = 0, TlbTimeouts = 0")
    except Exception:
        if qmp:
            try:
                regs = qmp.cmd("human-monitor-command", {"command-line": "info registers -a"}).get("return", "")
                print("[QMP_REGS_ON_FAIL]\n" + "\n".join(
                    ln for ln in regs.splitlines() if "CPU#" in ln or "RIP=" in ln or "RSP=" in ln or "CR3=" in ln
                ))
            except Exception:
                pass
        raise
    finally:
        rig.close()
        v73.stop_qemu(proc, qmp)
        for p in ppm_files:
            if os.path.exists(p):
                try:
                    os.remove(p)
                except OSError:
                    pass

    w440, w660, wboth = check_hda_dual_tones(wav_path)
    print(
        f"[PASS] [{mode}] QEMU HDA WAV verified: 440 Hz (44.1kHz)={w440}w, "
        f"660 Hz (48kHz)={w660}w, simultaneous mixed 440+660 Hz={wboth}w (50 ms windows)"
    )

    if live_ro:
        assert digest(Path(nvme_disk)) == nvme_before, "Live RO modified NVMe disk!"
        assert digest(Path(sata_img)) == sata_before, "Live RO modified SATA disk!"
        print(f"[PASS] [{mode}] Live RO zero-write verified (NVMe & SATA SHA-256 unchanged)")
    else:
        part = os.path.join(tmp, "ext2_rw.img")
        subprocess.run(
            ["dd", f"if={nvme_disk}", f"of={part}", "bs=1M", "skip=9", "count=2048", "conv=sparse", "status=none"],
            check=True,
        )
        e2fsck_bin = shutil.which("e2fsck") or "/sbin/e2fsck"
        subprocess.run([e2fsck_bin, "-fn", part], check=True)
        listing = subprocess.check_output(
            [shutil.which("debugfs") or "/sbin/debugfs", "-R",
             "ls -p /containers/alpine_firefox-rootfs/tmp", part], text=True)
        assert "/fips_ff_launch.sh/" in listing, listing
        assert "/fips_alsa.conf/" not in listing and "/fips_pcm.so/" not in listing, listing
        print(f"[PASS] [{mode}] ALSA temporary files removed")
        print(f"[PASS] [{mode}] e2fsck -fn clean after persistent 2-tab streaming session")
    return summary


def main() -> int:
    print("=== FipSOs v10.18.0 Real Firefox 160 Dual-Stream Audio (44.1kHz + 48kHz) + MSE E2E Suite ===")
    if not os.path.isfile(ff.NVME_IMG) or os.path.getsize(ff.NVME_IMG) <= 512 * 1024 * 1024:
        raise FileNotFoundError(ff.NVME_IMG)
    rw_iso = os.environ.get("FIPSOS_RW_ISO", os.path.join(ff.BUILD_DIR, "v106_qa_rw.iso"))
    live_iso = os.environ.get("FIPSOS_LIVE_ISO", base.ISO_PATH)
    only_phase = os.environ.get("FIPSOS_ONLY_PHASE", "")
    exp_ver = os.environ.get("FIPSOS_EXPECT_VERSION", "10.18.0-FipSOs")
    if only_phase != "live_ro":
        assert os.path.isfile(rw_iso), f"Missing RW QA ISO: {rw_iso} (run make PROFILE=release qa-rw-iso)"
    if only_phase != "persistent_rw":
        assert os.path.isfile(live_iso), f"Missing Live ISO: {live_iso}"

    wasm_bytes = build_test_wasm()
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        mp4_bytes = generate_h264_aac_mp4(os.path.join(tmp, "sample.mp4"))
        ad_bytes = generate_ad_mono_mp4(os.path.join(tmp, "ad.mp4"))
        init_seg, frags, avc1_codec = generate_fmp4_mse_segments(os.path.join(tmp, "stream_fmp4.mp4"))

        if only_phase != "live_ro":
            rw_disk = os.path.join(tmp, "firefox_rw.img")
            shutil.copyfile(ff.NVME_IMG, rw_disk)
            run_phase("persistent_rw", rw_iso, rw_disk, mp4_bytes, ad_bytes, wasm_bytes, init_seg, frags, avc1_codec, tmp, exp_ver)

        if only_phase != "persistent_rw":
            ro_disk = os.path.join(tmp, "firefox_ro.img")
            shutil.copyfile(ff.NVME_IMG, ro_disk)
            run_phase("live_ro", live_iso, ro_disk, mp4_bytes, ad_bytes, wasm_bytes, init_seg, frags, avc1_codec, tmp, exp_ver)

    print("=== ALL FipSOs v10.18.0 FIREFOX DUAL-STREAM AUDIO + 2-TAB MSE TESTS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
