#!/usr/bin/env python3
"""
FipSOs v10.19.0 End-to-End Daily Desktop Polish Suite (QEMU SMP -smp 4, PROFILE=release, Live RO + USB FAT32 RW):
  1. Verifies `/proc/fipsos/audio` read-only metadata (`volume=100`, `mute=0`, `stream_ring_frames=8192`,
     `mix_high_water_bytes=20480`, `mix_low_water_bytes=12288`) and `/dev/audio` volume/mute ioctls.
  2. Plays 3 simultaneous `/dev/audio` streams (440 + 660 + 880 Hz) at 100%, then mutes via `SET_MUTE(1)`
     while streaming (verifying silence in captured QEMU Intel HDA WAV), then unmutes back to 100%
     and confirms clean audible return + `Active_Streams=0`, `OSD0_RUN=0`.
  3. Launches Wayland `desktop_ui.elf` + Split Dock volume hotkeys (`Super+F1/F2/F3`), Explorer RO write-guard
     on `/mnt/ext2`, Explorer visibility of `/mnt/usb0/Downloads`, and bidirectional Wayland <-> native
     UTF-8 clipboard with real Firefox 160 (Live RO + USB profile).
  4. Enforces `0` bytes written to internal SATA/NVMe (QMP + SHA-256), `UsedFr delta = +0`,
     `QuarantinedFr = 0`, `TlbTimeouts = 0`, and zero `[ENOSYS]` / `[USER FAULT]`.
"""

from __future__ import annotations

import http.server
import math
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import threading
import time
import urllib.parse
import wave

import test_v102_firefox_wayland as ff
from test_v102_firefox_wayland import base, v72, v73
from test_v106_baremetal_readiness import digest, no_internal_writes
from test_v1013_daily_firefox import create_fat32_usb_128m

EXPECTED_VERSION = "10.19.0-FipSOs"

AUDIO_PROBE_C = r"""
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

extern long __fips_syscall(long num, long a1, long a2, long a3, long a4, long a5, long a6);
static int fips_ioctl(int fd, unsigned long req, unsigned long arg) {
    long r = __fips_syscall(16L, (long)fd, (long)req, (long)arg, 0, 0, 0);
    if (r < 0 && r >= -4095) { errno = (int)(-r); return -1; }
    return (int)r;
}

#define GET_VOL  0xC0105013UL
#define SET_VOL  0xC0105014UL
#define SET_MUTE 0xC0105015UL
#define ACTIVE   0xC0105017UL

static const int16_t kSineQtr[65] = {
    0, 294, 589, 883, 1177, 1470, 1762, 2053, 2343, 2631, 2918, 3203, 3486, 3767, 4046, 4322,
    4595, 4866, 5134, 5399, 5660, 5918, 6172, 6423, 6670, 6913, 7151, 7385, 7615, 7840, 8060, 8275,
    8485, 8690, 8889, 9083, 9272, 9454, 9631, 9802, 9967, 10126, 10278, 10424, 10564, 10697, 10824, 10944,
    11057, 11164, 11264, 11357, 11443, 11522, 11594, 11659, 11717, 11768, 11812, 11849, 11879, 11902, 11918, 11927,
    11930
};

static int16_t sine_u8(uint8_t phase) {
    unsigned q = phase >> 6;
    unsigned idx = phase & 0x3FU;
    if (q == 0) return kSineQtr[idx];
    if (q == 1) return kSineQtr[64U - idx];
    if (q == 2) return (int16_t)(-kSineQtr[idx]);
    return (int16_t)(-kSineQtr[64U - idx]);
}

static int16_t s_buf[3][960 * 2];

static void fill_sine(int16_t *dst, unsigned frames, uint32_t *phase_acc, uint32_t freq_hz, int div) {
    uint32_t step = (uint32_t)(((uint64_t)freq_hz << 24) / 48000ULL);
    for (unsigned i = 0; i < frames; ++i) {
        int16_t s = (int16_t)(sine_u8((uint8_t)(*phase_acc >> 16)) / div);
        dst[2 * i] = s;
        dst[2 * i + 1] = s;
        *phase_acc += step;
    }
}

int main(void) {
    int fd[3];
    for (int k = 0; k < 3; ++k) {
        fd[k] = open("/dev/audio", O_RDWR);
        if (fd[k] < 0) { printf("FAIL open %d errno=%d\n", k, errno); return 1; }
        if (fips_ioctl(fd[k], ACTIVE, 1UL) != 0) { printf("FAIL active %d\n", k); return 2; }
    }
    uint8_t vbuf[4] = {0};
    if (fips_ioctl(fd[0], GET_VOL, (unsigned long)(uintptr_t)vbuf) < 0 || vbuf[0] != 100 || vbuf[1] != 0) {
        printf("FAIL init vol=%u mute=%u\n", vbuf[0], vbuf[1]);
        return 3;
    }
    if (fips_ioctl(fd[0], SET_VOL, 101UL) != -1 || errno != EINVAL) {
        printf("FAIL invalid vol\n");
        return 4;
    }
    /* Phase 1: 3 simultaneous streams (440 + 660 + 880 Hz) for 0.8s (40 blocks * 20 ms) at 100%. */
    const uint32_t freqs[3] = {440U, 660U, 880U};
    uint32_t phases[3] = {0U, 0U, 0U};
    for (unsigned b = 0; b < 40; ++b) {
        for (int k = 0; k < 3; ++k) {
            fill_sine(s_buf[k], 960, &phases[k], freqs[k], 2);
            if (write(fd[k], s_buf[k], sizeof(s_buf[k])) != (ssize_t)sizeof(s_buf[k])) {
                printf("FAIL p1 write k=%d b=%u errno=%d\n", k, b, errno);
                return 5;
            }
        }
    }
    /* Phase 2: mute=1 via /dev/audio ioctl, stream 440 Hz for 1.1s -> must output silence. */
    if (fips_ioctl(fd[0], SET_MUTE, 1UL) != 1) { printf("FAIL set mute 1\n"); return 6; }
    if (fips_ioctl(fd[0], GET_VOL, (unsigned long)(uintptr_t)vbuf) < 0 || vbuf[0] != 100 || vbuf[1] != 1) {
        printf("FAIL get muted\n");
        return 7;
    }
    for (unsigned b = 0; b < 55; ++b) {
        fill_sine(s_buf[0], 960, &phases[0], 440U, 1);
        if (write(fd[0], s_buf[0], sizeof(s_buf[0])) != (ssize_t)sizeof(s_buf[0])) {
            printf("FAIL p2 write\n");
            return 8;
        }
    }
    /* Phase 3: restore mute=0 and vol=100, stream 660 Hz for 0.9s -> must return cleanly. */
    if (fips_ioctl(fd[0], SET_MUTE, 0UL) != 0 || fips_ioctl(fd[0], SET_VOL, 100UL) != 100) {
        printf("FAIL unmute\n");
        return 9;
    }
    for (unsigned b = 0; b < 45; ++b) {
        fill_sine(s_buf[1], 960, &phases[1], 660U, 1);
        if (write(fd[1], s_buf[1], sizeof(s_buf[1])) != (ssize_t)sizeof(s_buf[1])) {
            printf("FAIL p3 write\n");
            return 10;
        }
    }
    for (int k = 0; k < 3; ++k) {
        (void)fips_ioctl(fd[k], ACTIVE, 0UL);
        close(fd[k]);
    }
    puts("V1017_AUDIO_3STREAM_MUTE_OK");
    return 0;
}
"""

CLIP_PAGE = b"""<!doctype html><meta charset="utf-8"><body style="min-height:100vh;background:#102030;color:#fff">
<h3>FipSOs v10.19.0 Clipboard Test</h3>
<textarea id="box" style="width:400px;height:120px">FIPS1017_UTF8_OK</textarea>
<script>
const imgs = [];
function rep(s) { const i = new Image(); imgs.push(i); i.src = '/ev/' + encodeURIComponent(s); }
document.addEventListener('DOMContentLoaded', () => rep('ready'));
document.onclick = () => { box.focus(); box.select(); rep('clicked'); };
box.onpaste = e => rep('paste:' + e.clipboardData.getData('text/plain'));
</script></body>"""


def analyze_wav_3stream_and_mute(wav_path: str) -> tuple[int, int, int]:
    """Verifies Phase 1 (440+660+880 Hz simultaneous), Phase 2 (mute silence valley), Phase 3 (660 Hz return)."""
    with wave.open(wav_path, "rb") as w:
        assert w.getparams()[:3] == (2, 2, 48000), w.getparams()
        win = 2400  # 50 ms
        bases = {
            f: [complex(math.cos(i * 2 * math.pi * f / 48000), math.sin(i * 2 * math.pi * f / 48000))
                for i in range(win)]
            for f in (440, 660, 880)
        }
        windows: list[tuple[float, float, float, float]] = []
        while data := w.readframes(win):
            if len(data) < win * 4:
                break
            samples = list(struct.iter_unpack("<hh", data))
            peak = max(max(abs(l), abs(r)) for l, r in samples)
            mags = {
                f: abs(sum((l + r) * z for (l, r), z in zip(samples, basis))) / win
                for f, basis in bases.items()
            }
            windows.append((peak, mags[440], mags[660], mags[880]))

    return verify_audio_phases(windows)


def verify_audio_phases(windows: list[tuple[float, float, float, float]]) -> tuple[int, int, int]:
    # A transition can have energy in every bin for a single window.
    # Identify each phase by sustained signal, keeping the same amplitude limits.
    def runs(indices: list[int], minimum: int) -> list[range]:
        result = []
        start = 0
        for j, i in enumerate(indices):
            if j + 1 == len(indices) or indices[j + 1] != i + 1:
                if j + 1 - start >= minimum:
                    result.append(range(indices[start], i + 1))
                start = j + 1
        return result

    triple = runs([i for i, (_, a, b, c) in enumerate(windows) if min(a, b, c) > 400], 5)
    assert triple, "Expected >=5 consecutive simultaneous 440+660+880 Hz windows"
    end = triple[-1].stop
    solo = runs([i for i, (_, a, b, c) in enumerate(windows)
                 if i >= end and b > 600 and max(a, c) < 250], 5)
    assert solo, "Expected >=5 consecutive unmuted 660 Hz return windows"
    start = solo[0].start
    silence = runs([i for i in range(end, start) if windows[i][0] <= 8], 6)
    assert silence, f"Expected >=6 consecutive silent windows during mute=1 in [{end}, {start})"
    return len(triple[-1]), max(map(len, silence)), len(solo[0])


def check_phase_detection() -> None:
    triple = [(18000, 6000, 6000, 6000)]
    quiet = [(0, 0, 0, 0)]
    solo = [(12000, 0, 12000, 0)]
    transition = [(15000, 550, 8000, 500)]
    assert verify_audio_phases(triple * 12 + quiet * 20 + transition + solo * 9) == (12, 20, 9)
    for invalid in (triple * 4 + quiet * 20 + solo * 9,
                    triple * 12 + quiet * 5 + solo * 9,
                    triple * 12 + quiet * 20 + solo * 4,
                    quiet * 12 + triple * 12 + solo * 9,
                    triple * 12 + (quiet + transition) * 10 + solo * 9):
        try:
            verify_audio_phases(invalid)
        except AssertionError:
            continue
        raise AssertionError("Accepted an incomplete or out-of-order audio sequence")


def main() -> int:
    check_phase_detection()
    print("=== FipSOs v10.19.0 Daily Desktop Polish E2E Suite (Live RO + USB RW + SMP 4) ===")
    iso = os.environ.get("FIPSOS_LIVE_ISO", base.ISO_PATH)
    assert os.path.isfile(iso), f"Missing Live ISO: {iso}"
    assert os.path.isfile(ff.NVME_IMG), f"Missing NVMe disk: {ff.NVME_IMG}"

    events: list[str] = []
    ev_lock = threading.Lock()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            if self.path == "/probe.c":
                body = AUDIO_PROBE_C.encode("utf-8")
                ctype = "text/plain"
            elif self.path.startswith("/ev/"):
                with ev_lock:
                    events.append(urllib.parse.unquote(self.path[4:]))
                body = b"ok"
                ctype = "text/plain"
            else:
                body = CLIP_PAGE
                ctype = "text/html; charset=utf-8"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with tempfile.TemporaryDirectory(dir="/tmp", prefix="fips_v1017_") as tmp:
        usb_img = os.path.join(tmp, "usb_v1017.img")
        create_fat32_usb_128m(usb_img)
        nvme_img = os.path.join(tmp, "nvme_ro.img")
        shutil.copyfile(ff.NVME_IMG, nvme_img)
        sata_img = os.path.join(tmp, "sata_ro.img")
        v73.create_raw_disk(sata_img, 2048)
        wav_path = os.path.join(tmp, "hda_v1017.wav")
        serial_log = os.path.join(ff.BUILD_DIR, "v1017_desktop_daily_serial.log")
        if os.path.exists(serial_log):
            os.remove(serial_log)

        nvme_sha0 = digest(Path(nvme_img))
        sata_sha0 = digest(Path(sata_img))
        qmp_port = ff.pick_free_port()
        base.SERIAL_LOG = v73.SERIAL_LOG = ff.SERIAL_LOG = serial_log
        base.QMP_PORT = v73.QMP_PORT = ff.QMP_PORT = qmp_port
        base.DISK_PATH = v73.DISK_PATH = ff.SATA_IMG = sata_img
        v72.ARTIFACT_DIR = v73.ARTIFACT_DIR = ff.BUILD_DIR

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = httpd.server_port
        threading.Thread(target=httpd.serve_forever, daemon=True).start()

        cmd = [
            "qemu-system-x86_64", "-M", "q35,usb=off", "-cpu", "EPYC,+hypervisor,+avx2",
            "-smp", "4", "-m", "4096M", "-display", "none", "-no-reboot", "-no-shutdown",
            "-serial", f"file:{serial_log}",
            "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
            "-device", "qemu-xhci,id=xhci",
            "-drive", f"id=usbstick,file={usb_img},format=raw,if=none",
            "-device", "usb-storage,id=usb0,bus=xhci.0,drive=usbstick",
            "-drive", f"id=satadisk,file={sata_img},format=raw,if=none",
            "-device", "ide-hd,drive=satadisk,bus=ide.0",
            "-drive", f"id=nvmedisk,file={nvme_img},format=raw,if=none",
            "-device", "nvme,serial=FIPS1017NVME,drive=nvmedisk",
            "-netdev", "user,id=net0", "-device", "e1000e,netdev=net0",
            "-audiodev", f"wav,id=audio0,out.frequency=48000,path={wav_path}",
            "-device", "intel-hda", "-device", "hda-duplex,audiodev=audio0",
            "-boot", "d", "-cdrom", iso,
        ]
        proc = subprocess.Popen(cmd)
        qmp = None
        ppm_files: list[str] = []
        try:
            assert base.wait_for_serial("fipsos:/#", timeout=90.0)[0], base.read_serial()[-1500:]
            qmp = base.QmpClient(qmp_port)
            cli = lambda c, pat="fipsos:/#", t=45.0: v73.run_cli_cmd(qmp, c, pat, timeout=t)

            cli("uname -a", EXPECTED_VERSION)
            mounts = cli("cat /proc/mounts", "/mnt/usb0 vfat rw")
            assert "/dev/nvme0n1p2 /mnt/ext2 ext2 ro" in mounts, mounts

            # 1. Verify /proc/fipsos/audio read-only metadata & expanded mixer constants.
            paudio = cli("cat /proc/fipsos/audio", "stream_ring_frames=8192")
            for tok in ("volume=100", "mute=0", "max_streams=16", "mix_high_water_bytes=20480", "mix_low_water_bytes=12288"):
                assert tok in paudio, paudio
            print("[PASS] /proc/fipsos/audio reports 8192-frame rings, 12288/20480 watermarks, vol=100, mute=0")

            # Seed /mnt/usb0/Downloads on RW USB stick before warming up GUI.
            cli("mkdir /mnt/usb0/Downloads")
            cli("echo hola_usb_1017 > /mnt/usb0/Downloads/nota_usb.txt")
            cli("ls /mnt/usb0/Downloads", "nota_usb.txt")

            # Warm up desktop_ui + ext2 once for steady-state UsedFr baseline.
            cli("ls /mnt/ext2/containers/alpine_firefox-rootfs/usr/lib/firefox", "libxul.so")
            off_w = len(base.read_serial())
            v73.send_text_ext(qmp, "gui\n")
            assert base.wait_for_serial("activo en /run/user/0/wayland-0", timeout=30.0, offset=off_w)[0]
            time.sleep(0.5)
            off_we = len(base.read_serial())
            qmp.send_combo(["meta_l", "q"])
            assert base.wait_for_serial("fipsos:/#", timeout=30.0, offset=off_we)[0]
            time.sleep(0.5)

            used_base = v73.parse_used_frames(qmp)
            ff.assert_quarantine_zero(qmp, "pre-audio")

            # 2. Run 3-stream simultaneous + mute/unmute WAV probe via /dev/audio.
            cli(f"/bin/fips_fetch.elf http://10.0.2.2:{port}/probe.c > /tmp/p1017.c", "salida redirigida")
            cli("/bin/tcc /tmp/p1017.c -o /tmp/p1017.elf")
            pout = cli("/tmp/p1017.elf", "V1017_AUDIO_3STREAM_MUTE_OK", t=60.0)
            assert "V1017_AUDIO_3STREAM_MUTE_OK" in pout, pout
            cli("rm /tmp/p1017.c")
            cli("rm /tmp/p1017.elf")
            time.sleep(1.0)
            hw = cli("cat /sys/fipsos/hwmon", "OSD0_RUN=0")
            assert "Active_Streams=0 " in hw and "OSD0_RUN=0" in hw, hw
            print("[PASS] 3-stream /dev/audio + mute/unmute probe completed cleanly (OSD0_RUN=0)")

            # 3. Desktop UI: Volume hotkeys, Explorer RO block & USB Downloads, Firefox Wayland <-> Terminal clipboard!
            off_g = len(base.read_serial())
            v73.send_text_ext(qmp, "gui\n")
            assert base.wait_for_serial("activo en /run/user/0/wayland-0", timeout=30.0, offset=off_g)[0]
            time.sleep(0.5)
            w, h, _ = ff.dump_rgb(qmp, "shot_v1017_pre", ppm_files, save_png=False)
            qmp.mouse_x, qmp.mouse_y = w // 2, h // 2

            # Volume hotkeys: Super+F1 (mute), Super+F2 (-5%), Super+F3 (+5%), Super+F1 (unmute)
            off_v = len(base.read_serial())
            qmp.send_combo(["meta_l", "f1"])
            assert base.wait_for_serial("[ui_audio] vol=100 mute=1", timeout=10.0, offset=off_v)[0]
            qmp.send_combo(["meta_l", "f2"])
            assert base.wait_for_serial("[ui_audio] vol=95 mute=1", timeout=10.0, offset=off_v)[0]
            qmp.send_combo(["meta_l", "f3"])
            assert base.wait_for_serial("[ui_audio] vol=100 mute=1", timeout=10.0, offset=off_v)[0]
            qmp.send_combo(["meta_l", "f1"])
            assert base.wait_for_serial("[ui_audio] vol=100 mute=0", timeout=10.0, offset=off_v)[0]
            print("[PASS] Split Dock volume hotkeys Super+F1/F2/F3 verified via /dev/audio ioctl")

            # Explorer Live RO guard on /mnt/ext2 + USB visibility on /mnt/usb0/Downloads
            off_e = len(base.read_serial())
            qmp.send_combo(["meta_l", "e"])
            assert base.wait_for_serial("[ui_explorer] dir=/mnt/ext2", timeout=15.0, offset=off_e)[0]
            time.sleep(0.4)
            qmp.send_key("n")
            assert base.wait_for_serial("[ui_explorer] blocked_ro action=new dir=/mnt/ext2", timeout=10.0, offset=off_e)[0]
            off_u = len(base.read_serial())
            qmp.send_combo(["meta_l", "u"])
            assert base.wait_for_serial("[ui_explorer] dir=/mnt/usb0", timeout=15.0, offset=off_u)[0]
            assert "Downloads" in base.read_serial()[off_u:], base.read_serial()[off_u:]
            print("[PASS] Explorer RO write-guard on /mnt/ext2 and /mnt/usb0/Downloads visibility verified")

            # Bidirectional Wayland (Firefox 160) <-> PTY Terminal clipboard
            qmp.send_combo(["meta_l", "t"])
            time.sleep(0.6)
            off_ff = len(base.read_serial())
            v73.send_text_ext(qmp, f"/bin/fips_firefox --ephemeral --window-size 960,620 http://10.0.2.2:{port}/ & > /dev/tty0\n")
            assert base.wait_for_serial("[wayland] Ventana Wayland wid=", timeout=240.0, offset=off_ff)[0], (
                base.read_serial()[off_ff:][-2500:]
            )
            win_m = re.search(r"Ventana Wayland wid=\d+ pid=(\d+)", base.read_serial()[off_ff:])
            assert win_m, "Missing Wayland PID"
            ff_pid = win_m.group(1)

            def wait_ev(prefix: str, timeout: float = 200.0) -> str:
                dl = time.monotonic() + timeout
                while time.monotonic() < dl:
                    with ev_lock:
                        for e in events:
                            if e.startswith(prefix):
                                return e
                    time.sleep(0.3)
                raise AssertionError(f"Timeout waiting for {prefix}; events={events}")

            wait_ev("ready", 240.0)
            time.sleep(2.0)

            def click_at(px: int, py: int) -> None:
                v72.move_mouse_to(qmp, px, py)
                for down in (True, False):
                    qmp.cmd("input-send-event", {"events": [{"type": "btn", "data": {"button": "left", "down": down}}]})
                    time.sleep(0.45)

            click_at(w // 2, h // 2)
            wait_ev("clicked", 60.0)
            time.sleep(1.0)
            # Test Super+L while Firefox is focused (toggle ES -> US cleanly without stealing focus)
            qmp.send_combo(["meta_l", "l"])
            time.sleep(0.3)
            qmp.send_combo(["meta_l", "l"])
            time.sleep(0.3)

            # Copy in Firefox (Ctrl+A, Ctrl+C) -> Paste in Terminal (Ctrl+Shift+V) -> Copy back -> Paste in Firefox!
            qmp.send_combo(["ctrl", "a"])
            time.sleep(0.5)
            off_c1 = len(base.read_serial())
            qmp.send_combo(["ctrl", "c"])
            assert base.wait_for_serial("[ui_clipboard] set len=16", timeout=20.0, offset=off_c1)[0]

            qmp.send_combo(["meta_l", "t"])
            time.sleep(0.8)
            v73.send_text_ext(qmp, "echo ")
            off_p1 = len(base.read_serial())
            qmp.send_combo(["ctrl", "shift", "v"])
            assert base.wait_for_serial("[ui_clipboard] get len=16", timeout=15.0, offset=off_p1)[0]
            off_ec = len(base.read_serial())
            v73.send_text_ext(qmp, "_TERM\n")
            assert base.wait_for_serial("[ui_terminal::exec] echo", timeout=15.0, offset=off_ec)[0]

            copied_ok = False
            for _ in range(8):
                time.sleep(0.8)
                off_c2 = len(base.read_serial())
                qmp.send_combo(["ctrl", "shift", "c"])
                if base.wait_for_serial("[ui_clipboard] set len=21", timeout=3.0, offset=off_c2)[0]:
                    copied_ok = True
                    break
            assert copied_ok, base.read_serial()[off_ec:][-1200:]

            with ev_lock:
                events[:] = [e for e in events if e != "clicked"]
            qmp.send_combo(["meta_l", "f"])
            time.sleep(0.6)
            click_at(w // 2, h // 2)
            wait_ev("clicked", 30.0)
            time.sleep(0.8)
            qmp.send_combo(["ctrl", "v"])
            pasted = wait_ev("paste:", 30.0)
            assert "FIPS1017_UTF8_OK_TERM" in pasted, f"Unexpected Firefox paste: {pasted}"
            print(f"[PASS] Bidirectional Firefox <-> Terminal clipboard verified ({pasted})")

            # Clean shutdown: Firefox Ctrl+Q -> Desktop Super+Q
            off_cls = len(base.read_serial())
            qmp.send_combo(["ctrl", "q"])
            assert base.wait_for_serial(f"Cliente pid={ff_pid} desconectado (EOF)", timeout=240.0, offset=off_cls)[0]
            assert base.wait_for_serial("[fips_firefox] Firefox exit=0", timeout=120.0, offset=off_cls)[0]
            off_ex = len(base.read_serial())
            qmp.send_combo(["meta_l", "q"])
            assert base.wait_for_serial("fipsos:/#", timeout=45.0, offset=off_ex)[0]
            time.sleep(1.0)

            # Final Live RO + zero-leak checks
            cli("sync")
            no_internal_writes(qmp, ("satadisk", "nvmedisk"))
            ff.assert_quarantine_zero(qmp, "final")
            used_after = v73.parse_used_frames(qmp)
            delta = used_after - used_base
            assert delta == 0, f"Frame leak detected: {used_base} -> {used_after} (delta={delta:+d})"
            full_log = base.strip_ansi(base.read_serial())
            assert "OpenCubeb() failed" not in full_log and "[alsa] fips_pcm err" not in full_log
            assert "[ENOSYS]" not in full_log and "[USER FAULT" not in full_log
            assert "[FipSOs PANIC]" not in full_log and "UNRECOVERABLE RING 0" not in full_log
            print("[PASS] Live RO 0 internal writes, UsedFr delta = +0, QuarantinedFr = 0, TlbTimeouts = 0")
        finally:
            httpd.shutdown()
            v73.stop_qemu(proc, qmp)
            for p in ppm_files:
                if os.path.exists(p):
                    os.remove(p)

        w_triple, w_mute, w_ret = analyze_wav_3stream_and_mute(wav_path)
        print(
            f"[PASS] QEMU HDA WAV verified: 3-stream 440+660+880 Hz={w_triple}w, "
            f"mute silence valley={w_mute}w, unmuted 660 Hz return={w_ret}w (50 ms windows)"
        )
        assert digest(Path(nvme_img)) == nvme_sha0, "Live RO modified NVMe!"
        assert digest(Path(sata_img)) == sata_sha0, "Live RO modified SATA!"
        print("[PASS] Internal NVMe & SATA SHA-256 unchanged (0 bytes written)")

    print("=== ALL FipSOs v10.19.0 DAILY DESKTOP POLISH E2E TESTS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
